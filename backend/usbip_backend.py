"""Translate traffic on one already attached VHCI stream to one authenticated URBDRC link."""
# SPDX-License-Identifier: Apache-2.0
import asyncio
from dataclasses import dataclass
import hashlib
import struct

from . import ts_urb as ts

# These are Linux wire errno values, including when tests run on another OS.
EPIPE, EPROTO, ECONNRESET = -32, -71, -104
ENOSPC, EBUSY, EOPNOTSUPP, EREMOTEIO = -28, -16, -95, -121
MAX_TRANSFER = 1024 * 1024
MAX_PENDING = 64
MAX_PENDING_BYTES = 8 * MAX_TRANSFER
IO_TIMEOUT = 10
HEADER = struct.Struct(">IIIII")
SUBMIT = struct.Struct(">Iiiii8s")


class _End(Exception):
    pass


@dataclass
class Pending:
    request: int
    length: int
    done: asyncio.Event
    unlink: int | None = None
    task: asyncio.Task | None = None


def linux_status(completion):
    if completion.status == 0:
        return EPROTO if completion.hresult & 0x80000000 else 0
    return {0xc0000004: EPIPE, 0xc0010000: ECONNRESET}.get(completion.status, EPROTO)


@dataclass(frozen=True)
class CcidProfile:
    vid_pid: tuple[int, int]
    device_sha256: bytes
    config_sha256: bytes
    interface: int

    def bulk_endpoints(self, link, configs):
        ts.require(len(configs) == 1 and link.vid_pid == self.vid_pid
                   and hashlib.sha256(link.device_descriptor).digest() == self.device_sha256
                   and hashlib.sha256(configs[0].raw).digest() == self.config_sha256, "ccid-device-profile")
        interface = configs[0].interfaces.get((self.interface, 0))
        ts.require(interface is not None and interface.class_code == 0x0b, "ccid-interface-profile")
        endpoints = sorted(address for address, (kind, _) in interface.endpoints.items() if kind == 2)
        ts.require(len(endpoints) == 2 and endpoints[0] < 0x80 <= endpoints[1], "ccid-bulk-pair")
        return tuple(endpoints)


class _SelectionLost(Exception):
    """The selected remote pipes can no longer be published for this generation."""

    def __init__(self, status):
        super().__init__(status)
        self.status = status


class _Device:
    def __init__(self, sock, devid, link, before_input, ccid_profile):
        self.before_input = before_input
        self.socket, self.devid, self.link = sock, devid, link
        self.loop = asyncio.get_running_loop()
        self.pending = {}
        self.write_lock = asyncio.Lock()
        configs = [ts.Configuration(c) for c in link.configs]
        self.ccid_endpoints = ccid_profile.bulk_endpoints(link, configs) if ccid_profile else ()
        self.configs = {c.value: c for c in configs}
        ts.require(len(self.configs) == len(configs) and bool(configs), "device-configurations")
        self.config = None
        self.configuration_handle = 0
        self.pipes = {}
        self.active = {}
        self.changing = False

    async def exact(self, count):
        data = bytearray()
        while len(data) < count:
            chunk = await self.loop.sock_recv(self.socket, count - len(data))
            ts.require(chunk, "incomplete-vhci-frame")
            data.extend(chunk)
        return bytes(data)

    async def reply(self, command, seq, status, actual=0, data=b""):
        header = HEADER.pack(command, seq, 0, 0, 0) + struct.pack(">ii20x", status, actual)
        async with asyncio.timeout(IO_TIMEOUT):
            async with self.write_lock:
                await self.loop.sock_sendall(self.socket, header + data)

    async def change(self, req, setup):
        kind, op, value, index, length = struct.unpack("<BBHHH", setup)
        if length or value > 255 or index > 255:
            return EPIPE
        if op == 9:
            if index or (value and value not in self.configs):
                return EPIPE
            cfg = self.configs.get(value)
            interfaces = cfg.defaults() if cfg else []
            req.request = self.link.allocate_request_id()
            packet = ts.select_config(req.request, cfg)
        else:
            if not self.config or (index, value) not in self.config.interfaces:
                return EPIPE
            interfaces = [self.config.interfaces[index, value]]
            req.request = self.link.allocate_request_id()
            packet = ts.select_interface(req.request, self.configuration_handle, interfaces[0])
        completion = await self.link.transfer(packet, 0, None)
        sync_ccid = op == 9 and value != 0 and bool(self.ccid_endpoints)
        status = linux_status(completion)
        if sync_ccid and (status or req.unlink is not None):
            raise _SelectionLost(ECONNRESET if req.unlink is not None else status)
        if status:
            return status
        ts.require(not completion.data and completion.output_count == 0, "selection-extra-data")
        handle, pipes = ts.read_pipes(completion.ts_result, interfaces, op == 9)
        if sync_ccid:
            # SELECT may already have changed the remote hardware. Never restore
            # old handles or publish either new pipe after a partial reset.
            for address in self.ccid_endpoints:
                req.request = self.link.allocate_request_id()
                reset = ts.reset_pipe(req.request, pipes[address])
                answer = await self.link.transfer(reset, 0, None)
                status = linux_status(answer)
                if status or req.unlink is not None:
                    raise _SelectionLost(ECONNRESET if req.unlink is not None else status)
                ts.require(not answer.data and answer.output_count == 0 and len(answer.ts_result) == 8,
                           "unexpected-pipe-reset-result")
        if op == 9:
            self.config, self.configuration_handle = cfg, handle
            self.active = {i.number: i for i in interfaces}
            self.pipes = pipes
        else:
            for address in self.active[index].endpoints:
                self.pipes.pop(address)
            ts.require(self.pipes.keys().isdisjoint(pipes)
                       and set(self.pipes.values()).isdisjoint(pipes.values()), "new-pipe-collision")
            self.active[index] = interfaces[0]
            self.pipes.update(pipes)
        return 0

    async def transfer(self, req, ep, incoming, setup, payload, flags):
        length = req.length
        usb_flags = (1 if flags & 1 else 3) if incoming else 0
        if ep:
            address = ep | (0x80 if incoming else 0)
            if address not in self.pipes:
                return EPIPE, 0, b""
            iface = next(i for i in self.active.values() if address in i.endpoints)
            pipe_type = iface.endpoints[address][0]
            if pipe_type not in (2, 3):
                return EOPNOTSUPP, 0, b""
            if flags & 0x40:  # Linux USBIP_URB_ZERO_PACKET needs a second bulk request.
                return EOPNOTSUPP, 0, b""
            if incoming and pipe_type == 3 and iface.boot_keyboard:
                ts.require(self.before_input is not None, "keyboard-input-gate-required")
                await self.before_input(address)
            req.request = self.link.allocate_request_id()
            ts_urb = ts.bulk(req.request, self.pipes[address], usb_flags)
        else:
            kind, op, value, index, wanted = struct.unpack("<BBHHH", setup)
            if wanted != length or (wanted and bool(kind & 0x80) != incoming):
                return EPROTO, 0, b""
            if (kind, op) in ((0, 9), (1, 11)):
                return await self.change(req, setup), 0, b""
            if (kind, op, value, wanted) == (2, 1, 0, 0):
                if index not in self.pipes:
                    return EPIPE, 0, b""
                req.request = self.link.allocate_request_id()
                ts_urb = ts.reset_pipe(req.request, self.pipes[index])
                payload = None
            else:
                req.request = self.link.allocate_request_id()
                ts_urb = ts.control(req.request, setup, usb_flags)
        c = await self.link.transfer(ts_urb, length, payload)
        status = linux_status(c)
        actual = c.output_count
        data = c.data or b""
        ts.require(type(actual) is int and 0 <= actual <= length and
                   (len(data) == actual if incoming else not data), "transfer-result-length")
        if not status and incoming and flags & 1 and actual < length:
            status = EREMOTEIO
        return status, actual, data

    async def finish(self, seq, req, ep, incoming, setup, payload, flags, changing):
        # Periodic interrupt reads can legitimately remain outstanding until input or unlink.
        transfer = self.transfer(req, ep, incoming, setup, payload, flags)
        retire = False
        try:
            if ep == 0:
                async with asyncio.timeout(IO_TIMEOUT):
                    result = await transfer
            else:
                result = await transfer
            status, actual, data = result
        except _SelectionLost as exc:
            status, actual, data = exc.status, 0, b""
            retire = True
        # Commit the submit/unlink decision before yielding, preserving wire reply order.
        unlink = req.unlink
        del self.pending[seq]
        if changing and not retire:
            self.changing = False
        if unlink is not None and status == ECONNRESET:
            await self.reply(4, unlink, ECONNRESET)
        else:
            await self.reply(3, seq, status, actual, data)
            if unlink is not None:
                await self.reply(4, unlink, 0)
        req.done.set()
        if retire:
            raise ts.BackendError("ccid-configuration-aborted")

    async def cancel(self, req):
        async with asyncio.timeout(IO_TIMEOUT):
            await self.link.cancel(req.request)
            await req.done.wait()

    async def receive(self, group):
        while True:
            first = await self.loop.sock_recv(self.socket, 1)
            if not first:
                raise _End()
            async with asyncio.timeout(IO_TIMEOUT):
                header = first + await self.exact(47)
                command, seq, devid, direction, ep = HEADER.unpack_from(header)
                ts.require(devid == self.devid and seq not in self.pending, "usbip-device-or-sequence")
                if command == 2:
                    ts.require(ep == 0 and direction == 0, "unlink-header")
                    victim, = struct.unpack_from(">I", header, 20)
                    req = self.pending.get(victim)
                    if req is None:
                        await self.reply(4, seq, 0)
                    elif not req.request:
                        # Still behind the keyboard gate. No URB has reached the client.
                        req.task.cancel()
                        del self.pending[victim]
                        req.done.set()
                        await self.reply(4, seq, ECONNRESET)
                    else:
                        ts.require(req.unlink is None, "duplicate-unlink")
                        req.unlink = seq
                        group.create_task(self.cancel(req))
                    continue
                ts.require(command == 1 and direction in (0, 1) and ep <= 15, "usbip-command")
                flags, length, _frame, packets, _interval, setup = SUBMIT.unpack_from(header, 20)
                ts.require(0 <= length <= MAX_TRANSFER and packets in (0, -1), "unsupported-transfer-frame")
                incoming = bool(direction)
                payload = None if incoming else await self.exact(length)
            changing = ep == 0 and setup[:2] in (b"\x00\x09", b"\x01\x0b")
            if changing and incoming:
                # USB core sends these standard, no-data writes on the OUT control pipe.
                await self.reply(3, seq, EPROTO)
                continue
            if self.changing or (changing and self.pending):
                await self.reply(3, seq, EBUSY)
                continue
            if len(self.pending) >= MAX_PENDING or length + sum(r.length for r in self.pending.values()) > MAX_PENDING_BYTES:
                await self.reply(3, seq, ENOSPC)
                continue
            req = Pending(0, length, asyncio.Event())
            self.pending[seq] = req
            self.changing = changing
            req.task = group.create_task(self.finish(seq, req, ep, incoming, setup, payload, flags, changing))
            # Register this transfer with the ordered sender before consuming a following UNLINK.
            await asyncio.sleep(0)


async def serve_usbip(sock, devid, link, *, before_input=None, ccid_profile=None):
    """Own and close sock and link. A normal channel/VHCI close ends the call."""
    async def watch_link():
        await link.wait_closed()
        raise _End()

    try:
        sock.setblocking(False)
        ts.require(0 < devid <= 0xffffffff, "invalid-vhci-id")
        device = _Device(sock, devid, link, before_input, ccid_profile)
        try:
            async with asyncio.TaskGroup() as group:
                group.create_task(watch_link())
                group.create_task(device.receive(group))
        except* _End:
            pass
        except* (OSError, TimeoutError, ts.BackendError):
            # Do not publish USB data, instance paths, PnP values or socket details.
            raise ts.BackendError("usbip-session-ended-with-error") from None
    finally:
        sock.close()
        async with asyncio.timeout(IO_TIMEOUT):
            await link.close()
