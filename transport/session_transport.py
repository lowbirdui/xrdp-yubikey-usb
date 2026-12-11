"""Message-preserving URBDRC for the opt-in framed xrdp DVC API."""
import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
import io
import os
import socket
import struct
import time

from .descriptor_probe import CurrentSession, logind_scope
from .rdpeusb import CALLBACK, PROXY, ProbeError, configuration, device_offer, require, words


MAX_TRANSFER = 1 << 20
MAX_FRAME = MAX_TRANSFER + 65536 + 32
MAX_PENDING = 128


@dataclass(frozen=True)
class BoundEndpoint:
    sock: socket.socket
    uid: int
    chansrv_pid: int
    session_scope: str


@dataclass(frozen=True)
class Completion:
    status: int
    hresult: int
    ts_result: bytes
    data: bytes
    output_count: int


class Framed:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.wire_id = None
        self.expected = None

    async def read(self, *, allow_close_ack=False):
        if self.expected is None:
            self.expected, = struct.unpack("<I", await self.reader.readexactly(4))
        require(0 <= self.expected <= MAX_FRAME and (self.expected or allow_close_ack), "dvc-length")
        packet = await self.reader.readexactly(self.expected)
        self.expected = None
        return packet

    async def send(self, packet):
        require(0 < len(packet) <= MAX_FRAME and not self.writer.is_closing(), "dvc-send")
        self.writer.write(words(len(packet)) + packet)
        await self.writer.drain()

    async def negotiate(self):
        await self.send(words(0, 0, 0x100, 1))
        require(await self.read() == words(0, 0, 1, 0), "capability-response")
        await self.send(words(0, 0, 1))
        await self.send(words(PROXY | 2, 0, 0x100, 1, 0, 0))
        data = await self.read()
        require(len(data) == 24 and data[:4] == words(PROXY | 3)
                and data[8:] == words(0x100, 1, 0, 0), "channel-version")
        await self.send(words(PROXY | 2, 0, 1))

    async def close_ack(self):
        self.writer.write(words(0))  # V2: request DVC close.
        await self.writer.drain()
        while await self.read(allow_close_ack=True):
            pass


def parse_completion(packet, callback):
    require(len(packet) >= 36, "completion-size")
    iface, _message, fn, request, size = struct.unpack_from("<5I", packet)
    require(iface == (PROXY | callback) and fn in (0x101, 0x102), "unknown-completion")
    require(8 <= size <= 65535 and len(packet) >= 28 + size, "completion-result-length")
    result = packet[20:20 + size]
    internal_size, _padding, status = struct.unpack_from("<HHI", result)
    require(internal_size == size, "completion-result-header")
    hr, actual = struct.unpack_from("<II", packet, 20 + size)
    data = packet[28 + size:]
    require(len(data) == (actual if fn == 0x101 else 0), "completion-payload-length")
    return request, fn, Completion(status, hr, result, data, actual)


class DeviceLink:
    def __init__(self, timeout):
        self.timeout = timeout
        self.endpoints = []
        self.watchers = []
        self.pending = {}
        self.issued = set()
        self.serial = 0
        self.closed = asyncio.Event()
        self.closing = False
        self.close_acknowledged = False
        self.binding = None
        self.reason = None
        self.control = None
        self.device = None
        self.callback = CALLBACK
        self.configs = ()

    async def endpoint(self, kind, factory):
        bound = await factory(kind)
        sock = bound.sock
        try:
            require(sock.family == socket.AF_UNIX and sock.type & 15 == socket.SOCK_STREAM, "endpoint-type")
            peer, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(uid > 0 and peer == bound.chansrv_pid and uid == bound.uid, "broker-peer")
            require(logind_scope(peer) == bound.session_scope, "broker-scope")
            binding = (uid, peer, bound.session_scope)
            require(self.binding in (None, binding) and not self.closing, "changed-session-binding")
            self.binding = binding
            self.chansrv_pid = peer
            self.session_scope = bound.session_scope
            sock.setblocking(False)
            reader, writer = await asyncio.open_unix_connection(sock=sock)
        except BaseException:
            sock.close()
            raise
        channel = Framed(reader, writer)
        self.endpoints.append(channel)
        is_info = kind == "info"
        writer.write(struct.pack("=III372s", 1 if is_info else 2, 0x78726470 if is_info else 0,
                                 0 if is_info else 1, b"" if is_info else b"URBDRC"))
        await writer.drain()
        status, = struct.unpack("=I", await reader.readexactly(4))
        require(status == 0, f"{kind}-creation-status-{status:08x}")
        if is_info:
            require(await reader.readexactly(4) == struct.pack("=I", 1), "session-disconnected")
        else:
            channel.wire_id, = struct.unpack("=I", await reader.readexactly(4))
            require(0 < channel.wire_id <= 255, "missing-wire-id")
        return channel

    def abort(self, reason):
        if self.closing:
            return
        self.closing = True
        self.reason = reason
        self.stop_transfers()
        for channel in self.endpoints:
            channel.writer.close()
        self.closed.set()

    def stop_transfers(self):
        for future, _, _ in self.pending.values():
            if not future.done():
                future.set_exception(ProbeError("device-link-closed"))
        self.issued.clear()

    async def watch(self, channel, reason):
        try:
            await channel.reader.read(1)
        except OSError:
            pass
        self.abort(reason)

    async def pump(self):
        try:
            while not self.closing:
                request, fn, result = parse_completion(await self.device.read(), self.callback)
                require(request in self.pending, "unknown-request")
                future, in_transfer, limit = self.pending[request]
                require(not future.done() and result.output_count <= limit and
                        (in_transfer or fn == 0x102) and
                        (not in_transfer or fn == 0x101 or result.output_count == 0), "unexpected-completion")
                future.set_result(result)
        except (ProbeError, OSError, EOFError) as exc:
            self.abort(str(exc) if isinstance(exc, ProbeError) else "device-channel-ended")

    def allocate_request_id(self):
        require(not self.closing and len(self.pending) < MAX_PENDING, "transfer-capacity")
        require(self.serial < 0x7fffffff, "request-id-exhausted")
        self.serial += 1
        self.issued.discard(self.serial - MAX_PENDING)
        self.issued.add(self.serial)
        return self.serial

    async def transfer(self, ts_urb, output_size, outbound):
        require(not self.closing and isinstance(ts_urb, bytes) and 8 <= len(ts_urb) <= 65535, "urb-size")
        length, _fn, req = struct.unpack_from("<HHI", ts_urb)
        require(length == len(ts_urb) and req in self.issued and req not in self.pending, "urb-request-id")
        require(type(output_size) is int and 0 <= output_size <= MAX_TRANSFER, "urb-output-bound")
        is_input = outbound is None
        require(is_input or isinstance(outbound, bytes) and len(outbound) == output_size, "urb-payload")
        self.issued.remove(req)
        future = asyncio.get_running_loop().create_future()
        self.pending[req] = future, is_input, output_size
        try:
            packet = words(PROXY | self.usb_id, 0, 0x105 if is_input else 0x106, length)
            await self.device.send(packet + ts_urb + words(output_size) + (outbound or b""))
            # A posted HID interrupt IN can legitimately wait until input or USBIP UNLINK.
            timeout = None if is_input and _fn == 0x0009 else self.timeout
            async with asyncio.timeout(timeout):
                return await future
        except asyncio.CancelledError:
            # A normal VHCI shutdown cancels outstanding interrupt reads. Let
            # chansrv close both DVCs and retain its peer acknowledgement.
            await asyncio.shield(self.close())
            raise
        except BaseException:
            self.abort("transfer-interrupted")
            raise
        finally:
            self.pending.pop(req, None)
            if future.done() and not future.cancelled():
                future.exception()

    async def cancel(self, request_id):
        if self.closing or request_id not in self.pending or self.pending[request_id][0].done():
            return
        await self.device.send(words(PROXY | self.usb_id, 0, 0x100, request_id))

    async def descriptor(self, kind, index, length):
        req = self.allocate_request_id()
        urb = struct.pack("<HHIBBH", 12, 0x000B, req, index, kind, 0)
        result = await self.transfer(urb, length, None)
        require(not result.status and not result.hresult and len(result.data) == length, "descriptor-result")
        return result.data

    async def discover(self, factory, product):
        info = await self.endpoint("info", factory)
        self.watchers.append(asyncio.create_task(self.watch(info, "session-changed")))
        self.control = await self.endpoint("control", factory)
        await self.control.negotiate()
        add = await self.control.read()
        require(len(add) == 12 and add[:4] == words(PROXY | 1) and add[8:] == words(0x100),
                "device-channel-request")
        self.watchers.append(asyncio.create_task(self.watch(self.control, "control-change-or-extra-device")))
        self.device = await self.endpoint("device", factory)
        self.control_dvc_id = self.control.wire_id
        self.device_dvc_id = self.device.wire_id
        require(self.control_dvc_id != self.device_dvc_id, "duplicate-wire-id")
        await self.device.negotiate()
        frame = io.BytesIO(await self.device.read())
        def exact(count):
            values = frame.read(count)
            require(len(values) == count, "short-device-offer")
            return values
        observed = {}
        self.usb_id = device_offer(exact, product, observed)
        self.high_speed = observed["high_speed"]
        require(not frame.read(1), "trailing-device-offer")
        self.callback = CALLBACK if CALLBACK != self.usb_id else CALLBACK + 1
        await self.device.send(words(PROXY | self.usb_id, 0, 0x101, 1, self.callback))
        self.watchers.append(asyncio.create_task(self.pump()))
        self.device_descriptor = await self.descriptor(1, 0, 18)
        data = self.device_descriptor
        self.vid_pid = struct.unpack_from("<HH", data, 8)
        require(data[:2] == b"\x12\x01" and self.vid_pid == (0x1050, product), "device-identity")
        require(0 < data[17] <= 8, "configuration-count-bound")
        values = set()
        configs = []
        for i in range(data[17]):
            head = await self.descriptor(2, i, 9)
            require(head[:2] == b"\x09\x02", "configuration-header")
            size = int.from_bytes(head[2:4], "little")
            require(size >= 9, "configuration-length")
            full = await self.descriptor(2, i, size)
            require(full[:9] == head, "configuration-changed")
            value = configuration(full)["value"]
            require(value not in values, "duplicate-configuration")
            values.add(value)
            configs.append(full)
        self.configs = tuple(configs)

    async def wait_closed(self):
        await self.closed.wait()

    async def close(self):
        if self.closing and not self.closed.is_set():
            await self.closed.wait()
            return
        orderly = not self.closing
        self.closing = True
        self.stop_transfers()
        try:
            for task in self.watchers:
                task.cancel()
            await asyncio.gather(*self.watchers, return_exceptions=True)
            if orderly and self.device is not None and self.control is not None:
                async with asyncio.timeout(5):
                    await self.device.close_ack()
                    await self.control.close_ack()
                self.close_acknowledged = True
        except (TimeoutError, EOFError, OSError, ProbeError):
            self.reason = "close-ack-unavailable"
        finally:
            for channel in reversed(self.endpoints):
                channel.writer.close()
            self.closed.set()
            await asyncio.gather(*(ch.writer.wait_closed() for ch in self.endpoints), return_exceptions=True)


@asynccontextmanager
async def open_device(product_id, timeout=30, connect_factory=None):
    """Owns all three FDs until exit. A broker factory returns already authenticated BoundEndpoints."""
    require(type(product_id) is int and 0 <= product_id <= 65535 and 0 < timeout <= 600, "arguments")
    if connect_factory is None:
        current = CurrentSession(None, time.monotonic() + timeout)
        async def connect_factory(kind):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.setblocking(False)
                await asyncio.get_running_loop().sock_connect(sock, str(current.endpoint))
                pid = current.verify_peer(sock)
                return BoundEndpoint(sock, os.getuid(), pid, current.scope)
            except BaseException:
                sock.close()
                raise
    link = DeviceLink(timeout)
    try:
        async with asyncio.timeout(timeout):
            await link.discover(connect_factory, product_id)
        require(not link.closing, "setup-interrupted")
        yield link
    finally:
        await link.close()
