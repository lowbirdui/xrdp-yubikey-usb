"""Child endpoints on the broker's private socketpair. No privileged service socket."""
import asyncio
import ctypes
import os
import select
import signal
import socket
import struct
import sys
import hashlib

from .binding import must
from .ipc import receive, send

WIN_DEVICE = bytes.fromhex("2bd99b4b77badbe508f089b39341845e53280d1355dcc804398abd10c6d8febf")
WIN_CONFIG = bytes.fromhex("3c33f09304f04a2664403b4ac013c2045b7d8f7fce0ee394a39fa1eec8d01cb3")
ATTACH = struct.Struct("!cBII32s32s")


def restrict():
    libc = ctypes.CDLL(None, use_errno=True)
    must(os.getuid() != 0 and os.getuid() == os.geteuid()
         and libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(47, 4, 0, 0, 0) == 0,
         "worker-restriction")
    state = open("/proc/self/status", encoding="ascii").read().splitlines()
    for prefix in ("CapEff:", "CapPrm:", "CapAmb:"):
        must(any(s.startswith(prefix) and int(s.split()[1], 16) == 0 for s in state),
             "worker-capabilities")


async def readable(sock):
    loop = asyncio.get_running_loop()
    future = loop.create_future()
    fd = sock.fileno()

    def ready():
        if not future.done():
            future.set_result(None)

    loop.add_reader(fd, ready)
    try:
        await future
    finally:
        loop.remove_reader(fd)


async def run_worker(args):
    from backend.usbip_backend import CcidProfile, serve_usbip
    from transport.session_transport import BoundEndpoint, open_device

    parent, channel, uid, pid, scope = args
    restrict()
    libc = ctypes.CDLL(None, use_errno=True)
    must(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == int(parent),
         "broker-ended")
    with socket.socket(fileno=int(channel)) as ipc:
        ipc.setblocking(False)

        async def endpoint(kind):
            send(ipc, kind.encode("ascii"))
            await readable(ipc)
            ack, fd = receive(ipc, expect_fd=True)
            sock = socket.socket(fileno=fd)
            try:
                must(ack == b"endpoint", "unexpected-endpoint-response")
                return BoundEndpoint(sock, int(uid), int(pid), scope)
            except BaseException:
                sock.close()
                raise

        link = None
        try:
            async with open_device(0x0407, timeout=30, connect_factory=endpoint) as link:
                device_hash = hashlib.sha256(link.device_descriptor).digest()
                must(len(link.configs) == 1, "configuration-count-changed")
                conf_hash = hashlib.sha256(link.configs[0]).digest()
                must(link.vid_pid == (0x1050, 0x0407) and device_hash == WIN_DEVICE
                     and conf_hash == WIN_CONFIG and link.high_speed is False, "windows-descriptor-mismatch")
                send(ipc, ATTACH.pack(b"A", link.high_speed, link.control.wire_id, link.device.wire_id,
                                      device_hash, conf_hash))
                await readable(ipc)
                result, fd = receive(ipc, expect_fd=True)
                kernel = socket.socket(fileno=fd)
                try:
                    must(len(result) == 5 and result[:1] == b"V", "unexpected-vhci-reply")
                    devid = int.from_bytes(result[1:], "big")
                    gate = asyncio.Event()

                    async def authorize():
                        await readable(ipc)
                        ack, _ = receive(ipc)
                        must(ack == b"keyboard-grabbed", "keyboard-guard-ended")
                        gate.set()

                    async def before_input(endpoint_address):
                        await gate.wait()

                    async with asyncio.TaskGroup() as tasks:
                        authorization = tasks.create_task(authorize())
                        try:
                            profile = CcidProfile((0x1050, 0x0407), WIN_DEVICE, WIN_CONFIG, 2)
                            await serve_usbip(kernel, devid, link, before_input=before_input, ccid_profile=profile)
                        finally:
                            authorization.cancel()
                finally:
                    kernel.close()
        finally:
            if link is not None:
                send(ipc, b"close-ack" if link.close_acknowledged else b"close-unconfirmed")


def run_guard(args):
    # This second unprivileged user holds a duplicate of the evdev grab across
    # death of the broker or the protocol worker. Its UID differs from both.
    broker_pidfd, worker_pidfd, evdev, transport, readyfd = map(int, args)
    restrict()
    poller = select.poll()
    for fd in (broker_pidfd, worker_pidfd, evdev):
        poller.register(fd, select.POLLERR | select.POLLHUP | (select.POLLIN if fd != evdev else 0))
    with socket.socket(fileno=transport) as connection:
        os.write(readyfd, b"1")
        os.close(readyfd)
        events = poller.poll()
        if not any(fd == evdev for fd, _ in events):
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            # Keep the grab through kernel detach. No input reads or forwarding.
            end = select.poll()
            end.register(evdev, select.POLLHUP | select.POLLERR)
            end.poll()
    os.close(evdev)