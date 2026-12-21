"""Child endpoints on the broker's private socketpair. No privileged service socket."""
import asyncio
import ctypes
import os
import select
import signal
import socket
import struct
import sys

from .binding import must
from .profiles import allowed
from .ipc import receive, send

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

    parent, channel, uid, pid, scope, profile_name = args
    profile = allowed(profile_name)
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
            # Erst nach der ausgehandelten URBDRC-Version an den Broker melden.
            async with open_device(profile.vid_pid, timeout=30, connect_factory=endpoint,
                                   on_control_ready=lambda: send(ipc, b"control-ready")) as link:
                must(link.vid_pid == profile.vid_pid and link.high_speed is profile.high_speed,
                     "unexpected-device-offer")
                device_hash, conf_hash = profile.verify_descriptors(link.device_descriptor, link.configs)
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
                        must(ack == b"nodes-authorized", "device-guard-ended")
                        gate.set()

                    async def before_input(endpoint_address):
                        must(profile.keyboard_interface is not None, "unexpected-keyboard")
                        await gate.wait()

                    async with asyncio.TaskGroup() as tasks:
                        authorization = tasks.create_task(authorize())
                        try:
                            ccid = None
                            if profile.ccid_interface is not None:
                                ccid = CcidProfile(profile.vid_pid, device_hash, conf_hash,
                                                   profile.ccid_interface)
                            await serve_usbip(kernel, devid, link, before_input=before_input, ccid_profile=ccid)
                        finally:
                            authorization.cancel()
                finally:
                    kernel.close()
        finally:
            if link is not None:
                send(ipc, b"close-ack" if link.close_acknowledged else b"close-unconfirmed")
