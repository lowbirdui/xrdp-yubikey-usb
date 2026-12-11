"""Exercise the installed framed xrdp-chansrv in a disposable Linux container."""
import argparse
from contextlib import ExitStack, closing
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time


def words(*v):
    return struct.pack("<" + "I" * len(v), *v)


def exact(sock, n):
    block = bytearray()
    while len(block) < n:
        part = sock.recv(n - len(block))
        if not part:
            raise RuntimeError("channel-ended")
        block.extend(part)
    return bytes(block)


def wire(kind, payload):
    return words(0, 16 + len(payload), kind, 8 + len(payload)) + payload


def message(sock, kind):
    version, n, identifier, inner = struct.unpack("<4I", exact(sock, 16))
    if (version, identifier, inner + 8) != (0, kind, n) or not 16 <= n <= 1200000:
        raise RuntimeError("unexpected-chansrv-frame")
    return exact(sock, n - 16)


def ready(path, process):
    for _ in range(150):
        if process.poll() is not None:
            raise RuntimeError("test-process-ended")
        if path.is_socket():
            return
        time.sleep(.02)
    raise RuntimeError("test-endpoint-unavailable")


def end(process):
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def connect(path, process):
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.settimeout(4)
        sock.connect(str(path))
        pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if not (pid == process.pid and uid == os.getuid()):
            raise RuntimeError("foreign-test-endpoint")
        return sock
    except BaseException:
        sock.close()
        raise


def open_channel(stack, api_path, process, server, wire_id):
    api = stack.enter_context(closing(connect(api_path, process)))
    api.sendall(struct.pack("=III372s", 2, 0, 1, b"FRAME-TEST"))
    create = message(server, 12)
    n, = struct.unpack_from("<I", create)
    if create[4:4 + n] != b"FRAME-TEST":
        raise RuntimeError("unexpected-listener")
    flags, local = struct.unpack_from("<II", create, 4+n)
    if flags != 1:
        raise RuntimeError("bad-create-flags")
    server.sendall(wire(13, words(local, 0, wire_id)))
    if exact(api, 8) != words(0, wire_id):
        raise RuntimeError("wire-id-or-create-status")
    return api, local


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-container", required=True, action="store_true")
    parser.parse_args()
    if not Path("/.dockerenv").is_file() or os.getuid() == 0:
        raise SystemExit("Use a non-root identity in a disposable test container.")
    display = 239
    directory = Path("/run/xrdp") / str(os.getuid())
    api = directory / f"xrdpapi_{display}"
    chansrv = directory / f"xrdp_chansrv_socket_{display}"
    x_socket = Path(f"/tmp/.X11-unix/X{display}")
    if any(p.exists() for p in (api, chansrv, x_socket)):
        raise SystemExit("Dedicated test endpoints are already in use.")
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        env = dict(os.environ, DISPLAY=f":{display}", XDG_DATA_HOME=tmp, HOME=tmp)
        x = subprocess.Popen(["/usr/bin/Xvfb", env["DISPLAY"], "-nolisten", "tcp"],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(end, x)
        ready(x_socket, x)
        proc = subprocess.Popen(["/usr/bin/xrdp-chansrv"], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(end, proc)
        ready(chansrv, proc)
        ready(api, proc)
        server = stack.enter_context(closing(connect(chansrv, proc)))
        endpoint, local = open_channel(stack, api, proc, server, 33)
        # One fragmented DVC and a separate complete message, deliberately coalesced on IPC.
        server.sendall(wire(17, words(local, 2, 6) + b"ab") +
                       wire(19, words(local, 4) + b"cdef") +
                       wire(19, words(local, 3) + b"end"))
        if exact(endpoint, 17) != words(6) + b"abcdef" + words(3) + b"end":
            raise RuntimeError("receive-framing")
        # Splits and adjacent frames on the Unix stream remain two distinct DVC messages.
        payload = bytes(1800)
        tx = words(len(payload)) + payload + words(3) + b"end"
        endpoint.sendall(tx[:2])
        endpoint.sendall(tx[2:444])
        endpoint.sendall(tx[444:])
        if (message(server, 16) != words(local, 1590, 1800) + payload[:1590]
                or message(server, 18) != words(local, 210) + payload[1590:]
                or message(server, 18) != words(local, 3) + b"end"):
            raise RuntimeError("send-framing")
        endpoint.sendall(words(0))
        if message(server, 14) != words(local):
            raise RuntimeError("close-request")
        server.sendall(wire(15, words(local)))
        if exact(endpoint, 4) != words(0):
            raise RuntimeError("missing-explicit-close-ack")
        endpoint.close()
        partial, cid = open_channel(stack, api, proc, server, 36)
        server.sendall(wire(17, words(cid, 2, 6) + b"ab"))
        if exact(partial, 6) != words(6) + b"ab":
            raise RuntimeError("partial-prefix")
        partial.sendall(words(0))
        if message(server, 14) != words(cid):
            raise RuntimeError("partial-close-request")
        server.sendall(wire(15, words(cid)))
        if partial.recv(4) != b"":
            raise RuntimeError("ack-inside-partial-message")
        remote, cid = open_channel(stack, api, proc, server, 34)
        server.sendall(wire(15, words(cid)))
        if remote.recv(4) != b"":
            raise RuntimeError("unsolicited-close-ack")
        lost, cid = open_channel(stack, api, proc, server, 35)
        server.close()
        if lost.recv(4) != b"":
            raise RuntimeError("stale-channel-after-disconnect")
        print("PASS framed DVC creation, wire ID, bidirectional fragmentation, explicit close, peer close, disconnect")


if __name__ == "__main__":
    main()
