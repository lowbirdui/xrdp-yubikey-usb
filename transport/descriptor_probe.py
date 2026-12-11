"""Read the selected physical YubiKey's USB descriptors through the current xrdp session."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import sys
import time

if __package__:
    from .rdpeusb import ProbeError, PROXY, device_offer, handshake, header, read_descriptors, require
else:
    from rdpeusb import ProbeError, PROXY, device_offer, handshake, header, read_descriptors, require


def remaining(deadline):
    seconds = deadline - time.monotonic()
    require(seconds > 0, "deadline")
    return seconds


class Channel:
    def __init__(self, sock, deadline, guards):
        self.sock = sock
        self.deadline = deadline
        self.guards = guards

    def wait(self, *, write=False):
        readers = self.guards.copy()
        writers = []
        if write:
            writers.append(self.sock)
        else:
            readers.append(self.sock)
        ready, writable, _ = select.select(readers, writers, [], remaining(self.deadline))
        require(not any(g in ready for g in self.guards), "session-change-or-extra-device")
        require(bool(ready or writable), "deadline")

    def read(self, length):
        data = bytearray()
        while len(data) < length:
            self.wait()
            block = self.sock.recv(length - len(data))
            require(block, "channel-closed")
            data.extend(block)
        return bytes(data)

    def send(self, data):
        import fcntl
        import termios
        # The listener has a 32 KiB receive buffer. This probe's largest
        # post-connect request is 32 bytes. Never append to a pending send.
        require(0 < len(data) <= 384, "send-bound")
        self.wait(write=True)
        sent = self.sock.send(data)
        require(sent == len(data), "partial-send")
        while struct.unpack("i", fcntl.ioctl(self.sock, termios.TIOCOUTQ, bytes(4)))[0] != 0:
            time.sleep(min(0.001, remaining(self.deadline)))


def logind_scope(pid):
    groups = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines()
    matches = [re.search(r"(?:^|/)(session-[a-zA-Z0-9]+\.scope)(?:/|$)", line[3:])
               for line in groups if line.startswith("0::")]
    require(len(matches) == 1 and matches[0] is not None, "outside-logind-session")
    return matches[0][1]


class CurrentSession:
    def __init__(self, stack, deadline):
        self.stack = stack
        self.deadline = deadline
        self.guards = []
        self.peer_pid = None
        self.uid = os.getuid()
        require(self.uid != 0 and self.uid == os.geteuid(), "requires-standard-session-user")
        display = re.fullmatch(r":([0-9]{1,5})(?:\.0)?", os.environ.get("DISPLAY", ""))
        require(display is not None, "local-xorg-display-required")
        self.scope = logind_scope("self")
        root = Path(os.environ.get("XRDP_SOCKET_PATH", f"/run/xrdp/{self.uid}")).resolve()
        require(root.is_relative_to("/run") and root.name == str(self.uid), "invalid-xrdp-socket-dir")
        self.endpoint = root / ("xrdpapi_" + display[1])

    def verify_peer(self, sock):
        pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(pid > 0 and uid == self.uid and logind_scope(pid) == self.scope, "foreign-session-peer")
        executable = Path(os.readlink(f"/proc/{pid}/exe"))
        require(executable in (
            Path("/usr/sbin/xrdp-chansrv"), Path("/usr/bin/xrdp-chansrv"),
            Path("/usr/libexec/xrdp-chansrv"), Path("/usr/libexec/xrdp/xrdp-chansrv")),
            "unrecognized-chansrv-binary")
        trust = executable.stat()
        require(trust.st_uid == 0 and not trust.st_mode & 0o022 and stat.S_ISREG(trust.st_mode),
                "untrusted-chansrv-binary")
        return pid

    def open(self, private=False):
        sock = self.stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        sock.settimeout(remaining(self.deadline))
        sock.connect(str(self.endpoint))
        pid = self.verify_peer(sock)
        require(self.peer_pid in (None, pid), "chansrv-replaced")
        self.peer_pid = pid
        sock.setblocking(False)
        channel = Channel(sock, self.deadline, self.guards)
        # Native xrdp_chan_connect, zero-padded to XRDPAPI_CONNECT_PDU_LEN.
        private_id = 0x78726470 if private else 0
        name = b"" if private else b"URBDRC"
        channel.send(struct.pack("=III372s", 1, private_id, 0 if private else 1, name))
        result, = struct.unpack("=I", channel.read(4))
        require(result == 0, "session-info-refused" if private else f"dvc-create-status-{result:08x}")
        return channel


def probe(product, timeout, report):
    with ExitStack() as stack:
        session = CurrentSession(stack, time.monotonic() + timeout)
        info = session.open(private=True)
        require(struct.unpack("=I", info.read(4)) == (1,), "xrdp-disconnected")
        session.guards.append(info.sock)
        report["observed"].append("local-chansrv-same-active-session")

        report["stage"] = "control-dvc-open"
        control = session.open()
        report["observed"].append("control-dvc-open")
        report["stage"] = "control-handshake"
        handshake(control)
        report["observed"].append("control-capabilities-and-channel-created")
        report["stage"] = "device-dvc-request"
        header(control.read, PROXY | 1, 0x100)
        report["observed"].append("add-virtual-channel")
        session.guards.append(control.sock)

        report["stage"] = "device-dvc-open"
        device = session.open()
        report["observed"].append("device-dvc-open")
        report["stage"] = "device-handshake"
        handshake(device)
        report["observed"].append("device-capabilities-and-channel-created")
        report["stage"] = "device-offer"
        report["offer_fields"] = {}
        usb_id = device_offer(device.read, product, report["offer_fields"])
        report["observed"].append("matching-whole-device-offer")
        report["stage"] = "usb-descriptors"
        report["descriptors"] = read_descriptors(device, usb_id, product)
        # Do not silently accept queued duplicate completions or another offer.
        pending, _, _ = select.select(session.guards + [device.sock], [], [], 0)
        require(not pending, "trailing-data-or-channel-close")
        report["observed"].append("complete-configurations")
    report["stage"] = "local-channel-handles-closed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", required=True, help="Four-digit public Yubico product ID")
    parser.add_argument("--timeout", type=int, default=30, choices=range(3, 121), metavar="3..120")
    args = parser.parse_args()
    if not re.fullmatch("[a-fA-F0-9]{4}", args.product):
        parser.error("--product requires four hexadecimal digits")
    report = {"scope": "rdpeusb-descriptor-read", "at": datetime.now(timezone.utc).isoformat(),
              "stage": "current-xrdp-session", "observed": [], "status": "INCOMPLETE"}
    try:
        require(sys.platform == "linux", "requires-linux")
        probe(int(args.product, 16), args.timeout, report)
    except ProbeError as exc:
        report["reason"] = str(exc)
    except OSError as exc:
        report["reason"] = "socket-or-system-error"
        report["errno"] = exc.errno
    except KeyboardInterrupt:
        report["reason"] = "interrupted"
    else:
        report["status"] = "DESCRIPTORS_READ"
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["status"] == "DESCRIPTORS_READ" else 1


if __name__ == "__main__":
    sys.exit(main())
