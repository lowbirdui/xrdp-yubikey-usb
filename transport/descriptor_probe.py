"""Read the selected physical YubiKey's USB descriptors through the current xrdp session."""
import argparse
import asyncio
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

# Auch beim direkten Aufruf nur das Transportpaket dieser Arbeitskopie laden.
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from transport import session_transport
from transport.rdpeusb import ProbeError, require
from transport.scope import logind_scope


def remaining(deadline):
    seconds = deadline - time.monotonic()
    require(seconds > 0, "deadline")
    return seconds


class StatusChannel:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline

    def read(self, length):
        data = bytearray()
        while len(data) < length:
            require(select.select([self.sock], [], [], remaining(self.deadline))[0], "deadline")
            block = self.sock.recv(length - len(data))
            require(block, "channel-closed")
            data.extend(block)
        return bytes(data)


class CurrentSession:
    def __init__(self, stack, deadline):
        self.stack = stack
        self.deadline = deadline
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

    def verified_socket(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(remaining(self.deadline))
            sock.connect(str(self.endpoint))
            pid = self.verify_peer(sock)
            require(self.peer_pid in (None, pid), "chansrv-replaced")
            self.peer_pid = pid
            sock.setblocking(False)
            return sock
        except BaseException:
            sock.close()
            raise

    def open_info(self):
        """Nur die private xrdp-Statusabfrage der Einplatzbeobachter."""
        sock = self.stack.enter_context(self.verified_socket())
        sock.settimeout(remaining(self.deadline))
        sock.sendall(struct.pack("=III372s", 1, 0x78726470, 0, b""))
        sock.setblocking(False)
        channel = StatusChannel(sock, self.deadline)
        require(channel.read(4) == bytes(4), "session-info-refused")
        return channel

    async def bound_endpoint(self, kind):
        # Die Diagnose liefert nur verifizierte Sockets. DVC-Aufbau und Abbau
        # gehören wie beim Worker vollständig dem gemeinsamen Transport.
        require(kind in ("info", "control", "device"), "unexpected-endpoint")
        sock = self.verified_socket()
        return session_transport.BoundEndpoint(sock, self.uid, self.peer_pid, self.scope)


async def probe(product, timeout, report):
    vid_pid = (0x1050, product)
    with ExitStack() as stack:
        session = CurrentSession(stack, time.monotonic() + timeout)
        report["stage"] = "control-dvc-open"

        def control_ready():
            report["observed"].extend(("local-chansrv-same-active-session", "control-dvc-open",
                                       "control-capabilities-and-channel-created"))
            report["stage"] = "device-discovery"

        async with session_transport.open_device(vid_pid, timeout=timeout, connect_factory=session.bound_endpoint,
                                                 on_control_ready=control_ready) as link:
            report["observed"].extend(("add-virtual-channel", "device-dvc-open",
                                       "device-capabilities-and-channel-created", "matching-whole-device-offer"))
            report["stage"] = "usb-descriptors"
            report["offer_fields"] = dict(link.offer_fields)
            report["descriptors"] = {
                "device_descriptor_bytes": len(link.device_descriptor),
                "vid_pid": f"{link.vid_pid[0]:04x}:{link.vid_pid[1]:04x}",
                "configurations": link.configuration_info,
            }
            report["observed"].append("complete-configurations")
            report["stage"] = "channel-release"
        require(link.close_acknowledged, "close-ack-unavailable")
    report["stage"] = "local-channel-handles-closed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", required=True, help="Four-digit public Yubico product ID")
    parser.add_argument("--timeout", type=int, default=30, choices=range(3, 121), metavar="3..120")
    args = parser.parse_args()
    if not re.fullmatch("[a-fA-F0-9]{4}", args.product) or args.product == "0000":
        parser.error("--product requires four hexadecimal digits and a nonzero Yubico product ID")
    report = {"scope": "rdpeusb-descriptor-read", "at": datetime.now(timezone.utc).isoformat(),
              "stage": "current-xrdp-session", "observed": [], "status": "INCOMPLETE"}
    try:
        require(sys.platform == "linux", "requires-linux")
        asyncio.run(probe(int(args.product, 16), args.timeout, report))
    except ProbeError as exc:
        report["reason"] = str(exc)
    except EOFError:
        report["reason"] = "channel-closed"
    except TimeoutError:
        report["reason"] = "deadline"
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
