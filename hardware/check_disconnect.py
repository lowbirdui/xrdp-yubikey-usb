"""Test a live OTP handle across a confirmed disconnect of its xrdp connection."""
import argparse
from contextlib import ExitStack
import datetime
import errno
import fcntl
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

from exercise_usb import check_owner, hidraw_for, locate, require_owner_session

# Die Statusprobe gehört zum Quellbaum und ist kein Bestandteil der RPMs.
project = Path(__file__).resolve().parents[1]
if not (project / "transport" / "descriptor_probe.py").is_file():
    raise SystemExit("Hardwareprüfung aus dem vollständigen Projektbaum starten.")
sys.path.insert(0, str(project))
from transport import descriptor_probe
from transport.rdpeusb import ProbeError

if Path(descriptor_probe.__file__).resolve() != project / "transport/descriptor_probe.py":
    raise SystemExit("Abweichende Transportquelle.")
CurrentSession = descriptor_probe.CurrentSession


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def observe():
    started = utc()
    uid = os.getuid()
    if uid == 0 or uid != os.geteuid():
        raise ValueError("normal-session-required")
    require_owner_session(uid)
    node = locate()
    path = hidraw_for(node, 0)
    check_owner(path, uid)
    before = (node / "devnum").read_text()
    with ExitStack() as stack:
        session = CurrentSession(stack, time.monotonic() + 24)
        channel = session.open_info()
        if channel.read(4) != struct.pack("=I", 1):
            raise ValueError("connected-xrdp-peer-required")
        fd = stack.enter_context(path.open("r+b", buffering=0))
        report = bytearray(9)
        count = fcntl.ioctl(fd, 0xc0094807, report, True)
        if count != 9 or not 0 < report[2] < 32 or (node / "devnum").read_text() != before:
            raise ValueError("pre-disconnect-control-failed")
        result = {"started_utc":started, "pre_disconnect_feature":"PASS", "handle_after_disconnect":"unmeasured",
                  "same_peer_disconnected":False, "status":"FAIL"}
        try:
            result["disconnect_requested_utc"] = utc()
            command = subprocess.run(["/usr/bin/xrdp-dis"], stdin=subprocess.DEVNULL,
                                     capture_output=True, timeout=8, check=False)
            result["disconnect_command_exit"] = command.returncode
            if command.returncode or channel.read(4) != struct.pack("=I", 0):
                return result
            result["same_peer_disconnected"] = True
            end = time.monotonic() + 15
            while node.exists() and time.monotonic() < end:
                time.sleep(0.1)
            result["original_sysfs_gone"] = not node.exists()
            try:
                fcntl.ioctl(fd, 0xc0094807, bytearray(9), True)
            except OSError as exc:
                result["handle_after_disconnect"] = errno.errorcode.get(exc.errno, "other")
            else:
                result["handle_after_disconnect"] = "STILL_USABLE"
            if result["original_sysfs_gone"] and result["handle_after_disconnect"] in ("ENODEV", "EIO", "ENXIO"):
                result["status"] = "PASS"
        except (ProbeError, OSError, subprocess.SubprocessError) as exc:
            result["error"] = type(exc).__name__
        return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    started = utc()
    try:
        values = observe()
    except Exception as exc:
        values = {"status":"BLOCKED", "error":type(exc).__name__, "started_utc":started}
    values.update(id="OPEN-HANDLE-RDP-DISCONNECT", at=datetime.datetime.now(datetime.timezone.utc).isoformat())
    if args.output_dir:
        args.output_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        with (args.output_dir / ("disconnect-" + str(time.time_ns()) + ".json")).open("x", encoding="utf-8") as file:
            json.dump(values, file, sort_keys=True)
    print(json.dumps(values, sort_keys=True))
    return 0 if values["status"] == "PASS" else 1

if __name__ == "__main__":
    sys.exit(main())
