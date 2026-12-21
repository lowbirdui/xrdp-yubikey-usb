"""Observe an externally requested, complete logout of the single Fedora pilot desktop."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import select
import stat
import sys
import time

# The installed broker authenticates the xrdp peer and its session using kernel credentials.
BASE = Path("/usr/libexec/yubirdp-pilot")
if not (BASE / "pilot/profiles.py").is_file():
    raise SystemExit("Installierter Einplatzpilot mit Geräteprofilen erforderlich.")
sys.path.insert(0, str(BASE))
from pilot import account, binding, profiles
from pilot.binding import Refused, begin_guard, exe_is, must

for module in (account, binding, profiles):
    if Path(module.__file__).resolve() != BASE / (module.__name__.replace(".", "/") + ".py"):
        raise SystemExit("Abweichende Pilotquelle.")


def test_devices(profile):
    vendor, product = profile.vid_pid
    keys = []
    for entry in Path("/sys/bus/usb/devices").iterdir():
        # Interface links have no idVendor. A failed inventory is never an empty inventory.
        if ":" in entry.name:
            continue
        resolved = entry.resolve(strict=True)
        if "vhci_hcd.0" in resolved.parts and (resolved / "idVendor").read_text().strip() == f"{vendor:04x}" and (
                resolved / "idProduct").read_text().strip() == f"{product:04x}":
            keys.append(resolved)
    return keys


def record_removed(path):
    try:
        path.stat()
    except FileNotFoundError:
        return True
    return False


def utc():
    return datetime.now(timezone.utc).isoformat()


def processes_in_scope(scope, uid, name):
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != uid or (entry / "comm").read_text().strip() != name:
                continue
            if any(line.startswith("0::/") and scope in line.split("/")
                   for line in (entry / "cgroup").read_text().splitlines()):
                found.append(int(entry.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return found


def is_gone(fd):
    return bool(select.select([fd], [], [], 0)[0])


def observe(timeout, emit):
    must(os.geteuid() == 0, "root-observer-required")
    profile = profiles.allowed(profiles.DEFAULT.name)
    session = account.configured_session()
    with ExitStack() as stack:
        info, _, peerfd, _ = begin_guard(session)
        stack.callback(info.close)
        stack.callback(os.close, peerfd)
        desktop = processes_in_scope(session.scope, session.uid, "xfce4-session")
        must(len(desktop) == 1, "unique-owner-desktop-required")
        desktopfd = os.pidfd_open(desktop[0])
        stack.callback(os.close, desktopfd)
        exe_is(desktop[0], "xfce4-session")
        must(processes_in_scope(session.scope, session.uid, "xfce4-session") == desktop, "desktop-changed")
        devices = test_devices(profile)
        must(len(devices) == 1, "unique-pilot-key-required")
        node = devices[0]
        bus, address = (int((node / k).read_text()) for k in ("busnum", "devnum"))
        usb = Path(f"/dev/bus/usb/{bus:03d}/{address:03d}").lstat()
        must(stat.S_ISCHR(usb.st_mode) and usb.st_uid == session.uid and stat.S_IMODE(usb.st_mode) == 0o600
             and (node / "dev").read_text().strip() == f"{os.major(usb.st_rdev)}:{os.minor(usb.st_rdev)}",
             "owner-usb-node-required")
        fd = os.open(node, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        must(not any(is_gone(f) for f in (info, peerfd, desktopfd)), "session-changed-before-logout")
        must(os.path.samestat(node.stat(), os.fstat(fd)), "device-changed-before-logout")
        descriptors = (node / "descriptors").read_bytes()
        profile.verify_descriptors(descriptors[:18], (descriptors[18:],))
        login = Path("/run/systemd/sessions") / session.id
        must(login.is_file(), "owner-logind-file-missing")
        scope = Path("/sys/fs/cgroup/user.slice") / f"user-{session.uid}.slice" / session.scope
        scope_fd = os.open(scope, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, scope_fd)
        must(str(desktop[0]) in (scope / "cgroup.procs").read_text().split(), "desktop-scope-changed")
        emit("READY", {"status": "OBSERVED", "original_desktop_live": True, "original_peer_connected": True})
        deadline = time.monotonic() + timeout
        last = {}
        while time.monotonic() < deadline:
            # Keep the pre-logout directory FD open to prevent inode reuse.
            try:
                original_gone = not os.path.samestat(node.stat(), os.fstat(fd))
            except FileNotFoundError:
                original_gone = True
            try:
                keys = len(test_devices(profile))
            except FileNotFoundError:
                # A concurrent removal is verified on the next inventory.
                keys = -1
            try:
                scope_gone = not os.path.samestat(scope.stat(), os.fstat(scope_fd))
            except FileNotFoundError:
                scope_gone = True
            last = {"old_scope_gone":scope_gone, "old_desktop_ended": is_gone(desktopfd), "old_chansrv_ended": is_gone(peerfd),
                    "old_logind_record_gone": record_removed(login), "original_usb_instance_gone": original_gone,
                    "attached_test_keys": keys}
            if all(last[k] for k in ("old_scope_gone", "old_desktop_ended", "old_chansrv_ended", "old_logind_record_gone",
                                     "original_usb_instance_gone")) and keys == 0:
                return dict(last, status="PASS")
            time.sleep(0.1)
        return dict(last, status="FAIL", reason="logout-incomplete")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=120, choices=range(5, 301), metavar="5..300")
    parser.add_argument("--output", type=Path, required=True)
    opt = parser.parse_args()
    fd = os.open(opt.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        started = False

        def emit(event, data):
            nonlocal started
            if event == "READY":
                started = True
            file.write(json.dumps(dict(data, event=event, id="ONE-SEAT-XFCE-LOGOUT", utc=utc()), sort_keys=True) + "\n")
            file.flush()
        try:
            result = observe(opt.timeout, emit)
        except Refused as err:
            result = {"status": "FAIL" if started else "BLOCKED", "reason": str(err)}
        except (OSError, ValueError) as err:
            result = {"status": "FAIL" if started else "BLOCKED", "reason": type(err).__name__}
        emit("RESULT", result)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
