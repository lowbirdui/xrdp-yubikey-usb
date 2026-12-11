"""Read the three interfaces of the already-bound pilot key as its session user."""
import argparse
from contextlib import contextmanager
import datetime
import fcntl
import hashlib
import json
import os
import re
import stat
from pathlib import Path
import struct
import subprocess
import sys
import time

class MeasurementError(Exception):
    pass

def require(condition, reason):
    if not condition:
        raise MeasurementError(reason)

def read_attr(node, name):
    return (node / name).read_text(encoding="ascii").strip()

def locate():
    candidates = []
    for node in Path("/sys/bus/usb/devices").iterdir():
        if not (node / "idVendor").is_file() or "vhci_hcd.0" not in node.resolve().parts:
            continue
        if read_attr(node, "idVendor") == "1050" and read_attr(node, "idProduct") == "0407":
            candidates.append(node.resolve())
    require(len(candidates) == 1, "unique-vhci-device-required")
    return candidates[0]

def hidraw_for(node, number):
    found = []
    for h in Path("/sys/class/hidraw").glob("hidraw*"):
        for parent in h.resolve().parents:
            if parent.parent == node and (parent / "bInterfaceNumber").is_file():
                if int(read_attr(parent, "bInterfaceNumber"), 16) == number:
                    found.append(Path("/dev") / h.name)
                break
    require(len(found) == 1, "hidraw-interface-missing-or-ambiguous")
    return found[0]

def check_owner(path, uid):
    st = path.lstat()
    require(stat.S_ISCHR(st.st_mode) and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o600,
            "owner-node-required")

def require_owner_session(uid):
    groups = Path("/proc/self/cgroup").read_text().splitlines()
    sessions = [m.group(1) for row in groups if row.startswith("0::/")
                for m in re.finditer(r"(?:^|/)session-([a-zA-Z0-9]+)\.scope(?:/|$)", row)]
    require(len(sessions) == 1, "xrdp-owner-scope-required")
    run = subprocess.run(["/usr/bin/loginctl", "show-session", sessions[0], "--all",
                          "-p", "User", "-p", "Scope", "-p", "Service", "-p", "Active",
                          "-p", "Remote", "-p", "LockedHint"],
                         capture_output=True, timeout=4, check=False)
    props = dict(line.split("=", 1) for line in run.stdout.decode("ascii").splitlines() if "=" in line)
    require(run.returncode == 0 and props == {"User":str(uid), "Scope":"session-"+sessions[0]+".scope",
            "Service":"xrdp-sesman", "Active":"yes", "Remote":"yes", "LockedHint":"no"},
            "xrdp-owner-scope-required")

def otp_status(node):
    # HIDIOCGFEATURE(9): report number zero followed by the eight-byte OTP report.
    report = bytearray(9)
    with hidraw_for(node, 0).open("r+b", buffering=0) as fd:
        n = fcntl.ioctl(fd, 0xc0094807, report, True)
    require(n == 9 and report[0] == 0 and 0 < report[2] < 32, "otp-status-response")
    return {"operation":"HID-feature-read", "firmware":".".join(str(x) for x in report[2:5])}

def fido_info(node):
    # fido2-token -I performs an information query. Discard client- and device-specific output.
    result = subprocess.run(["/usr/bin/fido2-token", "-I", str(hidraw_for(node, 1))],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False)
    require(result.returncode == 0, "fido-info-failed")
    require(b"version strings:" in result.stdout.lower(), "fido-info-missing-versions")
    return {"operation":"CTAP-getInfo"}

@contextmanager
def ccid_reservation(directory, identity, *, require_fresh=False):
    """Lock the shared kernel-generation counter through preparation and exchange."""
    uid = os.getuid()
    st = directory.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o700,
            "unsafe-ccid-runtime")
    path = directory / ("yubirdp-test-ccid-" + "-".join(str(x) for x in identity))
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "r+b", buffering=0) as state:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == uid and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600, "unsafe-ccid-state")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = state.read(3)
        require(not current or (len(current) == 2 and current[:1] == b"R"),
                "prior-ccid-command-unresolved")
        if require_fresh:
            require(not current, "ccid-generation-already-used")
            # Consume one diagnostic attempt even if its preparation fails.
            # Ordinary owner probes care only about commands actually submitted.
            try:
                once = os.open(str(path) + ".rebind", os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                               os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            except FileExistsError:
                raise MeasurementError("ccid-generation-already-tested") from None
            os.close(once)
        seq = current[1] if current else 0
        def store(tag, number):
            state.seek(0)
            require(state.write(bytes((ord(tag), number))) == 2, "ccid-state-write")
        yield seq, lambda: store("P", seq), lambda: store("R", (seq + 1) & 255)


@contextmanager
def next_ccid_sequence(directory, identity):
    with ccid_reservation(directory, identity) as (seq, pending, completed):
        pending()
        yield seq
        completed()

def slot_reply_status(reply, seq):
    require(len(reply) == 10 and reply[:6] == b"\x81\0\0\0\0\0" and reply[6] == seq,
            "ccid-slot-header")
    status = reply[7]
    require(status & 0x3c == 0 and status & 3 != 3 and status >> 6 != 3 and reply[9] <= 3,
            "ccid-slot-fields")
    return status >> 6

def ccid_status(device, cfg):
    import usb.core
    import usb.util
    iface = cfg[(2, 0)]
    require(iface.bInterfaceClass == 11, "ccid-interface-required")
    eps = list(iface)
    out_ep = [e for e in eps if e.bmAttributes & 3 == 2 and not e.bEndpointAddress & 128]
    in_ep = [e for e in eps if e.bmAttributes & 3 == 2 and e.bEndpointAddress & 128]
    require(len(out_ep) == len(in_ep) == 1, "ccid-bulk-pair-required")
    with_claim = False
    stage = "claim"
    try:
        usb.util.claim_interface(device, 2)
        with_claim = True
        node = locate()
        require(int(read_attr(node, "busnum")) == device.bus and int(read_attr(node, "devnum")) == device.address,
                "device-changed")
        identity = (device.bus, device.address, node.stat().st_ino)
        runtime = Path("/run/user") / str(os.getuid())
        with next_ccid_sequence(runtime, identity) as seq:
            query = struct.pack("<BIBB3x", 0x65, 0, 0, seq)
            stage = "bulk-out"
            require(out_ep[0].write(query, timeout=3000) == 10, "ccid-short-write")
            stage = "bulk-in"
            deadline = time.monotonic() + 4
            while True:
                remaining_ms = int((deadline - time.monotonic()) * 1000)
                require(remaining_ms > 0, "ccid-deadline")
                reply = bytes(in_ep[0].read(64, timeout=min(remaining_ms, 3000)))
                received = time.monotonic()
                status = slot_reply_status(reply, seq)
                if status != 2:
                    break
        # A correlated terminal reply resolves this sequence even if the device
        # rejected the command. Report its result after releasing the sequence.
        require(received <= deadline, "ccid-deadline")
        require(status == 0, "ccid-command-status")
        return {"operation":"CCID-slot-status"}
    except usb.core.USBError as exc:
        raise MeasurementError(f"ccid-{stage}-{type(exc).__name__}") from exc
    finally:
        if with_claim:
            usb.util.release_interface(device, 2)

def run(config_hash, result):
    import usb.core
    import usb.util
    require(os.getuid() != 0 and os.getuid() == os.geteuid(), "nonroot-owner-required")
    node = locate()
    bus = int(read_attr(node, "busnum"))
    addr = int(read_attr(node, "devnum"))
    uid = os.getuid()
    require_owner_session(uid)
    check_owner(Path(f"/dev/bus/usb/{bus:03d}/{addr:03d}"), uid)
    for iface in (0, 1):
        check_owner(hidraw_for(node, iface), uid)
    dev = usb.core.find(idVendor=0x1050, idProduct=0x0407, bus=bus, address=addr)
    require(dev is not None, "libusb-device-missing")
    try:
        prefix = bytes(dev.ctrl_transfer(0x80, 6, 0x0200, 0, 9, timeout=3000))
        require(len(prefix) == 9 and prefix[:2] == b"\x09\x02" and prefix[4] == 3, "configuration-header")
        length = int.from_bytes(prefix[2:4], "little")
        require(9 <= length <= 65535, "configuration-length")
        raw = bytes(dev.ctrl_transfer(0x80, 6, 0x0200, 0, length, timeout=3000))
        digest = hashlib.sha256(raw).hexdigest()
        require(len(raw) == length and digest == config_hash, "configuration-does-not-match-workstation")
        result["config_sha256"] = digest
        result["config_bytes"] = length
        cfg = dev.get_active_configuration()
        require(cfg.bConfigurationValue == raw[5], "configuration-inactive")
        for key, op in (("OTP", lambda: otp_status(node)), ("FIDO", lambda: fido_info(node)),
                        ("CCID", lambda: ccid_status(dev, cfg))):
            try:
                result["interfaces"][key] = dict(op(), status="PASS")
            except (MeasurementError, OSError, usb.core.USBError, subprocess.TimeoutExpired) as exc:
                reason = str(exc) if isinstance(exc, MeasurementError) else type(exc).__name__
                result["interfaces"][key] = {"status":"FAIL", "reason":reason}
        require(locate() == node and int(read_attr(node, "devnum")) == addr, "device-changed")
        require(all(row["status"] == "PASS" for row in result["interfaces"].values()), "interface-failed")
    except (OSError, usb.core.USBError, subprocess.TimeoutExpired) as exc:
        raise MeasurementError("bound-device-io-failed") from exc
    finally:
        usb.util.dispose_resources(dev)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-sha256", required=True)
    arg = parser.parse_args()
    result = {"id":"USB-OWNER-FUNCTIONS", "observed_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "interfaces":{}, "status":"BLOCKED"}
    try:
        run(arg.config_sha256.lower(), result)
    except MeasurementError as exc:
        result["reason"] = str(exc)
        if str(exc) not in {"nonroot-owner-required", "unique-vhci-device-required", "libusb-device-missing", "xrdp-owner-scope-required", "owner-node-required"}:
            result["status"] = "FAIL"
    except (OSError, ImportError, ValueError, subprocess.TimeoutExpired) as exc:
        result["reason"] = type(exc).__name__
    else:
        result["status"] = "PASS"
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1

if __name__ == "__main__":
    sys.exit(main())
