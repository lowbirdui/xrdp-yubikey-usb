"""Read the device descriptor and all three interfaces in the owning Fedora xrdp session."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import exercise_usb as probe


DEVICE_SHA256 = "2bd99b4b77badbe508f089b39341845e53280d1355dcc804398abd10c6d8febf"
CONFIG_SHA256 = "3c33f09304f04a2664403b4ac013c2045b7d8f7fce0ee394a39fa1eec8d01cb3"
PREREQUISITES = {"nonroot-owner-required", "unique-vhci-device-required", "libusb-device-missing",
                 "xrdp-owner-scope-required", "owner-node-required", "hidraw-interface-missing-or-ambiguous"}


def utc():
    return datetime.now(timezone.utc).isoformat()


def device_descriptor(bus, address):
    import usb.core
    import usb.util

    device = usb.core.find(idVendor=0x1050, idProduct=0x0407, bus=bus, address=address)
    probe.require(device is not None, "libusb-device-missing")
    try:
        # Standard device-to-host GET_DESCRIPTOR(DEVICE, index 0), 18 bytes.
        return bytes(device.ctrl_transfer(0x80, 6, 0x0100, 0, 18, timeout=3000))
    finally:
        usb.util.dispose_resources(device)


def observe():
    started = time.monotonic_ns()
    report = {"id": "USB-OWNER-FUNCTIONS", "started_utc": utc(), "interfaces": {},
              "status": "BLOCKED", "same_kernel_generation": None}
    try:
        uid = os.getuid()
        probe.require(uid != 0 and uid == os.geteuid(), "nonroot-owner-required")
        probe.require_owner_session(uid)
        node = probe.locate()
        # Holding the original sysfs directory prevents its inode from being
        # recycled while the observations are running.
        fd = os.open(node, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            original = os.fstat(fd)
            bus = int(probe.read_attr(node, "busnum"))
            address = int(probe.read_attr(node, "devnum"))
            probe.check_owner(Path(f"/dev/bus/usb/{bus:03d}/{address:03d}"), uid)
            report["status"] = "FAIL"
            raw = device_descriptor(bus, address)
            report["device_descriptor_bytes"] = len(raw)
            report["device_sha256"] = hashlib.sha256(raw).hexdigest()
            probe.require(len(raw) == 18 and report["device_sha256"] == DEVICE_SHA256,
                          "device-descriptor-does-not-match-workstation")
            probe.run(CONFIG_SHA256, report)
            probe.require(report.get("config_sha256") == CONFIG_SHA256 and report.get("config_bytes") == 150
                          and set(report["interfaces"]) == {"OTP", "FIDO", "CCID"}
                          and all(r.get("status") == "PASS" for r in report["interfaces"].values()),
                          "incomplete-interface-observation")
            probe.require_owner_session(uid)
            current = probe.locate()
            st = current.stat()
            same = (current == node and (st.st_dev, st.st_ino) == (original.st_dev, original.st_ino)
                    and int(probe.read_attr(current, "busnum")) == bus
                    and int(probe.read_attr(current, "devnum")) == address)
            report["same_kernel_generation"] = same
            probe.require(same, "device-changed")
        finally:
            os.close(fd)
        report["status"] = "PASS"
    except probe.MeasurementError as exc:
        report["reason"] = str(exc)
        if str(exc) not in PREREQUISITES:
            report["status"] = "FAIL"
    except ImportError:
        report.update(status="BLOCKED", reason="pyusb-unavailable")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        report["reason"] = type(exc).__name__
    report["finished_utc"] = utc()
    report["elapsed_ns"] = time.monotonic_ns() - started
    return report


def main(args=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, help="Create one new private JSON file instead of stdout")
    output = cli.parse_args(args).output
    if output is None:
        report = observe()
        print(json.dumps(report, sort_keys=True))
    else:
        try:
            # Reserve the run before USB I/O, including against concurrent writers.
            fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as dest:
                report = observe()
                dest.write(json.dumps(report, sort_keys=True) + "\n")
        except OSError:
            print("Observation file could not be created.", file=sys.stderr)
            return 2
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
