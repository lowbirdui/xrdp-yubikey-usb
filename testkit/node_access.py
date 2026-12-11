"""Measure open permissions on one operator-mapped Yubico device node in the current session."""
import argparse
import errno
import json
import os
from pathlib import Path
import re
import stat
import sys


def measure(node, surface, sysfs=Path("/sys/dev/char")):
    patterns = {"usb": r"/dev/bus/usb/[0-9]+/[0-9]+", "hidraw": r"/dev/hidraw[0-9]+",
                "input": r"/dev/input/event[0-9]+", "hiddev": r"/dev/usb/hiddev[0-9]+"}
    if not re.fullmatch(patterns[surface], str(node)):
        raise ValueError("unexpected-node-class")
    before = node.lstat()
    if not stat.S_ISCHR(before.st_mode):
        raise ValueError("not-character-node")
    number = f"{os.major(before.st_rdev)}:{os.minor(before.st_rdev)}"
    target = (sysfs / number).resolve(strict=True)
    if surface == "hiddev":
        subsystem = (target / "subsystem").resolve(strict=True)
        properties = (target / "uevent").read_text().splitlines()
        name = str(node).removeprefix("/dev/")
        if subsystem.name != "usbmisc" or f"DEVNAME={name}" not in properties:
            raise ValueError("unexpected-hiddev-sysfs-identity")
    usb = next((p for p in (target, *target.parents) if (p / "idVendor").is_file()), None)
    if usb is None or (usb / "idVendor").read_text().strip().lower() != "1050":
        raise ValueError("not-yubico")
    product = (usb / "idProduct").read_text().strip().lower()
    if not re.fullmatch("[0-9a-f]{4}", product):
        raise ValueError("invalid-product")
    results = {}
    for mode_name, mode in (("read", os.O_RDONLY), ("read_write", os.O_RDWR)):
        try:
            fd = os.open(node, mode | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EPERM):
                raise ValueError("inconclusive-open") from None
            results[mode_name] = errno.errorcode[exc.errno]
        else:
            try:
                opened = os.fstat(fd)
                if (opened.st_rdev, opened.st_ino) != (before.st_rdev, before.st_ino):
                    raise ValueError("device-changed")
                results[mode_name] = "OPENED"
            finally:
                os.close(fd)
    after = node.lstat()
    if (after.st_rdev, after.st_ino) != (before.st_rdev, before.st_ino) or (
            sysfs / number).resolve(strict=True) != target:
        raise ValueError("device-changed")
    observation = {"vid_pid": "1050:" + product, "open": results}
    if surface == "hiddev":
        if (before.st_uid, before.st_gid, before.st_mode) != (after.st_uid, after.st_gid, after.st_mode):
            raise ValueError("device-permissions-changed")
        observation["root_owned"] = (after.st_uid, after.st_gid) == (0, 0)
        observation["mode"] = f"{stat.S_IMODE(after.st_mode):04o}"
    return observation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actor", choices=("A", "B", "C"), required=True)
    parser.add_argument("--owner", choices=("A", "B", "C"), required=True)
    parser.add_argument("surface", choices=("usb", "hidraw", "input", "hiddev"))
    parser.add_argument("node", type=Path)
    args = parser.parse_args()
    try:
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            raise ValueError("standard-fedora-account-required")
        observation = measure(args.node, args.surface)
    except (OSError, ValueError):
        print(json.dumps({"status": "BLOCKED", "reason": "unverified-node-or-inconclusive-probe"}))
        return 2
    print(json.dumps({"status": "OBSERVED", "actor": args.actor, "owner": args.owner,
                      "surface": args.surface, **observation}))
    return 0


if __name__ == "__main__":
    sys.exit(main())