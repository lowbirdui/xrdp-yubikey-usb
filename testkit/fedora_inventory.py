"""Read-only Fedora inventory; output contains only public versions, counts and USB class data."""
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import re
import subprocess
import sys


def query(args, pattern):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        value = p.stdout.strip()
        if p.returncode == 0 and re.fullmatch(pattern, value, re.ASCII):
            return value
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        pass
    return None


def hex_attr(node, name, digits):
    value = (node / name).read_text(encoding="ascii").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{%d}" % digits, value):
        raise ValueError("invalid sysfs attribute")
    return value


def usb_inventory(bus=Path("/sys/bus/usb/devices")):
    groups = Counter()
    devices = list(bus.iterdir())
    count = 0
    for node in devices:
        if ":" in node.name:
            continue
        vendor = hex_attr(node, "idVendor", 4)
        count += 1
        if vendor == "1050":
            product = hex_attr(node, "idProduct", 4)
            classes = []
            for interface in devices:
                if interface.name.startswith(node.name + ":"):
                    fields = ("bInterfaceNumber", "bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol")
                    classes.append(":".join(hex_attr(interface, f, 2) for f in fields))
            groups[(vendor, product, tuple(sorted(classes)))] += 1
    return {"usb_devices": count, "yubico": [
        {"vid_pid": f"{v}:{p}", "interfaces": classes, "count": n}
        for (v, p, classes), n in sorted(groups.items())]}


def main():
    if platform.system() != "Linux":
        print(json.dumps({"status": "BLOCKED", "reason": "requires-linux"}))
        return 2
    state = {"at": datetime.now(timezone.utc).isoformat(), "kernel": platform.release(),
             "fedora": query(["rpm", "-E", "%{fedora}"], "[0-9]+"),
             "selinux": query(["getenforce"], "Enforcing|Permissive|Disabled")}
    state["packages"] = {
        pkg: query(["rpm", "-q", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}", pkg],
                   r"[-A-Za-z0-9_.+~^]+")
        for pkg in ("xrdp", "xorgxrdp", "xfce4-session")
    }
    state["active"] = {name: query(["systemctl", "is-active", name], "active")
                       for name in ("xrdp", "xrdp-sesman")}
    try:
        state["usb"] = usb_inventory()
        state["hidraw_nodes"] = sum(1 for path in Path("/dev").iterdir()
                                    if re.fullmatch(r"hidraw[0-9]+", path.name))
    except (ValueError, OSError):
        state.update(usb=None, hidraw_nodes=None)
    state["vhci_module"] = query(["modinfo", "-F", "name", "vhci_hcd"], "vhci_hcd")
    complete = all(v is not None for v in [state["usb"], state["fedora"], state["selinux"],
                                            state["vhci_module"], *state["packages"].values(),
                                            *state["active"].values()])
    state["status"] = "OBSERVED" if complete else "INCOMPLETE"
    print(json.dumps(state, ensure_ascii=True, indent=2))
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())