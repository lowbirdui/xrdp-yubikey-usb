"""Drei gleichzeitig belegte USB-Plätze aus einer Plasma-RDP-Sitzung prüfen.

Fedora 45, Python 3.13, die installierten Pakete pilot und plasma sowie
die freigegebenen Testgeräte sind nötig. Im jeweiligen Sitzungsscope
python3 -IB diagnose.py --platz 1 ausführen, ebenso an Platz 2 und 3.
Ohne --oeffnen nur logind, sysfs und Metadaten unter /dev prüfen.
Mit --oeffnen jeden USB-, hidraw- und Input-Knoten kurz zum Lesen sowie
zum Lesen/Schreiben öffnen und sofort schließen. Der Treiber kann dabei
aufwachen. Keine Datenübertragung durch das Werkzeug, keine ioctls, keine
URBs, keine Abfrage von Seriennummern. hiddev bleibt ausschließlich root.

Exit 0 bestätigt nur den gewählten Prüfumfang an diesem Platz. Exit 1
meldet unerwartete Zugriffe, Exit 2 eine unvollständige Prüfung. Keine
Aussage über die Fach-App, Sperrwechsel, andere Dienste oder offene Handles.
"""

import argparse
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re
import stat
import struct
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from pilot import vhci as base
from pilot.profiles import DEFAULT
from pilot.binding import Refused, command, must
from plasma.vhci import ACL, user_acl


@dataclass(frozen=True)
class Node:
    kind: str
    path: Path
    identity: tuple


def caller():
    uid = os.getuid()
    must(uid == os.geteuid() and 1000 <= uid < 0xffffffff and uid != 65534,
         "standardkonto-erforderlich")
    group = Path("/proc/self/cgroup").read_text().strip()
    match = re.fullmatch(rf"0::/user\.slice/user-{uid}\.slice/session-([a-zA-Z0-9]+)\.scope", group)
    must(match, "kein-sitzungsscope")
    sid = match[1]
    required = dict(Id=sid, User=str(uid), Scope=f"session-{sid}.scope", Class="user",
                    Type="wayland", State="active", Service="xrdp-sesman",
                    Active="yes", Remote="yes", LockedHint="no")
    reply = command("/usr/bin/loginctl", "show-session", sid, "--all")
    for key, value in required.items():
        must([s for s in reply.splitlines() if s.startswith(key + "=")] == [f"{key}={value}"],
             "keine-aktive-plasma-rdp-sitzung")
    return uid, sid


def identify(info):
    return (info.st_dev, info.st_ino, info.st_rdev, info.st_mode, info.st_uid, info.st_gid)


def permissions(path, legacy):
    info = path.lstat()
    must(stat.S_ISCHR(info.st_mode) and info.st_uid == info.st_gid == 0,
         "ungueltiger-geraeteknoten")
    if legacy:
        must(stat.S_IMODE(info.st_mode) == 0o600 and ACL not in os.listxattr(path, follow_symlinks=False),
             "hiddev-rechte")
        return info, None
    raw = os.getxattr(path, ACL, follow_symlinks=False)
    # Version (4), USER_OBJ (8), Tag und Rechte des benannten USER (4).
    must(len(raw) == 44, "acl-format")
    uid, = struct.unpack_from("<I", raw, 16)
    must(stat.S_IMODE(info.st_mode) == 0o660 and raw == user_acl(uid), "acl-abweichung")
    return info, uid


def mapping(device, directory):
    name = directory.name
    if directory == device:
        bus = int(device.name.split("-")[0])
        address = int((device / "devnum").read_text())
        must(1 <= address <= 127, "usb-adresse")
        return "usb", Path(f"/dev/bus/usb/{bus:03d}/{address:03d}")
    for pattern, kind, folder, subsystem in (
            (r"hidraw[0-9]+", "hidraw", "/dev", "hidraw"),
            (r"event[0-9]+", "input", "/dev/input", "input"),
            (r"hiddev[0-9]+", "hiddev", "/dev/usb", "usbmisc")):
        if re.fullmatch(pattern, name):
            must((directory / "subsystem").resolve(strict=True).name == subsystem,
                 "falsche-geraeteklasse")
            return kind, Path(folder) / name
    raise Refused("unerwartete-geraeteklasse")


def inspect_slot(slot, port):
    state, generation, busid = port
    must(state == 6 and generation > 0 and re.fullmatch(rf"[1-9][0-9]*-{slot}", busid),
         "platz-nicht-belegt")
    device = base.ROOT / ("usb" + busid.split("-")[0]) / busid
    data = (device / "descriptors").read_bytes()
    DEFAULT.verify_descriptors(data[:18], (data[18:],))
    nodes = []
    owners = set()
    for dev in sorted(device.rglob("dev")):
        kind, path = mapping(device, dev.parent)
        info, uid = permissions(path, kind == "hiddev")
        number = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        must(dev.read_text().strip() == number
             and (Path("/sys/dev/char") / number).resolve(strict=True) == dev.parent,
             "abweichende-knotenzuordnung")
        if uid is not None:
            owners.add(uid)
        nodes.append(Node(kind, path, identify(info)))
    must(sorted(n.kind for n in nodes) == sorted(DEFAULT.node_kinds)
         and len(owners) == 1, "unvollstaendiger-platz")
    return owners.pop(), generation, tuple(nodes)


def snapshot(place):
    uid, sid = caller()
    ports = base.hs_ports((base.ROOT / "status").read_text())
    slots = [inspect_slot(i, ports[i-1]) for i in (1, 2, 3)]
    must(len({row[0] for row in slots}) == 3 and slots[place-1][0] == uid,
         "platzzuordnung-unklar")
    must(len({n.identity[2] for _, _, nodes in slots for n in nodes}) == len(slots) * len(DEFAULT.node_kinds),
         "mehrfache-knotenzuordnung")
    return sid, slots


def opened(node, mode):
    must(identify(node.path.lstat()) == node.identity, "knoten-gewechselt")
    try:
        fd = os.open(node.path, mode | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return False
        raise Refused("oeffnung-unklar") from None
    try:
        must(identify(os.fstat(fd)) == node.identity, "knoten-gewechselt")
    finally:
        os.close(fd)
    return True


def check(place, probe=False):
    first = snapshot(place)
    for target, (_, _, nodes) in enumerate(first[1], 1):
        if probe:
            for node in nodes:
                if node.kind == "hiddev":
                    continue
                for mode in (os.O_RDONLY, os.O_RDWR):
                    if opened(node, mode) != (place == target):
                        print(f"Platz {place} → {target} {node.kind} Zugriff weicht ab.")
                        return 1
    must(snapshot(place) == first, "sitzung-oder-geraete-gewechselt")
    own = 2 * DEFAULT.grant_count
    result = f"{own} eigene Öffnungen und {2 * own} Ablehnungen bestätigt" if probe else "nur Metadaten geprüft"
    print(f"Platz {place}, drei Zuordnungen mit je {len(DEFAULT.node_kinds)} Knoten, {result}.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platz", type=int, required=True, choices=(1, 2, 3), help="Eigener Platz")
    parser.add_argument("--oeffnen", action="store_true", help="Zugriff kurz durch Öffnen prüfen")
    args = parser.parse_args()
    try:
        sys.exit(check(args.platz, args.oeffnen))
    except Refused as exc:
        print(f"Prüfung abgebrochen ({exc}).", file=sys.stderr)
        sys.exit(2)
    except (OSError, KeyError, ValueError):
        print("Sitzungs- oder Geräteinformationen nicht vollständig lesbar.", file=sys.stderr)
        sys.exit(2)
