"""Gemeinsamer VHCI-Lebenszyklus und explizite Xfce-Einplatzfreigabe.

Der Broker hält die Plattform- und Port-Sperren. Nur seinen eigenen
USB/IP-Socket beenden. Prüfung ohne Hardware in pilot/test_broker.py.
"""
import fcntl
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import time

from .binding import command, must, Refused
from .profiles import DeviceProfile


ROOT = Path("/sys/devices/platform/vhci_hcd.0")
RULE = Path("/run/udev/rules.d/72-yubirdp-pilot.rules")
EVIOCGRAB = 0x40044590  # _IOW('E', 0x90, int), supported Fedora x86_64 ABI.


def hs_ports(status):
    ports = {}
    for row in status.splitlines()[1:]:
        cols = row.split()
        must(len(cols) == 7 and cols[0] in ("hs", "ss"), "vhci-status-format")
        hub, port, state, speed, devid, sockfd, busid = cols
        if hub == "hs":
            idx = int(port, 10)
            must(idx not in ports, "ambiguous-vhci-port")
            ports[idx] = (int(state, 10), int(devid, 16), busid)
    must(ports and set(ports) == set(range(len(ports))), "unsupported-vhci-port-layout")
    return ports


EMPTY = (4, 0, "0-0")


def inspect_path(path):
    """Nur ENOENT bestätigt Abwesenheit. Ein defekter Symlink zählt."""
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def port_state(port):
    """Nullbasierter HS-Port, unabhängig von der Desktop-Plattform."""
    return hs_ports((ROOT / "status").read_text(encoding="ascii")).get(port)


def port_released(port, device):
    return port_state(port) == EMPTY and inspect_path(device) is None and port_state(port) == EMPTY


def make_rule(devpath, *, generation=None):
    marker = ""
    if generation is not None:
        must(type(generation) is int and 0 < generation < 0xffffffff, "invalid-udev-generation")
        marker = f', ENV{{YUBIRDP_GENERATION}}="{generation:08x}"'
    must(re.fullmatch(r"/devices/platform/vhci_hcd\.0/usb[1-9][0-9]*/[1-9][0-9]*-[1-9][0-9]*",
                      devpath), "invalid-port-path")
    # Deny by default, including if this process crashes. Owner access is granted
    # only after the actual enumerated nodes and udev properties are checked.
    return (f'DEVPATH=="{devpath}", GOTO="yubirdp_selected"\n'
            f'DEVPATH=="{devpath}/*", GOTO="yubirdp_selected"\n'
            'GOTO="yubirdp_end"\nLABEL="yubirdp_selected"\n'
            'SUBSYSTEM=="usb|input|hidraw|hid|usbmisc", MODE:="0600", OWNER:="root", GROUP:="root", '
            'TAG="yubirdp-pilot", ENV{ID_SEAT}="", ENV{LIBINPUT_IGNORE_DEVICE}="1", '
            'ENV{PCSCLITE_IGNORE}="1", ENV{YUBIRDP_SELECTED_PORT}="1"' + marker + '\nLABEL="yubirdp_end"\n')


def recover_rule():
    st = inspect_path(RULE)
    if st is None:
        return
    must(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
         "untrusted-stale-udev-rule")
    old = RULE.read_text(encoding="ascii")
    path = re.match(r'^DEVPATH=="(/devices/platform/vhci_hcd\.0/usb([1-9][0-9]*)/([1-9][0-9]*)-([1-9][0-9]*))"', old)
    must(path and path[2] == path[3] and old == make_rule(path[1]), "unknown-stale-udev-rule")
    must(port_released(int(path[4]) - 1, Path("/sys" + path[1])), "old-generation-not-released")
    command("/usr/bin/udevadm", "settle", "--timeout=5", timeout=6)
    RULE.unlink()
    reload_rules()


def check_pcsc():
    # Fedora's libudev backend explicitly ignores devices whose USB *parent*
    # has PCSCLITE_IGNORE=1. Refuse an unrecognized installed daemon.
    pcscd = Path("/usr/sbin/pcscd")
    if inspect_path(pcscd) is None:
        must(inspect_path(Path("/run/pcscd/pcscd.comm")) is None, "unknown-pcsc-service")
        return
    code = pcscd.read_bytes()
    must(b"PCSCLITE_IGNORE" in code and b"udev_device_get_property_value" in code,
         "pcsc-daemon-without-device-exclusion")


def reload_rules():
    command("/usr/bin/udevadm", "control", "--reload")
    command("/usr/bin/udevadm", "control", "--ping")


class Device:
    """Gemeinsame Mechanik für einen vorab bestimmten Port, ohne Freigabepolitik."""

    def __init__(self, *, port, profile: DeviceProfile):
        self.profile = profile
        self.port = port
        hubs = [p for p in ROOT.glob("usb[0-9]*") if (p / "speed").read_text().strip() == "480"]
        must(len(hubs) == 1, "ambiguous-vhci-usb2-root")
        num = int((hubs[0] / "busnum").read_text())
        busid = f"{num}-{self.port + 1}"
        self.device = hubs[0] / busid
        self.devid = 1 + secrets.randbelow(0xfffffffe)
        self.owns_rule = False
        self.attached = False
        self.link = None
        self.keyboard = None
        self.handles = []
        self.authorized_paths = []

    def _port(self):
        return port_state(self.port)

    def _check_generation_tag(self, fields):
        raise NotImplementedError

    def _remove_rule(self):
        raise NotImplementedError

    def attach(self, high_speed):
        must(high_speed is self.profile.high_speed and self.owns_rule and not self.attached, "invalid-attach")
        worker, kernel = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.link = worker
        with kernel:
            text = f"{self.port} {kernel.fileno()} {self.devid} {3 if high_speed else 2}"
            with (ROOT / "attach").open("wb", buffering=0) as out:
                data = text.encode("ascii")
                must(out.write(data) == len(data), "vhci-partial-attach")
            self.attached = True
        return worker

    def stop_transfers(self):
        # shutdown addresses our socket, avoiding the race in check-then-detach by
        # port number if a controller is reused. Linux vhci_rx schedules DOWN/reset.
        if self.link is not None:
            try:
                self.link.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.link.close()
            self.link = None

    def close(self):
        try:
            self.stop_transfers()
            if self.attached:
                end = time.monotonic() + 8
                while not port_released(self.port, self.device):
                    port = self._port()
                    must(port and port[1] in (0, self.devid), "vhci-port-changed-during-cleanup")
                    must(time.monotonic() < end, "vhci-release-unconfirmed")
                    time.sleep(.05)
                self.attached = False
            if self.owns_rule:
                self._remove_rule()
        finally:
            while self.handles:
                os.close(self.handles.pop())

    def nodes(self):
        """Locate only this enumerated USB parent and its character-device descendants."""
        result = []
        for dev in self.device.rglob("dev"):
            # sysfs symlinks are not traversed by Path.rglob() by default.
            devdir = dev.parent
            ue = dict(s.split("=", 1) for s in (devdir / "uevent").read_text().splitlines() if "=" in s)
            name = ue.get("DEVNAME", "")
            if re.fullmatch(r"(bus/usb/[0-9]+/[0-9]+|hidraw[0-9]+|input/event[0-9]+|usb/hiddev[0-9]+)", name):
                result.append((devdir, Path("/dev") / name))
            elif name:
                raise Refused("unexpected-character-device")
        return result

    def verify_generation(self):
        port = self._port()
        # A concurrent local revocation can already have reset our port.
        # Only port_released() can establish that teardown is complete.
        must(port != EMPTY, "vhci-port-empty")
        must(port == (6, self.devid, self.device.name),
             "vhci-generation-replaced")

    def verify_nodes(self):
        self.verify_generation()
        must({p for _, p in self.nodes()} == {p for _, p, _ in self.authorized_paths},
             "kernel-node-set-changed")
        for fd, path, owner in self.authorized_paths:
            held, current = os.fstat(fd), path.lstat()
            must(os.path.samestat(held, current) and held.st_rdev == current.st_rdev
                 and current.st_uid == owner and current.st_gid == 0,
                 "authorized-node-replaced-or-changed")
            self._verify_access(fd, current)

    def _verify_access(self, fd, info):
        must(stat.S_IMODE(info.st_mode) == 0o600 and
             "system.posix_acl_access" not in os.listxattr(f"/proc/self/fd/{fd}"),
             "authorized-node-replaced-or-changed")

    def grant_fds(self):
        # hiddev bleibt für alle Geräteprofile ausschließlich bei root.
        fds = tuple(fd for fd, path, _ in self.authorized_paths if path.parent != Path("/dev/usb"))
        must(len(fds) == self.profile.grant_count, "wrong-grant-count")
        return fds

    def _open_checked_nodes(self):
        """Alle Knoten prüfen und halten. Noch keine Benutzerfreigabe."""
        must(self.attached and not self.handles, "invalid-node-open")
        self.verify_generation()
        usb = self.device
        vid, pid = self.profile.vid_pid
        must((usb / "idVendor").read_text().strip() == f"{vid:04x}"
             and (usb / "idProduct").read_text().strip() == f"{pid:04x}", "unexpected-kernel-identity")
        descriptors = (usb / "descriptors").read_bytes()
        self.profile.verify_descriptors(descriptors[:18], (descriptors[18:],))
        rows = self.nodes()
        usb_rows = [(d, path) for d, path in rows if d == usb and path.parent.parent == Path("/dev/bus/usb")]
        hid_rows = [(d, path) for d, path in rows if path.name.startswith("hidraw")]
        keys = [(d, path) for d, path in rows if path.name.startswith("event")]
        legacy = [p for _, p in rows if p.parent == Path("/dev/usb")]
        must(len(rows) == len(self.profile.node_kinds) and len(usb_rows) == 1
             and len({path for _, path in rows}) == len(rows)
             and len(hid_rows) == self.profile.hidraw_count
             and len(keys) == int(self.profile.keyboard_interface is not None)
             and len(legacy) == self.profile.hiddev_count,
             "incomplete-kernel-nodes")
        for devdir, path in rows:
            props = command("/usr/bin/udevadm", "info", "--query=property", "--path", str(devdir))
            fields = dict(row.split("=", 1) for row in props.splitlines() if "=" in row)
            tags = set(fields.get("CURRENT_TAGS", "").split(":")) | set(fields.get("TAGS", "").split(":"))
            must(fields.get("YUBIRDP_SELECTED_PORT") == "1" and fields.get("PCSCLITE_IGNORE") == "1"
                 and fields.get("LIBINPUT_IGNORE_DEVICE") == "1" and not tags & {"seat", "uaccess"}
                 and not any(tag.startswith("xaccess-") for tag in tags),
                 "udev-policy-not-effective")
            self._check_generation_tag(fields)
            is_legacy = path in legacy
            if is_legacy:
                must((devdir / "subsystem").resolve().name == "usbmisc", "unexpected-hiddev-class")
            # O_PATH pins the legacy inode without invoking hiddev's driver open.
            flags = os.O_PATH if is_legacy else os.O_RDONLY | os.O_NONBLOCK
            fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW)
            self.handles.append(fd)
            self.authorized_paths.append((fd, path, 0))
            st = os.fstat(fd)
            must(stat.S_ISCHR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o600
                 and f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}" == (devdir / "dev").read_text().strip()
                 and st.st_gid == 0 and "system.posix_acl_access" not in os.listxattr(f"/proc/self/fd/{fd}"),
                 "unsafe-kernel-node")
            if path.name.startswith("event"):
                interface = next((p for p in devdir.parents if inspect_path(p / "bInterfaceNumber") is not None), None)
                must(interface and int((interface / "bInterfaceNumber").read_text(), 16) == self.profile.keyboard_interface,
                     "unexpected-keyboard-node")
                fcntl.ioctl(fd, EVIOCGRAB, 1)
                self.keyboard = fd
        must((self.keyboard is None) == (self.profile.keyboard_interface is None), "keyboard-not-grabbed")
        self.verify_nodes()


class Attachment(Device):
    """Xfce-Einplatzpilot mit dynamischer Portwahl und UID-Eigentum."""

    def __init__(self, profile):
        available = hs_ports((ROOT / "status").read_text())
        port = next((p for p, status in available.items() if status == EMPTY), None)
        must(port is not None, "no-free-vhci-port")
        super().__init__(port=port, profile=profile)
        self.rule = make_rule("/" + self.device.relative_to("/sys").as_posix())

    def _check_generation_tag(self, fields):
        must("YUBIRDP_GENERATION" not in fields, "unexpected-multiuser-rule")

    def prepare(self):
        must(port_released(self.port, self.device), "selected-port-already-populated")
        RULE.parent.mkdir(mode=0o755, exist_ok=True)
        for directory in (RULE.parent, RULE.parent.parent):
            st = directory.lstat()
            must(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                 "untrusted-udev-runtime")
        check_pcsc()
        recover_rule()
        try:
            fd = os.open(RULE, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, 0o644)
        except FileExistsError:
            raise Refused("previous-port-rule-requires-recovery") from None
        self.owns_rule = True
        with os.fdopen(fd, "w", encoding="ascii") as output:
            output.write(self.rule)
        command("/usr/bin/udevadm", "verify", str(RULE))
        reload_rules()
        # udev has additional sources of permissions (e.g. the uaccess builtin).
        # Verify the selected late-seat rule really follows our installed policy.
        seat = inspect_path(Path("/usr/lib/udev/rules.d/73-seat-late.rules"))
        must(seat and stat.S_ISREG(seat.st_mode), "unknown-seat-rule-layout")

    def _remove_rule(self):
        command("/usr/bin/udevadm", "settle", "--timeout=5", timeout=6)
        must(port_released(self.port, self.device), "vhci-release-unconfirmed")
        must(RULE.read_text() == self.rule, "udev-rule-changed")
        RULE.unlink()
        self.owns_rule = False
        reload_rules()

    def authorize(self, uid, before_grant):
        must(callable(before_grant) and self.attached and not self.handles, "invalid-pilot-grant")
        self._open_checked_nodes()
        must(before_grant(None) is True, "keyboard-watchdog-not-ready")
        self.verify_nodes()
        grant = self.grant_fds()
        self.authorized_paths = [(fd, path, uid if fd in grant else 0)
                                 for fd, path, _ in self.authorized_paths]
        for fd, _, owner in self.authorized_paths:
            if owner != 0:
                os.fchown(fd, owner, 0)
        self.verify_nodes()
