"""Drei feste USB-2-Ports für den Plasma-Broker auf Fedora 45.

Der Broker hält die Sperre seines Slots über die gesamte Gerätegeneration.
Nur die Änderungen am gemeinsamen udev-Regelsatz werden hier serialisiert.
Der Dienst benötigt die Rechte des Pilot-Supervisors sowie POSIX-ACLs auf
devtmpfs. Der Aufrufer prüft Sitzungsbindung und Gerätefilter vor Freigabe.
Kein CLI. Synthetische Prüfung mit python3 -B -m unittest plasma.test_vhci.
"""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
import time

from pilot import vhci as base
from pilot.vhci import EMPTY, inspect_path as _inspect
from pilot.binding import command, must
from .filter import MAX_NODES


RULES = Path("/run/udev/rules.d")
SEAT = Path("/usr/lib/udev/rules.d/73-seat-late.rules")
ACL = "system.posix_acl_access"


def user_acl(uid):
    """Linux UAPI linux/posix_acl{,_xattr}.h, genau ein benannter Benutzer."""
    must(type(uid) is int and 1000 <= uid < 0xffffffff and uid != 65534,
         "invalid-device-account")
    # USER_OBJ, USER, GROUP_OBJ, MASK, OTHER. Die Gruppe hat trotz Maske
    # rw- keine Rechte. Der root-Eigentümer bleibt alleiniger ACL-Verwalter.
    entries = ((1, 6, -1), (2, 6, uid), (4, 0, -1), (16, 6, -1), (32, 0, -1))
    return struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, who & 0xffffffff) for tag, perm, who in entries)


def trusted_directory(info):
    must(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
         "untrusted-udev-runtime")


@contextmanager
def locked_rules():
    trusted_directory(RULES.parent.lstat())
    RULES.mkdir(mode=0o755, exist_ok=True)
    fd = os.open(RULES, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        trusted_directory(os.fstat(fd))
        end = time.monotonic() + 15
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                must(time.monotonic() < end, "udev-lock-timeout")
                time.sleep(.05)
        yield
    finally:
        os.close(fd)


def read_rule(path):
    info = path.lstat()
    must(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
         and not info.st_mode & 0o022 and info.st_size <= 4096, "untrusted-slot-rule")
    return path.read_bytes()


class Attachment(base.Device):
    """Ein Socket, eine Gerätegeneration und eine Sperrregel je Slot."""

    def __init__(self, slot, profile):
        must(type(slot) is int and slot in (1, 2, 3), "invalid-vhci-slot")
        must(type(profile.grant_count) is int and 1 <= profile.grant_count <= MAX_NODES,
             "unsupported-slot-node-count")
        super().__init__(port=slot - 1, profile=profile)
        self._empty()
        self.path = RULES / f"72-yubirdp-plasma-{slot}.rules"
        self.rule = self._rule(self.devid)
        self.grants = {}
        self.started = False

    def _rule(self, generation):
        devpath = "/" + self.device.relative_to("/sys").as_posix()
        return base.make_rule(devpath, generation=generation).encode("ascii")

    def _check_generation_tag(self, fields):
        must(fields.get("YUBIRDP_GENERATION") == f"{self.devid:08x}", "stale-udev-generation")

    def _empty(self):
        must(base.port_released(self.port, self.device), "slot-port-not-free")

    def _check_rule(self):
        must(self.owns_rule and read_rule(self.path) == self.rule, "slot-rule-changed")

    def prepare(self):
        must(not self.started, "slot-already-prepared")
        self.started = True
        base.check_pcsc()
        seat = _inspect(SEAT)
        must(seat and stat.S_ISREG(seat.st_mode), "unknown-seat-rule-layout")
        with locked_rules():
            must(_inspect(base.RULE) is None, "legacy-pilot-rule-present")
            self._empty()
            if _inspect(self.path) is not None:
                old = read_rule(self.path)
                match = re.search(rb'YUBIRDP_GENERATION\}="([0-9a-f]{8})"', old)
                must(match and old == self._rule(int(match[1], 16)), "unknown-slot-rule")
                command("/usr/bin/udevadm", "settle", "--timeout=5", timeout=6)
                self._empty()
            # udev beobachtet rules.d auch ohne explizites Neuladen.
            # Nur die vollständige Regel veröffentlichen, nie eine Teildatei.
            with tempfile.NamedTemporaryFile(dir=RULES, prefix=".yubirdp-", delete=False) as f:
                tmp = Path(f.name)
                try:
                    f.write(self.rule)
                    f.flush()
                    os.fchmod(f.fileno(), 0o644)
                    os.replace(tmp, self.path)
                    self.owns_rule = True
                finally:
                    tmp.unlink(missing_ok=True)
            self._check_rule()
            command("/usr/bin/udevadm", "verify", str(self.path))
            base.reload_rules()

    def attach(self, high_speed):
        self._empty()
        self._check_rule()
        return super().attach(high_speed)

    def verify_generation(self):
        self._check_rule()
        super().verify_generation()

    def authorize(self, uid, before_grant):
        """Vor der ersten ACL muss der Aufrufer die Zeichengeräte filtern.

        before_grant erhält ein Tupel von (Major, Minor) und bestätigt den
        installierten und geprüften Filter ausschließlich mit True.
        """
        acl = user_acl(uid)
        must(callable(before_grant), "slot-filter-required")
        must(self.attached and not self.handles, "invalid-slot-grant")
        self._open_checked_nodes()
        fds = self.grant_fds()
        held = {fd for fd, _, _ in self.authorized_paths}
        must(len(fds) == self.profile.grant_count and set(fds) <= held, "invalid-slot-grant-fds")
        devices = [os.fstat(fd).st_rdev for fd in fds]
        must(len(set(devices)) == self.profile.grant_count, "ambiguous-slot-nodes")
        result = before_grant(tuple((os.major(d), os.minor(d)) for d in devices))
        must(result is True, "slot-filter-not-confirmed")
        self.verify_nodes()
        try:
            for fd in fds:
                self.grants[fd] = acl
                os.setxattr(fd, ACL, acl, os.XATTR_CREATE)
            self.verify_nodes()
        except BaseException:
            self.stop_transfers()
            raise

    def _verify_access(self, fd, info):
        if fd in self.grants:
            must(stat.S_IMODE(info.st_mode) == 0o660 and os.getxattr(fd, ACL) == self.grants[fd],
                 "slot-access-changed")
        else:
            super()._verify_access(fd, info)

    def stop_transfers(self):
        # Ausschließlich den eigenen Kernel-Socket beenden. Der Abbau
        # wartet auch bei bereits entfernten Geräteknoten auf den freien Port.
        super().stop_transfers()
        for fd in self.grants:
            try:
                os.fchmod(fd, 0o600)
                os.removexattr(fd, ACL)
            except OSError:
                # Nach der physischen Entfernung können die FDs bereits
                # ungültig sein. Erst die bestätigte Entfernung gibt frei.
                pass

    def _remove_rule(self):
        with locked_rules():
            command("/usr/bin/udevadm", "settle", "--timeout=5", timeout=6)
            self._empty()
            self._check_rule()
            self.path.unlink()
            self.owns_rule = False
            base.reload_rules()

    def close(self):
        try:
            super().close()
        finally:
            self.grants.clear()
