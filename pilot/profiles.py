"""Freigegebene USB-Geräteprofile für beide Desktopvarianten.

Die Pakete liefern ausschließlich geprüfte Profile. Kein Laden von Nutzerdateien
oder Gerätekennungen aus der Umgebung. Namen bezeichnen keine Berechtigung.
"""
from dataclasses import dataclass
import hashlib
import re

from .binding import must


@dataclass(frozen=True, slots=True)
class DeviceProfile:
    name: str
    vid_pid: tuple[int, int]
    device_sha256: bytes
    config_sha256: bytes
    config_length: int
    high_speed: bool
    hidraw_count: int
    hiddev_count: int
    keyboard_interface: int | None
    ccid_interface: int | None

    def __post_init__(self):
        must(type(self.name) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,47}", self.name),
             "invalid-device-profile-name")
        must(type(self.vid_pid) is tuple and len(self.vid_pid) == 2 and
             all(type(n) is int and 0 < n <= 0xffff for n in self.vid_pid), "invalid-device-id")
        must(all(type(h) is bytes and len(h) == 32 for h in (self.device_sha256, self.config_sha256))
             and type(self.config_length) is int and 9 <= self.config_length <= 65535
             and type(self.high_speed) is bool, "invalid-device-descriptors")
        must(all(i is None or type(i) is int and 0 <= i <= 255
                 for i in (self.keyboard_interface, self.ccid_interface))
             and (self.keyboard_interface is None or self.keyboard_interface != self.ccid_interface),
             "invalid-device-interfaces")
        must(type(self.hidraw_count) is int and 0 <= self.hidraw_count <= 3
             and type(self.hiddev_count) is int and 0 <= self.hiddev_count <= 1
             and self.grant_count <= 4, "unsupported-device-nodes")

    @property
    def grant_count(self):
        return 1 + self.hidraw_count + int(self.keyboard_interface is not None)

    @property
    def node_kinds(self):
        return (("usb",) + ("hidraw",) * self.hidraw_count
                + ("input",) * int(self.keyboard_interface is not None)
                + ("hiddev",) * self.hiddev_count)

    def verify_descriptors(self, device, configs):
        must(len(device) == 18 and len(configs) == 1 and len(configs[0]) == self.config_length,
             "descriptor-layout-mismatch")
        identity = (int.from_bytes(device[8:10], "little"), int.from_bytes(device[10:12], "little"))
        must(identity == self.vid_pid, "descriptor-id-mismatch")
        hashes = hashlib.sha256(device).digest(), hashlib.sha256(configs[0]).digest()
        must(hashes == (self.device_sha256, self.config_sha256), "descriptor-hash-mismatch")
        return hashes


YUBIKEY = DeviceProfile(
    name="yubikey-otp-fido-ccid",
    vid_pid=(0x1050, 0x0407),
    device_sha256=bytes.fromhex("2bd99b4b77badbe508f089b39341845e53280d1355dcc804398abd10c6d8febf"),
    config_sha256=bytes.fromhex("3c33f09304f04a2664403b4ac013c2045b7d8f7fce0ee394a39fa1eec8d01cb3"),
    config_length=150, high_speed=False,
    hidraw_count=2, hiddev_count=1, keyboard_interface=0, ccid_interface=2,
)

# Nur explizit freigegebene Geräte. Testprofile gehören ausschließlich in Tests.
APPROVED = (YUBIKEY,)
DEFAULT = YUBIKEY


def allowed(name):
    matches = [p for p in APPROVED if p.name == name]
    must(len(matches) == 1, "unknown-or-ambiguous-device-profile")
    return matches[0]
