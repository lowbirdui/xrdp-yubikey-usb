import errno
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from node_access import measure


@unittest.skipUnless(Path("/dev/null").is_char_device(), "requires Linux character-device semantics")
class LegacyNode(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        base = Path(work.name)
        usb = base / "usb"
        self.endpoint = usb / "interface" / "usbmisc" / "hiddev7"
        self.endpoint.mkdir(parents=True)
        (usb / "idVendor").write_text("1050")
        (usb / "idProduct").write_text("0407")
        (base / "class" / "usbmisc").mkdir(parents=True)
        (self.endpoint / "subsystem").symlink_to(base / "class" / "usbmisc")
        (self.endpoint / "uevent").write_text("DEVNAME=usb/hiddev7\n")
        self.registry = base / "devchar"
        self.registry.mkdir()
        devnull = Path("/dev/null")
        device = devnull.lstat().st_rdev
        (self.registry / f"{os.major(device)}:{os.minor(device)}").symlink_to(self.endpoint)

        # Use the actual harmless /dev/null FD for successful open/fstat/close,
        # while passing an operator-visible name in the simulated sysfs topology.
        class Node(os.PathLike):
            def __str__(self):
                return "/dev/usb/hiddev7"

            def __fspath__(self):
                return str(devnull)

            def lstat(self):
                return devnull.lstat()

        self.node = Node()

    def test_allowed_and_denied_and_inconclusive(self):
        result = measure(self.node, "hiddev", self.registry)
        self.assertEqual(result["open"], {"read": "OPENED", "read_write": "OPENED"})
        self.assertIn("root_owned", result)
        self.assertIn("mode", result)
        with patch("os.open", side_effect=[PermissionError(errno.EACCES, ""), PermissionError(errno.EPERM, "")]):
            denied = measure(self.node, "hiddev", self.registry)
            self.assertEqual(denied["open"], {"read": "EACCES", "read_write": "EPERM"})
        with patch("os.open", side_effect=FileNotFoundError(errno.ENOENT, "")):
            with self.assertRaisesRegex(ValueError, "inconclusive-open"):
                measure(self.node, "hiddev", self.registry)

    def test_reject_foreign_hiddev_or_wrong_node_class(self):
        (self.endpoint / "uevent").write_text("DEVNAME=usb/hiddev8\n")
        with self.assertRaisesRegex(ValueError, "unexpected-hiddev-sysfs-identity"):
            measure(self.node, "hiddev", self.registry)
        (self.endpoint / "uevent").write_text("DEVNAME=usb/hiddev7\n")
        subsystem = self.endpoint / "subsystem"
        other = subsystem.resolve().parent / "hidraw"
        other.mkdir()
        subsystem.unlink()
        subsystem.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "unexpected-hiddev-sysfs-identity"):
            measure(self.node, "hiddev", self.registry)
        with self.assertRaisesRegex(ValueError, "unexpected-node-class"):
            measure(Path("/dev/usb/hiddev7-extra"), "hiddev", self.registry)
