"""Reine Softwaretests mit künstlichen Plätzen und Knoten, ohne Gerätezugriff.

Mit pilot und plasma im Suchpfad: python3 -B -m unittest test_diagnose
"""

from contextlib import ExitStack, redirect_stdout
import errno
from io import StringIO
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

if sys.platform == "win32":
    # Die Testdaten brauchen keine Linux-Sperren der VHCI-Basisklasse.
    with patch.dict(sys.modules, fcntl=Mock()):
        import diagnose as d
else:
    import diagnose as d


def info(number, mode=0o660):
    return SimpleNamespace(st_dev=99, st_ino=number, st_rdev=number, st_uid=0,
                           st_gid=0, st_mode=stat.S_IFCHR | mode)


def slots():
    return [(10000 + i, 30 + i, tuple(
        d.Node(kind, Path(f"platz-{i}/{n}"), d.identify(info(10*i + n)))
        for n, kind in enumerate(("usb", "hidraw", "hidraw", "input", "hiddev"))))
        for i in (1, 2, 3)]


class DiagnoseTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.output = stack.enter_context(redirect_stdout(StringIO()))
        self.enter = stack.enter_context
        self.open = self.enter(patch.object(os, "open"))
        self.close = self.enter(patch.object(os, "close"))
        for name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"):
            if not hasattr(os, name):
                self.enter(patch.object(os, name, 0, create=True))

    def test_metadata_only_does_not_open(self):
        with patch.object(d, "snapshot", return_value=("1", slots())):
            self.assertEqual(d.check(1), 0)
        self.open.assert_not_called()
        self.assertIn("nur Metadaten", self.output.getvalue())

    def test_all_places_both_modes_no_legacy(self):
        for own in (1, 2, 3):
            records = slots()
            opened = []

            def observe(node, mode):
                self.assertNotEqual(node.kind, "hiddev")
                opened.append((node.path, mode))
                return node in records[own-1][2]

            with patch.object(d, "snapshot", return_value=("2", records)), \
                    patch.object(d, "opened", side_effect=observe):
                self.assertEqual(d.check(own, True), 0)
            self.assertEqual(len(set(opened)), 24)
            self.assertEqual({mode for _, mode in opened}, {os.O_RDONLY, os.O_RDWR})
        self.assertNotIn("1000", self.output.getvalue())

    def test_refused_owner_or_accessible_neighbour(self):
        for result in (True, False):
            with patch.object(d, "snapshot", return_value=("3", slots())), \
                    patch.object(d, "opened", return_value=result):
                self.assertEqual(d.check(1, True), 1)

    def test_only_access_denials_count_and_all_fds_close(self):
        node = slots()[0][2][0]
        self.enter(patch.object(Path, "lstat", return_value=info(10)))
        self.open.return_value = 57
        with patch.object(os, "fstat", return_value=info(10)):
            self.assertTrue(d.opened(node, os.O_RDONLY))
        with patch.object(os, "fstat", return_value=info(13)), self.assertRaises(d.Refused):
            d.opened(node, os.O_RDWR)
        self.assertEqual(self.close.call_count, 2)
        for code in (errno.EACCES, errno.EPERM):
            self.open.side_effect = OSError(code, "privat")
            self.assertFalse(d.opened(node, os.O_RDONLY))
        self.open.side_effect = OSError(errno.ENODEV, "privat")
        with self.assertRaisesRegex(d.Refused, "^oeffnung-unklar$"):
            d.opened(node, os.O_RDONLY)

    def test_acl_matches_broker_exactly(self):
        node = Path("synthetisch")
        acl = d.user_acl(10001)
        self.enter(patch.object(Path, "lstat", return_value=info(5)))
        getter = self.enter(patch.object(os, "getxattr", return_value=acl, create=True))
        self.assertEqual(d.permissions(node, False)[1], 10001)
        for invalid in (acl[:-1], acl + acl, acl[:-1] + b"\0", acl[:22] + b"\x06" + acl[23:]):
            getter.return_value = invalid
            with self.assertRaises(d.Refused):
                d.permissions(node, False)
        with self.assertRaises(d.Refused):
            d.permissions(node, True)
        with patch.object(Path, "lstat", return_value=info(5, 0o600)), \
                patch.object(os, "listxattr", return_value=[d.ACL], create=True):
            with self.assertRaises(d.Refused):
                d.permissions(node, True)

    def test_scope_and_lock(self):
        self.enter(patch.object(os, "getuid", return_value=10001, create=True))
        self.enter(patch.object(os, "geteuid", return_value=10001, create=True))
        group = "0::/user.slice/user-10001.slice/session-3.scope"
        scope = self.enter(patch.object(Path, "read_text", return_value=group))
        record = ("Id=3\nUser=10001\nScope=session-3.scope\nClass=user\nType=wayland\n"
                  "State=active\nService=xrdp-sesman\nActive=yes\nRemote=yes\nLockedHint=no")
        command = self.enter(patch.object(d, "command", return_value=record))
        self.assertEqual(d.caller(), (10001, "3"))
        command.return_value = record.replace("LockedHint=no", "LockedHint=yes")
        with self.assertRaises(d.Refused):
            d.caller()
        scope.return_value = group.replace("10001", "10002")
        command.return_value = record
        with self.assertRaises(d.Refused):
            d.caller()

    def test_foreign_uid_or_duplicate_nodes_block_even_before_open(self):
        records = slots()
        self.enter(patch.object(Path, "read_text", return_value=""))
        self.enter(patch.object(d.base, "hs_ports", return_value=[1, 2, 3]))
        self.enter(patch.object(d, "caller", return_value=(10001, "1")))
        self.enter(patch.object(d, "inspect_slot", side_effect=lambda i, p: records[i-1]))
        self.assertEqual(d.snapshot(1), ("1", records))
        with self.assertRaises(d.Refused):
            d.check(3, True)
        records[1] = (10002, 32, records[0][2])
        with self.assertRaises(d.Refused):
            d.check(1, True)
        self.open.assert_not_called()

    def test_changed_generation_and_empty_slot(self):
        first, last = slots(), slots()
        last[1] = (10002, 99, last[1][2])
        with patch.object(d, "snapshot", side_effect=[("1", first), ("1", last)]), \
                self.assertRaises(d.Refused):
            d.check(1)
        for status in ((4, 0, "0-0"), (6, 8, "12-2")):
            with self.assertRaises(d.Refused):
                d.inspect_slot(1, status)
        self.open.assert_not_called()

    def test_exact_vhci_port_and_class_binding(self):
        device = d.base.ROOT / "usb9/9-2"
        dirs = (device, device / "hidraw/hidraw7", device / "hidraw/hidraw8",
                device / "input/event2", device / "usbmisc/hiddev1")
        # Alle Pfadauflösungen und Gerätedaten kommen aus der Testvorgabe.
        index = {p: i for i, p in enumerate(dirs, 1)}
        targets = {Path("/sys/dev/char") / f"1:{i}": p for p, i in index.items()}
        for directory in dirs[1:]:
            targets[directory / "subsystem"] = directory.parent
        self.enter(patch.object(Path, "resolve", lambda p, strict: targets[p]))
        self.enter(patch.object(Path, "rglob", lambda p, name: [q / name for q in dirs]))
        self.enter(patch.object(Path, "read_text",
                                lambda p: "7" if p.name == "devnum" else f"1:{index[p.parent]}"))
        import hashlib
        from dataclasses import replace
        raw = bytes(8) + bytes.fromhex("50 10 07 04") + bytes(156)
        self.enter(patch.object(Path, "read_bytes", lambda p: raw))
        self.enter(patch.object(d, "DEFAULT", replace(
            d.DEFAULT, device_sha256=hashlib.sha256(raw[:18]).digest(),
            config_sha256=hashlib.sha256(raw[18:]).digest())))
        self.enter(patch.object(os, "major", return_value=1, create=True))
        self.enter(patch.object(os, "minor", side_effect=lambda n: n, create=True))
        ids = {Path("/dev") / name: i for i, name in enumerate(
            ("bus/usb/009/007", "hidraw7", "hidraw8", "input/event2", "usb/hiddev1"), 1)}
        self.enter(patch.object(d, "permissions", side_effect=lambda p, legacy:
                                (info(ids[p]), None if legacy else 10002)))
        uid, generation, nodes = d.inspect_slot(2, (6, 33, "9-2"))
        self.assertEqual((uid, generation, {n.path for n in nodes}), (10002, 33, set(ids)))
        targets[Path("/sys/dev/char") / "1:2"] = dirs[-1]
        with self.assertRaisesRegex(d.Refused, "abweichende-knotenzuordnung"):
            d.inspect_slot(2, (6, 33, "9-2"))


if __name__ == "__main__":
    unittest.main()
