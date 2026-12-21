"""Reine Softwaretests auf Linux. Kein VHCI, udev oder USB-Gerät nötig."""
from contextlib import ExitStack
from dataclasses import replace
import errno
import os
from pathlib import Path, PosixPath
import stat
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pilot import vhci as base
from pilot.binding import Refused
from pilot.profiles import YUBIKEY
from plasma import filter as slot_filter, vhci as v


class SlotTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        fake_sys = tmp / "sys"

        class FakePath(PosixPath):
            def relative_to(self, root, *args, **kwargs):
                return super().relative_to(fake_sys if root == "/sys" else root, *args, **kwargs)

        root = FakePath(fake_sys) / "devices/platform/vhci_hcd.0"
        hub = root / "usb9"
        hub.mkdir(parents=True)
        (hub / "speed").write_text("480")
        (hub / "busnum").write_text("9")
        rule_dir = tmp / "rules.d"
        seat = tmp / "seat.rules"
        seat.touch()
        stack.enter_context(patch.multiple(base, ROOT=root, RULE=tmp / "legacy.rules",
                                           check_pcsc=Mock(), reload_rules=Mock()))
        stack.enter_context(patch.multiple(v, RULES=rule_dir, SEAT=seat, command=Mock(),
                                           trusted_directory=Mock()))
        # Die Testdaten gehören dem regulären Testkonto. Nur die
        # Eigentümerprüfung des temporären Regelverzeichnisses ersetzen.
        original = Path.lstat

        def fake_lstat(path):
            info = original(path)
            if path.parent == rule_dir:
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_nlink=info.st_nlink,
                                       st_size=info.st_size)
            return info

        stack.enter_context(patch.object(Path, "lstat", fake_lstat))
        self.status()

    def status(self, busy=None, generation=33):
        self.occupied({} if busy is None else {busy: generation})

    def occupied(self, generations):
        (base.ROOT / "status").write_text("hub port sta spd dev fd busid\n" + "".join(
            (f"hs {i} 006 002 {generations[i]:08x} 000004 9-{i+1}\n" if i in generations
             else f"hs {i} 004 000 00000000 000000 0-0\n") for i in range(3)))

    def test_plasma_has_no_implicit_single_user_fallback(self):
        with patch.object(base.Attachment, "__init__", side_effect=AssertionError):
            a = v.Attachment(3, YUBIKEY)
        self.assertEqual((a.port, a.device.name), (2, "9-3"))
        self.assertNotIsInstance(a, base.Attachment)
        with self.assertRaisesRegex(Refused, "stale-udev-generation"):
            a._check_generation_tag({})

    def test_pilot_distinguishes_three_populated_ports_and_their_nodes(self):
        items = []
        occupied = {}
        for slot in (2, 1, 3):
            a = v.Attachment(slot, YUBIKEY)
            a.prepare()
            a.attached = True
            occupied[a.port] = a.devid
            self.occupied(occupied)
            a.device.mkdir()
            (a.device / "dev").write_text(f"189:{slot}")
            (a.device / "uevent").write_text(f"DEVNAME=bus/usb/009/00{slot}\n")
            items.append(a)
        for a in items:
            a.verify_generation()
            path = Path("/dev/bus/usb/009") / f"00{a.port + 1}"
            self.assertEqual(a.nodes(), [(a.device, path)])
        for a in items:
            del occupied[a.port]
            self.occupied(occupied)
            (a.device / "uevent").unlink()
            (a.device / "dev").unlink()
            a.device.rmdir()
            a.close()
            for other in items:
                if other.port in occupied:
                    other.verify_generation()

    def test_three_separate_lifetimes(self):
        items = [v.Attachment(n, YUBIKEY) for n in (1, 2, 3)]
        for i, a in enumerate(items):
            self.assertEqual((a.port, a.device.name), (i, f"9-{i+1}"))
            a.prepare()
            self.assertIn(f'/usb9/9-{i+1}/*"'.encode(), a.path.read_bytes())
            self.assertIn(f'YUBIRDP_GENERATION}}="{a.devid:08x}"'.encode(), a.rule)
            for setting in (b'PCSCLITE_IGNORE}="1"', b'LIBINPUT_IGNORE_DEVICE}="1"',
                            b'TAG="yubirdp-pilot"', b'OWNER:="root"', b'MODE:="0600"'):
                self.assertIn(setting, a.rule)
        self.assertEqual(len(set(a.path for a in items)), 3)
        items[1].close()
        self.assertFalse(items[1].path.exists())
        with self.assertRaisesRegex(Refused, "slot-already-prepared"):
            items[1].prepare()
        for a in (items[0], items[2]):
            self.assertEqual(a.path.read_bytes(), a.rule)
            a.close()
        self.assertEqual(list(v.RULES.iterdir()), [])
        self.assertEqual(base.reload_rules.call_count, 6)

    def test_no_fallback_to_a_neighbour(self):
        for invalid in (0, 4, True, 1.0, "2"):
            with self.assertRaises(Refused):
                v.Attachment(invalid, YUBIKEY)
        self.status(busy=1)
        with self.assertRaisesRegex(Refused, "slot-port-not-free"):
            v.Attachment(2, YUBIKEY)
        a = v.Attachment(3, YUBIKEY)
        a.prepare()
        self.status(busy=2)
        with patch.object(base.Device, "attach") as attached, self.assertRaises(Refused):
            a.attach(False)
        attached.assert_not_called()
        self.assertTrue(a.path.exists())

    def test_crash_recovery_does_not_remove_successor(self):
        with patch.object(base.secrets, "randbelow", side_effect=[11, 12]):
            old = v.Attachment(1, YUBIKEY)
            fresh = v.Attachment(1, YUBIKEY)
        old.prepare()
        fresh.prepare()
        with self.assertRaisesRegex(Refused, "slot-rule-changed"):
            old.close()
        self.assertEqual(fresh.path.read_bytes(), fresh.rule)
        fresh.close()

    def test_no_recovery_of_unknown_rule_or_symlink(self):
        a = v.Attachment(1, YUBIKEY)
        v.RULES.mkdir()
        a.path.write_bytes(b"unknown")
        with self.assertRaisesRegex(Refused, "unknown-slot-rule"):
            a.prepare()
        self.assertEqual(a.path.read_bytes(), b"unknown")
        a.path.unlink()
        a.path.symlink_to(v.SEAT)
        with self.assertRaisesRegex(Refused, "untrusted-slot-rule"):
            v.Attachment(1, YUBIKEY).prepare()
        self.assertTrue(a.path.is_symlink())

    def test_empty_status_denies_use_without_confirming_release(self):
        a = v.Attachment(2, YUBIKEY)
        a.prepare()
        a.device.mkdir()
        with self.assertRaisesRegex(Refused, "vhci-port-empty"):
            a.verify_generation()
        self.assertFalse(base.port_released(a.port, a.device))
        a.device.rmdir()
        self.assertTrue(base.port_released(a.port, a.device))
        a.close()

    def test_port_replaced_during_teardown(self):
        a = v.Attachment(2, YUBIKEY)
        a.prepare()
        a.attached = True
        self.status(1, a.devid)
        a.verify_generation()
        self.status(1, a.devid + 1)
        with self.assertRaisesRegex(Refused, "vhci-generation-replaced"):
            a.verify_generation()
        with self.assertRaisesRegex(Refused, "vhci-port-changed"):
            a.close()
        self.assertEqual(a.path.read_bytes(), a.rule)

    def test_legacy_rule_blocks_new_attach(self):
        base.RULE.touch()
        with self.assertRaisesRegex(Refused, "legacy-pilot-rule-present"):
            v.Attachment(1, YUBIKEY).prepare()
        self.assertTrue(base.RULE.exists())

    def unreadable(self, target, code):
        original = Path.lstat

        def fail(path):
            if path == target:
                raise OSError(code, "synthetic")
            return original(path)

        return patch.object(Path, "lstat", fail)

    def test_device_or_rule_lookup_error_blocks_publication(self):
        sample = v.Attachment(1, YUBIKEY)
        for code in (errno.EACCES, errno.EIO):
            for path in (sample.device, v.SEAT, base.RULE, sample.path):
                with self.subTest(path=path, code=code):
                    a = v.Attachment(1, YUBIKEY)
                    with self.unreadable(path, code), self.assertRaises(OSError) as exc:
                        a.prepare()
                    self.assertEqual(exc.exception.errno, code)
                    self.assertFalse(a.owns_rule)
                    self.assertFalse(a.path.exists())
        base.reload_rules.assert_not_called()

    def test_device_lookup_error_keeps_generation_and_rule_until_confirmed(self):
        a = v.Attachment(2, YUBIKEY)
        a.prepare()
        a.attached = True
        for code in (errno.EACCES, errno.EIO):
            with self.subTest(code=code):
                with self.unreadable(a.device, code), self.assertRaises(OSError) as exc:
                    a.close()
                self.assertEqual(exc.exception.errno, code)
                self.assertTrue(a.attached and a.owns_rule)
                self.assertEqual(a.path.read_bytes(), a.rule)
        a.close()
        self.assertFalse(a.attached or a.owns_rule)

    def test_dangling_device_link_is_not_an_empty_port(self):
        a = v.Attachment(3, YUBIKEY)
        a.device.symlink_to(a.device.with_name("missing"))
        with self.assertRaisesRegex(Refused, "slot-port-not-free"):
            a.prepare()
        self.assertTrue(a.device.is_symlink())

    def test_rules_lock_timeout_does_not_publish(self):
        a = v.Attachment(1, YUBIKEY)
        with v.locked_rules(), patch.object(v.time, "monotonic", side_effect=(0, 16)):
            with self.assertRaisesRegex(Refused, "udev-lock-timeout"):
                a.prepare()
        self.assertFalse(a.path.exists())

    def test_acl_only_names_owner(self):
        for uid in (0, 999, 65534, 2**32-1, True):
            with self.assertRaises(Refused):
                v.user_acl(uid)
        acl = v.user_acl(10001)
        self.assertEqual(acl[:4], b"\x02\0\0\0")
        self.assertEqual(list(struct.iter_unpack("<HHi", acl[4:])),
                         [(1, 6, -1), (2, 6, 10001), (4, 0, -1), (16, 6, -1), (32, 0, -1)])

    def grant_fixture(self, stack, profile=YUBIKEY):
        a = v.Attachment(3, profile)
        a.prepare()
        self.status(2, a.devid)
        a.attached = True
        paths = [Path("/dev/bus/usb/009/001")]
        paths.extend(Path(f"/dev/hidraw{i+4}") for i in range(profile.hidraw_count))
        if profile.keyboard_interface is not None:
            paths.append(Path("/dev/input/event2"))
        if profile.hiddev_count:
            paths.append(Path("/dev/usb/hiddev2"))
        a.authorized_paths = [(i, p, 0) for i, p in enumerate(paths, 100)]
        a.nodes = Mock(return_value=[(a.device, p) for p in paths])
        fields = {"YUBIRDP_GENERATION": f"{a.devid:08x}"}
        stack.enter_context(patch.object(a, "_open_checked_nodes",
                                         side_effect=lambda: a._check_generation_tag(fields)))
        acl = {}

        def info(fd):
            return SimpleNamespace(st_dev=1, st_ino=fd, st_rdev=os.makedev(6, fd),
                                   st_uid=0, st_gid=0, st_mode=stat.S_IFCHR | (0o660 if fd in acl else 0o600))

        def grant(fd, name, value, flags):
            self.assertEqual((name, flags), (v.ACL, os.XATTR_CREATE))
            self.assertNotIn(fd, acl)
            acl[fd] = value

        stack.enter_context(patch.object(Path, "lstat", lambda p: info(100 + paths.index(p))))
        # Die Regel und der Kernelport wurden bereits separat geprüft.
        stack.enter_context(patch.object(a, "verify_generation"))
        stack.enter_context(patch.multiple(os, fstat=info, setxattr=Mock(side_effect=grant),
                                           getxattr=lambda fd, name: acl[fd],
                                           listxattr=lambda path: [], fchmod=Mock(),
                                           removexattr=lambda fd, name: acl.pop(fd, None)))
        return a, acl

    def test_only_profile_nodes_reach_filter_and_acl(self):
        for count in range(1, 5):
            profile = replace(YUBIKEY, name="synthetic", hidraw_count=count-1, keyboard_interface=None,
                              ccid_interface=None, hiddev_count=0)
            with self.subTest(count=count), ExitStack() as stack:
                self.status()
                a, acl = self.grant_fixture(stack, profile)
                arm = Mock(return_value=True)
                a.authorize(10001, before_grant=arm)
                arm.assert_called_once_with(tuple((6, n) for n in range(100, 100+count)))
                self.assertEqual(acl, dict.fromkeys(range(100, 100+count), v.user_acl(10001)))
                a.stop_transfers()
                self.assertFalse(acl)

    def test_incomplete_duplicate_or_unknown_descriptors_never_reach_filter(self):
        with ExitStack() as stack:
            a, acl = self.grant_fixture(stack)
            arm = Mock(return_value=True)
            for fds in ((), (100, 101, 102), (100, 101, 102, 102), (100, 101, 102, 777),
                        (100, 101, 102, 103, 104)):
                with self.subTest(fds=fds), patch.object(a, "grant_fds", return_value=fds), self.assertRaises(Refused):
                    a.authorize(10001, before_grant=arm)
            arm.assert_not_called()
            os.setxattr.assert_not_called()
            self.assertFalse(acl)

    def test_filter_passes_only_populated_major_minor_pairs(self):
        session = SimpleNamespace(uid=1101, id="17", scope="session-17.scope")
        with tempfile.TemporaryDirectory() as work, patch.object(slot_filter, "ROOT", work), \
                patch.object(slot_filter.ctypes, "CDLL") as loader:
            (Path(work) / "user.slice" / "user-1101.slice" / session.scope).mkdir(parents=True)
            entry = loader.return_value.link_devices_v2
            entry.return_value = -1
            for count in range(1, 5):
                nodes = tuple((189, n) for n in range(count))
                with self.subTest(count=count), self.assertRaisesRegex(Refused, "device-filter-unavailable"):
                    slot_filter.link(session, nodes, count)
                _, _, uid, data, length = entry.call_args.args
                self.assertEqual((uid, length), (session.uid, count))
                self.assertEqual(tuple(data), tuple(x for pair in nodes for x in pair))
            entry.reset_mock()
            for count in (False, True, 0, 2, 5):
                with self.subTest(count=count), self.assertRaisesRegex(Refused, "invalid-filter-devices"):
                    slot_filter.link(session, ((189, 1),), count)
            with self.assertRaisesRegex(Refused, "invalid-filter-devices"):
                slot_filter.link(session, tuple((189, n) for n in range(5)), 5)
            entry.assert_not_called()

    def test_filter_precedes_named_acl_and_hiddev_stays_root(self):
        with ExitStack() as stack:
            a, acl = self.grant_fixture(stack)
            observed = []
            def filter_nodes(nodes):
                self.assertEqual(acl, {})
                observed.extend(nodes)
                return True
            a.authorize(10001, before_grant=filter_nodes)
            self.assertEqual(observed, [(6, n) for n in range(100, 104)])
            self.assertEqual(acl, dict.fromkeys(range(100, 104), v.user_acl(10001)))
            acl[101] = v.user_acl(10002)
            with self.assertRaisesRegex(Refused, "slot-access-changed"):
                a.verify_nodes()
            a.stop_transfers()
            self.assertFalse(acl)

    def test_filter_error_or_wrong_udev_generation_never_grants(self):
        with ExitStack() as stack:
            a, acl = self.grant_fixture(stack)
            with self.assertRaisesRegex(Refused, "slot-filter-required"):
                a.authorize(10001, before_grant=None)
            for result in (None, False, 0, 1, "yes"):
                with self.subTest(result=result), self.assertRaisesRegex(Refused, "slot-filter-not-confirmed"):
                    a.authorize(10001, before_grant=Mock(return_value=result))
            with self.assertRaisesRegex(Refused, "filter-failed"):
                a.authorize(10001, before_grant=Mock(side_effect=Refused("filter-failed")))
            a.devid += 1
            with self.assertRaisesRegex(Refused, "stale-udev-generation"):
                a.authorize(10001, before_grant=lambda nodes: True)
            self.assertFalse(acl)
            os.setxattr.assert_not_called()

    def test_partial_grant_is_revoked(self):
        with ExitStack() as stack:
            a, acl = self.grant_fixture(stack)
            grant = os.setxattr.side_effect
            def fail_second(fd, *args):
                if fd == 101:
                    raise OSError()
                grant(fd, *args)
            os.setxattr.side_effect = fail_second
            with self.assertRaises(OSError):
                a.authorize(10001, before_grant=lambda nodes: True)
            self.assertFalse(acl)
