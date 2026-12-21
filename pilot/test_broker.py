import fcntl
import hashlib
import stat
import select
from types import SimpleNamespace
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from dataclasses import replace
from pilot.profiles import YUBIKEY
from pilot.account import account_watch, configured_session, selected_uid
from pilot.binding import Refused, Session, choose_session, command, verify_peer
from pilot.supervisor import await_release
from pilot.ipc import receive, send
from pilot.vhci import hs_ports, make_rule, Attachment, recover_rule


STATUS = """hub port sta spd dev      sockfd local_busid
hs 0000 004 000 00000000 000000 0-0
hs 0001 006 002 00123456 000004 9-2
ss 0002 004 000 00000000 000000 0-0"""


class PilotTests(unittest.TestCase):
    def test_explicit_account_and_rejected_policy_files(self):
        with tempfile.TemporaryDirectory() as work:
            folder, account = Path(work), Path(work) / "account"
            account.write_bytes(b"testperson\n")
            account.chmod(0o600)
            person = SimpleNamespace(pw_name="testperson", pw_uid=2001, pw_gid=2001, pw_shell="/bin/sh")
            actual_stat = os.fstat
            def owned(fd):
                return SimpleNamespace(st_mode=actual_stat(fd).st_mode, st_uid=0, st_gid=0)
            with patch("pilot.account.ACCOUNT_DIR", folder), patch("os.fstat", side_effect=owned), patch(
                    "pwd.getpwnam", return_value=person), patch("grp.getgrnam", return_value=SimpleNamespace(
                    gr_gid=10)), patch("os.getgrouplist", return_value=[2001]) as groups:
                self.assertEqual(selected_uid(), 2001)
                groups.return_value = [2001, 10]
                with self.assertRaisesRegex(Refused, "standard-account-required"):
                    selected_uid()
                groups.return_value = [2001]
                for data in (b"", b"one\ntwo\n", b"testperson\x00", b"../user"):
                    account.write_bytes(data)
                    with self.assertRaisesRegex(Refused, "one-personal-account-required"):
                        selected_uid()
                account.write_bytes(b"testperson")
                account.chmod(0o644)
                with self.assertRaisesRegex(Refused, "unsafe-account-file"):
                    selected_uid()
                account.unlink()
                account.symlink_to(folder / "absent")
                with self.assertRaises(OSError):
                    selected_uid()

    def test_account_replacement_revokes_watch_and_other_uid_is_refused(self):
        session = Session("1", 2001, "session-1.scope", 500, 10)
        with patch("pilot.account.choose_session", return_value=session), patch(
                "pilot.account.selected_uid", return_value=2002):
            with self.assertRaisesRegex(Refused, "configured-account-not-active"):
                configured_session()
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "account").touch()
            with patch("pilot.account.ACCOUNT_DIR", folder):
                fd = account_watch()
                try:
                    self.assertFalse(select.select([fd], [], [], 0)[0])
                    (folder / "account").rename(folder / "previous")
                    self.assertTrue(select.select([fd], [], [], 1)[0])
                finally:
                    os.close(fd)

    def test_select_ports_and_noncontiguous_or_invalid_hub(self):
        self.assertEqual(hs_ports(STATUS), {0: (4, 0, "0-0"), 1: (6, 0x123456, "9-2")})
        for malformed in (STATUS.replace("hs 0001", "hs 0002"), STATUS.replace("ss 0002", "?? 0002")):
            with self.assertRaises(Refused):
                hs_ports(malformed)

    def test_rule_is_port_specific_and_deny_first(self):
        rule = make_rule("/devices/platform/vhci_hcd.0/usb9/9-1")
        self.assertIn('DEVPATH=="/devices/platform/vhci_hcd.0/usb9/9-1/*"', rule)
        for setting in ('OWNER:="root"', 'MODE:="0600"', 'ENV{PCSCLITE_IGNORE}="1"',
                        'ENV{LIBINPUT_IGNORE_DEVICE}="1"', 'TAG="yubirdp-pilot"', 'SUBSYSTEM=="usb|input|hidraw|hid|usbmisc"'):
            self.assertIn(setting, rule)
        with self.assertRaises(Refused):
            make_rule("/devices/platform/vhci_hcd.0/usb9/9-*")

    def test_generation_marker_is_explicit_and_bounded(self):
        port = "/devices/platform/vhci_hcd.0/usb9/9-1"
        self.assertNotIn("YUBIRDP_GENERATION", make_rule(port))
        self.assertIn('ENV{YUBIRDP_GENERATION}="0000002a"', make_rule(port, generation=42))
        for value in (False, 0, -1, 0xffffffff, "1"):
            with self.assertRaises(Refused):
                make_rule(port, generation=value)

    def test_unknown_pcsc_status_is_not_absence(self):
        from pilot.vhci import check_pcsc
        for exc in (PermissionError(), OSError("synthetic")):
            for failures in ([exc], [FileNotFoundError(), exc]):
                with patch.object(Path, "lstat", side_effect=failures), self.assertRaises(type(exc)):
                    check_pcsc()

    def test_grant_rejects_replaced_vhci_generation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "status").write_text(STATUS)
            a = Attachment.__new__(Attachment)
            a.port, a.devid, a.device = 1, 0x123456, root / "9-2"
            with patch("pilot.vhci.ROOT", root):
                a.verify_generation()
                a.devid += 1
                with self.assertRaisesRegex(Refused, "vhci-generation-replaced"):
                    a.verify_generation()

    def test_hiddev_is_pinned_without_driver_open_and_stays_root_owned(self):
        uid = 4100
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            dev = root / "9-1"
            dev.mkdir()
            (dev / "idVendor").write_text("1050")
            (dev / "idProduct").write_text("0407")
            descriptors = bytes(8) + bytes.fromhex("50 10 07 04") + bytes(156)
            (dev / "descriptors").write_bytes(descriptors)
            iface = dev / "9-1:1.0"
            iface.mkdir()
            (iface / "bInterfaceNumber").write_text("00")
            names = ("bus/usb/009/001", "hidraw4", "hidraw5", "input/event2", "usb/hiddev2")
            for idx, name in enumerate(names):
                node = dev if idx == 0 else iface / str(idx)
                node.mkdir(exist_ok=True)
                (node / "dev").write_text("1:3")
                (node / "uevent").write_text(f"DEVNAME={name}")
                if name.startswith("usb/hiddev"):
                    (node / "subsystem").symlink_to(root / "usbmisc")
            att = Attachment.__new__(Attachment)
            att.device, att.handles, att.authorized_paths, att.keyboard = dev, [], [], None
            att.attached = True
            self.assertEqual(len(att.nodes()), 5)
            props = "YUBIRDP_SELECTED_PORT=1\nPCSCLITE_IGNORE=1\nLIBINPUT_IGNORE_DEVICE=1\n"
            device_stat = SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_uid=0,
                                          st_gid=0, st_rdev=os.makedev(1, 3))
            orig_open = os.open
            flags = {}
            def open_dummy(path, mode):
                flags[path.name] = mode
                return orig_open("/dev/null", mode)
            try:
                att.profile = replace(YUBIKEY, device_sha256=hashlib.sha256(descriptors[:18]).digest(),
                                      config_sha256=hashlib.sha256(descriptors[18:]).digest())
                with patch.object(att, "verify_generation"), patch.object(att, "verify_nodes"), patch(
                        "pilot.vhci.command", return_value=props), patch("os.open", side_effect=open_dummy), patch(
                        "os.fstat", return_value=device_stat), patch("fcntl.ioctl"), patch("os.fchown") as chown:
                    def armed(nodes):
                        self.assertIsNone(nodes)
                        self.assertIsNotNone(att.keyboard)
                        chown.assert_not_called()
                        return True
                    att.authorize(uid, armed)
                legacy = [(fd, owner) for fd, p, owner in att.authorized_paths if p.name == "hiddev2"]
                self.assertEqual(len(legacy), 1)
                self.assertEqual(legacy[0][1], 0)
                self.assertTrue(flags["hiddev2"] & os.O_PATH)
                self.assertEqual({call.args for call in chown.call_args_list},
                                 {(fd, uid, 0) for fd in att.handles if fd != legacy[0][0]})
            finally:
                for fd in att.handles:
                    os.close(fd)
            (iface / "4" / "uevent").write_text("DEVNAME=usb/hiddev2-extra")
            with self.assertRaisesRegex(Refused, "unexpected-character-device"):
                att.nodes()

    def test_release_shuts_down_only_own_socket(self):
        left, right = socket.socketpair()
        with right:
            attachment = Attachment.__new__(Attachment)
            attachment.link, attachment.attached, attachment.owns_rule = left, False, False
            attachment.handles = []
            attachment.close()
            self.assertEqual(right.recv(1), b"")

    def test_private_fd_pass_and_cloexec(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        read, write = os.pipe()
        try:
            send(a, b"endpoint", read)
            payload, duplicate = receive(b, expect_fd=True)
            try:
                self.assertEqual(payload, b"endpoint")
                self.assertTrue(fcntl.fcntl(duplicate, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
                os.write(write, b"x")
                self.assertEqual(os.read(duplicate, 1), b"x")
            finally:
                os.close(duplicate)
            send(a, b"bad", read)
            with self.assertRaises(Refused):
                receive(b)
            send(a, b"x" * 170)
            with self.assertRaises(Refused):
                receive(b)
        finally:
            os.close(read)
            os.close(write)
            a.close()
            b.close()

    def test_unrelated_chansrv_socket_user_rejected(self):
        a, b = socket.socketpair()
        try:
            session = Session("1", os.getuid() + 1, "session-1.scope", 2, 10)
            with self.assertRaisesRegex(Refused, "foreign-socket-owner"):
                verify_peer(a, session)
        finally:
            a.close()
            b.close()

    def test_lock_or_multiple_sessions_never_select(self):
        rows = ("Id=1\nUser=1000\nLeader=200\nScope=session-1.scope\nService=xrdp-sesman\n"
                "Type=x11\nClass=user\nActive=yes\nRemote=yes\nState=active\nLockedHint=no\nDisplay=:10")
        with patch.object(Path, "iterdir", return_value=[Path("1")]), patch("pilot.binding.command", return_value=rows):
            self.assertEqual(choose_session().uid, 1000)
        with patch.object(Path, "iterdir", return_value=[Path("1")]), patch(
                "pilot.binding.command", return_value=rows.replace("LockedHint=no", "LockedHint=yes")):
            with self.assertRaises(Refused):
                choose_session()
        with patch.object(Path, "iterdir", return_value=[Path("1"), Path("2")]), patch(
                "pilot.binding.command", side_effect=[rows, rows.replace("Id=1", "Id=2").replace("session-1", "session-2")]):
            with self.assertRaises(Refused):
                choose_session()

        ssh = rows.replace("Id=1", "Id=2").replace("Service=xrdp-sesman", "Service=sshd")
        with patch.object(Path, "iterdir", return_value=[Path("1"), Path("2")]), patch(
                "pilot.binding.command", side_effect=[rows, ssh]):
            with self.assertRaisesRegex(Refused, "additional-logind-session-for-same-uid"):
                choose_session()

    def test_disappearing_other_login_rescans_but_owner_and_stable_errors_revoke(self):
        record = ("Id=1\nUser=1000\nLeader=200\nScope=session-1.scope\nService=xrdp-sesman\n"
                  "Type=x11\nClass=user\nActive=yes\nRemote=yes\nState=active\nLockedHint=no\nDisplay=:10")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            first, second = folder / "1", folder / "2"
            first.touch()
            second.touch()
            def query(_, __, sid, ___):
                if sid == "1":
                    return record
                second.unlink()
                raise Refused("logind-show-session-failed")
            with patch("pilot.binding.session_entries", side_effect=lambda: sorted(folder.iterdir())):
                with patch("pilot.binding.command", side_effect=query):
                    self.assertEqual(choose_session("1").id, "1")
                second.touch()
                with patch("pilot.binding.command", side_effect=[record, Refused("logind-show-session-failed")]):
                    with self.assertRaisesRegex(Refused, "logind-show-session-failed"):
                        choose_session("1")
                first.unlink()
                with self.assertRaisesRegex(Refused, "owner-logind-object-ended"):
                    choose_session("1")

    def test_racing_addition_for_same_owner_is_detected_before_success(self):
        record = ("Id=1\nUser=1000\nLeader=200\nScope=session-1.scope\nService=xrdp-sesman\n"
                  "Type=x11\nClass=user\nActive=yes\nRemote=yes\nState=active\nLockedHint=no\nDisplay=:10")
        other = "Id=2\nUser=1000\nClass=user\nService=sshd"
        one, both = [Path("1")], [Path("1"), Path("2")]
        with patch("pilot.binding.session_entries", side_effect=[one, both, both]), patch(
                "pilot.binding.command", side_effect=[record, record, other]):
            with self.assertRaisesRegex(Refused, "additional-logind-session-for-same-uid"):
                choose_session("1")

    def test_subcommand_error_omits_arguments_and_output(self):
        failed = SimpleNamespace(returncode=1, stderr=b"sensitive output", stdout=b"")
        with patch("subprocess.run", return_value=failed):
            with self.assertRaisesRegex(Refused, "^logind-show-session-failed$"):
                command("/usr/bin/loginctl", "show-session", "synthetic-private-value", "--all")

    def test_loginctl_query_matches_fedora_and_rejects_missing_identity(self):
        # Fedora's loginctl treats a comma-joined property name as a literal
        # and returns success with empty output. Use the complete property view.
        record = ("Id=1\nUser=1000\nLeader=200\nScope=session-1.scope\nService=xrdp-sesman\n"
                  "Type=x11\nClass=user\nActive=yes\nRemote=yes\nState=active\nLockedHint=no\n"
                  "Display=:10\nUnrelated=unselected=value\n")
        with patch.object(Path, "iterdir", return_value=[Path("1")]), patch(
                "pilot.binding.command", return_value=record) as loginctl:
            self.assertEqual(choose_session(), Session("1", 1000, "session-1.scope", 200, 10))
            loginctl.assert_called_once_with("/usr/bin/loginctl", "show-session", "1", "--all")
        for incomplete in ("", "Id=2\nUser=1000\n", record.replace("User=1000", "User=")):
            with patch.object(Path, "iterdir", return_value=[Path("1"), Path("2")]), patch(
                    "pilot.binding.command", side_effect=[record, incomplete]):
                with self.assertRaisesRegex(Refused, "incomplete-logind-record"):
                    choose_session()

    def test_close_confirmation_deadline_and_revocation(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        r, w = os.pipe()
        try:
            self.assertFalse(await_release(a, [r], 0))
            send(b, b"close-unconfirmed")
            self.assertFalse(await_release(a, [r], 0.1))
            send(b, b"close-ack")
            self.assertTrue(await_release(a, [r], 0.1))
            send(b, b"close-ack")
            os.write(w, b"X")
            self.assertFalse(await_release(a, [r], 0.1))
        finally:
            a.close()
            b.close()
            os.close(r)
            os.close(w)

    def test_unknown_stale_rule_is_kept(self):
        with tempfile.TemporaryDirectory() as d:
            rule = Path(d) / "policy.rules"
            rule.write_text("foreign policy")
            with patch("pilot.vhci.RULE", rule), self.assertRaises(Refused):
                recover_rule()
            self.assertEqual(rule.read_text(), "foreign policy")


if __name__ == "__main__":
    unittest.main()
