"""Synthetische Prüfungen der Sitzungswahl, ohne logind, Benutzer oder Geräte.

Mit plasma und pilot im Python-Suchpfad: python -B -m unittest plasma.test_binding
"""

from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from plasma import binding as b


class BindingTest(unittest.TestCase):
    def setUp(self):
        self.records = {}
        self.files = {}
        self.executables = {}
        for i in range(1, 4):
            uid, pid, sid = 10000 + i, 4000 + 10 * i, str(i)
            scope = f"session-{sid}.scope"
            self.records[sid] = dict(Id=sid, User=str(uid), Scope=scope, Leader=str(pid),
                                     Type="wayland", Class="user", Service="xrdp-sesman",
                                     Remote="yes", Active="yes", State="active",
                                     LockedHint="no", Display=":99")
            self.files[f"/proc/{pid}/task/{pid}/children"] = f"{pid+1} {pid+2} "
            for n, user, name in [(pid, 0, "xrdp-sesexec"), (pid+1, uid, "kwin_wayland_wrapper"),
                                  (pid+2, uid, "xrdp-chansrv")]:
                self.executables[f"/proc/{n}/exe"] = f"/usr/bin/{name}"
                self.files[f"/proc/{n}/status"] = f"PPid: {pid}\nUid: " + f"{user} " * 4
                self.files[f"/proc/{n}/stat"] = f"{n} (proc ) name) S " + "0 " * 18 + str(n*4)
                self.files[f"/proc/{n}/cgroup"] = f"0::/user.slice/user-{uid}.slice/{scope}\n"
        self.entries = [Path(i) for i in self.records]
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.inventory = stack.enter_context(patch.object(b.pilot, "session_entries",
                                                          return_value=self.entries))
        self.command = stack.enter_context(patch.object(b.pilot, "command", side_effect=self.query))
        stack.enter_context(patch.object(b.os, "readlink", side_effect=self.executables.__getitem__))
        stack.enter_context(patch.object(b.pilot, "exe_is", side_effect=self.check_exe))
        stack.enter_context(patch.object(Path, "read_text", lambda p: self.files[p.as_posix()]))
        stack.enter_context(patch.object(Path, "read_bytes", lambda p: self.files[p.as_posix()].encode()))

    def query(self, cmd, action, sid, mode):
        self.assertEqual((cmd, action, mode), ("/usr/bin/loginctl", "show-session", "--all"))
        return "\n".join(f"{key}={value}" for key, value in self.records[sid].items())

    def check_exe(self, pid, name):
        b.must(self.executables[f"/proc/{pid}/exe"] == f"/usr/bin/{name}", "unexpected-peer-executable")

    def test_three_separate_owners_and_all_six_foreign_ids(self):
        for i in range(1, 4):
            uid, leader = 10000 + i, 4000 + 10 * i
            session = b.choose_session(uid)
            self.assertEqual(session, b.Session(str(i), uid, f"session-{i}.scope", leader,
                                                leader+1, leader*4, (leader+1)*4))
            self.assertEqual(session.display, f"kde-{leader+1}")
            self.assertEqual(session, b.choose_session(uid, str(i)))
            for other in {"1", "2", "3"} - {str(i)}:
                with self.assertRaises(b.Refused):
                    b.choose_session(uid, other)

    def test_manager_allowed_but_any_second_login_disallowed(self):
        self.entries.append(Path("c4"))
        extra = self.records["c4"] = dict(Id="c4", User="10001", Class="manager")
        self.assertEqual(b.choose_session(10001).id, "1")
        for kind in ("user", "user-light", "background", "unknown"):
            extra.update(Class=kind, Type="tty", Service="sshd", State="closing", Active="no")
            with self.assertRaisesRegex(b.Refused, "additional-logind"):
                b.choose_session(10001)
            self.assertEqual(b.choose_session(10002).id, "2")

    def test_invalid_uid_and_missing_owner(self):
        for uid in (0, 999, 65534, 2**32-1, "10001", True, 10004):
            with self.assertRaises(b.Refused):
                b.choose_session(uid)
        with self.assertRaisesRegex(b.Refused, "owner-logind-object-ended"):
            b.choose_session(10001, "44")

    def test_all_required_owner_properties(self):
        for key, bad in dict(Id="2", User="10003", Type="x11", Class="user-light", Service="sshd",
                             Remote="no", Active="no", State="closing", LockedHint="yes",
                             Scope="session-2.scope", Leader="1").items():
            for value in (bad, ""):
                with self.subTest(key=key, value=value), patch.dict(self.records["1"], {key: value}):
                    with self.assertRaises(b.Refused):
                        b.choose_session(10001)

    def test_lock_is_distinct_from_unknown_or_invalid_state(self):
        for value in ("yes", "maybe", ""):
            expected = "wayland-session-locked" if value == "yes" else "invalid-wayland-session"
            with self.subTest(value=value), patch.dict(self.records["1"], LockedHint=value):
                with self.assertRaisesRegex(b.Refused, "^" + expected + "$"):
                    b.choose_session(10001, "1")
                self.assertEqual(b.choose_session(10002).id, "2")
        with patch.dict(self.records["1"], LockedHint="yes", Type="x11"):
            with self.assertRaisesRegex(b.Refused, "invalid-wayland-session"):
                b.choose_session(10001, "1")

    def test_ambiguous_or_incomplete_other_record(self):
        for data in ("User=10003", "Id=3\nUser=10003\nUser=10001\nClass=user"):
            self.command.side_effect = [self.query("/usr/bin/loginctl", "show-session", "1", "--all"),
                                        data]
            with self.assertRaises(b.Refused):
                b.choose_session(10001)

    def test_inventory_changed_during_process_check(self):
        self.records["c4"] = dict(Id="c4", User="10001", Class="user")
        both = self.entries + [Path("c4")]
        self.inventory.side_effect = [self.entries, self.entries, both, both]
        with self.assertRaisesRegex(b.Refused, "additional-logind"):
            b.choose_session(10001, "1")

    def test_changed_process_identity_or_scope(self):
        for pid in (4010, 4011):
            for key, bad in (("status", "Uid: 10002 10002 10002 10002\nPPid: 4010\n"),
                             ("cgroup", "0::/user.slice/user-10001.slice/session-2.scope"),
                             ("stat", "999 (dead) Z " + "0 " * 18 + "12")):
                with self.subTest(pid=pid, key=key), patch.dict(self.files, {f"/proc/{pid}/{key}": bad}):
                    with self.assertRaises(b.Refused):
                        b.choose_session(10001)
            key = f"/proc/{pid}/exe"
            with patch.dict(self.executables, {key: self.executables[key].replace("/usr", "/tmp")}):
                with self.assertRaisesRegex(b.Refused, "unexpected-peer"):
                    b.choose_session(10001)

    def test_missing_duplicate_or_reparented_wrapper(self):
        name = "/proc/4010/task/4010/children"
        with patch.dict(self.files, {name: "4012"}):
            with self.assertRaisesRegex(b.Refused, "expected-one"):
                b.choose_session(10001)
        with patch.dict(self.files, {name: "4011 4021"}):
            with self.assertRaisesRegex(b.Refused, "expected-one"):
                b.choose_session(10001)
        self.files["/proc/4011/status"] = "PPid: 4020\nUid: 10001 10001 10001 10001\n"
        with self.assertRaisesRegex(b.Refused, "wrong-wrapper-parent"):
            b.choose_session(10001)

    def test_pid_reuse_and_disappearance(self):
        with patch.object(b, "_start", side_effect=[11, 11, 12, 12, 14]):
            with self.assertRaisesRegex(b.Refused, "session-process-changed"):
                b.choose_session(10001)
        with patch.object(b, "_start", side_effect=FileNotFoundError("sensitive")):
            with self.assertRaisesRegex(b.Refused, "^session-inventory-unavailable$"):
                b.choose_session(10001)

    def test_watch_rechecks_identity_and_disposes_fd_on_race(self):
        session = b.choose_session(10001)
        lib = Mock()
        lib.inotify_init1.return_value = 55
        lib.inotify_add_watch.return_value = 1
        with ExitStack() as stack:
            for flag in ("O_CLOEXEC", "O_NONBLOCK"):
                stack.enter_context(patch.object(b.os, flag, 0, create=True))
            stack.enter_context(patch.object(b.pilot.ctypes, "CDLL", return_value=lib))
            close = stack.enter_context(patch.object(b.os, "close"))
            poll = stack.enter_context(patch.object(b.pilot.select, "select", return_value=([], [], [])))
            self.assertEqual(b.session_watch(session), 55)
            close.assert_not_called()
            with self.assertRaisesRegex(b.Refused, "logind-watch-race"):
                b.session_watch(replace(session, wrapper_start=1))
            close.assert_called_once_with(55)
            poll.return_value = ([55], [], [])
            with self.assertRaisesRegex(b.Refused, "logind-watch-race"):
                b.session_watch(session)
            self.assertEqual(close.call_count, 2)


if __name__ == "__main__":
    unittest.main()
