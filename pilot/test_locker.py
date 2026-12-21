"""Kernel FD identity, lock revocation and one-shot bridge failure cases."""
from contextlib import ExitStack
from pathlib import Path
import os
import select
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pilot import locker, origin
from pilot.binding import Refused
from pilot.ipc import receive, send


class LockerTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.session = SimpleNamespace(uid=os.getuid(), scope="session-17.scope")

    def test_kernel_peer_and_pending_generation(self):
        control, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.stack.enter_context(control)
        with worker:
            code = """
import array, os, socket, sys
c = socket.socket(fileno=int(sys.argv[1]))
a, b = socket.socketpair()
c.sendmsg([b'W'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [a.fileno()]))])
a.close()
c.recv(1)
b.close()
c.recv(1)
"""
            proc = subprocess.Popen([sys.executable, "-IB", "-c", code, str(worker.fileno())],
                                    pass_fds=(worker.fileno(),))
        self.stack.callback(proc.wait, 2)
        self.stack.callback(proc.kill)
        self.assertTrue(select.select([control], [], [], 2)[0])
        _, fd = receive(control, expect_fd=True)
        with patch.object(locker, "request_fd", return_value=fd), patch.object(locker, "verify_locker") as identity:
            with locker.unlocked_watch(self.session) as (watch, peer, pid):
                self.assertEqual(pid, proc.pid)
                identity.assert_called_once_with(proc.pid, self.session)
                self.assertFalse(select.select([watch, peer], [], [], 0)[0])
                control.send(b"L")
                self.assertEqual(select.select([watch, peer], [], [], 2)[0], [watch])
                self.assertEqual(watch.recv(1), b"")
                control.send(b"E")
                proc.wait(timeout=2)
                self.assertIn(peer, select.select([peer], [], [], 2)[0])
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_reject_wrong_transport_and_ended_or_nonempty_stream(self):
        for kind in ("file", "datagram", "data", "hup", "uid"):
            with self.subTest(kind=kind), ExitStack() as stack:
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM if kind == "datagram" else socket.SOCK_STREAM)
                stack.enter_context(a)
                stack.enter_context(b)
                fd = os.open("/dev/null", os.O_RDONLY) if kind == "file" else os.dup(a.fileno())
                if kind == "data":
                    b.send(b"x")
                if kind == "hup":
                    b.close()
                row = SimpleNamespace(uid=os.getuid() + (kind == "uid"), scope=self.session.scope)
                with patch.object(locker, "request_fd", return_value=fd), patch.object(locker, "verify_locker"):
                    with self.assertRaises(Refused):
                        with locker.unlocked_watch(row):
                            self.fail("unexpected grant")
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_executable_owner_mode_and_exact_scope(self):
        # The installed Python ELF serves as the known root-owned fixture binary.
        executable = Path("/proc/self/exe").resolve()
        expected = f"0::/user.slice/user-{os.getuid()}.slice/{self.session.scope}"
        status = "Uid:\t" + "\t".join([str(os.getuid())] * 4)
        for group, identities, success in ((expected, status, True), (expected + "/nested", status, False),
                (expected.replace("user.slice", "other.slice"), status, False),
                (expected, "Uid: 2 3 4 5", False)):
            with self.subTest(group=group, success=success), patch.object(locker, "SCREENSAVER", executable), patch.object(
                    Path, "read_text", side_effect=[identities, group]):
                if success:
                    locker.verify_locker(os.getpid(), self.session)
                else:
                    with self.assertRaises(Refused):
                        locker.verify_locker(os.getpid(), self.session)
        with tempfile.TemporaryDirectory() as work:
            alias = Path(work) / "xfce4-screensaver"
            alias.symlink_to(executable)
            with patch.object(locker, "SCREENSAVER", alias), self.assertRaisesRegex(Refused, "untrusted-xfce-locker"):
                locker.verify_locker(os.getpid(), self.session)

    def test_same_executable_in_scope_must_be_unique(self):
        real = Path("/proc/self/exe").resolve()
        one = str(os.getpid())
        with tempfile.TemporaryDirectory() as work, patch.object(locker, "SCREENSAVER", real), patch.object(
                locker, "scope_directory", return_value=Path(work)):
            members = Path(work) / "cgroup.procs"
            members.write_text(one + "\n")
            locker.unique_locker(self.session, os.getpid())
            with subprocess.Popen([sys.executable, "-IB", "-c", "import sys; sys.stdin.read()"],
                                  stdin=subprocess.PIPE) as second:
                try:
                    members.write_text(one + "\n" + str(second.pid) + "\n")
                    with self.assertRaisesRegex(Refused, "ambiguous-or-absent"):
                        locker.unique_locker(self.session, os.getpid())
                finally:
                    second.stdin.close()
            locker.unique_locker(self.session, os.getpid())
            members.write_text("")
            with self.assertRaisesRegex(Refused, "ambiguous-or-absent"):
                locker.unique_locker(self.session, os.getpid())

    def test_first_locker_pin_survives_helper_and_broker_restarts(self):
        uid = os.getuid()
        real_stat = os.fstat
        def owned(fd):
            props = real_stat(fd)
            return SimpleNamespace(st_uid=0, st_gid=0, st_mode=props.st_mode,
                                   st_size=props.st_size, st_nlink=props.st_nlink)
        first = SimpleNamespace(uid=uid, id="17", scope="session-17.scope", leader=os.getpid())
        fresh = SimpleNamespace(uid=uid, id="18", scope="session-18.scope", leader=os.getpid())
        with tempfile.TemporaryDirectory() as work, patch.object(os, "fstat", side_effect=owned):
            directory = os.open(work, os.O_DIRECTORY)
            self.stack.callback(os.close, directory)
            record = Path(work) / "locker-17"
            origin.bind_origin(directory, first, os.getpid())
            original = record.read_bytes()
            origin.bind_origin(directory, first, os.getpid())
            self.assertEqual(record.read_bytes(), original)
            with subprocess.Popen([sys.executable, "-IB", "-c", "import sys; sys.stdin.read()"],
                                  stdin=subprocess.PIPE) as second:
                try:
                    with self.assertRaisesRegex(Refused, "origin-changed"):
                        origin.bind_origin(directory, first, second.pid)
                    origin.bind_origin(directory, fresh, second.pid)
                    self.assertEqual(record.read_bytes(), original)
                finally:
                    second.stdin.close()
            with patch.object(origin, "process_start", return_value=0), self.assertRaisesRegex(Refused, "origin-changed"):
                origin.bind_origin(directory, first, os.getpid())
            record.write_bytes(b"partial")
            with self.assertRaisesRegex(Refused, "origin-changed"):
                origin.bind_origin(directory, first, os.getpid())
            self.assertEqual(record.read_bytes(), b"partial")
            record.unlink()
            record.symlink_to(Path(work) / "absent")
            with self.assertRaises(OSError):
                origin.bind_origin(directory, first, os.getpid())
            self.assertFalse((Path(work) / "absent").exists())

    def test_helper_failure_and_timeout_never_return_passed_fd(self):
        for outcome in ("failure", "timeout"):
            with self.subTest(outcome=outcome), ExitStack() as stack:
                child = SimpleNamespace(killed=False)
                child.poll = lambda: 1 if outcome == "failure" or child.killed else None
                child.kill = lambda: setattr(child, "killed", True)
                def wait(timeout):
                    if outcome == "timeout" and not child.killed:
                        raise subprocess.TimeoutExpired("locker-client", timeout)
                    return 1
                child.wait = wait
                def launch(argv, **kwargs):
                    self.assertEqual(argv[:3], ["/usr/bin/python3", "-IB", locker.CLIENT])
                    self.assertEqual(kwargs["user"], 2001)
                    self.assertEqual(kwargs["group"], 2002)
                    self.assertFalse(kwargs["extra_groups"])
                    self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", kwargs["env"])
                    with socket.fromfd(kwargs["pass_fds"][0], socket.AF_UNIX, socket.SOCK_SEQPACKET) as output:
                        with open("/dev/null", "rb") as obj:
                            send(output, b"W", obj.fileno())
                    return child
                row = SimpleNamespace(pw_uid=2001, pw_gid=2002)
                with patch.object(locker.pwd, "getpwuid", return_value=row), patch.object(
                        locker.subprocess, "Popen", side_effect=launch):
                    with self.assertRaisesRegex(Refused, "locker-helper-" + ("failed" if outcome == "failure" else "timeout")):
                        locker.request_fd(2001)
                self.assertEqual(child.killed, outcome == "timeout")
