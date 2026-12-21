"""Synthetisch mit plasma und pilot im Suchpfad: python3 -B -m unittest plasma.test_locker

Optional unter Fedora: python3 -IB plasma/test_locker.py --virtuell
Nur als unprivilegiertes Testkonto mit KWin, KScreenLocker, dbus-run-session
und python3-jeepney 0.9. Sperrt ausschließlich eine neue virtuelle Ausgabe
auf privatem Bus ohne Systembus. Kein Nachweis für logind, RDP oder USB.
"""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


if __name__ == "__main__" and sys.argv[1:] in (["--virtuell"], ["--probe"]):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import locker_client as client
else:
    from plasma import binding, locker, locker_client as client


def virtual_probe():
    from jeepney import HeaderFields

    root = Path(os.environ["HOME"])
    pid = os.getppid()
    client.require(os.getuid() != 0 and b"--virtual" in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0"))
    client.require(os.environ["DBUS_SYSTEM_BUS_ADDRESS"] == f"unix:path={root}/no-system-bus"
                   and not (root / "no-system-bus").exists())
    with client.private_bus("SESSION") as observer, client.private_bus("SESSION") as trigger:
        owner = client.watch_kwin(observer, os.getuid(), pid)
        fd = observer.descriptor()
        client.require(client.owner_of(trigger, client.SAVER) == owner)
        trigger.call((owner, client.SCREEN, client.SAVER), "Lock")
        client.require(select.select([fd], [], [], 4)[0])
        # Nur die Laborprobe liest Nachrichten. Der Broker lässt den FD lesbar.
        msg = observer.connection.receive(timeout=1)
        fields = msg.header.fields
        client.require(fields.get(HeaderFields.sender) == owner
                       and fields.get(HeaderFields.interface) == client.KDE
                       and fields.get(HeaderFields.member) == "AboutToLock")
    (root / "observed").touch(exist_ok=False)


def virtual_test():
    client.require(os.getuid() == os.geteuid() and os.getuid() != 0)
    with tempfile.TemporaryDirectory(prefix="kwin-sperre-") as tmp:
        run = Path(tmp) / "run"
        run.mkdir(mode=0o700)
        env = dict(PATH="/usr/bin:/bin", HOME=tmp, XDG_RUNTIME_DIR=str(run),
                   DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={tmp}/no-system-bus",
                   XDG_CURRENT_DESKTOP="KDE", XDG_SESSION_TYPE="wayland",
                   LANG="C.UTF-8", LP_NUM_THREADS="2")
        cmd = shlex.join(["/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--probe"])
        proc = subprocess.Popen(
            ["dbus-run-session", "--", "kwin_wayland_wrapper", "--virtual", "--width", "1024",
             "--height", "768", f"--exit-with-session={cmd}"], cwd=tmp, env=env,
            start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        try:
            client.require(proc.wait(timeout=25) == 0 and (Path(tmp) / "observed").exists())
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=3)
    print("Virtuelles KWin bestätigt. AboutToLock des geprüften Bus-Eigentümers empfangen.")


class FakeBus:
    def __init__(self, number=1):
        self.sid = str(number)
        self.uid, self.pid = 1100 + number, 3000 + number
        self.leader = self.pid + 100
        self.owner = f":1.{number}"
        self.path = f"{client.MANAGER}/session/_{number}"
        self.owners = dict.fromkeys(client.NAMES, self.owner)
        self.owners[client.LOGIN] = ":1.999"
        self.active = False
        self.change = False
        self.rules = []
        self.props = {"User": ("(uo)", (self.uid, f"{client.MANAGER}/user/_{self.uid}")),
                      "Leader": ("u", self.leader), "Scope": ("s", f"session-{self.sid}.scope"),
                      "Id": ("s", self.sid), "Active": ("b", True), "State": ("s", "active"),
                      "LockedHint": ("b", False)}

    def watch(self, **fields):
        self.rules.append(fields)

    def call(self, endpoint, method, result, signature="", *args):
        if method == "GetNameOwner":
            return self.owners[args[0]]
        if method == "GetConnectionUnixUser":
            return self.uid if args == (self.owner,) else 0
        if method == "GetConnectionUnixProcessID":
            return self.pid
        if method == "GetActive":
            if self.change:
                self.owners[client.KDE] = ":1.789"
            return self.active
        if method == "GetSession" and args == (self.sid,):
            return self.path
        if method == "GetSessionByPID":
            return self.path if args == (self.pid,) else self.path + "9"
        if method == "Get" and endpoint[1] == self.path:
            return self.props[args[1]]
        raise AssertionError(method)


class LockTest(unittest.TestCase):
    def test_three_independent_owners_and_six_cross_checks(self):
        buses = [FakeBus(n) for n in (1, 2, 3)]
        for bus in buses:
            self.assertEqual(client.watch_kwin(bus, bus.uid, bus.pid), bus.owner)
            self.assertEqual({r.get("arg0") for r in bus.rules if r.get("member") == "NameOwnerChanged"},
                             set(client.NAMES))
            self.assertIn(dict(sender=client.KDE, interface=client.KDE, member="AboutToLock"), bus.rules)
            self.assertIn(dict(sender=client.SAVER, interface=client.SAVER, member="ActiveChanged"), bus.rules)
            client.watch_logind(bus, bus.sid, bus.uid, bus.leader, bus.pid)
            self.assertTrue(any(r.get("path") == bus.path and r.get("interface") == client.LOGIN + ".Session"
                                for r in bus.rules))
            for other in buses:
                if other is not bus:
                    with self.assertRaises(ValueError):
                        client.watch_kwin(bus, other.uid, other.pid)
                    with self.assertRaises(ValueError):
                        client.watch_kwin(bus, bus.uid, other.pid)
                    with self.assertRaises(ValueError):
                        client.watch_logind(bus, bus.sid, bus.uid, bus.leader, other.pid)

    def test_locked_or_changing_screen_owner(self):
        for case in ("active", "change", "mismatch"):
            bus = FakeBus()
            if case == "mismatch":
                bus.owners["org.kde.KWin"] = ":1.260"
            else:
                setattr(bus, case, True)
            with self.subTest(case=case), self.assertRaises(ValueError):
                client.watch_kwin(bus, bus.uid, bus.pid)

    def test_locked_or_ambiguous_logind_state(self):
        for key in FakeBus().props:
            bus = FakeBus()
            bus.props[key] = ("b", True) if key == "LockedHint" else ("s", "foreign")
            with self.subTest(key=key), self.assertRaises(ValueError):
                client.watch_logind(bus, bus.sid, bus.uid, bus.leader, bus.pid)

    def test_pending_signal_before_handoff(self):
        with self.assertRaises(ValueError):
            client.Bus(None, [object()]).descriptor()

    def test_local_process_chain(self):
        session = binding.Session("17", 1200, "session-17.scope", 5001, 5002, 90, 91)
        with patch.object(locker, "compositor", return_value=5003), patch.object(binding, "_process") as check:
            check.side_effect = [90, 91, 92]
            locker.unique_locker(session, 5003)
            self.assertEqual(check.call_args.args,
                             (5003, "kwin_wayland", 1200, "0::/user.slice/user-1200.slice/session-17.scope", 5002))
            for pid, results in ((5004, []), (5003, [0]), (5003, [90, 1]), (5003, [90, 91, OSError()])):
                check.side_effect = results
                with self.assertRaises(locker.Refused):
                    locker.unique_locker(session, pid)

    def test_only_one_trusted_compositor(self):
        session = binding.Session("17", 1200, "session-17.scope", 5001, 5002, 90, 91)
        kwin = os.stat_result((stat.S_IFREG | 0o755, 11, 1, 1, 0, 0, 0, 0, 0, 0))
        other = os.stat_result((stat.S_IFREG | 0o755, 12, 1, 1, 0, 0, 0, 0, 0, 0))
        cases = {"5003": kwin, "5004": kwin, "5005": other}
        with patch.object(Path, "lstat", return_value=kwin) as image, \
                patch.object(Path, "read_text", return_value="5003\n5005\n") as members, \
                patch.object(os, "stat", side_effect=lambda path: cases[path.split("/")[2]]):
            self.assertEqual(locker.compositor(session), 5003)
            for listing in ("", "5005\n", "5003\n5004\n", "5003\nother\n"):
                members.return_value = listing
                with self.assertRaises(locker.Refused):
                    locker.compositor(session)
            members.return_value = "5003\n"
            for mode, uid in ((stat.S_IFREG | 0o777, 0), (stat.S_IFLNK, 0), (stat.S_IFREG | 0o755, 1200)):
                image.return_value = os.stat_result((mode, 11, 1, 1, uid, 0, 0, 0, 0, 0))
                with self.assertRaises(locker.Refused):
                    locker.compositor(session)

    @unittest.skipUnless(sys.platform == "linux", "Fedora")
    def test_user_bus_endpoint(self):
        sock = Mock()
        sock.getpeername.return_value = "/run/user/1200/bus"
        manager = os.stat_result((stat.S_IFREG | 0o755, 11, 1, 1, 0, 0, 0, 0, 0, 0))
        with patch.object(Path, "lstat", return_value=manager), patch.object(os, "stat", return_value=manager), \
                patch.object(Path, "read_text", return_value="0::/user.slice/user-1200.slice/user@1200.service/init.scope") as scope:
            sock.getsockopt.side_effect = [socket.AF_UNIX, socket.SOCK_STREAM, struct.pack("3i", 200, 1200, 1200)]
            locker.verify_bus(sock, 1200, True)
            for uid in (1100, 1200):
                sock.getsockopt.side_effect = [socket.AF_UNIX, socket.SOCK_STREAM, struct.pack("3i", 200, uid, uid)]
                if uid == 1200:
                    scope.return_value = "0::/user.slice/user-1200.slice/session-17.scope"
                with self.assertRaises(locker.Refused):
                    locker.verify_bus(sock, 1200, True)

    @unittest.skipUnless(hasattr(select, "epoll") and hasattr(os, "pidfd_open"), "Linux")
    def test_bus_eof_and_rapid_transitions_remain_readable(self):
        for index in (0, 1):
            for change in (None, b"lock-unlock", b"owner-changed"):
                with self.subTest(index=index, change=change), ExitStack() as stack:
                    pairs = [socket.socketpair() for _ in range(2)]
                    for pair in pairs:
                        for sock in pair:
                            stack.enter_context(sock)
                    stack.enter_context(patch.object(os, "geteuid", return_value=0))
                    stack.enter_context(patch.object(locker, "compositor", return_value=os.getpid()))
                    stack.enter_context(patch.object(locker, "unique_locker"))
                    stack.enter_context(patch.object(locker, "bus_watches", return_value=[p[0] for p in pairs]))
                    with locker.unlocked_watch(None) as (watch, peer, pid):
                        self.assertEqual(pid, os.getpid())
                        self.assertFalse(select.select([watch, peer], [], [], 0)[0])
                        source = pairs[index][1]
                        if change:
                            source.sendall(change)
                        else:
                            source.close()
                        for _ in range(2):
                            self.assertEqual(select.select([watch, peer], [], [], 0.5)[0], [watch])
                    self.assertTrue(watch.closed)
                    with self.assertRaises(OSError):
                        os.fstat(peer)


if __name__ == "__main__":
    if sys.argv[1:] == ["--virtuell"]:
        virtual_test()
    elif sys.argv[1:] == ["--probe"]:
        virtual_probe()
    else:
        unittest.main()
