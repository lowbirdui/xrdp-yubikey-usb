"""Linux ohne root: python3 -B -m unittest -v plasma.test_broker

Drei Prozessinstanzen führen die Broker-Schleife mit echten privaten Unix-
Sockets, FD-Übergaben und pidfds aus. Konten, Sitzung, Worker, Wächter,
Filter und Geräte sind synthetisch. Kein Zugriff auf logind, BPF oder USB.
"""

from contextlib import ExitStack, nullcontext
import fcntl
import multiprocessing
import os
from pathlib import Path
import select
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pilot.binding import Refused, must
from pilot import supervisor
from pilot.profiles import YUBIKEY
from pilot.ipc import receive, send
from plasma import accounts, broker, filter


UIDS = (1101, 1102, 1103)
CONFIG = b"eins 1101\nzwei 1102\ndrei 1103\n"


def account(name):
    uid = dict(eins=1101, zwei=1102, drei=1103)[name]
    return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=uid, pw_shell="/bin/sh")


class AccountTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(accounts, ETC=work, RUNTIME=work / "new", LEGACY=work / "old"))
        stack.enter_context(patch.object(accounts.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=10)))
        stack.enter_context(patch.object(accounts.pwd, "getpwnam", side_effect=account))
        stack.enter_context(patch.object(accounts.pwd, "getpwuid",
                                         side_effect=lambda u: account(("eins", "zwei", "drei")[u - 1101])))
        self.groups = stack.enter_context(patch.object(os, "getgrouplist", return_value=[1101]))
        original = os.fstat

        def fake_root(fd):
            st = original(fd)
            return SimpleNamespace(st_uid=0, st_gid=0, st_dev=st.st_dev, st_ino=st.st_ino,
                                   st_nlink=st.st_nlink, st_size=st.st_size, st_mode=st.st_mode)

        stack.enter_context(patch.object(os, "fstat", side_effect=fake_root))

    def test_exactly_three_distinct_nonprivileged_accounts(self):
        self.assertEqual(accounts.validate(CONFIG), UIDS)
        for bad in (CONFIG * 2, CONFIG.split(b"drei")[0], CONFIG.replace(b"1102", b"1101"),
                    CONFIG.replace(b"1102", b"0999"), CONFIG.replace(b"zwei", b"eins"),
                    CONFIG.replace(b"eins", b"../eins"), CONFIG.replace(b"1103", b"65534")):
            with self.subTest(bad=bad), self.assertRaises(Refused):
                accounts.validate(bad)
        self.groups.return_value = [1101, 10]
        with self.assertRaisesRegex(Refused, "standard-account-required"):
            accounts.validate(CONFIG)

    def test_atomic_policy_replacement_revokes_all_readers(self):
        config = accounts.ETC / accounts.CONFIG
        config.write_bytes(CONFIG)
        config.chmod(0o644)
        with ExitStack() as stack, self.assertRaisesRegex(Refused, "unsafe-accounts"):
            accounts.policy(stack)
        config.chmod(0o600)
        with ExitStack() as stack:
            readers = [accounts.policy(stack) for _ in UIDS]
            self.assertEqual([u for _, u in readers], [UIDS] * 3)
            watches = [fd for fd, _ in readers]
            self.assertFalse(select.select(watches, [], [], 0)[0])
            config.rename(accounts.ETC / "previous")
            self.assertCountEqual(select.select(watches, [], [], 1)[0], watches)

    def test_slot_uid_and_legacy_locks(self):
        with ExitStack() as stack:
            for slot, uid in enumerate(UIDS, 1):
                accounts.claim(stack, slot, uid)
            legacy = os.open(accounts.LEGACY, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, legacy)
            with self.assertRaises(BlockingIOError):
                fcntl.flock(legacy, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with ExitStack() as stack:
            accounts.claim(stack, 1, UIDS[0])
            for slot, uid in ((1, UIDS[1]), (2, UIDS[0])):
                with ExitStack() as duplicate, self.assertRaises(BlockingIOError):
                    accounts.claim(duplicate, slot, uid)
        with ExitStack() as again:
            accounts.claim(again, 1, UIDS[0])

    def test_service_identities_cannot_overlap(self):
        with patch.object(broker, "credentials", return_value=SimpleNamespace(pw_uid=42)):
            with self.assertRaisesRegex(Refused, "duplicate-service-account"):
                broker.identities(2)


class FilterTests(unittest.TestCase):
    def setUp(self):
        self.session = SimpleNamespace(uid=1101, id="17", scope="session-17.scope")
        self.devices = ((189, 10), (238, 1), (238, 2), (13, 64))

    def test_well_formed_nodes_and_session_before_load(self):
        with patch.object(filter.ctypes, "CDLL") as loader:
            invalid = [self.devices[:3], self.devices[:3] + self.devices[:1]]
            for node in ((True, 1), (0, 1), (4096, 5), (1, -1), (1, 2**20)):
                invalid.append(self.devices[:3] + (node,))
            for bad in invalid:
                with self.subTest(nodes=bad), self.assertRaisesRegex(Refused, "invalid-filter-devices"):
                    filter.link(self.session, bad, 4)
            self.session.scope = "session-18.scope"
            with self.assertRaisesRegex(Refused, "invalid-filter-session"):
                filter.link(self.session, self.devices, 4)
            loader.assert_not_called()

    def test_exact_scope_and_negative_kernel_result(self):
        with tempfile.TemporaryDirectory() as work, patch.object(filter, "ROOT", work), \
                patch.object(filter.ctypes, "CDLL") as loader:
            scope = Path(work) / "user.slice" / "user-1101.slice" / self.session.scope
            scope.mkdir(parents=True)

            def link(rootfd, sessionfd, uid, nodes, count):
                self.assertEqual(count, 4)
                self.assertTrue(os.path.samestat(os.fstat(rootfd), Path(work).stat()))
                self.assertTrue(os.path.samestat(os.fstat(sessionfd), scope.stat()))
                self.assertEqual(uid, self.session.uid)
                self.assertEqual(tuple(nodes), (189, 10, 238, 1, 238, 2, 13, 64))
                return -1

            entry = loader.return_value.link_devices_v2
            entry.side_effect = link
            with self.assertRaisesRegex(Refused, "device-filter-unavailable"):
                filter.link(self.session, self.devices, 4)
            scope.rmdir()
            scope.symlink_to(work)
            with self.assertRaises(OSError):
                filter.link(self.session, self.devices, 4)
            entry.assert_called_once()


def attach_record(control=3, device=4):
    return supervisor.ATTACH.pack(b"A", 0, control, device, YUBIKEY.device_sha256, YUBIKEY.config_sha256)


def fixture_path(name):
    # Nur die SELinux-Abfrage ersetzen. Für die Vollständigkeitsprüfung
    # vergleicht der Broker Path("/dev/usb") mit dem Elternpfad von hiddev.
    if name == "/sys/fs/selinux/enforce":
        return SimpleNamespace(read_text=lambda: "1")
    return Path(name)


def simulate(slot, control, failure):
    """Ein eigener Prozess pro Platz. Nur die Systemgrenzen ersetzen."""
    uid = UIDS[slot - 1]
    pid = os.getpid()
    session = SimpleNamespace(uid=uid, id=str(slot), scope=f"session-{slot}.scope", leader=pid, wrapper=pid)
    with control, ExitStack() as stack:
        quiet, keep = os.pipe()
        lock, event = os.pipe()
        for fd in (quiet, keep, lock, event):
            stack.callback(os.close, fd)
        send(control, b"lock", event)
        info, partner = socket.socketpair()
        kernel, usb = socket.socketpair()
        for sock in (info, partner, kernel, usb):
            stack.enter_context(sock)
        events = []
        lease = None
        nodes = ((189, slot), (238, slot * 2), (238, slot * 2 + 1), (13, 64 + slot))

        def choose(who, sid=None):
            must(who == uid and sid in (None, session.id), "wrong-session")
            return session

        def install(row, devices, count):
            must(count == 4, "wrong-filter-count")
            nonlocal lease
            must(row == session and devices == nodes, "wrong-filter")
            events.append("filter")
            must(failure != "filter", "synthetic-filter-failure")
            lease = os.dup(quiet)
            return lease

        def credentials(name):
            role, i = name.split("-")[1:]
            return SimpleNamespace(pw_uid=(510 if role == "worker" else 520) + int(i), pw_name=name)

        def child(launcher, role, account, args, keep):
            must(account.pw_name == f"ypl-{role}-{slot}", "wrong-child-identity")
            if role == "worker":
                must(args[2:] == (uid, pid, session.scope, YUBIKEY.name), "wrong-worker-binding")
                send(control, b"worker", keep[0])
            else:
                must(role == "guard" and lease in keep and set(args[:6]) <= set(keep)
                     and set((quiet, lock, event)) <= set(keep)
                     and args[6:] == (slot, attachment.devid, YUBIKEY.name), "guard-fds-missing")
                watch = args[5]
                must(not select.select([watch], [], [], 0)[0], "guard-already-revoked")
                events.append("guard")
                if failure == "lock":
                    os.write(event, b"L")
                    must(select.select([watch], [], [], 1)[0], "guard-cannot-see-lock")
                os.write(args[4], b"1")
            return Mock(pid=pid, wait=Mock(return_value=int(failure == "guard-exit")))

        def authorize(who, before_grant):
            must(who == uid and before_grant(nodes) is True, "bad-grant")
            must(events == ["filter", "guard"], "guard-not-ready")
            events.append("acl")

        def verify():
            if select.select([kernel], [], [], 0)[0]:
                must(kernel.recv(1) == bytes([slot]), "wrong-slot-data")
                kernel.sendall(bytes([slot]))

        def stop():
            events.append("stop")
            kernel.shutdown(socket.SHUT_RDWR)

        def close():
            if lease is not None:
                os.fstat(lease)  # Link muss bis zum Abbau offen bleiben.
            events.append("close")

        attachment = Mock(devid=slot, profile=YUBIKEY, keyboard=quiet, link=usb, authorize=authorize,
                          verify_nodes=verify, stop_transfers=stop, close=close)
        attachment.attach.return_value = usb
        attachment.device.is_dir.return_value = True
        attachment.nodes.return_value = [(None, Path("/dev") / name) for name in
                                         (f"bus/usb/009/{slot:03d}", f"hidraw{2*slot}", f"hidraw{2*slot+1}",
                                          f"input/event{slot}", f"usb/hiddev{slot}")]

        def endpoint(row, expected=None):
            must(row == session and expected in (None, (pid, pid)), "wrong-endpoint")
            return info.dup(), pid, os.dup(quiet), pid

        def policy(context):
            fd = os.dup(quiet)
            context.callback(os.close, fd)
            return fd, UIDS

        def claim(context, number, who):
            must((number, who) == (slot, uid), "wrong-claim")
            return (quiet, lock, event)

        def device(number, profile):
            must(profile is YUBIKEY, "wrong-device-profile")
            must(number == slot, "wrong-port")
            return attachment

        stack.enter_context(patch.multiple(accounts, policy=policy, claim=claim))
        stack.enter_context(patch.object(filter, "link", install))
        stack.enter_context(patch.multiple(os, getuid=lambda: 0, geteuid=lambda: 0))
        stack.enter_context(patch.multiple(
            broker, credentials=credentials, choose_session=choose, Attachment=device))
        stack.enter_context(patch.multiple(
            broker.Plasma, session_watch=staticmethod(lambda row: os.dup(quiet)),
            unique_locker=Mock(), unlocked_watch=staticmethod(lambda row: nullcontext((lock, quiet, pid)))))
        stack.enter_context(patch.multiple(
            supervisor, Path=fixture_path, login_directory_watch=lambda: os.dup(quiet),
            child=child, stop_child=Mock(), emit=Mock(), command=Mock(), bind_origin=Mock(),
            begin_guard=endpoint, open_endpoint=endpoint))
        try:
            result = str(broker.run(slot))
        except Refused as exc:
            result = str(exc)
        send(control, " ".join([result, *events]).encode("ascii"))


class BrokerTests(unittest.TestCase):
    def test_attach_channel_pair(self):
        supervisor.check_packet(attach_record(), YUBIKEY)
        for invalid in (b"close-ack", attach_record(0, 4), attach_record(5, 5),
                        attach_record(256, 1), attach_record(1, 256), attach_record()[:-1] + b"x"):
            with self.assertRaises(Refused):
                supervisor.check_packet(invalid, YUBIKEY)

    def start(self, stack, slot, failure=None):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stack.enter_context(left)
        left.settimeout(8)
        proc = multiprocessing.get_context("spawn").Process(target=simulate, args=(slot, right, failure))
        with right:
            proc.start()

        def finish():
            proc.join(2)
            if proc.is_alive():
                proc.kill()
                proc.join(2)
            self.assertEqual(proc.exitcode, 0)
            proc.close()

        stack.callback(finish)
        label, lock = receive(left, expect_fd=True)
        stack.callback(os.close, lock)
        self.assertEqual(label, b"lock")
        label, fd = receive(left, expect_fd=True)
        worker = stack.enter_context(socket.socket(fileno=fd))
        worker.settimeout(5)
        self.assertEqual(label, b"worker")
        for kind in (b"info", b"control", b"device"):
            if kind == b"device":
                send(worker, b"control-ready")
            send(worker, kind)
            label, fd = receive(worker, expect_fd=True)
            os.close(fd)
            self.assertEqual(label, b"endpoint")
        send(worker, attach_record())
        label, fd = receive(worker, expect_fd=True)
        device = stack.enter_context(socket.socket(fileno=fd))
        device.settimeout(3)
        self.assertEqual(label, b"V" + slot.to_bytes(4, "big"))
        if failure in (None, "guard-exit"):
            self.assertEqual(receive(worker), (b"nodes-authorized", None))
        return SimpleNamespace(slot=slot, control=left, lock=lock, worker=worker, device=device, proc=proc)

    def heartbeat(self, instance):
        self.assertTrue(instance.proc.is_alive())
        token = bytes([instance.slot])
        instance.device.sendall(token)
        self.assertEqual(instance.device.recv(1), token)

    def test_three_brokers_revoke_only_the_middle_generation(self):
        with ExitStack() as stack:
            a, b, c = [self.start(stack, i) for i in (1, 2, 3)]
            self.assertEqual(len({x.proc.pid for x in (a, b, c)}), 3)
            for active in (a, b, c):
                self.heartbeat(active)
            os.write(b.lock, b"L")
            self.assertEqual(receive(b.control)[0], b"session-worker-or-guard-ended filter guard acl stop close")
            self.assertEqual(b.device.recv(1), b"")
            for remaining in (a, c):
                self.heartbeat(remaining)
                send(remaining.worker, b"close-ack")
                self.assertEqual(receive(remaining.control)[0], b"0 filter guard acl stop close")

    def test_filter_failure_or_lock_before_grant(self):
        for failure, expected in (("filter", b"synthetic-filter-failure filter stop close"),
                                  ("lock", b"watch-revoked filter guard stop close")):
            with self.subTest(failure=failure), ExitStack() as stack:
                fixture = self.start(stack, 1, failure)
                self.assertEqual(receive(fixture.control)[0], expected)
                self.assertEqual(fixture.device.recv(1), b"")

    def test_bad_guard_exit_outweighs_worker_ack(self):
        with ExitStack() as stack:
            fixture = self.start(stack, 2, "guard-exit")
            send(fixture.worker, b"close-ack")
            self.assertEqual(receive(fixture.control)[0], b"guard-release-unconfirmed filter guard acl stop close")


if __name__ == "__main__":
    unittest.main()
