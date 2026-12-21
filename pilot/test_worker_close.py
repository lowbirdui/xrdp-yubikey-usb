"""Run the real broker loop over a private Unix seqpacket pair with an isolated fake attachment."""
from contextlib import ExitStack, nullcontext
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pilot import broker, supervisor
from pilot.profiles import YUBIKEY
from pilot.ipc import receive, send


class WorkerCloseTest(unittest.TestCase):
    def exercise(self, record, *, worker_exit=False, revoked=False, ancillary=False, early=False,
                 before_grant=False, control=True, guard_status=0, cleanup_timeout=False,
                 busy=False):
        with ExitStack() as stack:
            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            # Keep eligibility watches quiet unless their simulated kernel event is requested.
            def pipe():
                rd, wr = os.pipe()
                stack.callback(os.close, rd)
                stack.callback(os.close, wr)
                return rd, wr
            quiet, _ = pipe()
            policy, policy_event = pipe()
            lock_watch, lock_event = pipe()
            lock_peer, locker_exit = pipe()
            left, right = socket.socketpair()
            stack.enter_context(left)
            stack.enter_context(right)
            row = SimpleNamespace(uid=2100, id="4", scope="session-4.scope")
            worker = stack.enter_context(subprocess.Popen(["/usr/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL))
            guard_process = stack.enter_context(subprocess.Popen(["/usr/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL))
            guard = Mock(pid=guard_process.pid, wait=Mock(return_value=guard_status))
            attachment = Mock(attached=False)
            if busy:
                attachment.prepare.side_effect = broker.Refused("slot-port-not-free")
            if cleanup_timeout:
                attachment.close.side_effect = broker.Refused("vhci-release-unconfirmed")
                guard.wait.side_effect = subprocess.TimeoutExpired("guard", 5)
            attachment.device.is_dir.return_value = True
            attachment.nodes.return_value = [(None, Path(p)) for p in
                    ("/dev/bus/usb/009/001", "/dev/hidraw1", "/dev/hidraw2", "/dev/input/event1", "/dev/usb/hiddev1")]
            attachment.devid = 2
            attachment.keyboard = quiet
            attachment.link = left
            remote = None

            def child(launcher, role, account, args, keep):
                nonlocal remote
                if role == "guard":
                    os.write(args[4], b"1")
                    return guard
                remote = stack.enter_context(socket.socket(fileno=os.dup(keep[0])))
                for request in (b"info", b"control", b"control-ready", b"device"):
                    if control or request != b"control-ready":
                        send(remote, request)
                attach = supervisor.ATTACH.pack(b"A", 0, 3, 4, YUBIKEY.device_sha256, YUBIKEY.config_sha256)
                send(remote, record if early else attach)
                return worker

            def transmit(sock, packet, fd=None):
                send(sock, packet, fd)
                ack, received = receive(remote, expect_fd=fd is not None)
                self.assertEqual(ack, packet)
                if received is not None:
                    os.close(received)
                if (before_grant and packet[:1] == b"V") or (not before_grant and packet == b"nodes-authorized"):
                    if record is not None:
                        send(remote, record, quiet if ancillary else None)
                    if revoked == "policy":
                        os.write(policy_event, b"x")
                    elif revoked == "lock":
                        os.write(lock_event, b"L")
                    elif revoked == "locker-exit":
                        os.write(locker_exit, b"E")
                    elif revoked == "guard":
                        guard_process.stdin.close()
                        guard_process.wait(timeout=2)
                    if worker_exit:
                        remote.close()
                        worker.stdin.close()
                        worker.wait(timeout=2)

            def attach(high_speed):
                attachment.attached = True
                return right

            attachment.attach.side_effect = attach
            attachment.authorize.side_effect = lambda uid, arm: arm(None)
            runtime = Mock()
            runtime.lstat.return_value = SimpleNamespace(st_mode=0o40700, st_uid=0)
            runtime.__fspath__ = lambda self: os.fspath(temp)
            marker = temp / "enforcing"
            marker.write_text("1")
            def path(value):
                return {"/run/yubirdp-pilot": runtime, "/sys/fs/selinux/enforce": marker}.get(value, Path(value))
            def peer():
                return left.dup(), None, os.dup(quiet), None
            def current(sid):
                if revoked == "disconnect-recheck":
                    right.shutdown(socket.SHUT_WR)
                if revoked == "lock-recheck":
                    os.write(lock_event, b"L")
                return row

            def confirm_locker(session, pid):
                if revoked == "second-locker" and attachment.attach.called:
                    raise broker.Refused("ambiguous-or-absent-xfce-locker")

            patches = dict(credentials=lambda n: SimpleNamespace(pw_uid=501 if n.endswith("worker") else 502),
                           Path=path, child=child, stop_child=Mock(), emit=Mock(), command=Mock(), send=transmit,
                           login_directory_watch=lambda:os.dup(quiet), account_watch=lambda:os.dup(policy),
                           session_watch=lambda s:os.dup(quiet), configured_session=lambda:row, selected_uid=lambda:row.uid, choose_session=current,
                           unlocked_watch=lambda s:nullcontext((lock_watch, lock_peer, 1234)),
                           unique_locker=confirm_locker, bind_origin=Mock(),
                           begin_guard=lambda s:(left.dup(), 3, os.dup(quiet), 4), open_endpoint=lambda *a:peer(),
                           Attachment=Mock(return_value=attachment))
            for name in ("session_watch", "unique_locker", "unlocked_watch"):
                stack.enter_context(patch.object(broker.Xfce, name, staticmethod(patches.pop(name))))
            common = ("Path", "child", "stop_child", "emit", "command", "send",
                      "login_directory_watch", "bind_origin", "begin_guard", "open_endpoint")
            stack.enter_context(patch.multiple(supervisor, **{k: patches.pop(k) for k in common}))
            stack.enter_context(patch.multiple(broker, Path=path, emit=supervisor.emit, **patches))
            stack.enter_context(patch.object(os, "getuid", return_value=0))
            stack.enter_context(patch.object(os, "geteuid", return_value=0))
            code = broker.main(["--product", "0407"])
            self.events = [(x.args[0], x.kwargs) for x in broker.emit.call_args_list]
            self.attachment = attachment
            self.code = code

    def test_closed_journal_does_not_interrupt_cleanup(self):
        with patch("builtins.print", side_effect=BrokenPipeError) as output:
            supervisor.emit("broker-interrupted", phase="active")
            output.assert_called_once()

    def test_operator_wait_rechecks_guard_after_receiving_real_record(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        rd, wr = os.pipe()
        with ExitStack() as stack:
            stack.enter_context(left)
            stack.enter_context(right)
            stack.callback(os.close, rd)
            stack.callback(os.close, wr)
            send(right, b"close-ack")

            def read_then_revoke(channel):
                record = receive(channel)
                os.write(wr, b"x")
                return record

            with patch.object(supervisor, "receive", side_effect=read_then_revoke):
                self.assertFalse(supervisor.await_release(left, [rd], seconds=0.1))

    def test_revocation_during_session_recheck(self):
        for reason, event in (("disconnect-recheck", "rdp-status-ended"),
                              ("lock-recheck", "session-state-changed")):
            with self.subTest(reason=reason):
                self.exercise(None, revoked=reason)
                self.assertEqual(self.code, 1)
                self.assertEqual(self.events.count((event, {})), 1)
                self.assertIn(("generation-ended", {"reason": "watch-revoked"}), self.events)
                self.attachment.attach.assert_not_called()

    def test_validated_descriptor_evidence(self):
        self.exercise(b"close-ack")
        self.assertIn(("vhci-attach-requested", dict(control_dvc=3, device_dvc=4,
                      config_sha256=YUBIKEY.config_sha256.hex(), device_sha256=YUBIKEY.device_sha256.hex())),
                      self.events)

    def test_no_device_without_control_handshake(self):
        self.exercise(b"close-ack", control=False)
        self.assertIn(("generation-ended", {"reason": "unexpected-channel-order"}), self.events)
        self.attachment.attach.assert_not_called()

    def test_confirmed_terminal_record(self):
        self.exercise(b"close-ack")
        self.assertIn(("remote-channel-release", {"acknowledged":True, "forced":False}), self.events)
        self.attachment.attach.assert_called_once()
        self.attachment.close.assert_called_once()
        self.assertIn(("vhci-port-confirmed-free", {}), self.events)
        self.assertIn(("generation-ended", {"reason":"worker-close-acknowledged"}), self.events)
        self.assertEqual(self.code, 0)

    def test_unconfirmed_terminal_record(self):
        self.exercise(b"close-unconfirmed")
        self.assertIn(("generation-ended", {"reason":"worker-close-unconfirmed"}), self.events)
        self.assertIn(("remote-channel-release", {"acknowledged":False, "forced":True}), self.events)
        self.assertEqual(self.code, 1)
        self.attachment.close.assert_called_once()

    def test_worker_pidfd_and_queued_terminal_report(self):
        for before in (False, True):
            with self.subTest(before_grant=before):
                self.exercise(b"close-ack", worker_exit=True, before_grant=before)
                self.assertEqual(self.code, 0)
                self.assertIn(("remote-channel-release", {"acknowledged":True, "forced":False}), self.events)
                self.assertEqual(self.attachment.authorize.call_count, int(not before))
                self.attachment.stop_transfers.assert_called_once()
                self.attachment.close.assert_called_once()

    def test_revocation_wins_over_queued_ack(self):
        for revoked in ("policy", "guard", "lock", "locker-exit"):
            with self.subTest(revoked=revoked):
                self.exercise(b"close-ack", worker_exit=True, revoked=revoked)
                self.assertEqual(self.code, 1)
                self.assertIn(("generation-ended", {"reason":"session-worker-or-guard-ended"}), self.events)
                self.assertIn(("remote-channel-release", {"acknowledged":False, "forced":True}), self.events)
                self.attachment.close.assert_called_once()

    def test_guard_failure_cannot_hide_observed_revocation(self):
        self.exercise(b"close-ack", revoked="lock", guard_status=1)
        self.assertEqual(self.code, 1)
        observed = ("broker-interrupted", dict(phase="active", reason="session-worker-or-guard-ended",
                                              rdp=False, lock_watch=True, logind=False, locker_exit=False))
        cleanup = ("generation-ended", {"reason": "guard-release-unconfirmed"})
        self.assertLess(self.events.index(observed), self.events.index(cleanup))
        self.assertIn(("remote-channel-release", {"acknowledged": False, "forced": True}), self.events)
        self.attachment.stop_transfers.assert_called_once()

    def test_refused_attach_does_not_confirm_someone_elses_port_free(self):
        self.exercise(None, busy=True)
        self.assertEqual(self.code, 1)
        self.attachment.attach.assert_not_called()
        self.attachment.close.assert_called_once()
        self.assertIn(("generation-ended", {"reason": "slot-port-not-free"}), self.events)
        self.assertNotIn(("vhci-port-confirmed-free", {}), self.events)

    def test_port_failure_remains_visible_on_guard_timeout(self):
        self.exercise(b"close-ack", revoked="lock", cleanup_timeout=True)
        self.assertEqual(self.code, 1)
        port = ("vhci-cleanup-failed", {"reason": "vhci-release-unconfirmed"})
        guard = ("generation-ended", {"reason": "guard-release-timeout"})
        self.assertLess(self.events.index(port), self.events.index(guard))
        self.assertNotIn(("vhci-port-confirmed-free", {}), self.events)
        self.assertIn(("remote-channel-release", {"acknowledged": False, "forced": True}), self.events)

    def test_locked_before_grant_never_authorizes_nodes(self):
        for revoked in ("lock", "locker-exit", "second-locker"):
            with self.subTest(revoked=revoked):
                self.exercise(b"close-ack", revoked=revoked, before_grant=True)
                self.assertEqual(self.code, 1)
                self.attachment.authorize.assert_not_called()
                self.attachment.close.assert_called_once()

    def test_only_exact_fdless_records_after_attach(self):
        duplicate = supervisor.ATTACH.pack(b"A", 0, 3, 4, YUBIKEY.device_sha256, YUBIKEY.config_sha256)
        for record, extra, reason in ((b"close-ack!", False, "unexpected-attached-worker-record"),
                                      (duplicate, False, "unexpected-attached-worker-record"),
                                      (b"close-ack", True, "ipc-descriptor-count"),
                                      (None, False, "ipc-closed-or-truncated")):
            with self.subTest(record=record, fd=extra):
                self.exercise(record, ancillary=extra, worker_exit=True)
                self.assertIn(("generation-ended", {"reason":reason}), self.events)
                self.assertIn(("remote-channel-release", {"acknowledged":False, "forced":True}), self.events)
                self.assertEqual(self.code, 1)
                self.attachment.attach.assert_called_once()
                self.attachment.close.assert_called_once()

    def test_terminal_record_cannot_replace_attach(self):
        self.exercise(b"close-ack", early=True)
        self.assertIn(("generation-ended", {"reason":"unexpected-attach-record"}), self.events)
        self.assertIn(("remote-channel-release", {"acknowledged":False, "forced":True}), self.events)
        self.assertEqual(self.code, 1)
        self.attachment.attach.assert_not_called()
