"""Offline controls for independent handle revocation, session locking and first rebind sampling."""
import errno
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import select
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

import watch_lifecycle as watch


class RevocationTests(unittest.TestCase):
    def scenario(self, *, kind="unplug", lock=False, remains_until=0.15, mask=select.POLLHUP,
                 error=errno.ENODEV, rdp_end=False, locker_edge=None):
        self.now = 0.0
        self.report = {}
        self.probes = []
        self.calls = []
        fd = 41

        def poll(ms):
            self.now += ms / 1000
            return [(fd, mask)] if mask and self.now >= 0.1 else []

        def sleep(seconds):
            self.now += seconds

        def feature(fd):
            self.probes.append(fd)
            if error:
                raise OSError(error, "synthetic")

        def connected():
            if rdp_end and self.now >= 0.1:
                raise watch.probe.MeasurementError("rdp-peer-changed")

        def is_locked():
            flag = lock(self.now) if callable(lock) else lock
            self.calls.append(flag)
            return flag

        with (patch.object(watch.time, "monotonic", side_effect=lambda: self.now),
              patch.object(watch.time, "sleep", side_effect=sleep),
              patch.object(watch, "feature", side_effect=feature)):
            watch.until_revoked(kind, fd, Mock(poll=poll), lambda: self.now < remains_until,
                                is_locked, connected, 0.5, self.report,
                                None if locker_edge is None else lambda: self.now >= locker_edge)

    def test_hup_then_delayed_sysfs_removal(self):
        self.scenario()
        self.assertEqual(self.probes, [41])
        self.assertTrue(self.report["original_generation_gone"])
        self.assertEqual(self.report["old_handle_error"], "ENODEV")

    def test_component_requires_old_fd_error_removal_and_live_desktop(self):
        self.scenario(kind="component")
        self.assertEqual(self.probes, [41])
        self.assertEqual(self.report["old_handle_error"], "ENODEV")
        self.assertIn("old_handle_error_utc", self.report)
        for kwargs in ({"rdp_end":True}, {"lock":True}, {"error":errno.EACCES}, {"error":0},
                       {"mask":select.POLLIN}, {"remains_until":100}):
            with self.subTest(kwargs=kwargs), self.assertRaises(watch.probe.MeasurementError):
                self.scenario(kind="component", **kwargs)

    def test_component_guard_rejects_locker_change_or_rdp_eof(self):
        with ExitStack() as stack:
            a,b = socket.socketpair()
            stack.enter_context(a)
            stack.enter_context(b)
            info = Mock(sock=a)
            locker = Mock()
            locker.revoked.return_value = False
            watch.component_session(info, locker)
            locker.revoked.return_value = True
            with self.assertRaisesRegex(watch.probe.MeasurementError, "locker-changed"):
                watch.component_session(info, locker)
            locker.revoked.return_value = False
            b.close()
            with self.assertRaisesRegex(watch.probe.MeasurementError, "rdp-peer-changed"):
                watch.component_session(info, locker)

    def test_changed_generation_before_hup(self):
        self.scenario(remains_until=0)
        self.assertTrue(self.report["original_generation_gone"])
        self.assertEqual(self.probes, [41])

    def test_lock_must_exist_at_revocation_and_stay_locked(self):
        self.scenario(kind="lock", lock=True)
        self.assertTrue(self.report["lock_observed"])
        for lock in (lambda t: t > 0.3, lambda t: t >= 0.1, lambda t: t < 0.15):
            with self.subTest(), self.assertRaises(watch.probe.MeasurementError):
                self.scenario(kind="lock", lock=lock)
            self.assertFalse(self.report.get("original_generation_gone"))

    def test_fast_native_lock_and_delayed_logind_ack(self):
        self.scenario(kind="lock", lock=lambda t: t >= 0.29, locker_edge=0.1)
        self.assertTrue(self.report["locker_watch_eof_at_usb_withdrawal"])
        self.assertTrue(self.report["lock_observed"])
        self.assertTrue(self.report["original_generation_gone"])

    def test_unrelated_usb_withdrawal_cannot_wait_for_later_lock(self):
        with self.assertRaisesRegex(watch.probe.MeasurementError, "usb-ended-before-lock-generation"):
            self.scenario(kind="lock", lock=lambda t: t >= 0.2, locker_edge=0.2)

    def test_native_lock_without_confirmed_logind_hint_fails(self):
        with self.assertRaisesRegex(watch.probe.MeasurementError, "revocation-deadline"):
            self.scenario(kind="lock", lock=False, locker_edge=0.1)

    def test_native_edges_require_separate_kernel_observations(self):
        for usb_first in (True, False):
            with self.subTest(usb_first=usb_first), ExitStack() as stack:
                reader, writer = socket.socketpair()
                stack.callback(reader.close)
                stack.callback(writer.close)
                rfd, wfd = os.pipe()
                stack.callback(os.close, rfd)
                writer.close()
                if usb_first:
                    os.close(wfd)
                else:
                    stack.callback(os.close, wfd)
                watch_socket = Mock(socket=reader, revoked=lambda: reader.recv(1, socket.MSG_PEEK) == b"")
                if usb_first:
                    with self.assertRaisesRegex(watch.probe.MeasurementError, "order-unproven"):
                        watch.native_edge_before_usb(watch_socket, rfd, lambda: True, lambda: None, watch.time.monotonic()+1)
                else:
                    watch.native_edge_before_usb(watch_socket, rfd, lambda: True, lambda: None, watch.time.monotonic()+1)

    def test_false_causes_and_partial_observations(self):
        for kwargs in ({"lock":True}, {"remains_until":100}, {"mask":0}, {"mask":select.POLLIN},
                       {"mask":select.POLLNVAL}, {"error":errno.EACCES}, {"error":None}, {"rdp_end":True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(watch.probe.MeasurementError):
                self.scenario(**kwargs)
            self.assertFalse(self.report.get("original_generation_gone"))


class ReturnTests(unittest.TestCase):
    def test_real_inode_pin_and_one_return_operation(self):
        for mode in ("good", "failure", "replace"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root:
                old, fresh = Path(root) / "old", Path(root) / "fresh"
                old.mkdir()
                fresh.mkdir()
                original = old.stat()
                report = {}
                events = []

                def observe():
                    if mode == "replace":
                        fresh.rename(fresh.with_name("former"))
                        fresh.mkdir()
                    return dict(status="FAIL" if mode == "failure" else "PASS", same_kernel_generation=True)

                def measure():
                    watch.measure_return(old, original, 1000, Mock(), lambda: False, watch.time.monotonic() + 1,
                                         lambda e, row: events.append(e), report)

                with (patch.object(watch, "ready_candidate", return_value=fresh),
                      patch.object(watch, "profile"), patch.object(watch.probe, "require_owner_session"),
                      patch.object(watch.probe, "locate", return_value=fresh),
                      patch.object(watch.owner, "observe", side_effect=observe) as sample):
                    if mode == "good":
                        measure()
                        self.assertEqual(report["new_generation_functions"], "PASS")
                    else:
                        with self.assertRaises(watch.probe.MeasurementError):
                            measure()
                        self.assertNotIn("new_generation_functions", report)
                    self.assertEqual(report["return_owner_attempts"], 1)
                    sample.assert_called_once_with()
                    self.assertEqual(events, ["RETURN_OWNER"])

    def test_original_cannot_be_a_return_candidate(self):
        with tempfile.TemporaryDirectory() as root:
            node = Path(root)
            with patch.object(watch.probe, "locate", return_value=node):
                self.assertIsNone(watch.ready_candidate(node, node.stat(), 2001))


class CliTests(unittest.TestCase):
    def test_logind_response_requires_exact_original_scope(self):
        props = b"User=2001\nScope=session-9.scope\nService=xrdp-sesman\nRemote=yes\nLockedHint=yes"
        for valid in (True, False):
            with self.subTest(valid=valid):
                output = props if valid else props.replace(b"session-9", b"session-8")
                with patch.object(watch.subprocess, "run", return_value=Mock(returncode=0, stdout=output)) as run:
                    if valid:
                        self.assertTrue(watch.locked("session-9.scope", 2001))
                    else:
                        with self.assertRaises(watch.probe.MeasurementError):
                            watch.locked("session-9.scope", 2001)
                    self.assertEqual(run.call_args.args[0][2], "9")

    def test_existing_wrong_device_profile_fails_before_ready(self):
        uid = 2001
        with tempfile.TemporaryDirectory() as root:
            node = Path(root)
            (node / "descriptors").write_bytes(bytes(168))
            channel = Mock()
            channel.read.return_value = watch.struct.pack("=I", 1)
            report = {"status":"BLOCKED"}
            emit = Mock()
            with (patch.object(watch.os, "getuid", return_value=uid), patch.object(watch.os, "geteuid", return_value=uid),
                  patch.object(watch.probe, "require_owner_session"), patch.object(watch, "CurrentSession") as session,
                  patch.object(watch, "locked", return_value=False), patch.object(watch.probe, "locate", return_value=node),
                  self.assertRaisesRegex(watch.probe.MeasurementError, "workstation-profile-required")):
                session.return_value.open_info.return_value = channel
                watch.run(Mock(timeout=2, event="lock"), emit, report)
            emit.assert_not_called()
            self.assertEqual(report["status"], "FAIL")

    def test_root_cannot_emit_ready_and_exclusive_output(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "r"
            args = ["--output", str(p), "--event", "lock"]
            with patch.object(os, "getuid", return_value=0):
                self.assertEqual(watch.main(args), 1)
            rows = [json.loads(row) for row in p.read_text().splitlines()]
            self.assertEqual([(r["event"], r["status"], r["positive_old_otp"]) for r in rows], [("RESULT","BLOCKED",False)])
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            with patch.object(watch.sys, "stderr", io.StringIO()), patch.object(watch, "run") as run:
                self.assertEqual(watch.main(args), 2)
                run.assert_not_called()


class OperatorTimeout(unittest.TestCase):
    def test_long_operator_wait_is_opt_in_and_bounded(self):
        for timeout in (10,300,301,900,901):
            with tempfile.TemporaryDirectory() as work:
                args = ["--event","unplug","--output",str(Path(work)/"trial.jsonl"),"--timeout",str(timeout)]
                with patch.object(watch, "run") as run, patch.object(watch.sys, "stderr", io.StringIO()):
                    if timeout == 901:
                        with self.assertRaises(SystemExit):
                            watch.main(args)
                        run.assert_not_called()
                    else:
                        watch.main(args)
                        self.assertEqual(run.call_args.args[0].timeout, timeout)


if __name__ == "__main__":
    unittest.main()
