"""Check exit and evidence for prerequisites and real, failed interface operations."""
import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import exercise_usb

class HardwareResultTest(unittest.TestCase):
    def measure(self, reason):
        output = io.StringIO()
        with patch.object(sys, "argv", ["usb", "--config-sha256", "0" * 64]), contextlib.redirect_stdout(output):
            with patch.object(exercise_usb, "run", side_effect=exercise_usb.MeasurementError(reason)):
                self.assertEqual(exercise_usb.main(), 1)
        return json.loads(output.getvalue())["status"]

    def test_device_absent(self):
        self.assertEqual(self.measure("unique-vhci-device-required"), "BLOCKED")

    def test_failed_real_interface(self):
        self.assertEqual(self.measure("interface-failed"), "FAIL")

    def test_changed_descriptor(self):
        self.assertEqual(self.measure("configuration-does-not-match-workstation"), "FAIL")

    def test_foreign_node_refused(self):
        node = Mock()
        node.lstat.return_value = Mock(st_mode=0o20600, st_uid=2001)
        with self.assertRaisesRegex(exercise_usb.MeasurementError, "owner-node-required"):
            exercise_usb.check_owner(node, 2002)
        self.assertEqual(self.measure("owner-node-required"), "BLOCKED")

    def test_bound_transfer_failure(self):
        self.assertEqual(self.measure("bound-device-io-failed"), "FAIL")

    def test_non_session_process_refused(self):
        with patch.object(exercise_usb.Path, "read_text", return_value="0::/user.slice/user@1001.service"):
            with self.assertRaisesRegex(exercise_usb.MeasurementError, "xrdp-owner-scope-required"):
                exercise_usb.require_owner_session(1001)

    def test_logind_separate_property_arguments(self):
        names = ("User", "Scope", "Service", "Active", "Remote", "LockedHint")
        values = ("1001", "session-7.scope", "xrdp-sesman", "yes", "yes", "no")

        def loginctl(command, **kwargs):
            requested = {command[i+1] for i, arg in enumerate(command[:-1]) if arg == "-p"}
            output = "\n".join(f"{key}={value}" for key, value in zip(names, values) if key in requested)
            return Mock(stdout=output.encode(), returncode=0)

        with patch.object(exercise_usb.Path, "read_text", return_value="0::/user.slice/session-7.scope"):
            with patch.object(exercise_usb.subprocess, "run", side_effect=loginctl):
                exercise_usb.require_owner_session(1001)

    def test_slot_status_validates_reply_fields(self):
        for status, clock in ((0x04, 0), (0x03, 0), (0xc0, 0), (0, 255)):
            reply = bytes((0x81, 0, 0, 0, 0, 0, 23, status, 0, clock))
            with self.subTest(status=status, clock=clock), self.assertRaisesRegex(
                    exercise_usb.MeasurementError, "ccid-slot-fields"):
                exercise_usb.slot_reply_status(reply, 23)

    def test_terminal_failure_advances_sequence_after_wire_reply(self):
        # Mock only PyUSB and the kernel identity. Run the actual transaction,
        # state file and correlation checks for two consecutive commands.
        class Interface(list):
            bInterfaceClass = 11
        out_ep = Mock(bmAttributes=2, bEndpointAddress=2)
        out_ep.write.return_value = 10
        in_ep = Mock(bmAttributes=2, bEndpointAddress=0x81)
        config = {(2, 0): Interface([out_ep, in_ep])}
        in_ep.read.side_effect = [
            bytes((0x81, 0, 0, 0, 0, 0, 0, 0x40, 0, 3)),
            bytes((0x81, 0, 0, 0, 0, 0, 1, 0x80, 1, 0)),
            bytes((0x81, 0, 0, 0, 0, 0, 1, 1, 0, 3)),
            bytes((0x81, 0, 0, 0, 0, 0, 2, 0x80, 1, 0)),
            bytes((0x81, 0, 0, 0, 0, 0, 2, 0, 0, 3)),
            bytes((0x81, 0, 0, 0, 0, 0, 3, 0, 0, 3)),
        ]
        dev = Mock(bus=1, address=2)
        node = Mock()
        node.stat.return_value.st_ino = 33
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            with (patch.object(exercise_usb, "locate", return_value=node),
                  patch.object(exercise_usb, "read_attr", side_effect=lambda n, k: {"busnum":"1", "devnum":"2"}[k]),
                  patch.object(exercise_usb, "Path") as path,
                  patch("usb.util.claim_interface"), patch("usb.util.release_interface")):
                path.return_value.__truediv__.return_value = directory
                with self.assertRaisesRegex(exercise_usb.MeasurementError, "ccid-command-status"):
                    exercise_usb.ccid_status(dev, config)
                self.assertEqual(exercise_usb.ccid_status(dev, config), {"operation":"CCID-slot-status"})
                with patch.object(exercise_usb.time, "monotonic", side_effect=[0, 0, 2.8, 2.8, 5.3]):
                    with self.assertRaisesRegex(exercise_usb.MeasurementError, "ccid-deadline"):
                        exercise_usb.ccid_status(dev, config)
                self.assertLessEqual(in_ep.read.call_args.kwargs["timeout"], 1201)
                self.assertEqual(exercise_usb.ccid_status(dev, config), {"operation":"CCID-slot-status"})
            self.assertEqual([x.args[0][6] for x in out_ep.write.call_args_list], [0, 1, 2, 3])

    def test_ccid_counter_shared_within_one_generation(self):
        with tempfile.TemporaryDirectory() as root:
            with exercise_usb.next_ccid_sequence(Path(root), (1, 2, 33)) as seq:
                self.assertEqual(seq, 0)
            with exercise_usb.next_ccid_sequence(Path(root), (1, 2, 33)) as seq:
                self.assertEqual(seq, 1)
            with exercise_usb.next_ccid_sequence(Path(root), (1, 2, 34)) as seq:
                self.assertEqual(seq, 0)

    def test_uncertain_ccid_command_prevents_followup(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(RuntimeError):
                with exercise_usb.next_ccid_sequence(Path(root), (1, 2, 33)):
                    raise RuntimeError("interrupted")
            with self.assertRaisesRegex(exercise_usb.MeasurementError, "prior-ccid-command-unresolved"):
                with exercise_usb.next_ccid_sequence(Path(root), (1, 2, 33)):
                    self.fail("uncertain command was reused")
