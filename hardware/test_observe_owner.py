"""Offline owner-observation checks. No target account or physical USB device is needed."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import observe_owner as owner


class ReadDescriptorTest(unittest.TestCase):
    def test_device_control_packet_and_disposal(self):
        for error in (False, True):
            with self.subTest(error=error):
                dev = Mock()
                dev.ctrl_transfer.return_value = bytes(18)
                if error:
                    dev.ctrl_transfer.side_effect = OSError()
                with patch("usb.core.find", return_value=dev) as find, patch("usb.util.dispose_resources") as dispose:
                    if error:
                        with self.assertRaises(OSError):
                            owner.device_descriptor(1, 2)
                    else:
                        self.assertEqual(owner.device_descriptor(1, 2), bytes(18))
                    find.assert_called_once_with(idVendor=0x1050, idProduct=0x0407, bus=1, address=2)
                    dev.ctrl_transfer.assert_called_once_with(0x80, 6, 0x0100, 0, 18, timeout=3000)
                    dispose.assert_called_once_with(dev)


class ObservationTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.node = self.root / "node"
        self.create_node()
        mock = self.stack.enter_context
        mock(patch.object(os, "getuid", return_value=2001))
        mock(patch.object(os, "geteuid", return_value=2001))
        self.session = mock(patch.object(owner.probe, "require_owner_session"))
        self.locate = mock(patch.object(owner.probe, "locate", return_value=self.node))
        self.check_owner = mock(patch.object(owner.probe, "check_owner"))
        self.raw = bytes(range(18))
        mock(patch.object(owner, "DEVICE_SHA256", hashlib.sha256(self.raw).hexdigest()))
        self.desc = mock(patch.object(owner, "device_descriptor", return_value=self.raw))
        self.run_probe = mock(patch.object(owner.probe, "run", side_effect=self.functions))

    def create_node(self):
        self.node.mkdir()
        (self.node / "busnum").write_text("1")
        (self.node / "devnum").write_text("2")

    def functions(self, digest, report):
        self.assertEqual(digest, owner.CONFIG_SHA256)
        report.update(config_sha256=digest, config_bytes=150)
        for iface, operation in (("OTP", "HID-feature-read"), ("FIDO", "CTAP-getInfo"), ("CCID", "CCID-slot-status")):
            report["interfaces"][iface] = dict(operation=operation, status="PASS")

    def test_public_record_covers_window_and_interfaces(self):
        report = owner.observe()
        self.assertEqual(report["status"], "PASS")
        self.assertIs(report["same_kernel_generation"], True)
        self.assertEqual(report["device_descriptor_bytes"], 18)
        self.assertEqual(report["device_sha256"], owner.DEVICE_SHA256)
        self.assertEqual(set(report["interfaces"]), {"OTP", "FIDO", "CCID"})
        self.assertGreater(report["elapsed_ns"], 0)
        self.assertLessEqual(datetime.fromisoformat(report["started_utc"]), datetime.fromisoformat(report["finished_utc"]))
        self.check_owner.assert_called_once_with(Path("/dev/bus/usb/001/002"), 2001)
        self.desc.assert_called_once_with(1, 2)
        self.assertEqual(self.session.call_count, 2)

    def test_device_missing_at_start_or_after_transfers(self):
        for early in (True, False):
            with self.subTest(early=early):
                self.locate.side_effect = ([owner.probe.MeasurementError("unique-vhci-device-required")] if early else
                                           [self.node, owner.probe.MeasurementError("unique-vhci-device-required")])
                report = owner.observe()
                self.assertEqual(report["status"], "BLOCKED" if early else "FAIL")
                self.assertIsNone(report["same_kernel_generation"])

    def test_final_owner_check_and_close_failure_cannot_pass(self):
        self.session.side_effect = [None, owner.probe.MeasurementError("xrdp-owner-scope-required")]
        self.assertEqual(owner.observe()["status"], "FAIL")
        self.session.side_effect = None
        close = os.close

        def bad_close(fd):
            close(fd)
            raise OSError("private location")

        with patch.object(os, "close", side_effect=bad_close):
            report = owner.observe()
        self.assertEqual((report["status"], report["reason"]), ("FAIL", "OSError"))
        self.assertNotIn("private location", json.dumps(report))

    def test_interface_failure_keeps_partial_measurements(self):
        def partial(digest, report):
            self.functions(digest, report)
            report["interfaces"]["FIDO"] = dict(status="FAIL", reason="fido-info-failed")
            raise owner.probe.MeasurementError("interface-failed")

        self.run_probe.side_effect = partial
        report = owner.observe()
        self.assertEqual((report["status"], report["interfaces"]["OTP"]["status"]), ("FAIL", "PASS"))
        self.assertEqual(report["interfaces"]["FIDO"]["reason"], "fido-info-failed")
        self.assertIsNone(report["same_kernel_generation"])

    def test_descriptor_mismatch_stops_interface_io(self):
        self.desc.return_value = b"other"
        report = owner.observe()
        self.assertEqual((report["status"], report["device_descriptor_bytes"]), ("FAIL", 5))
        self.run_probe.assert_not_called()

    def test_replaced_directory_same_address_is_rejected(self):
        def replace(digest, report):
            self.functions(digest, report)
            self.node.rename(self.root / "old")
            self.create_node()

        self.run_probe.side_effect = replace
        report = owner.observe()
        self.assertEqual((report["status"], report["reason"]), ("FAIL", "device-changed"))
        self.assertIs(report["same_kernel_generation"], False)

    def test_changed_device_address_rejected(self):
        def change(digest, report):
            self.functions(digest, report)
            (self.node / "devnum").write_text("3")

        self.run_probe.side_effect = change
        report = owner.observe()
        self.assertEqual((report["status"], report["same_kernel_generation"]), ("FAIL", False))


class OutputTest(unittest.TestCase):
    def test_stdout_includes_failure(self):
        with patch.object(owner, "observe", return_value={"status": "BLOCKED"}), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(owner.main([]), 1)
        self.assertEqual(json.loads(out.getvalue()), {"status": "BLOCKED"})

    def test_output_is_exclusive_before_io_private_and_complete(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "record"
            args = ["--output", str(target)]

            def concurrent():
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(owner.main(args), 2)
                return {"status": "PASS"}

            with patch.object(owner, "observe", side_effect=concurrent) as op:
                self.assertEqual(owner.main(args), 0)
                op.assert_called_once()
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(target.read_text()), {"status": "PASS"})
            symlink = Path(root) / "other"
            symlink.symlink_to(target)
            with patch.object(owner, "observe") as op, redirect_stderr(io.StringIO()):
                self.assertEqual(owner.main(["--output", str(symlink)]), 2)
                op.assert_not_called()
            self.assertEqual(json.loads(target.read_text()), {"status": "PASS"})


if __name__ == "__main__":
    unittest.main()
