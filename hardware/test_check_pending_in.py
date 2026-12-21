"""Offline USBFS ABI, completion correlation, disconnect order and eligibility tests."""
import ctypes as C
import errno
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import check_pending_in as check


class AbiTests(unittest.TestCase):
    def test_native_fedora_abi(self):
        checks = {"sizeof(struct usbdevfs_urb)": C.sizeof(check.Urb), "USBDEVFS_SUBMITURB": check.SUBMIT,
                  "USBDEVFS_REAPURBNDELAY": check.REAP, "USBDEVFS_CLAIMINTERFACE": check.CLAIM,
                  "USBDEVFS_GET_CAPABILITIES": check.CAPS, "USBDEVFS_CAP_REAP_AFTER_DISCONNECT": check.REAP_AFTER_DISCONNECT,
                  "USBDEVFS_URB_TYPE_INTERRUPT": 1}
        for field, _ in check.Urb._fields_:
            checks[f"offsetof(struct usbdevfs_urb, {field})"] = getattr(check.Urb, field).offset
        program = "#include <stddef.h>\n#include <sys/ioctl.h>\n#include <linux/usbdevice_fs.h>\n"
        program += "\n".join(f'_Static_assert(({expr}) == {value}UL, "{expr}");' for expr, value in checks.items())
        subprocess.run(["cc", "-x", "c", "-fsyntax-only", "-"], input=program, text=True, check=True)

    def test_claim_and_single_in_urb(self):
        transfer = check.Transfer(17, 0x85, 8)
        seen = []

        def usbfs(fd, call, arg):
            self.assertEqual(fd, 17)
            seen.append(call)
            if call == check.CAPS:
                arg.value = check.REAP_AFTER_DISCONNECT
            elif call == check.CLAIM:
                self.assertEqual(arg.value, 2)
            else:
                self.assertEqual((arg.type, arg.endpoint, arg.buffer_length, arg.flags), (1, 0x85, 8, 0))
                self.assertEqual(arg.buffer, C.addressof(transfer.data))
                self.assertIs(arg, transfer.urb)

        with patch.object(check, "call", side_effect=usbfs):
            transfer.claim()
            transfer.submit()
        self.assertEqual(seen, [check.CAPS, check.CLAIM, check.SUBMIT])

    def test_no_cap_no_claim_no_submit(self):
        transfer = check.Transfer(17, 0x85, 8)
        with patch.object(check, "call") as call, self.assertRaisesRegex(check.probe.MeasurementError, "cannot-reap"):
            transfer.claim()
        self.assertEqual([x.args[1] for x in call.call_args_list], [check.CAPS])

    def test_reap_pointer_status_and_errno(self):
        transfer = check.Transfer(17, 0x85, 8)

        def reply(fd, cmd, pointer):
            self.assertEqual((fd, cmd), (17, check.REAP))
            pointer.value = C.addressof(transfer.urb)
            transfer.urb.status = -errno.ESHUTDOWN

        with patch.object(check, "call", side_effect=reply):
            self.assertEqual(transfer.reap(), (-errno.ESHUTDOWN, 0))
        with patch.object(check, "call"), self.assertRaisesRegex(check.probe.MeasurementError, "unexpected-urb"):
            transfer.reap()
        with patch.object(check, "call", side_effect=BlockingIOError(errno.EAGAIN, "mock")):
            self.assertIsNone(transfer.reap())
        with patch.object(check, "call", side_effect=OSError(errno.ENODEV, "mock")), self.assertRaises(OSError):
            transfer.reap()


class EndpointTests(unittest.TestCase):
    @staticmethod
    def iface(number, cls):
        return bytes((9, 4, number, 0, 1, cls, 0, 0, 0))

    @staticmethod
    def ep(address, attr=3):
        return bytes((7, 5, address, attr, 8, 0, 32))

    def test_only_ccid_interrupt_in(self):
        data = (self.iface(0, 3) + self.ep(0x81) + self.iface(2, 11) + self.ep(0x85)
                + self.ep(0x02) + self.ep(0x83, 2) + self.iface(3, 11) + self.ep(0x88))
        self.assertEqual(check.interrupt_endpoint(data), (0x85, 8))
        for bad in (self.iface(2, 11) + self.ep(0x02), self.iface(2, 3) + self.ep(0x85),
                    self.iface(2, 11) + self.ep(0x85) * 2, bytes((0,))):
            with self.subTest(bad=bad), self.assertRaises(check.probe.MeasurementError):
                check.interrupt_endpoint(bad)


class PhaseTests(unittest.TestCase):
    def scenario(self, *, event=0.6, finish=0.7, terminal=(-errno.ESHUTDOWN, 0), gone=0.8, peer=0):
        self.now = 0.0
        self.report = {}
        self.events = []
        channel = Mock()
        channel.read.return_value = struct.pack("=I", peer)

        def wait(readers, writers, errors, duration):
            self.now += duration
            return ([channel.sock] if self.now >= event else []), [], []

        def reap():
            if self.now < finish:
                return None
            if isinstance(terminal, BaseException):
                raise terminal
            return terminal

        def sleep(duration):
            self.now += duration

        with (patch.object(check.select, "select", side_effect=wait),
              patch.object(check.time, "monotonic", side_effect=lambda: self.now),
              patch.object(check.time, "sleep", side_effect=sleep)):
            check.monitor(Mock(reap=reap), channel, lambda: self.now < gone, lambda event, row: self.events.append(event),
                          self.report, 2)

    def test_unambiguous_completion(self):
        self.scenario()
        self.assertEqual(self.events, ["READY"])
        self.assertTrue(self.report["pending_after_disconnect_observed"])
        self.assertTrue(self.report["original_generation_gone"])
        self.assertEqual(self.report["completion"], {"status": -errno.ESHUTDOWN, "actual_length": 0,
                                                    "after_disconnect_event": True})

    def test_early_reply_and_ambiguous_simultaneous_reply(self):
        for finish, reason in ((0.1, "completed-before"), (0.6, "order-unproven")):
            with self.subTest(finish=finish), self.assertRaisesRegex(check.probe.MeasurementError, reason):
                self.scenario(finish=finish)
            self.assertFalse(self.report.get("original_generation_gone"))
            self.assertFalse(self.report["completion"]["after_disconnect_event"])

    def test_failed_or_incomplete_sequence(self):
        for kw, reason in (({"event": 0.12}, "missing-recent"), ({"event": 5, "finish": 9}, "disconnect-deadline"),
                           ({"peer": 1}, "expected-disconnect"), ({"terminal": (0, 0)}, "terminal-cancellation"),
                           ({"terminal": (-errno.ENOENT, 1)}, "terminal-cancellation"),
                           ({"gone": 25}, "missing-terminal"), ({"finish": 25}, "missing-terminal")):
            with self.subTest(kw=kw), self.assertRaisesRegex(check.probe.MeasurementError, reason):
                self.scenario(**kw)
        with self.assertRaises(OSError):
            self.scenario(terminal=OSError(errno.ENODEV, "no matching returned URB"))


class CliTests(unittest.TestCase):
    def test_present_nonmatching_device_and_failed_otp_are_fail(self):
        uid = 2001
        for bad_descriptor in (True, False):
            with self.subTest(bad_descriptor=bad_descriptor):
                node = Path("/synthetic/usb-port")
                channel = Mock()
                channel.read.return_value = struct.pack("=I", 1)
                result = {"status": "BLOCKED"}
                device, config = bytes(18), bytes(150)
                attrs = {"busnum":"1", "devnum":"2", "dev":"189:1", "bConfigurationValue":"1", "bAlternateSetting":"0"}
                st = Mock(st_mode=0o20600, st_rdev=check.os.makedev(189, 1), st_uid=uid)
                expect = "workstation-descriptors" if bad_descriptor else "otp-status-response"
                with (patch.object(check.os, "getuid", return_value=uid), patch.object(check.os, "geteuid", return_value=uid),
                      patch.object(check.probe, "require_owner_session"), patch.object(check, "CurrentSession") as session,
                      patch.object(check.probe, "locate", return_value=node), patch.object(check.os, "open", side_effect=[11, 12]),
                      patch.object(check.os, "fstat", return_value=st), patch.object(check.os, "close"),
                      patch.object(check.probe, "read_attr", side_effect=lambda n, k: attrs[k]),
                      patch.object(check.probe, "check_owner"), patch.object(check.os, "pread", return_value=device + config),
                      patch.object(check, "DEVICE_SHA256", "mismatch" if bad_descriptor else check.hashlib.sha256(device).hexdigest()),
                      patch.object(check, "CONFIG_SHA256", check.hashlib.sha256(config).hexdigest()),
                      patch.object(check, "interrupt_endpoint", return_value=(0x85, 8)), patch.object(check.probe, "hidraw_for"),
                      patch.object(check.probe, "otp_status", side_effect=check.probe.MeasurementError("otp-status-response")),
                      patch.object(check, "Transfer") as transfer, self.assertRaisesRegex(check.probe.MeasurementError, expect)):
                    session.return_value.open_info.return_value = channel
                    check.run(5, Mock(), result)
                self.assertEqual(result["status"], "FAIL")
                transfer.assert_not_called()

    def test_no_root_no_usb_no_ready(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "trial"
            with patch.object(check.os, "getuid", return_value=0), patch.object(check, "Transfer") as transfer:
                self.assertEqual(check.main(["--output", str(path)]), 1)
                transfer.assert_not_called()
            rows = [json.loads(row) for row in path.read_text().splitlines()]
            self.assertEqual([(r["event"], r["status"], r["submitted"]) for r in rows], [("RESULT", "BLOCKED", False)])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with patch.object(check.sys, "stderr", io.StringIO()), patch.object(check, "run") as run:
                self.assertEqual(check.main(["--output", str(path)]), 2)
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
