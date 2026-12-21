"""Regression for a disappearing device with the xrdp connection still active."""
import contextlib
import errno
import io
import struct
import unittest
from unittest.mock import Mock, patch

import check_disconnect as probe

class DisconnectTest(unittest.TestCase):
    def simulate(self, event, old_handle):
        channel = Mock()
        channel.read.side_effect = (struct.pack("=I", 1), struct.pack("=I", event))
        session = Mock()
        session.open_info.return_value = channel
        node = Mock()
        node.__truediv__ = Mock(return_value=Mock(read_text=Mock(return_value="3")))
        node.exists.return_value = False
        path = Mock()
        path.open.return_value = contextlib.nullcontext(Mock())

        def feature(fd, req, data, mutate):
            if feature.issued:
                if old_handle:
                    return 9
                raise OSError(errno.ENODEV, "device gone")
            feature.issued = True
            data[2] = 5
            return 9

        feature.issued = False
        stamps = iter(("2026-12-10T12:00:00+00:00", "2026-12-10T12:00:01+00:00"))
        def utc():
            value = next(stamps)
            self.assertEqual(value.endswith("01+00:00"), feature.issued)
            return value
        with contextlib.ExitStack() as stack:
            for name in ("require_owner_session","check_owner"):
                stack.enter_context(patch.object(probe, name))
            for name, value in (("locate",node),("hidraw_for",path),("CurrentSession",session)):
                stack.enter_context(patch.object(probe,name,return_value=value))
            stack.enter_context(patch.object(probe.os,"getuid",return_value=1001))
            stack.enter_context(patch.object(probe.os,"geteuid",return_value=1001))
            stack.enter_context(patch.object(probe.fcntl,"ioctl",side_effect=feature))
            stack.enter_context(patch.object(probe.subprocess,"run",return_value=Mock(returncode=0)))
            stack.enter_context(patch.object(probe, "utc", side_effect=utc))
            result = probe.observe()
            self.assertEqual(result["started_utc"], "2026-12-10T12:00:00+00:00")
            self.assertEqual(result["disconnect_requested_utc"], "2026-12-10T12:00:01+00:00")
            return result

    def test_device_loss_alone_fails(self):
        self.assertEqual(self.simulate(1, False)["status"], "FAIL")

    def test_still_usable_handle_fails(self):
        self.assertEqual(self.simulate(0, True)["status"], "FAIL")

    def test_both_events_required(self):
        self.assertEqual(self.simulate(0, False)["status"], "PASS")

    def test_blocked_returns_failure(self):
        with patch.object(probe.sys, "argv", ["check"]), patch.object(probe, "observe", side_effect=ValueError), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(probe.main(), 1)
