"""Synthetische Wächtertests mit temporärem sysfs und privaten FDs.

Unter Linux mit plasma und pilot im Suchpfad ausführen. Kein VHCI, BPF,
Eingabegerät oder privilegierter Aufruf erforderlich.
"""
from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from pilot import vhci
from pilot.binding import Refused
from pilot.profiles import YUBIKEY
from plasma import guard


CHILD = """
import sys
from dataclasses import replace
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
from plasma import guard
guard.vhci.ROOT = Path(sys.argv[3])
guard.restrict = lambda: None
if sys.argv[-1] == "synthetic":
    sample = replace(guard.profiles.YUBIKEY, name="synthetic", hidraw_count=0,
                     keyboard_interface=None, ccid_interface=None, hiddev_count=0)
    guard.profiles.APPROVED = (sample,)
guard.run_guard(sys.argv[4:])
"""


class GuardTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(vhci, "ROOT", root))
        self.device = root / "usb9/9-2"
        self.device.mkdir(parents=True)
        self.status()

    def status(self, generation=27, busid="9-2"):
        middle = (f"hs 0001 006 002 {generation:08x} 000007 {busid}" if generation
                  else "hs 0001 004 000 00000000 000000 0-0")
        temp = vhci.ROOT / "next"
        temp.write_text("hub port sta spd dev sockfd local_busid\n"
                        "hs 0000 006 002 00000001 000004 9-1\n" + middle + "\n"
                        "hs 0002 006 002 00000003 000006 9-3\n"
                        "ss 0008 004 000 00000000 000000 0-0\n")
        temp.replace(vhci.ROOT / "status")

    def test_exact_arguments_and_distinct_descriptors(self):
        args = ["3", "4", "5", "6", "7", "8", "2", "27"]
        self.assertEqual(guard._arguments(args + [YUBIKEY.name]), (3, 4, 5, 6, 7, 8, 2, 27))
        for bad in (args[:-1], args + ["9"], ["4"] + args[1:], ["2"] + args[1:],
                    args[:-2] + ["4", "27"], args[:-1] + ["0"], args[:-1] + ["+1"],
                    args[:-1] + [str(2**32 - 1)]):
            with self.subTest(bad=bad), self.assertRaises(Refused):
                guard._arguments(bad + [YUBIKEY.name])
        for bad in (args, args + ["unknown"], args[:2] + ["0"] + args[3:] + [YUBIKEY.name]):
            with self.subTest(bad=bad), self.assertRaises(Refused):
                guard._arguments(bad)

    def test_only_keyboardless_profile_accepts_marker_at_index_two(self):
        profile = replace(YUBIKEY, name="synthetic", hidraw_count=0, keyboard_interface=None,
                          ccid_interface=None, hiddev_count=0)
        args = ["3", "4", "0", "6", "7", "8", "2", "27", profile.name]
        with patch.object(guard.profiles, "APPROVED", (profile,)):
            self.assertEqual(guard._arguments(args), (3, 4, 0, 6, 7, 8, 2, 27))
            for index, value in ((0, "0"), (1, "0"), (2, "00"), (2, "5"), (4, "0"), (5, "6"),
                                 (8, YUBIKEY.name)):
                with self.subTest(index=index, value=value), self.assertRaises(Refused):
                    guard._arguments(args[:index] + [value] + args[index+1:])

    def test_generation_and_device_must_agree(self):
        self.assertEqual(guard._device(2, 27), self.device)
        with self.assertRaises(Refused):
            guard._device(2, 28)
        self.status(27, "9-1")
        with self.assertRaises(Refused):
            guard._device(2, 27)
        self.status(None)
        with self.assertRaises(Refused):
            guard._device(2, 27)

    def test_reuse_between_status_reads_is_not_release(self):
        self.device.rmdir()
        with patch.object(vhci, "port_state", side_effect=[vhci.EMPTY, (6, 28, "9-2")]) as status:
            self.assertFalse(guard._removed(2, self.device))
            self.assertEqual([call.args for call in status.call_args_list], [(1,), (1,)])

    def test_missing_status_and_replacement_are_not_release(self):
        self.device.rmdir()
        self.assertFalse(guard._removed(2, self.device))
        self.status(28)
        self.assertFalse(guard._removed(2, self.device))
        status = vhci.ROOT / "status"
        status.write_text("unknown")
        self.assertFalse(guard._removed(2, self.device))
        status.unlink()
        self.assertFalse(guard._removed(2, self.device))
        self.status(None)
        with patch.object(Path, "lstat", side_effect=PermissionError()):
            self.assertFalse(guard._removed(2, self.device))
        self.assertTrue(guard._removed(2, self.device))

    @unittest.skipUnless(hasattr(select, "epoll"), "Linux")
    def test_shutdown_and_both_release_conditions(self):
        for trigger in ("watch", "worker", "broker", "evdev", "term", "pending", "no-input"):
            with self.subTest(trigger=trigger), ExitStack() as stack:
                self.status()
                self.device.mkdir(exist_ok=True)

                def pipe():
                    r, w = os.pipe()
                    return (stack.enter_context(os.fdopen(r, "rb", buffering=0)),
                            stack.enter_context(os.fdopen(w, "wb", buffering=0)))

                broker, end_broker = pipe()
                worker, end_worker = pipe()
                evdev, end_evdev = pipe()
                revoked, notify = pipe()
                ready, ack = pipe()
                held, lease = pipe()  # Letzter Schreib-FD endet mit dem Kind.
                watch = stack.enter_context(select.epoll())
                watch.register(revoked, select.EPOLLIN)
                if trigger == "pending":
                    notify.write(b"X")
                transport, kernel = socket.socketpair()
                stack.enter_context(transport)
                stack.enter_context(kernel)
                kernel.settimeout(3)
                fds = tuple(f.fileno() for f in (broker, worker, evdev, transport, ack, watch))
                name = YUBIKEY.name
                if trigger == "no-input":
                    fds = (*fds[:2], 0, *fds[3:])
                    name = "synthetic"
                child = subprocess.Popen(
                    [sys.executable, "-ISB", "-c", CHILD, str(Path(guard.__file__).resolve().parents[1]),
                     str(Path(vhci.__file__).resolve().parents[1]), str(vhci.ROOT), *map(str, fds), "2", "27", name],
                    pass_fds=(*filter(bool, fds), lease.fileno()), stdin=subprocess.DEVNULL)

                def cleanup():
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=3)

                stack.callback(cleanup)
                ack.close()
                lease.close()
                self.assertTrue(select.select([ready], [], [], 3)[0])
                self.assertEqual(ready.read(1), b"" if trigger == "pending" else b"1")
                if trigger in ("watch", "no-input"):
                    notify.write(b"X")
                elif trigger == "broker":
                    end_broker.close()
                elif trigger == "worker":
                    end_worker.close()
                elif trigger == "evdev":
                    end_evdev.close()
                elif trigger == "term":
                    child.send_signal(signal.SIGTERM)
                # Der eigene Duplikat-FD bleibt offen. EOF beweist shutdown.
                self.assertEqual(kernel.recv(1), b"")
                if trigger in ("watch", "pending", "no-input"):
                    self.assertTrue(select.select([watch], [], [], 0)[0])
                end_evdev.close()
                self.assertFalse(select.select([held], [], [], 0.1)[0])
                if trigger in ("watch", "broker", "term"):
                    self.device.rmdir()
                    self.assertFalse(select.select([held], [], [], 0.1)[0])
                    self.status(None)
                else:
                    self.status(None)
                    self.assertFalse(select.select([held], [], [], 0.1)[0])
                    self.device.rmdir()
                self.assertEqual(child.wait(timeout=3), 0)
                self.assertEqual(held.read(1), b"")
                self.assertEqual(guard._port(1), (6, 1, "9-1"))
                self.assertEqual(guard._port(3), (6, 3, "9-3"))
