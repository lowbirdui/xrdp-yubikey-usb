"""Synthetische Protokoll- und Geräteprüfung ohne physisches USB-Gerät."""
import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
import os
import socket
from types import SimpleNamespace
import hashlib
import unittest
from unittest.mock import Mock, patch

from pilot import broker, guard, profiles, supervisor, worker
from pilot.ipc import receive, send
from pilot.binding import Refused
from pilot.profiles import DeviceProfile, YUBIKEY


# Eigenes Testgerät ohne Eingabe, CCID, hidraw oder hiddev. Kein Dienstprofil.
DEVICE = bytes.fromhex("12 01 00 02 00 00 00 40 34 12 78 56 00 01 00 00 00 01")
CONFIG = bytes.fromhex("09 02 19 00 01 01 00 80 32 "
                       "09 04 00 00 01 ff 00 00 00 07 05 81 03 08 00 0a")
SENSOR = DeviceProfile("synthetic-sensor", (0x1234, 0x5678), hashlib.sha256(DEVICE).digest(),
                       hashlib.sha256(CONFIG).digest(), len(CONFIG), False, 0, 0, None, None)


def packet(profile):
    return supervisor.ATTACH.pack(b"A", profile.high_speed, 3, 5,
                                  profile.device_sha256, profile.config_sha256)


class ProfileTest(unittest.TestCase):
    def test_xfce_uses_the_same_profile_with_or_without_legacy_assertion(self):
        from contextlib import redirect_stderr
        import io
        with patch.object(supervisor, "run", return_value=0) as run:
            for args in ([], ["--product", "0407"]):
                self.assertEqual(broker.main(args), 0)
                self.assertEqual(run.call_args.args[1], YUBIKEY.name)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                broker.main(["--product", "5678"])
            self.assertEqual(run.call_count, 2)

    def test_only_real_profile_is_approved(self):
        self.assertEqual(profiles.APPROVED, (YUBIKEY,))
        self.assertIs(profiles.allowed(YUBIKEY.name), YUBIKEY)
        for name in (SENSOR.name, "", "*", "0407", None):
            with self.subTest(name=name), self.assertRaises(Refused):
                profiles.allowed(name)
        with patch.object(profiles, "APPROVED", (YUBIKEY, YUBIKEY)), self.assertRaises(Refused):
            profiles.allowed(YUBIKEY.name)

    def test_node_layout(self):
        self.assertEqual(YUBIKEY.vid_pid, (0x1050, 0x0407))
        self.assertEqual(YUBIKEY.node_kinds, ("usb", "hidraw", "hidraw", "input", "hiddev"))
        self.assertEqual(YUBIKEY.grant_count, 4)
        self.assertEqual((YUBIKEY.keyboard_interface, YUBIKEY.ccid_interface), (0, 2))
        self.assertEqual(SENSOR.node_kinds, ("usb",))
        self.assertEqual(SENSOR.grant_count, 1)

    def test_invalid_profiles(self):
        for change in (dict(name="*"), dict(vid_pid=(True, 1)), dict(vid_pid=(1, 0)),
                       dict(vid_pid=[1, 1]), dict(vid_pid=(1, 0x10000)),
                       dict(keyboard_interface=2), dict(ccid_interface=-1),
                       dict(device_sha256=bytes(31)), dict(config_sha256=bytearray(32)),
                       dict(hidraw_count=3), dict(hiddev_count=-1),
                       dict(high_speed=1), dict(config_length=8)):
            with self.subTest(change=change), self.assertRaises(Refused):
                replace(YUBIKEY, **change)

    def test_descriptor_validation(self):
        self.assertEqual(SENSOR.verify_descriptors(DEVICE, [CONFIG]),
                         (SENSOR.device_sha256, SENSOR.config_sha256))
        for device, configs in ((DEVICE, []), (DEVICE, [CONFIG, CONFIG]),
                                (DEVICE, [bytes(len(CONFIG))]), (DEVICE, [CONFIG[:-1]]),
                                (DEVICE[:-1], [CONFIG]), (bytes(18), [CONFIG]),
                                (DEVICE[:-1] + bytes(1), [CONFIG])):
            with self.subTest(device=device, configs=configs), self.assertRaises(Refused):
                SENSOR.verify_descriptors(device, configs)
        with self.assertRaises(Refused):
            replace(SENSOR, vid_pid=(0x1050, 0x0407)).verify_descriptors(DEVICE, [CONFIG])

    def test_profile_cross_assignment_and_speed(self):
        for selected, foreign in ((SENSOR, YUBIKEY), (YUBIKEY, SENSOR)):
            facts = supervisor.check_packet(packet(selected), selected)
            self.assertEqual(facts["device_sha256"], selected.device_sha256.hex())
            for wrong in (foreign, replace(selected, high_speed=True)):
                with self.assertRaises(Refused):
                    supervisor.check_packet(packet(wrong), selected)


class WorkerProfileTest(unittest.IsolatedAsyncioTestCase):
    def test_xfce_requires_evdev_for_the_teardown_watch(self):
        with self.assertRaisesRegex(Refused, "xfce-keyboard-watch-required"):
            broker.Xfce().attachment(SENSOR)
        with patch.object(guard, "restrict") as restrict:
            for name, fd in ((SENSOR.name, "0"), ("unknown", "5"), (YUBIKEY.name, "0")):
                with self.subTest(name=name), self.assertRaises(Refused):
                    guard.run_guard(["3", "4", fd, "6", "7", name])
            with patch.object(profiles, "APPROVED", (YUBIKEY, SENSOR)), \
                    self.assertRaisesRegex(Refused, "unexpected-keyboard-binding"):
                guard.run_guard(["3", "4", "5", "6", "7", SENSOR.name])
            restrict.assert_not_called()

    async def test_unapproved_device_stops_before_ipc(self):
        with patch.object(worker, "restrict") as restrict, self.assertRaises(Refused):
            await worker.run_worker(["1", "2", "3", "4", "session-1.scope", SENSOR.name], Mock())
        restrict.assert_not_called()

    def test_only_fixed_transport_diagnostics(self):
        for reason in ("session-changed", "device-channel-ended", "unselected-device",
                       "control-change-or-extra-device", "close-ack-unavailable", "transfer-interrupted"):
            self.assertEqual(worker.transport_reason(reason), reason)
        for reason in ("", "USB data", "unselected-device\npath", "/tmp/input"):
            self.assertEqual(worker.transport_reason(reason), "transport-error")

    async def check_discovery_refused(self, open_link, error, reason):
        from transport import session_transport

        libc = Mock()
        libc.prctl.return_value = 0
        emit = Mock()
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right, patch.object(worker, "restrict"), patch.object(worker.ctypes, "CDLL", return_value=libc), \
                patch.object(session_transport, "open_device", open_link):
            args = [str(os.getppid()), str(right.detach()), "1001", "5", "session-2.scope", YUBIKEY.name]
            with self.assertRaises(error):
                await asyncio.wait_for(worker.run_worker(args, emit), 3)
            self.assertEqual(receive(left), (b"control-ready", None))
            # A rejected offer must not send ATTACH or a terminal record.
            self.assertEqual(left.recv(32), b"")
            emit.assert_called_once_with("device-discovery-ended", reason=reason)

    async def test_discovery_timeout_without_attach(self):
        @asynccontextmanager
        async def timeout(*args, **kwargs):
            kwargs["on_control_ready"]()
            raise TimeoutError("private test detail")
            yield

        await self.check_discovery_refused(timeout, TimeoutError, "discovery-timeout")

    async def test_rejected_offer_never_sends_a_release_record(self):
        device = DEVICE[:8] + bytes.fromhex("50 10 07 04") + DEVICE[12:]
        for acknowledged in (True, False):
            for config, reason in ((CONFIG, "descriptor-layout-mismatch"),
                                   (bytes(YUBIKEY.config_length), "descriptor-hash-mismatch")):
                with self.subTest(acknowledged=acknowledged, reason=reason):
                    closed = Mock()

                    @asynccontextmanager
                    async def rejected(vid_pid, **kwargs):
                        kwargs["on_control_ready"]()
                        try:
                            yield SimpleNamespace(vid_pid=vid_pid, high_speed=False,
                                                  device_descriptor=device, configs=(config,),
                                                  close_acknowledged=acknowledged, reason=None)
                        finally:
                            closed()

                    await self.check_discovery_refused(rejected, Refused, reason)
                    closed.assert_called_once_with()

    async def test_same_worker_for_keyboard_and_non_keyboard_profiles(self):
        from backend import usbip_backend
        from transport import session_transport
        for profile in (SENSOR, replace(SENSOR, name="synthetic-keyboard", hidraw_count=2,
                                        keyboard_interface=0, ccid_interface=2, hiddev_count=1)):
            with self.subTest(profile=profile.name):
                await self.exchange(profile, usbip_backend, session_transport)
                await self.exchange(profile, usbip_backend, session_transport, "device-channel-ended")

    async def exchange(self, profile, backend, transport, reason=None):
        @asynccontextmanager
        async def open_link(vid_pid, *, timeout, connect_factory, on_control_ready):
            self.assertEqual(vid_pid, profile.vid_pid)
            self.assertTrue(callable(connect_factory))
            on_control_ready()
            yield SimpleNamespace(vid_pid=vid_pid, high_speed=False, device_descriptor=DEVICE,
                                  configs=(CONFIG,), control=SimpleNamespace(wire_id=3),
                                  device=SimpleNamespace(wire_id=5), close_acknowledged=not reason, reason=reason)

        authorized = asyncio.Event()

        def observed_receive(*args, **kwargs):
            record = receive(*args, **kwargs)
            if record == (b"nodes-authorized", None):
                authorized.set()
            return record

        async def serve(kernel, devid, link, *, before_input, ccid_profile):
            self.assertEqual(devid, 19)
            if profile.keyboard_interface is None:
                self.assertIsNone(ccid_profile)
                with self.assertRaisesRegex(Refused, "unexpected-keyboard"):
                    await before_input(129)
            else:
                self.assertEqual(ccid_profile.interface, profile.ccid_interface)
                self.assertEqual(ccid_profile.vid_pid, profile.vid_pid)
                await before_input(129)
            # Das synthetische Gerät bleibt bis zur IPC-Bestätigung verbunden.
            # Sonst verwirft der Kernel beim Socket-Abbau die ungelesene Nachricht.
            await authorized.wait()
            kernel.sendall(b"ok")

        libc = Mock()
        libc.prctl.return_value = 0
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        app, kernel = socket.socketpair()
        with left, right, app, kernel, patch.object(profiles, "APPROVED", (profile,)), \
                patch.object(worker, "receive", observed_receive), patch.object(worker, "restrict"), \
                patch.object(worker.ctypes, "CDLL", return_value=libc), \
                patch.object(transport, "open_device", open_link), patch.object(backend, "serve_usbip", serve):
            args = [str(os.getppid()), str(right.detach()), "1001", "5", "session-2.scope", profile.name]
            async with asyncio.timeout(3), asyncio.TaskGroup() as group:
                emit = Mock()
                group.create_task(worker.run_worker(args, emit))
                await worker.readable(left)
                self.assertEqual(receive(left), (b"control-ready", None))
                await worker.readable(left)
                self.assertEqual(receive(left), (packet(profile), None))
                send(left, b"V" + (19).to_bytes(4, "big"), kernel.fileno())
                send(left, b"nodes-authorized")
                await worker.readable(app)
                self.assertEqual(app.recv(2), b"ok")
                await worker.readable(left)
                self.assertEqual(receive(left), (b"close-unconfirmed" if reason else b"close-ack", None))
                if reason:
                    emit.assert_called_once_with("device-transport-ended", reason=reason)
                else:
                    emit.assert_not_called()
