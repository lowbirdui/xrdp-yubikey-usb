"""Synthetic wire and stream checks for descriptor_probe, with no RDP or USB endpoint."""
import io
import socket
import struct
from contextlib import ExitStack
import threading
import time
import unittest
from unittest.mock import patch

from backend import ts_urb
from transport import descriptor_probe as probe
from transport.rdpeusb import PROXY, ProbeError, configuration, device_offer, words
from transport.session_transport import DeviceLink
from transport.test_session_transport import discovery_channels


class Scripted:
    def __init__(self, inbound=b""):
        self.data = io.BytesIO(inbound)

    def read(self, length):
        data = self.data.read(length)
        if len(data) != length:
            raise ProbeError("channel-closed")
        return data


def offer(hw=r"USB\VID_1050&PID_0407"):
    data = words(PROXY | 1, 0, 0x101, 1, 5)
    for value in ("local-test\0", hw + "\0\0", "USB\\COMPOSITE\0\0", "local-test\0"):
        data += words(len(value)) + value.encode("utf-16-le")
    return data + words(28, 2, 0x600, 0x200, 0, 0, 0)


CONFIG = bytes.fromhex("09 02 19 00 01 01 00 80 32 "
                       "09 04 00 00 01 03 00 00 00 "
                       "07 05 81 03 08 00 0a")

YUBIKEY = (0x1050, 0x0407)


class Wire(unittest.TestCase):
    def test_whole_device_and_one_product_only(self):
        self.assertEqual(device_offer(Scripted(offer()).read, YUBIKEY), 5)
        for hw in (r"USB\VID_1050&PID_0406", r"USB\VID_1050&PID_0407&MI_01",
                   r"USB\VID_1000&PID_0407", "USB\\VID_1050&PID_0407\0USB\\VID_1234&PID_0407"):
            with self.subTest(hw=hw), self.assertRaises(ProbeError):
                device_offer(Scripted(offer(hw)).read, YUBIKEY)

    def test_explicit_other_vendor_matches_only_its_offer(self):
        selected = (0x1234, 0xabcd)
        hw = "USB\\VID_1234&PID_ABCD&REV_0001\0USB\\VID_1234&PID_abcd"
        self.assertEqual(device_offer(Scripted(offer(hw)).read, selected), 5)
        for mismatch in ((0x1050, selected[1]), (selected[0], 0x0407)):
            with self.subTest(mismatch=mismatch):
                with self.assertRaisesRegex(ProbeError, "unselected-device"):
                    device_offer(Scripted(offer(hw)).read, mismatch)

    def test_invalid_identity_rejected_before_io(self):
        for invalid in (None, 0x0407, list(YUBIKEY), (), (1,), (1, 2, 3),
                        (True, 1), (1, False), (1.0, 2), ("*", 1), (1, None),
                        (0, 1), (1, 0), (-1, 1), (1, -1), (65536, 1), (1, 65536)):
            with self.subTest(invalid=invalid):
                ch = Scripted()
                with self.assertRaisesRegex(ProbeError, "invalid-vid-pid"):
                    device_offer(ch.read, invalid)
                self.assertEqual(ch.data.tell(), 0)

    def test_low_ids_are_valid_after_device_channel_handshake(self):
        for usb_id in (0, 1, 2, 3, 4):
            with self.subTest(usb_id=usb_id):
                data = bytearray(offer())
                struct.pack_into("<I", data, 16, usb_id)
                self.assertEqual(device_offer(Scripted(data).read, YUBIKEY), usb_id)
        data = bytearray(offer())
        struct.pack_into("<I", data, 16, PROXY)
        with self.assertRaisesRegex(ProbeError, "device-interface-id"):
            device_offer(Scripted(data).read, YUBIKEY)

    def test_transport_and_usbip_use_the_same_interface_and_packet_size(self):
        for size in (0, 0x0800, 0x1000, 8, 0x0808):
            with self.subTest(size=size):
                raw = CONFIG[:22] + struct.pack("<H", size) + CONFIG[24:]
                if size & 0x7ff:
                    interface = ts_urb.Configuration(raw).defaults()[0]
                    self.assertEqual(interface.endpoints[0x81][1], size)
                    self.assertEqual(configuration(raw)["interfaces"][0]["class"], interface.class_code)
                else:
                    with self.assertRaisesRegex(ts_urb.BackendError, "endpoint-address-or-size"):
                        ts_urb.Configuration(raw)
                    with self.assertRaisesRegex(ProbeError, "endpoint-address-or-size"):
                        configuration(raw)

    def test_embedded_lengths_and_missing_endpoints(self):
        for loc, val in ((2, 24), (4, 2), (9, 0), (13, 2), (18, 8), (20, 0x80), (22, 0)):
            with self.subTest(loc=loc), self.assertRaises(ProbeError):
                raw = bytearray(CONFIG)
                raw[loc] = val
                configuration(raw)


class Sockets(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()
        self.addCleanup(self.left.close)
        self.addCleanup(self.right.close)
        self.ch = probe.StatusChannel(self.left, time.monotonic() + 2)

    def test_fragmented_reads_do_not_consume_following_frame(self):
        def send():
            self.right.sendall(b"01")
            time.sleep(0.02)
            self.right.sendall(b"23456")
        thread = threading.Thread(target=send)
        thread.start()
        self.addCleanup(thread.join)
        self.assertEqual(self.ch.read(4), b"0123")
        self.assertEqual(self.ch.read(3), b"456")

    def test_eof_and_deadline(self):
        self.ch.deadline = time.monotonic() + 0.02
        with self.assertRaisesRegex(ProbeError, "deadline"):
            self.ch.read(1)
        self.ch.deadline = time.monotonic() + 1
        self.right.close()
        with self.assertRaisesRegex(ProbeError, "channel-closed"):
            self.ch.read(1)

    def test_status_observer_can_only_request_private_session_info(self):
        session = object.__new__(probe.CurrentSession)
        with ExitStack() as stack:
            session.stack = stack
            session.deadline = time.monotonic() + 2
            self.right.sendall(bytes(4) + struct.pack("=I", 1))
            with patch.object(session, "verified_socket", return_value=self.left):
                self.assertEqual(session.open_info().read(4), struct.pack("=I", 1))
            self.assertEqual(self.right.recv(384), struct.pack("=III372s", 1, 0x78726470, 0, b""))
            self.assertFalse(hasattr(session, "open"))

    def test_replaced_peer_closes_socket(self):
        session = object.__new__(probe.CurrentSession)
        session.peer_pid, session.deadline, session.endpoint = 42, time.monotonic() + 2, "fixture"
        with patch.object(probe.socket, "AF_UNIX", 1, create=True), patch.object(probe.socket, "socket") as make, \
                patch.object(session, "verify_peer", return_value=43):
            with self.assertRaisesRegex(ProbeError, "chansrv-replaced"):
                session.verified_socket()
            make.return_value.close.assert_called_once_with()


class FramedProbe(unittest.IsolatedAsyncioTestCase):
    async def run_probe(self, channels):
        report = {"observed": []}
        with patch.object(probe, "CurrentSession") as session, \
                patch.object(DeviceLink, "endpoint", side_effect=channels) as endpoint:
            await probe.probe(0x0407, 1, report)
            self.assertEqual([x.args[0] for x in endpoint.await_args_list], ["info", "control", "device"])
            self.assertTrue(all(x.args[1] is session.return_value.bound_endpoint for x in endpoint.await_args_list))
        return report

    async def test_same_framed_handshake_and_descriptor_requests(self):
        channels = discovery_channels(YUBIKEY, YUBIKEY)
        report = await self.run_probe(channels)
        self.assertEqual(report["descriptors"]["vid_pid"], "1050:0407")
        self.assertEqual(report["descriptors"]["configurations"][0]["bytes"], 18)
        self.assertEqual(report["stage"], "local-channel-handles-closed")
        handshake = (words(0, 0, 0x100, 1), words(0, 0, 1),
                     words(PROXY | 2, 0, 0x100, 1, 0, 0), words(PROXY | 2, 0, 1))
        for ch in channels[1:]:
            self.assertEqual(ch.writer.packets[:4], [words(len(p)) + p for p in handshake])
            self.assertEqual(ch.writer.packets[-1], words(0))
        self.assertEqual(channels[2].writer.packets[5], words(32) + bytes.fromhex(
            "05000040 00000000 05010000 0c000000 0c000b00 01000000 00010000 12000000"))

    async def test_close_confirmation_is_required(self):
        channels = discovery_channels(YUBIKEY, YUBIKEY)
        ch = channels[2]
        write = ch.writer.write
        ch.writer.write = lambda data: ch.reader.feed_eof() if data == bytes(4) else write(data)
        with self.assertRaisesRegex(ProbeError, "close-ack-unavailable"):
            await self.run_probe(channels)

    async def test_no_retry_with_legacy_protocol(self):
        channels = discovery_channels(YUBIKEY, (0x1234, 0x0407))
        with self.assertRaisesRegex(ProbeError, "device-identity"):
            await self.run_probe(channels)

    async def test_malformed_completion_aborts_discovery(self):
        for offset, value in ((0, 0), (8, 0x100), (12, 42), (16, 0),
                              (20, 7), (24, 1), (28, 1), (32, 19)):
            with self.subTest(offset=offset):
                def malformed(req, data):
                    packet = bytearray(words(PROXY | 0x100, 0, 0x101, req, 8, 8, 0, 0, len(data)) + data)
                    struct.pack_into("<I", packet, offset, value)
                    return packet
                with self.assertRaises(ProbeError):
                    await self.run_probe(discovery_channels(YUBIKEY, YUBIKEY, reply=malformed))


if __name__ == "__main__":
    unittest.main()
