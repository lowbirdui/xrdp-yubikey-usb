"""Synthetic wire and stream checks for descriptor_probe, with no RDP or USB endpoint."""
import io
import socket
import struct
import sys
import threading
import time
import unittest
from unittest.mock import patch

from descriptor_probe import Channel
from rdpeusb import (CALLBACK, PROXY, ProbeError, configuration, descriptor, device_offer,
                     handshake, read_descriptors, words)


class Scripted:
    def __init__(self, inbound=b""):
        self.data = io.BytesIO(inbound)
        self.sent = []

    def read(self, length):
        data = self.data.read(length)
        if len(data) != length:
            raise ProbeError("channel-closed")
        return data

    def send(self, data):
        self.sent.append(data)


def offer(hw=r"USB\VID_1050&PID_0407"):
    data = words(PROXY | 1, 0, 0x101, 1, 5)
    for value in ("local-test\0", hw + "\0\0", "USB\\COMPOSITE\0\0", "local-test\0"):
        data += words(len(value)) + value.encode("utf-16-le")
    return data + words(28, 2, 0x600, 0x200, 0, 0, 0)


def completion(req, payload):
    return words(PROXY | CALLBACK, 0, 0x101, req, 8, 8, 0, 0, len(payload)) + payload


CONFIG = bytes.fromhex("09 02 19 00 01 01 00 80 32 "
                       "09 04 00 00 01 03 00 00 00 "
                       "07 05 81 03 08 00 0a")
DEVICE = bytes.fromhex("12 01 00 02 00 00 00 40 50 10 07 04 00 05 00 00 00 01")


class Wire(unittest.TestCase):
    def test_exact_handshake_wire(self):
        channel = Scripted(words(0, 0, 1, 0, PROXY | 3, 0, 0x100, 1, 0, 0))
        handshake(channel)
        self.assertEqual(channel.sent, [
            words(0, 0, 0x100, 1), words(0, 0, 1),
            words(PROXY | 2, 0, 0x100, 1, 0, 0), words(PROXY | 2, 0, 1)])
        with self.assertRaisesRegex(ProbeError, "capability-response"):
            handshake(Scripted(words(0, 0, 1, 1)))

    def test_whole_device_and_one_product_only(self):
        self.assertEqual(device_offer(Scripted(offer()).read, 0x0407), 5)
        for hw in (r"USB\VID_1050&PID_0406", r"USB\VID_1050&PID_0407&MI_01",
                   r"USB\VID_1000&PID_0407"):
            with self.subTest(hw=hw), self.assertRaises(ProbeError):
                device_offer(Scripted(offer(hw)).read, 0x0407)

    def test_low_ids_are_valid_after_device_channel_handshake(self):
        for usb_id in (0, 1, 2, 3, 4):
            with self.subTest(usb_id=usb_id):
                data = bytearray(offer())
                struct.pack_into("<I", data, 16, usb_id)
                self.assertEqual(device_offer(Scripted(data).read, 0x0407), usb_id)
        data = bytearray(offer())
        struct.pack_into("<I", data, 16, PROXY)
        with self.assertRaisesRegex(ProbeError, "device-interface-id"):
            device_offer(Scripted(data).read, 0x0407)

    def test_coalesced_replies_and_complete_config(self):
        ch = Scripted(completion(1, DEVICE) + completion(2, CONFIG[:9]) + completion(3, CONFIG))
        result = read_descriptors(ch, 5, 0x0407)
        self.assertEqual(result["configurations"][0]["interfaces"][0]["class"], 3)
        self.assertEqual(result["configurations"][0]["bytes"], 25)
        self.assertEqual(ch.sent[0], words(PROXY | 5, 0, 0x101, 1, CALLBACK))
        self.assertEqual(ch.sent[1], bytes.fromhex(
            "05000040 00000000 05010000 0c000000 0c000b00 01000000 00010000 12000000"))
        self.assertEqual(ch.data.read(), b"")

    def test_bad_request_reference_status_lengths(self):
        for offset, new_value in ((0, 0), (8, 0x100), (12, 42), (16, 0),
                                  (20, 7), (24, 1), (28, 1), (32, 19)):
            with self.subTest(offset=offset):
                raw = bytearray(completion(1, DEVICE))
                struct.pack_into("<I", raw, offset, new_value)
                with self.assertRaises(ProbeError):
                    descriptor(Scripted(raw), 5, 1, 1, 0, 18)
        with self.assertRaisesRegex(ProbeError, "channel-closed"):
            descriptor(Scripted(completion(1, DEVICE)[:-1]), 5, 1, 1, 0, 18)

    def test_embedded_lengths_and_missing_endpoints(self):
        for loc, val in ((2, 24), (4, 2), (9, 0), (13, 2), (18, 8), (20, 0x80)):
            with self.subTest(loc=loc), self.assertRaises(ProbeError):
                raw = bytearray(CONFIG)
                raw[loc] = val
                configuration(raw)


class Sockets(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()
        self.addCleanup(self.left.close)
        self.addCleanup(self.right.close)
        self.ch = Channel(self.left, time.monotonic() + 2, [])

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

    def test_session_notification_wins_over_device_bytes(self):
        guard, notify = socket.socketpair()
        self.addCleanup(guard.close)
        self.addCleanup(notify.close)
        self.ch.guards.append(guard)
        self.right.sendall(b"x")
        notify.sendall(b"\0" * 4)
        with self.assertRaisesRegex(ProbeError, "session-change"):
            self.ch.read(1)

    @unittest.skipUnless(sys.platform == "linux", "Fedora/Linux socket queue semantics")
    def test_separate_messages_at_chansrv_sized_receives(self):
        received = []
        def read_peer():
            time.sleep(0.03)
            for _ in range(3):
                received.append(self.right.recv(32768))
        worker = threading.Thread(target=read_peer, daemon=True)
        worker.start()
        for packet in (bytes(12), bytes(24), bytes(32)):
            self.ch.send(packet)
        worker.join(timeout=1)
        self.assertEqual(received, [bytes(12), bytes(24), bytes(32)])

    @unittest.skipUnless(sys.platform == "linux", "Fedora/Linux socket send")
    def test_partial_send_aborts_without_retry(self):
        with patch.object(socket.socket, "send", return_value=2) as send:
            with self.assertRaisesRegex(ProbeError, "partial-send"):
                self.ch.send(bytes(12))
            send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
