"""Local stream tests for the framed transport and its USB/IP consumer."""
import asyncio
import socket
import struct
import unittest

from transport import rdpeusb as usb
from transport.session_transport import DeviceLink, Framed, MAX_PENDING, parse_completion


class Writer:
    def __init__(self):
        self.packets = []
        self.end = False

    def write(self, data):
        self.packets.append(data)

    async def drain(self):
        pass

    def is_closing(self):
        return self.end

    def close(self):
        self.end = True

    async def wait_closed(self):
        pass


def channel():
    return Framed(asyncio.StreamReader(), Writer())


def urb(req, function):
    return struct.pack("<HHI", 8, function, req)


def completion(req, payload):
    return usb.words(usb.PROXY | usb.CALLBACK, 0, 0x101, req, 8, 8, 0, 0, len(payload)) + payload


class AsyncTransport(unittest.IsolatedAsyncioTestCase):
    async def test_close_only_after_both_explicit_acknowledgements(self):
        for device_reply, control_reply, expected in ((b"", bytes(4), False),
                                                       (bytes(4), b"", False),
                                                       (bytes(4), bytes(4), True)):
            with self.subTest(expected=expected):
                link = DeviceLink(.2)
                link.device, link.control = channel(), channel()
                link.endpoints = [link.control, link.device]
                for ch, response in ((link.device, device_reply), (link.control, control_reply)):
                    ch.reader.feed_data(response)
                    ch.reader.feed_eof()
                await link.close()
                self.assertEqual(link.close_acknowledged, expected)
                self.assertTrue(link.closed.is_set())

    async def test_split_frame_preserves_cursor_across_cancel(self):
        ch = channel()
        ch.reader.feed_data(usb.words(4) + b"x")
        pending = asyncio.create_task(ch.read())
        await asyncio.sleep(0)
        pending.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await pending
        ch.reader.feed_data(b"yzz" + usb.words(0))
        await ch.close_ack()

    async def test_irq_may_wait_past_normal_control_deadline(self):
        link = DeviceLink(.01)
        link.device, link.usb_id = channel(), 2
        link.endpoints.append(link.device)
        link.watchers.append(asyncio.create_task(link.pump()))
        req = link.allocate_request_id()
        transfer = asyncio.create_task(link.transfer(urb(req, 9), 8, None))
        await asyncio.sleep(.035)
        self.assertFalse(transfer.done())
        await link.cancel(req)
        reply = completion(req, b"abc")
        link.device.reader.feed_data(usb.words(len(reply)) + reply)
        self.assertEqual((await transfer).data, b"abc")
        self.assertEqual(link.device.writer.packets[-1][4:], usb.words(usb.PROXY | 2, 0, 0x100, req))
        await link.close()

    async def test_abandoned_local_requests_do_not_exhaust_link(self):
        link = DeviceLink(.1)
        for _ in range(3 * MAX_PENDING):
            req = link.allocate_request_id()
        self.assertEqual(req, 3 * MAX_PENDING)
        self.assertLessEqual(len(link.issued), MAX_PENDING)

    async def test_cancelled_usbip_submit_still_waits_for_peer_close(self):
        link = DeviceLink(.4)
        link.device, link.control, link.usb_id = channel(), channel(), 3
        link.endpoints = [link.control, link.device]
        link.watchers.append(asyncio.create_task(link.pump()))
        pending = asyncio.create_task(link.transfer(urb(link.allocate_request_id(), 9), 64, None))
        await asyncio.sleep(0)
        pending.cancel()
        async with asyncio.timeout(.3):
            while link.device.writer.packets[-1] != usb.words(0):
                await asyncio.sleep(0)
            self.assertFalse(link.close_acknowledged)
            link.device.reader.feed_data(usb.words(0))
            while not link.control.writer.packets:
                await asyncio.sleep(0)
            link.control.reader.feed_data(usb.words(0))
            with self.assertRaises(asyncio.CancelledError):
                await pending
        self.assertTrue(link.close_acknowledged)
        self.assertEqual(link.pending, {})

    async def test_disconnect_completes_pending_waiter(self):
        link = DeviceLink(.1)
        link.device, link.usb_id = channel(), 0
        link.endpoints.append(link.device)
        link.watchers.append(asyncio.create_task(link.pump()))
        req = link.allocate_request_id()
        pending = asyncio.create_task(link.transfer(urb(req, 9), 64, None))
        await asyncio.sleep(0)
        link.device.reader.feed_eof()
        await asyncio.wait_for(link.wait_closed(), .2)
        with self.assertRaises(usb.ProbeError):
            await pending
        await link.close()
        self.assertEqual(link.pending, {})

    async def test_out_of_order_completions_keep_their_request(self):
        link = DeviceLink(.4)
        link.device, link.usb_id = channel(), 2
        link.watchers.append(asyncio.create_task(link.pump()))
        tasks = [asyncio.create_task(link.transfer(urb(link.allocate_request_id(), 9), 8, None))
                 for _ in range(2)]
        await asyncio.sleep(0)
        replies = [completion(2, b"two"), completion(1, b"one")]
        wire = b"".join(usb.words(len(msg)) + msg for msg in replies)
        link.device.reader.feed_data(wire[:5])
        link.device.reader.feed_data(wire[5:])
        self.assertEqual([r.data for r in await asyncio.gather(*tasks)], [b"one", b"two"])
        await link.close()

    async def test_foreign_completion_closes_device_link(self):
        link = DeviceLink(.1)
        link.device = channel()
        packet = completion(42, b"no")
        link.device.reader.feed_data(usb.words(len(packet)) + packet)
        await link.pump()
        self.assertEqual(link.reason, "unknown-request")

    async def test_malformed_result_header(self):
        raw = bytearray(completion(1, b"ok"))
        struct.pack_into("<H", raw, 20, 7)
        with self.assertRaisesRegex(usb.ProbeError, "completion-result-header"):
            parse_completion(raw, usb.CALLBACK)
