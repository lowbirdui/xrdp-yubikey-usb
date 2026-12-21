"""Local stream tests for the framed transport and its USB/IP consumer."""
import asyncio
import socket
import struct
import unittest
from unittest.mock import AsyncMock, call, patch

from transport import rdpeusb as usb
from transport.session_transport import DeviceLink, Framed, MAX_PENDING, open_device, parse_completion


YUBIKEY = (0x1050, 0x0407)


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


def discovery_channels(offered, reported, *, reply=completion):
    """Reply on existing framed channels with separate offer and descriptor identities."""
    info, control, device = channel(), channel(), channel()

    def frame(packet):
        return usb.words(len(packet)) + packet

    for wire_id, ch in enumerate((control, device), 1):
        ch.wire_id = wire_id
        ch.reader.feed_data(frame(usb.words(0, 0, 1, 0)) + frame(usb.words(usb.PROXY | 3, 0, 0x100, 1, 0, 0)))
    control.reader.feed_data(frame(usb.words(usb.PROXY | 1, 0, 0x100)))
    hw = f"USB\\VID_{offered[0]:04X}&PID_{offered[1]:04X}\0\0".encode("utf-16-le")
    device.reader.feed_data(frame(usb.words(usb.PROXY | 1, 0, 0x101, 1, 5, 0, len(hw) // 2)
                                  + hw + usb.words(0, 0, 28, 2, 0x600, 0x200, 0, 0, 0)))
    desc = (bytes.fromhex("12 01 00 02 00 00 00 40") + struct.pack("<HH", *reported)
            + bytes.fromhex("00 01 00 00 00 01"))
    cfg = bytes.fromhex("09 02 12 00 01 01 00 80 32 09 04 00 00 00 ff 00 00 00")
    replies = iter((desc, cfg[:9], cfg))

    def responder(ch):
        def write(packet):
            ch.writer.packets.append(packet)
            if packet == usb.words(0):
                ch.reader.feed_data(packet)
            elif ch is device and struct.unpack_from("<I", packet, 12)[0] == 0x105:
                request, = struct.unpack_from("<I", packet, 24)
                device.reader.feed_data(frame(reply(request, next(replies))))
        return write

    control.writer.write = responder(control)
    device.writer.write = responder(device)
    return info, control, device


class AsyncTransport(unittest.IsolatedAsyncioTestCase):
    async def test_no_implicit_display_or_session_fallback(self):
        with self.assertRaises(TypeError):
            async with open_device(YUBIKEY):
                self.fail("missing endpoint factory")
        with self.assertRaisesRegex(usb.ProbeError, "authenticated-endpoints-required"):
            async with open_device(YUBIKEY, connect_factory=None):
                self.fail("empty endpoint factory")

    async def test_invalid_selection_never_connects(self):
        factory = AsyncMock()
        for invalid in (0x0407, None, list(YUBIKEY), (True, 1), (1, 0), (1, 65536)):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(usb.ProbeError, "invalid-vid-pid"):
                    async with open_device(invalid, connect_factory=factory):
                        self.fail("invalid identity")
                with self.assertRaisesRegex(usb.ProbeError, "invalid-vid-pid"):
                    await DeviceLink(1).discover(factory, invalid)
        factory.assert_not_awaited()

    async def test_selection_checks_offer_then_descriptor_on_same_channels(self):
        pair = (0x1234, 0xabcd)
        for chosen, offered, reported, error in (
            (YUBIKEY, YUBIKEY, YUBIKEY, None),
            (pair, pair, pair, None),
            (pair, YUBIKEY, YUBIKEY, "unselected-device"),
            (pair, (0x1050, pair[1]), pair, "unselected-device"),
            (pair, (pair[0], 0x0407), pair, "unselected-device"),
            (pair, pair, (0x1050, pair[1]), "device-identity"),
            (pair, pair, (pair[0], 0x0407), "device-identity"),
        ):
            with self.subTest(chosen=chosen, offered=offered, reported=reported):
                factory = AsyncMock()
                channels = discovery_channels(offered, reported)
                with patch.object(DeviceLink, "endpoint", side_effect=channels) as endpoint:
                    if error:
                        with self.assertRaisesRegex(usb.ProbeError, error):
                            async with open_device(chosen, timeout=1, connect_factory=factory):
                                self.fail("accepted mismatched device")
                    else:
                        async with open_device(chosen, timeout=1, connect_factory=factory) as link:
                            self.assertEqual(link.vid_pid, chosen)
                            self.assertEqual(len(link.configs), 1)
                        self.assertTrue(link.close_acknowledged)
                    self.assertEqual(endpoint.await_args_list, [call(kind, factory)
                                                               for kind in ("info", "control", "device")])
                    reads = [p for p in channels[2].writer.packets if p[12:16] == usb.words(0x105)]
                    self.assertEqual(len(reads), {None: 3, "unselected-device": 0, "device-identity": 1}[error])

    async def test_control_notification_follows_successful_negotiation_only(self):
        for rejected in (False, True):
            marks = []
            link = DeviceLink(1)
            info = channel()
            control = channel()
            control.negotiate = AsyncMock(side_effect=usb.ProbeError("rejected") if rejected else None)
            control.read = AsyncMock(side_effect=EOFError())
            link.endpoint = AsyncMock(side_effect=[info, control])
            try:
                with self.assertRaises((usb.ProbeError, EOFError)):
                    await link.discover(None, YUBIKEY, on_control_ready=lambda: marks.append("ready"))
                self.assertEqual(marks, [] if rejected else ["ready"])
            finally:
                await link.close()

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
