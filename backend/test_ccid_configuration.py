"""Exercise configuration-time CCID synchronization over the USB/IP socket."""
import asyncio
import hashlib
import socket
import struct
import unittest

from backend import test_usbip_backend as usb
from backend import ts_urb as ts
from backend.usbip_backend import CcidProfile, serve_usbip


OUT, IN = 0x02, 0x83
# Interface number, class, subclass, protocol, and descriptors in USB wire order.
INTERFACES = ((0, 3, 1, 1, ((0x81, 3),)),
              (1, 3, 0, 0, ((0x01, 3), (0x82, 3))),
              (2, 11, 0, 0, ((IN, 2), (OUT, 2), (0x84, 3))))
DEVICE = bytes.fromhex("12 01 00 02 00 00 00 40 50 10 07 04 00 01 00 00 00 01")


def descriptors():
    parts = bytearray()
    for number, cls, sub, proto, endpoints in INTERFACES:
        parts.extend((9, 4, number, 0, len(endpoints), cls, sub, proto, 0))
        for address, kind in endpoints:
            parts.extend((7, 5, address, kind, 64, 0, 1))
    return bytes((9, 2, 9 + len(parts), 0, len(INTERFACES), 1, 0, 128, 50)) + parts


CFG = descriptors()
PROFILE = CcidProfile((0x1050, 0x0407), hashlib.sha256(DEVICE).digest(), hashlib.sha256(CFG).digest(), 2)


def selected_reply(handles, interface=None, zero=False):
    selected = [] if zero else [i for i in INTERFACES if interface is None or i[0] == interface]
    body = struct.pack("<II", 0 if zero else 0x5494, len(selected)) if interface is None else b""
    for number, cls, sub, proto, endpoints in selected:
        body += struct.pack("<HBBBBBBII", 16 + 20*len(endpoints), number, 0, cls, sub, proto, 0,
                            0x100 + number, len(endpoints))
        for ep, typ in endpoints:
            body += struct.pack("<HBBIIII", 64, ep, 1, typ, handles[ep], 0xffff, 0)
    return usb.result(ts_result=struct.pack("<HHI", 8+len(body), 0, 0) + body)


class ConfigureCcid(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.loop = asyncio.get_running_loop()
        self.link = usb.Link()
        self.link.configs = (CFG,)
        self.link.vid_pid = PROFILE.vid_pid
        self.link.device_descriptor = DEVICE
        self.handles = {address: 0xabe100f0-index for index,(address,_) in enumerate(
            ep for iface in INTERFACES for ep in iface[-1])}
        self.host, self.target = socket.socketpair()
        self.host.setblocking(False)
        self.service = None
        self.sequence = 0

    def start(self, profile=PROFILE):
        self.service = asyncio.create_task(serve_usbip(self.target, usb.VID_DEVID, self.link, ccid_profile=profile))

    async def asyncTearDown(self):
        self.host.close()
        if self.service is None:
            self.target.close()
        elif not self.service.done():
            await asyncio.wait_for(self.service, 2)

    async def readn(self, size):
        data = bytearray()
        async with asyncio.timeout(2):
            while len(data) < size:
                part = await self.loop.sock_recv(self.host, size - len(data))
                self.assertTrue(part)
                data.extend(part)
        return bytes(data)

    async def ack(self, seq, status=0, command=3):
        self.assertEqual(await self.readn(48), struct.pack(">5Iii20x", command, seq, 0, 0, 0, status, 0))

    async def select(self, value=1, interface=False):
        self.sequence += 1
        setup = struct.pack("<BBHHH", 1 if interface else 0, 11 if interface else 9,
                            value, 2 if interface else 0, 0)
        await self.loop.sock_sendall(self.host, usb.submit(self.sequence, 0, 0, 0, setup))
        return self.sequence

    async def take(self, expected, pipe=None):
        raw, size, data, reply = await asyncio.wait_for(self.link.calls.get(), 2)
        length, fn, request = struct.unpack_from("<HHI", raw)
        self.assertEqual((fn, size, data), (expected, 0, None))
        if pipe is not None:
            self.assertEqual((length, raw[8:]), (12, struct.pack("<I", self.handles[pipe])))
        return request, reply

    async def start_resets(self):
        seq = await self.select()
        request, response = await self.take(0)
        response.set_result(selected_reply(self.handles))
        out_id, out = await self.take(0x001e, OUT)
        self.assertGreater(out_id, request)
        return seq, out_id, out

    async def configure(self):
        seq, out_id, out = await self.start_resets()
        out.set_result(usb.result(ts_result=struct.pack("<HHI",8,0,0)))
        in_id, inside = await self.take(0x001e, IN)
        self.assertGreater(in_id, out_id)
        inside.set_result(usb.result(ts_result=struct.pack("<HHI",8,0,0)))
        await self.ack(seq)

    async def test_initial_and_repeated_configuration_use_new_handles(self):
        self.start()
        await self.configure()
        self.handles = {ep: h+1000 for ep, h in self.handles.items()}
        await self.configure()
        seq = await self.select(0, interface=True)
        _, answer = await self.take(1)
        answer.set_result(selected_reply(self.handles, interface=2))
        await self.ack(seq)
        seq = await self.select(0)
        _, answer = await self.take(0)
        answer.set_result(selected_reply({}, zero=True))
        await self.ack(seq)
        await self.loop.sock_sendall(self.host, usb.submit(44,0,OUT,1,body=b"x"))
        await self.ack(44,-32)
        self.assertTrue(self.link.calls.empty())

    async def test_existing_submit_and_new_io_cannot_cross_selection(self):
        self.start()
        await self.configure()
        await self.loop.sock_sendall(self.host, usb.submit(40,1,3,1))
        _,_,_,open_read = await asyncio.wait_for(self.link.calls.get(), 2)
        seq = await self.select()
        await self.ack(seq, -16)
        open_read.set_result(usb.result())
        await self.ack(40)
        seq, _, out = await self.start_resets()
        await self.loop.sock_sendall(self.host, usb.submit(41,0,OUT,1,body=b"x"))
        await self.ack(41,-16)
        out.set_result(usb.result(ts_result=struct.pack("<HHI",8,0,0)))
        _, inside = await self.take(0x001e, IN)
        await self.loop.sock_sendall(self.host, usb.submit(42,1,3,1))
        await self.ack(42,-16)
        inside.set_result(usb.result(ts_result=struct.pack("<HHI",8,0,0)))
        await self.ack(seq)

    async def test_error_after_first_reset_fails_submit_and_retires_old_generation(self):
        self.start()
        await self.configure()
        seq, _, out = await self.start_resets()
        out.set_result(usb.result(ts_result=struct.pack("<HHI",8,0,0)))
        _, inside = await self.take(0x001e, IN)
        inside.set_result(usb.result(status=0xc0000004, ts_result=struct.pack("<HHI",8,0,0xc0000004)))
        await self.ack(seq,-32)
        with self.assertRaises(ts.BackendError):
            await asyncio.wait_for(self.service,2)
        self.assertEqual(await self.loop.sock_recv(self.host,1),b"")
        self.assertTrue(self.link.closed and self.link.calls.empty())

    async def test_unlink_during_first_reset_stops_even_when_remote_reports_success(self):
        self.start()
        seq, active, out = await self.start_resets()
        await self.loop.sock_sendall(self.host,usb.unlink(55,seq))
        self.assertEqual(await asyncio.wait_for(self.link.cancels.get(),2),active)
        out.set_result(usb.result(ts_result=struct.pack("<HHI",8,0,0)))
        await self.ack(55,-104,command=4)
        with self.assertRaises(ts.BackendError):
            await asyncio.wait_for(self.service,2)
        self.assertTrue(self.link.closed and self.link.calls.empty())

    async def test_configuration_direction_matches_the_kernel_control_pipe(self):
        self.start()
        for seq, setup in ((40, "0009010000000000"), (41, "010b000002000000")):
            await self.loop.sock_sendall(self.host, usb.submit(seq, 1, 0, 0, bytes.fromhex(setup)))
            await self.ack(seq, -71)
        self.assertTrue(self.link.calls.empty())
        await self.configure()

    async def test_config_without_profile_uses_normal_select(self):
        self.start(profile=None)
        seq = await self.select()
        _, reply = await self.take(0)
        reply.set_result(selected_reply(self.handles))
        await self.ack(seq)
        self.assertTrue(self.link.calls.empty())

    async def test_wrong_profile_fails_before_remote_use(self):
        self.link.device_descriptor = DEVICE[:-1]
        self.start()
        with self.assertRaises(ts.BackendError):
            await asyncio.wait_for(self.service,2)
        self.assertTrue(self.link.closed and self.link.calls.empty())
