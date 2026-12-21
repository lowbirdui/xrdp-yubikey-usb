"""Offline protocol tests with kernel-format requests over real stream sockets."""
import asyncio
import socket
import struct
import unittest
from types import SimpleNamespace

from backend import ts_urb as ts
from backend.usbip_backend import serve_usbip


VID_DEVID = 0x10007
# One HID interrupt IN and one CCID-like bulk OUT endpoint under two interfaces.
CFG = bytes.fromhex("09 02 29 00 02 01 00 80 32 "
                    "09 04 00 00 01 03 01 01 00 07 05 81 03 40 00 04 "
                    "09 04 01 00 01 0b 00 00 00 07 05 02 02 40 00 01")
PIPE_IN, PIPE_OUT = 0x1af00225, 0x99ac0108


def submit(seq, incoming, ep, length, setup=bytes(8), body=b"", flags=0):
    return struct.pack(">6Iiiii8s", 1, seq, VID_DEVID, incoming, ep, flags, length, 0, -1, 0, setup) + body


def unlink(seq, victim):
    return struct.pack(">6I24x", 2, seq, VID_DEVID, 0, 0, victim)


def result(status=0, data=b"", actual=None, ts_result=b""):
    return SimpleNamespace(status=status, hresult=0, data=data,
                           output_count=len(data) if actual is None else actual, ts_result=ts_result)


def config_result(config=CFG):
    body = struct.pack("<II", 0x51512121, 2)
    for num, address, kind, handle in ((0, 0x81, 3, PIPE_IN), (1, 2, 2, PIPE_OUT)):
        # Both fixtures have one nine-byte interface and one seven-byte endpoint per pipe.
        start = 9 + 16 * num
        cls, sub, proto = config[start + 5:start + 8]
        body += struct.pack("<HBBBBBBII", 36, num, 0, cls, sub, proto, 0, 400 + num, 1)
        body += struct.pack("<HBBIIII", 64, address, 1, kind, handle, 65536, 0)
    return struct.pack("<HHI", len(body) + 8, 0, 0) + body


class Link:
    configs = (CFG,)

    def __init__(self):
        self.counter = 40
        self.calls = asyncio.Queue()
        self.cancels = asyncio.Queue()
        self.end = asyncio.Event()
        self.closed = False

    def allocate_request_id(self):
        self.counter += 1
        return self.counter

    async def transfer(self, packet, size, data):
        future = asyncio.get_running_loop().create_future()
        self.calls.put_nowait((packet, size, data, future))
        return await future

    async def cancel(self, req):
        self.cancels.put_nowait(req)

    async def close(self):
        self.closed = True
        self.end.set()

    async def wait_closed(self):
        await self.end.wait()


class UsbipSocketCase(unittest.IsolatedAsyncioTestCase):
    config = CFG
    keyboard_gate = True

    async def asyncSetUp(self):
        self.link = Link()
        self.link.configs = (self.config,)
        self.host, sock = socket.socketpair()
        self.host.setblocking(False)
        self.loop = asyncio.get_running_loop()
        self.gate_entered = asyncio.Event()
        self.gate_open = asyncio.Event()
        self.gate_open.set()

        async def before_input(endpoint):
            self.assertEqual(endpoint, 0x81)
            self.gate_entered.set()
            await self.gate_open.wait()

        gate = before_input if self.keyboard_gate else None
        self.service = asyncio.create_task(serve_usbip(sock, VID_DEVID, self.link, before_input=gate))

    async def asyncTearDown(self):
        self.host.close()
        if not self.service.done():
            await asyncio.wait_for(self.service, 2)
        self.assertTrue(self.link.closed)

    async def send(self, data):
        await self.loop.sock_sendall(self.host, data)

    async def readn(self, size):
        data = bytearray()
        async with asyncio.timeout(2):
            while len(data) < size:
                part = await self.loop.sock_recv(self.host, size - len(data))
                self.assertTrue(part)
                data.extend(part)
        return bytes(data)

    async def ack(self, cmd, seq, rc, count, body=b""):
        expected = struct.pack(">5Iii20x", cmd, seq, 0, 0, 0, rc, count) + body
        self.assertEqual(await self.readn(len(expected)), expected)

    async def take(self):
        return await asyncio.wait_for(self.link.calls.get(), 2)

    async def configure(self):
        await self.send(submit(1, 0, 0, 0, bytes.fromhex("00 09 01 00 00 00 00 00")))
        packet, size, data, answer = await self.take()
        self.assertEqual(struct.unpack_from("<HHI", packet), (len(packet), 0, 41))
        self.assertEqual(packet[8:16], struct.pack("<II", 1, 2))
        self.assertEqual((packet[-len(self.config):], size, data), (self.config, 0, None))
        answer.set_result(result(ts_result=config_result(self.config)))
        await self.ack(3, 1, 0, 0)


class TestVendorInterfaces(UsbipSocketCase):
    """Two class-ff interfaces, no boot keyboard, no CCID profile or vendor-specific hook."""
    config = bytes.fromhex("09 02 29 00 02 01 00 80 32 "
                           "09 04 00 00 01 ff 00 00 00 07 05 81 03 40 00 04 "
                           "09 04 01 00 01 ff 00 00 00 07 05 02 02 40 00 01")
    keyboard_gate = False

    async def test_control_interrupt_bulk_and_unsupported_zero_packet(self):
        await self.configure()
        incoming = bytes.fromhex("c0 11 00 00 00 00 04 00")
        outgoing = bytes.fromhex("40 12 00 00 00 00 03 00")
        for seq, request, expected, size, payload, response in (
            (2, submit(2, 1, 0, 4, incoming), struct.pack("<HHIIII", 28, 0x32, 42, 0, 11, 5000) + incoming,
             4, None, b"read"),
            (3, submit(3, 0, 0, 3, outgoing, b"set"), struct.pack("<HHIIII", 28, 0x32, 43, 0, 8, 5000) + outgoing,
             3, b"set", b""),
            (4, submit(4, 1, 1, 2), struct.pack("<HHIII", 16, 9, 44, PIPE_IN, 3), 2, None, b"in"),
            (5, submit(5, 0, 2, 3, body=b"out"), struct.pack("<HHIII", 16, 9, 45, PIPE_OUT, 0), 3, b"out", b""),
        ):
            with self.subTest(sequence=seq):
                await self.send(request)
                packet, length, data, answer = await self.take()
                self.assertEqual((packet, length, data), (expected, size, payload))
                answer.set_result(result(data=response, actual=size))
                await self.ack(3, seq, 0, size, response)
        await self.send(submit(6, 0, 2, 64, body=bytes(64), flags=0x40))
        await self.ack(3, 6, -95, 0)
        self.assertTrue(self.link.calls.empty())


class TestTranslation(UsbipSocketCase):
    async def test_control_in_and_out_fragmentation(self):
        incoming = bytes.fromhex("a1 01 00 03 01 00 04 00")
        outgoing = bytes.fromhex("21 09 00 03 01 00 03 00")
        first = submit(7, 1, 0, 4, incoming)
        await self.send(first[:9])
        await asyncio.sleep(0)
        await self.send(first[9:] + submit(8, 0, 0, 3, outgoing, b"abc"))
        in_packet, size, payload, first_answer = await self.take()
        self.assertEqual(in_packet, struct.pack("<HHIIII", 28, 0x32, 41, 0, 11, 5000) + incoming)
        self.assertEqual((size, payload), (4, None))
        out_packet, size, payload, second_answer = await self.take()
        self.assertEqual(out_packet, struct.pack("<HHIIII", 28, 0x32, 42, 0, 8, 5000) + outgoing)
        self.assertEqual((size, payload), (3, b"abc"))
        second_answer.set_result(result(actual=3))
        await self.ack(3, 8, 0, 3)
        first_answer.set_result(result(data=b"ok"))
        await self.ack(3, 7, 0, 2, b"ok")

    async def test_distinct_opaque_pipe_handles_and_completion_order(self):
        await self.configure()
        await self.send(submit(3, 1, 1, 5) + submit(4, 0, 2, 3, body=b"abc"))
        a, _, _, ar = await self.take()
        b, size, data, br = await self.take()
        self.assertEqual(a, struct.pack("<HHIII", 16, 9, 42, PIPE_IN, 3))
        self.assertEqual(b, struct.pack("<HHIII", 16, 9, 43, PIPE_OUT, 0))
        self.assertEqual((size, data), (3, b"abc"))
        br.set_result(result(actual=3))
        await self.ack(3, 4, 0, 3)
        ar.set_result(result(data=b"12345"))
        await self.ack(3, 3, 0, 5, b"12345")

    async def test_unlink_waits_for_confirmation_then_suppresses_submit(self):
        await self.configure()
        await self.send(submit(3, 1, 1, 8) + unlink(4, 3))
        _, _, _, answer = await self.take()
        self.assertEqual(await asyncio.wait_for(self.link.cancels.get(), 2), 42)
        with self.assertRaises(TimeoutError):
            await asyncio.wait_for(self.loop.sock_recv(self.host, 1), .03)
        answer.set_result(result(status=0xc0010000))
        await self.ack(4, 4, -104, 0)
        await self.send(unlink(5, 3))
        await self.ack(4, 5, 0, 0)

    async def test_cancel_races_completed_short_transfer(self):
        await self.configure()
        await self.send(submit(7, 1, 1, 8, flags=1) + unlink(8, 7))
        _, _, _, answer = await self.take()
        self.assertEqual(await asyncio.wait_for(self.link.cancels.get(), 2), 42)
        answer.set_result(result(data=b"x"))
        await self.ack(3, 7, -121, 1, b"x")
        await self.ack(4, 8, 0, 0)

    async def test_remote_end_while_idle_or_pending_closes_socket(self):
        await self.configure()
        await self.send(submit(6, 1, 1, 8))
        _, _, _, future = await self.take()
        self.link.end.set()
        await asyncio.wait_for(self.service, 2)
        self.assertTrue(future.cancelled())
        self.assertEqual(await self.loop.sock_recv(self.host, 1), b"")

    async def test_failed_select_does_not_supply_pipe_handles(self):
        await self.send(submit(2, 0, 0, 0, bytes.fromhex("00 09 01 00 00 00 00 00")))
        _, _, _, answer = await self.take()
        answer.set_result(result(status=0xc0000004))
        await self.ack(3, 2, -32, 0)
        await self.send(submit(3, 1, 1, 8))
        await self.ack(3, 3, -32, 0)
        self.assertTrue(self.link.calls.empty())

    async def test_keyboard_gate_delays_data_without_blocking_unlink_or_other_pipes(self):
        self.gate_open.clear()
        await self.configure()
        await self.send(submit(5, 1, 1, 8))
        await asyncio.wait_for(self.gate_entered.wait(), 2)
        self.assertTrue(self.link.calls.empty())
        await self.send(submit(6, 0, 2, 1, body=b'x'))
        _, _, data, answer = await self.take()
        self.assertEqual(data, b'x')
        answer.set_result(result(actual=1))
        await self.ack(3, 6, 0, 1)
        await self.send(unlink(7, 5))
        await self.ack(4, 7, -104, 0)
        self.assertTrue(self.link.cancels.empty())
        await self.send(submit(8, 1, 1, 8))
        self.gate_open.set()
        _, _, _, next_answer = await self.take()
        next_answer.set_result(result(data=b'event'))
        await self.ack(3, 8, 0, 5, b'event')

    async def test_invalid_length_stops_and_closes(self):
        await self.send(submit(2, 1, 1, 2**22))
        with self.assertRaises(ts.BackendError):
            await asyncio.wait_for(self.service, 2)
        self.assertEqual(await self.loop.sock_recv(self.host, 1), b"")


if __name__ == "__main__":
    unittest.main()
