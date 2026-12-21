"""Exercise an idle interrupt transfer with the installed chansrv and a local DVC peer."""
import argparse
import asyncio
import struct
import time

from backend import ts_urb, usbip_backend
from transport import check_chansrv as native
from transport import rdpeusb as usb
from transport.session_transport import DeviceLink, Framed


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


async def traffic(local, rdp, channel_id, idle_seconds, wlup):
    local.setblocking(False)
    reader, writer = await asyncio.open_unix_connection(sock=local)
    link = DeviceLink(.4)
    link.device = Framed(reader, writer)
    link.usb_id = 0
    pump = asyncio.create_task(link.pump())
    transfers = []

    async def completed(task):
        # Only the test peer has a deadline. An idle device may keep IRQ-IN open.
        async with asyncio.timeout(4):
            return await asyncio.shield(task)

    def next_packet():
        frame = native.message(rdp, 18)
        channel, size = struct.unpack_from("<II", frame)
        expect(channel == channel_id and len(frame) == 8 + size, "unexpected-native-frame")
        return frame[8:]

    def result(request, function, status, hresult, count, data=b""):
        # A completion is a PROXY call on the callback. Its header MessageId
        # can differ from the original call. RequestId identifies the URB.
        frame = usb.words(usb.PROXY | link.callback, 37, function, request, 8, 8,
                          status, hresult, count) + data
        rdp.sendall(native.client_data(channel_id, frame, wlup=wlup))

    async def start(handle, count, data=None):
        request = link.allocate_request_id()
        urb = ts_urb.bulk(request, handle, 3 if data is None else 0)
        task = asyncio.create_task(link.transfer(urb, count, data))
        transfers.append(task)
        packet = await asyncio.to_thread(next_packet)
        interface, _, function, size = struct.unpack_from("<4I", packet)
        expect((interface, function, size) ==
               (usb.PROXY, 0x105 if data is None else 0x106, len(urb)), "transfer-header")
        expect(packet[16:] == urb + usb.words(count) + (data or b""), "transfer-data")
        return request, task

    in_pipe, out_pipe, hid_pipe = 0xffff0002, 0xffff0003, 0xffff0004
    try:
        # Keep one IRQ pending while all later URBs complete in different order.
        hid, hid_task = await start(hid_pipe, 64)
        first, read = await start(in_pipe, 50)
        expect(first == 2, "unexpected-initial-request-id")
        result(first, 0x101, 0, 0, 10, b"0123456789")
        expect((await completed(read)).data == b"0123456789", "initial-data")

        for phase in ("immediate", "post-idle"):
            if phase == "post-idle":
                start_idle = time.monotonic()
                print("Starting", idle_seconds, "seconds without traffic.", flush=True)
                await asyncio.sleep(idle_seconds)
                print("Observed idle seconds", round(time.monotonic() - start_idle, 3))
            for iteration in range(3):
                started = time.monotonic()
                request, write = await start(out_pipe, 10, b"x" * 10)
                result(request, 0x102, 0, 0, 10)
                expect((await completed(write)).output_count == 10, "bulk-out-count")

                request, read = await start(in_pipe, 64)
                canceled = phase == "post-idle" and iteration < 2
                if canceled:
                    await link.cancel(request)
                    cancel = await asyncio.to_thread(next_packet)
                    interface, _, function, target = struct.unpack("<4I", cancel)
                    expect((interface, function, target) == (usb.PROXY, 0x100, request), "cancel-target")
                if canceled and iteration == 0:
                    result(request, 0x102, 0xc0010000, 0x800703e3, 0)
                    expect(usbip_backend.linux_status(await completed(read)) == usbip_backend.ECONNRESET,
                           "canceled-transfer-status")
                else:
                    # Includes an original completion that wins a race against cancel.
                    result(request, 0x101, 0, 0, 10, b"1234567890")
                    expect((await completed(read)).data == b"1234567890", "bulk-in-result")
                print(phase, iteration + 1, "local roundtrip ms", round((time.monotonic() - started) * 1000, 3))
        expect(not hid_task.done(), "pending-interrupt-lost")
        result(hid, 0x101, 0, 0, 1, b"x")
        expect((await completed(hid_task)).data == b"x" and not link.pending, "pending-interrupt-completion")
    finally:
        link.abort("offline-test-ended")
        pump.cancel()
        await asyncio.gather(pump, *transfers, return_exceptions=True)
        writer.close()
        await writer.wait_closed()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--idle-seconds", type=int, default=141, choices=(141, 330))
    with native.isolated_server(parser, 237) as (args, stack, api, proc, rdp):
        endpoint, channel_id = native.open_channel(stack, api, proc, rdp, 42)
        asyncio.run(traffic(endpoint, rdp, channel_id, args.idle_seconds, args.wlup))
    print("PASS native framing, pending IRQ, out-of-order callback, cancel and late completion")


if __name__ == "__main__":
    main()
