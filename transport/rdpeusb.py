"""Read-only MS-RDPEUSB messages. Each read consumes the exact field length."""
import hashlib
import re
import struct

PROXY = 0x40000000
CALLBACK = 0x100  # Server-owned completion interface on this device channel.


class ProbeError(Exception):
    """Fixed diagnostic codes with no peer or environment text."""


def require(ok, code):
    if not ok:
        raise ProbeError(code)


def words(*values):
    return struct.pack("<" + "I" * len(values), *values)


def unpack(reader, fmt):
    fmt = "<" + fmt
    return struct.unpack(fmt, reader(struct.calcsize(fmt)))


def header(reader, interface, function):
    received_interface, message, received_function = unpack(reader, "III")
    require((received_interface, received_function) == (interface, function), "unexpected-message")
    return message


def handshake(channel):
    channel.send(words(0, 0, 0x100, 1))
    require(unpack(channel.read, "IIII") == (0, 0, 1, 0), "capability-response")
    channel.send(words(0, 0, 1))
    channel.send(words(PROXY | 2, 0, 0x100, 1, 0, 0))
    header(channel.read, PROXY | 3, 0x100)
    require(unpack(channel.read, "III") == (1, 0, 0), "channel-version")
    channel.send(words(PROXY | 2, 0, 1))


def device_offer(reader, expected_pid, observation=None):
    header(reader, PROXY | 1, 0x101)
    count, device = unpack(reader, "II")
    if observation is not None:
        observation.update(num_usb_device=count, upper_bits=device >> 30,
                           low_id_below_five=(device & (PROXY - 1)) < 5)
    require(count == 1 and device < PROXY, "device-interface-id")
    products = set()
    for field in ("instance", "hardware", "compatible", "container"):
        units, = unpack(reader, "I")
        require(units <= 4096, "string-bound")
        raw = reader(units * 2)
        if field == "hardware":
            try:
                ids = raw.decode("utf-16-le")
            except UnicodeError:
                raise ProbeError("hardware-encoding") from None
            require(ids.endswith("\0"), "hardware-termination")
            for item in ids.rstrip("\0").split("\0"):
                match = re.fullmatch(r"USB\\VID_([0-9a-f]{4})&PID_([0-9a-f]{4})(?:&REV_[0-9a-f]{4})?",
                                     item, re.ASCII | re.IGNORECASE)
                require(match is not None, "whole-device-hardware-id")
                products.add((int(match[1], 16), int(match[2], 16)))
    size, bus, usbd, version, hcd, speed, jitter = unpack(reader, "IIIIIII")
    require(size == 28 and hcd == 0 and speed in (0, 1), "device-capabilities")
    if observation is not None:
        observation["high_speed"] = bool(speed)
    require(products == {(0x1050, expected_pid)}, "unselected-device")
    return device


def descriptor(channel, device, req, kind, index, length):
    require(kind in (1, 2) and 0 <= index <= 255 and 0 < length <= 65535, "descriptor-request")
    # MS-RDPEUSB GET_DESCRIPTOR_FROM_DEVICE, TS_URB function 0x000B.
    urb = struct.pack("<HHIBBH", 12, 0x000B, req, index, kind, 0)
    channel.send(words(PROXY | device, 0, 0x105, len(urb)) + urb + words(length))
    header(channel.read, PROXY | CALLBACK, 0x101)
    request, count = unpack(channel.read, "II")
    require(request == req and count == 8, "completion-request-or-size")
    size, _padding, status, hr, actual = unpack(channel.read, "HHIII")
    require(size == 8 and status == 0 and hr == 0, "usb-completion-status")
    require(actual == length, "usb-descriptor-length")
    return channel.read(actual)


def configuration(data):
    require(len(data) >= 9 and data[:2] == b"\x09\x02", "configuration-header")
    require(int.from_bytes(data[2:4], "little") == len(data), "configuration-length")
    require(data[5] != 0, "configuration-value")
    interfaces = {}
    endpoints = set()
    wanted = None
    pos = 9
    while pos < len(data):
        require(pos + 2 <= len(data), "descriptor-header")
        size, kind = data[pos:pos + 2]
        require(size >= 2 and pos + size <= len(data), "descriptor-overrun")
        part = data[pos:pos + size]
        if kind == 4:
            require(size >= 9 and (wanted is None or len(endpoints) == wanted), "interface-endpoints")
            number, alt, wanted, cls, sub, proto = part[2:8]
            key = number, alt
            require(key not in interfaces, "duplicate-interface-alternate")
            interfaces[key] = {"number": number, "alternate": alt, "class": cls,
                               "subclass": sub, "protocol": proto, "endpoints": wanted}
            endpoints = set()
        elif kind == 5:
            require(size >= 7 and wanted is not None, "endpoint-descriptor")
            address = part[2]
            require(address & 15 and not address & 0x70 and address not in endpoints, "endpoint-address")
            endpoints.add(address)
        elif kind in (1, 2):
            raise ProbeError("nested-device-configuration")
        pos += size
    require(wanted is not None and len(endpoints) == wanted, "interface-endpoints")
    numbers = {n for n, alt in interfaces}
    require(len(numbers) == data[4] and all((n, 0) in interfaces for n in numbers), "interface-count")
    return {"value": data[5], "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "interfaces": list(interfaces.values())}


def read_descriptors(channel, device, expected_pid):
    channel.send(words(PROXY | device, 0, 0x101, 1, CALLBACK))
    data = descriptor(channel, device, 1, 1, 0, 18)
    require(data[:2] == b"\x12\x01" and struct.unpack_from("<HH", data, 8) == (0x1050, expected_pid),
            "device-descriptor-identity")
    require(0 < data[17] <= 8, "configuration-count-bound")
    configs = []
    for index in range(data[17]):
        req = 2 + 2 * index
        prefix = descriptor(channel, device, req, 2, index, 9)
        require(prefix[:2] == b"\x09\x02", "configuration-prefix")
        total = int.from_bytes(prefix[2:4], "little")
        require(9 <= total <= 65535, "configuration-length")
        full = descriptor(channel, device, req + 1, 2, index, total)
        require(full[:9] == prefix, "configuration-changed")
        result = configuration(full)
        require(all(c["value"] != result["value"] for c in configs), "duplicate-configuration")
        configs.append(result)
    return {"device_descriptor_bytes": len(data), "vid_pid": f"1050:{expected_pid:04x}",
            "configurations": configs}
