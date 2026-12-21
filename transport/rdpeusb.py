"""Read-only MS-RDPEUSB messages. Each read consumes the exact field length."""
import hashlib
import re
import struct

from backend.ts_urb import BackendError, Configuration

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


def validate_vid_pid(vid_pid):
    """Require one immutable, explicit identity before any channel I/O."""
    require(type(vid_pid) is tuple and len(vid_pid) == 2 and
            all(type(value) is int and 0 < value <= 0xffff for value in vid_pid), "invalid-vid-pid")


def device_offer(reader, vid_pid, observation=None):
    validate_vid_pid(vid_pid)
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
    require(products == {vid_pid}, "unselected-device")
    return device


def configuration(data):
    """Report the same USB configuration the USB/IP translator will consume."""
    try:
        config = Configuration(bytes(data))
    except BackendError as exc:
        raise ProbeError(str(exc)) from None
    return {"value": config.value, "bytes": len(config.raw),
            "sha256": hashlib.sha256(config.raw).hexdigest(),
            "interfaces": [
                {"number": item.number, "alternate": item.alternate, "class": item.class_code,
                 "subclass": item.subclass, "protocol": item.protocol, "endpoints": len(item.endpoints)}
                for item in config.interfaces.values()]}
