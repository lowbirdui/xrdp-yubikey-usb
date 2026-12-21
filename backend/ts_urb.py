"""MS-RDPEUSB transfer structures, adapted from the pinned FreeRDP server (see LICENSE)."""
# Copyright 2026 Cong Zhang. Modified for the xrdp USB/IP backend.
# SPDX-License-Identifier: Apache-2.0
from dataclasses import dataclass
import struct


class BackendError(Exception):
    """Fixed diagnostic codes suitable for public reports."""


def require(condition, reason):
    if not condition:
        raise BackendError(reason)


@dataclass
class Interface:
    number: int
    alternate: int
    endpoints: dict
    class_code: int
    subclass: int
    protocol: int

    @property
    def boot_keyboard(self):
        return (self.class_code, self.subclass, self.protocol) == (3, 1, 1)


class Configuration:
    def __init__(self, data):
        require(isinstance(data, bytes) and 9 <= len(data) <= 65535
                and data[:2] == b"\x09\x02" and int.from_bytes(data[2:4], "little") == len(data)
                and data[4] and data[5], "configuration-header")
        self.raw = data
        self.value = data[5]
        self.interfaces = {}
        interface = None
        declared = 0
        pos = 9
        while pos < len(data):
            require(pos + 2 <= len(data), "descriptor-header")
            size, kind = data[pos:pos + 2]
            require(2 <= size <= len(data) - pos and kind not in (1, 2), "descriptor-length")
            entry = data[pos:pos + size]
            if kind == 4:
                require(size >= 9 and (interface is None or len(interface.endpoints) == declared),
                        "interface-endpoints")
                number, alt, declared = entry[2:5]
                require((number, alt) not in self.interfaces, "duplicate-interface")
                interface = Interface(number, alt, {}, *entry[5:8])
                self.interfaces[(number, alt)] = interface
            elif kind == 5:
                require(interface is not None and size >= 7, "unexpected-endpoint")
                address, attrs = entry[2:4]
                packet = int.from_bytes(entry[4:6], "little")
                require(address & 15 and not address & 0x70 and address not in interface.endpoints
                        and (packet & 0x7ff) > 0, "endpoint-address-or-size")
                interface.endpoints[address] = (attrs & 3, packet)
            pos += size
        require(interface is not None and len(interface.endpoints) == declared, "interface-endpoints")
        numbers = {n for n, alt in self.interfaces}
        require(len(numbers) == data[4] and all((n, 0) in self.interfaces for n in numbers), "interface-count")

    def defaults(self):
        return [v for (number, alt), v in self.interfaces.items() if alt == 0]


def urb(function, request, body):
    require(0 < request < 2**31 and len(body) + 8 <= 65535, "urb-header")
    return struct.pack("<HHI", len(body) + 8, function, request) + body


def interface_request(iface):
    count = len(iface.endpoints)
    payload = struct.pack("<HHBBHI", 12 + count * 12, count, iface.number, iface.alternate, 0, count)
    return payload + b"".join(struct.pack("<HHII", size, 0, 0x10000, 0)
                              for _, size in iface.endpoints.values())


def select_config(request, configuration):
    if configuration is None:
        return urb(0, request, bytes(8))
    interfaces = configuration.defaults()
    body = struct.pack("<II", 1, len(interfaces)) + b"".join(map(interface_request, interfaces))
    return urb(0, request, body + configuration.raw)


def select_interface(request, configuration_handle, iface):
    return urb(1, request, struct.pack("<I", configuration_handle) + interface_request(iface))


def read_pipes(data, interfaces, configuration):
    require(len(data) >= 8 and int.from_bytes(data[:2], "little") == len(data)
            and data[4:8] == bytes(4), "selection-result-header")
    pos = 8
    handle = None
    if configuration:
        require(len(data) >= 16, "configuration-result-header")
        handle, count = struct.unpack_from("<II", data, pos)
        pos += 8
        require(count == len(interfaces) and bool(handle) == bool(count), "selected-interfaces")
    wanted = {(iface.number, iface.alternate): iface for iface in interfaces}
    pipes = {}
    while wanted:
        require(len(data) - pos >= 16, "interface-result-header")
        number, alt = data[pos + 2:pos + 4]
        iface = wanted.pop((number, alt), None)
        require(iface is not None, "unexpected-selected-interface")
        count, = struct.unpack_from("<I", data, pos + 12)
        pos += 16
        require(count == len(iface.endpoints) and len(data) - pos >= 20 * count, "pipe-count")
        for _ in range(count):
            address = data[pos + 2]
            pipe_type, pipe_handle = struct.unpack_from("<II", data, pos + 4)
            require(address in iface.endpoints and address not in pipes and pipe_handle
                    and pipe_type == iface.endpoints[address][0], "pipe-result")
            pipes[address] = pipe_handle
            pos += 20
    require(pos == len(data) and len(set(pipes.values())) == len(pipes), "trailing-or-duplicate-pipes")
    return handle, pipes


def reset_pipe(request, handle):
    return urb(0x001e, request, struct.pack("<I", handle))


def control(request, setup, flags):
    return urb(0x0032, request, struct.pack("<III", 0, flags | 0x08, 5000) + setup)


def bulk(request, handle, flags):
    return urb(0x0009, request, struct.pack("<II", handle, flags))
