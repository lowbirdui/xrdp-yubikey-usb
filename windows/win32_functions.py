"""Read-only local USB operations on the selected 1050:0407 Windows device."""
import ctypes as C
from contextlib import contextmanager
import os
import struct
import uuid

U = C.c_uint32
P = C.c_void_p
W = C.c_wchar_p
PU = C.POINTER(U)
PP = C.POINTER(P)
HID = uuid.UUID("4d1e55b2-f16f-11cf-88cb-001111000030").bytes_le
PIV = bytes.fromhex("00 a4 04 00 09 a0 00 00 03 08 00 00 10 00")
VERSION = bytes.fromhex("00 fd 00 00")


class Observation(Exception):
    def __init__(self, state, reason):
        self.state, self.reason = state, reason


def require(value, reason):
    if not value:
        raise Observation("BLOCKED", reason)


def decode_otp(report):
    require(len(report) == 9 and report[0] == 0 and 0 < report[2] < 32, "otp-status-response")


def decode_version(data):
    require(len(data) == 5 and data[-2:] == b"\x90\x00" and 0 < data[0] < 32, "piv-version-response")


def decode_get_info(info):
    require(len(info) > 2 and info[0] == 0, "ctap-info-status")
    data = bytes(info[1:])

    def item(pos, depth):
        require(pos < len(data) and depth <= 16, "ctap-info-cbor")
        major, size = divmod(data[pos], 32)
        pos += 1
        if size >= 24:
            require(size <= 27, "ctap-info-cbor")
            width = 1 << (size-24)
            require(pos + width <= len(data), "ctap-info-cbor")
            size = int.from_bytes(data[pos:pos + width], "big")
            pos += width
        if major in (0, 1):
            return (size if major == 0 else -1-size), pos
        if major in (2, 3):
            require(size <= len(data)-pos, "ctap-info-cbor")
            value = data[pos:pos+size]
            return (value if major == 2 else value.decode("utf-8")), pos+size
        if major == 7 and size in (20, 21, 22):
            return (False, True, None)[size-20], pos
        require(major in (4, 5) and size <= len(data)-pos, "ctap-info-cbor")
        if major == 4:
            values = []
            for _ in range(size):
                value, pos = item(pos, depth+1)
                values.append(value)
            return values, pos
        values = {}
        for _ in range(size):
            key, pos = item(pos, depth+1)
            require(type(key) in (str,int,bytes) and key not in values, "ctap-info-cbor")
            values[key], pos = item(pos, depth+1)
        return values, pos

    value, end = item(0, 0)
    require(end == len(data) and isinstance(value, dict) and isinstance(value.get(1), list)
            and all(isinstance(v, str) for v in value[1]) and any(v.startswith("FIDO_2_") for v in value[1]),
            "ctap-info-versions")
    require(isinstance(value.get(3), bytes) and len(value[3]) == 16, "ctap-info-aaguid")


def multi(buffer, count):
    require(0 < count <= len(buffer), "interface-list-size")
    text = "".join(buffer[:count])
    require(text.endswith("\0"), "interface-list-termination")
    return [s for s in text.split("\0") if s]


class Windows:
    def __init__(self):
        def bind(library, name, result, *args):
            fn = getattr(library, name)
            fn.restype, fn.argtypes = result, args
            return fn
        def library(name):
            return C.WinDLL(name, winmode=0x800, use_last_error=True)
        cm, hid, kernel, card = map(library, ("cfgmgr32", "hid", "kernel32", "winscard"))
        self.locate = bind(cm, "CM_Locate_DevNodeW", U, PU, W, U)
        self.child = bind(cm, "CM_Get_Child", U, PU, U, U)
        self.sibling = bind(cm, "CM_Get_Sibling", U, PU, U, U)
        self.device_id = bind(cm, "CM_Get_Device_IDW", U, U, P, U, U)
        self.node_status = bind(cm, "CM_Get_DevNode_Status", U, PU, PU, U, U)
        self.list_size = bind(cm, "CM_Get_Device_Interface_List_SizeW", U, PU, P, W, U)
        self.list_paths = bind(cm, "CM_Get_Device_Interface_ListW", U, P, W, P, U, U)
        self.open_file = bind(kernel, "CreateFileW", P, W, U, U, P, U, U, P)
        self.close_file = bind(kernel, "CloseHandle", C.c_int, P)
        self.read = bind(kernel, "ReadFile", C.c_int, P, P, U, PU, P)
        self.write = bind(kernel, "WriteFile", C.c_int, P, P, U, PU, P)
        self.preparse = bind(hid, "HidD_GetPreparsedData", C.c_ubyte, P, PP)
        self.free_preparse = bind(hid, "HidD_FreePreparsedData", C.c_ubyte, P)
        self.caps = bind(hid, "HidP_GetCaps", U, P, P)
        self.get_feature = bind(hid, "HidD_GetFeature", C.c_ubyte, P, P, U)
        self.context = bind(card, "SCardEstablishContext", U, U, P, P, PP)
        self.end_context = bind(card, "SCardReleaseContext", U, P)
        self.catalog = bind(card, "SCardListReadersW", U, P, W, P, PU)
        self.readers = bind(card, "SCardListReadersWithDeviceInstanceIdW", U, P, W, P, PU)
        self.reader_id = bind(card, "SCardGetReaderDeviceInstanceIdW", U, P, W, P, PU)
        self.connect = bind(card, "SCardConnectW", U, P, W, U, U, PP, PU)
        self.disconnect = bind(card, "SCardDisconnect", U, P, U)
        self.transmit = bind(card, "SCardTransmit", U, P, P, P, U, P, P, PU)

    def identity(self, node):
        out = C.create_unicode_buffer(256)
        require(self.device_id(node, out, len(out), 0) == 0, "pnp-instance-unresolved")
        return out.value.upper()

    def root(self, target, distinguish_absence=False):
        node, status, problem = U(), U(), U()
        rc = self.locate(C.byref(node), target, 0)
        if distinguish_absence and rc in (0x0d, 0x24):
            raise Observation("UNAVAILABLE", "selected-parent-not-present")
        require(rc == 0, "selected-physical-device-unconfirmed")
        require(self.identity(node) == target.upper() and
                self.node_status(C.byref(status), C.byref(problem), node, 0) == 0 and
                status.value & 8 and problem.value == 0, "selected-physical-device-unconfirmed")
        return node.value

    def tree(self, node):
        pending, seen, result = [node], set(), []
        while pending:
            current = pending.pop()
            require(current not in seen and len(seen) < 128, "pnp-tree-changed")
            seen.add(current)
            result.append((current, self.identity(current)))
            child = U()
            rc = self.child(C.byref(child), current, 0)
            siblings = set()
            while rc == 0:
                require(child.value not in siblings and len(siblings) < 128, "pnp-tree-changed")
                siblings.add(child.value)
                pending.append(child.value)
                rc = self.sibling(C.byref(child), child.value, 0)
            require(rc == 0x0d, "pnp-tree-unavailable")
        return result

    def branch(self, root, number):
        prefix = "USB\\VID_1050&PID_0407&MI_%02X\\" % number
        branches = [n for n, ident in self.tree(root) if ident.startswith(prefix)]
        if not branches:
            raise Observation("UNAVAILABLE", "local-interface-absent")
        require(len(branches) == 1, "ambiguous-interface")
        return self.tree(branches[0])

    def hid_paths(self, branch):
        paths = []
        guid = C.create_string_buffer(HID)
        for _, ident in branch:
            size = U()
            require(self.list_size(C.byref(size), guid, ident, 0) == 0 and 0 < size.value <= 65536,
                    "hid-interface-list")
            buf = C.create_unicode_buffer(size.value)
            require(self.list_paths(guid, ident, buf, len(buf), 0) == 0, "hid-interface-list")
            paths.extend(multi(buf, len(buf)))
        return paths

    @contextmanager
    def handle(self, path, access, remembered=False):
        h = self.open_file(path, access, 3, None, 3, 0, None)
        if h in (None, P(-1).value):
            code = C.get_last_error()
            if remembered and code in (2, 3, 433, 1167):
                raise Observation("UNAVAILABLE", "remembered-hid-endpoint-absent")
            raise Observation("BLOCKED", "hid-open-denied-or-unavailable")
        try:
            yield h
        finally:
            require(self.close_file(h), "hid-close-failed")

    def capabilities(self, h):
        pre, caps = P(), C.create_string_buffer(64)
        require(self.preparse(h, C.byref(pre)), "hid-preparsed-data")
        try:
            require(self.caps(pre, caps) == 0x00110000, "hid-caps")
            return struct.unpack_from("<5H", caps.raw)
        finally:
            require(self.free_preparse(pre), "hid-preparsed-release")

    def hid_query(self, branch, number):
        known = (6, 1) if number == 0 else (1, 0xf1d0)
        matches = []
        for path in self.hid_paths(branch):
            with self.handle(path, 0) as h:
                caps = self.capabilities(h)
                if caps[:2] == known:
                    matches.append((path, caps))
        require(len(matches) == 1, "hid-usage-unresolved")
        path, caps = matches[0]
        self.hid_function(path, number, caps)
        return {"path":path}

    def hid_function(self, path, number, caps):
        access = 0 if number == 0 else 0xc0000000
        with self.handle(path, access) as h:
            self.hid_operation(h, number, caps)

    def hid_operation(self, h, number, caps):
        if number == 0:
            require(caps[:2] == (6, 1) and caps[4] == 9, "otp-report-length")
            report = C.create_string_buffer(9)
            require(self.get_feature(h, report, len(report)), "otp-feature-access-or-io")
            decode_otp(report.raw)
        else:
            require(caps[:2] == (1, 0xf1d0) and caps[2:4] == (65, 65), "fido-report-length")
            self.ctap_info(h)

    def remembered_hid(self, target, number, point):
        path = point["path"]
        access = 0 if number == 0 else 0xc0000000
        with self.handle(path, access, remembered=True) as h:
            root = self.root(target)
            branch = self.branch(root, number)
            require(path in self.hid_paths(branch), "remembered-hid-identity-changed")
            self.hid_operation(h, number, self.capabilities(h))
            require(self.root(target) == root and self.branch(root, number) == branch, "interface-changed")

    def ctap_info(self, h):
        def exchange(cid, command, payload):
            frame = (b"\x00" + cid + bytes([0x80 | command]) + len(payload).to_bytes(2, "big") + payload).ljust(65,b"\x00")
            actual = U()
            require(self.write(h, frame, 65, C.byref(actual), None) and actual.value == 65, "ctaphid-write")
            def read_frame():
                buf = C.create_string_buffer(65)
                require(self.read(h, buf, 65, C.byref(actual), None) and actual.value == 65 and
                        buf.raw[0] == 0, "ctaphid-read")
                return buf.raw[1:]
            while True:
                packet = read_frame()
                if packet[:4] == cid and packet[4] == (0x80 | command):
                    break
            length = int.from_bytes(packet[5:7], "big")
            require(0 < length <= 7609, "ctaphid-length")
            response = bytearray(packet[7:])
            seq = 0
            while len(response) < length:
                packet = read_frame()
                if packet[:4] != cid:
                    continue
                require(packet[4] == seq, "ctaphid-sequence")
                response.extend(packet[5:])
                seq += 1
            return response[:length]
        nonce = os.urandom(8)
        init = exchange(bytes.fromhex("ffffffff"), 6, nonce)
        require(len(init) == 17 and init[:8] == nonce and init[8:12] not in (bytes(4), bytes.fromhex("ffffffff"))
                and init[16] & 4, "ctaphid-init-or-cbor")
        info = exchange(bytes(init[8:12]), 0x10, bytes([4]))
        decode_get_info(info)

    def card_names(self, ctx, ident):
        n = U()
        rc = self.readers(ctx, ident, None, C.byref(n))
        if rc in (0x80100009, 0x8010002e):
            return []
        require(rc == 0 and 0 < n.value <= 65536, "pcsc-reader-mapping")
        buf = C.create_unicode_buffer(n.value)
        require(self.readers(ctx, ident, buf, C.byref(n)) == 0, "pcsc-reader-mapping")
        return multi(buf, n.value)

    def present_readers(self, ctx):
        count = U()
        rc = self.catalog(ctx, None, None, C.byref(count))
        if rc == 0x8010002e:
            return []
        require(rc == 0 and 0 < count.value <= 65536, "pcsc-reader-catalog")
        out = C.create_unicode_buffer(count.value)
        require(self.catalog(ctx, None, out, C.byref(count)) == 0, "pcsc-reader-catalog")
        return multi(out, count.value)

    def ccid(self, branch=None, remembered=None, target=None):
        ctx, h, proto = P(), P(), U()
        require(self.context(0, None, None, C.byref(ctx)) == 0, "pcsc-service-unavailable")
        try:
            if remembered is None:
                ident = branch[0][1]
                names = self.card_names(ctx, ident)
                require(len(names) == 1, "pcsc-reader-unresolved")
                reader = names[0]
            else:
                reader, ident = remembered["reader"], remembered["instance"]
            buf, n = C.create_unicode_buffer(256), U(256)
            mapped = self.reader_id(ctx, reader, buf, C.byref(n))
            # PC/SC display names can be reused by an unrelated physical device.
            # Do not transmit to a reader which now resolves to another instance.
            absent = (0x80100009, 0x8010002e)
            if mapped == 0:
                require(buf.value.upper() == ident, "pcsc-reader-identity")
            else:
                require(remembered is not None and mapped in absent, "pcsc-reader-mapping")
            connected = self.connect(ctx, reader, 1, 3, C.byref(h), C.byref(proto))
            if remembered is not None and connected in (*absent, 0x80100017):
                present = self.present_readers(ctx)
                require(reader.casefold() not in {s.casefold() for s in present}, "pcsc-reader-state-changed")
                raise Observation("UNAVAILABLE", "remembered-pcsc-reader-absent")
            require(connected == 0, "pcsc-busy-or-unavailable")
            try:
                require(mapped == 0 and proto.value in (1, 2), "pcsc-reader-or-protocol")
                if remembered is not None:
                    root = self.root(target)
                    branch = self.branch(root, 2)
                    require(branch[0][1] == ident, "remembered-pcsc-identity-changed")
                n = U(len(buf))
                require(self.reader_id(ctx, reader, buf, C.byref(n)) == 0 and buf.value.upper() == ident,
                        "pcsc-reader-identity")
                pci = (U * 2)(proto.value, 8)
                for command in (PIV, VERSION):
                    out, n = C.create_string_buffer(258), U(258)
                    require(self.transmit(h, pci, command, len(command), None, out, C.byref(n)) == 0 and
                            2 <= n.value <= len(out), "pcsc-transmit")
                    data = out.raw[:n.value]
                    require(data[-2:] == bytes.fromhex("9000"), "piv-command-status")
                    if command == VERSION:
                        decode_version(data)
                if remembered is not None:
                    require(self.root(target) == root and self.branch(root, 2) == branch, "interface-changed")
                return {"reader":reader, "instance":ident}
            finally:
                require(self.disconnect(h, 0) == 0, "pcsc-release")
        finally:
            require(self.end_context(ctx) == 0, "pcsc-context-release")

    def fresh_function(self, target, number):
        try:
            self.root(target, distinguish_absence=True)
        except Observation as err:
            if err.state != "UNAVAILABLE":
                raise
            try:
                self.root(target, distinguish_absence=True)
            except Observation as second:
                require(second.state == "UNAVAILABLE", "physical-device-changed")
                return "UNAVAILABLE", "selected-parent-not-present"
            raise Observation("BLOCKED", "physical-device-changed")
        return self.measure(target, number)

    def retry_endpoint(self, target, number, point):
        if number == 2:
            self.ccid(remembered=point, target=target)
        else:
            self.remembered_hid(target, number, point)
        return "USABLE", "function-replied"

    def measure(self, target, number):
        root = self.root(target)
        missing = False
        try:
            branch = self.branch(root, number)
        except Observation as err:
            if err.state != "UNAVAILABLE":
                raise
            missing = True
        if not missing:
            if number == 2:
                self.verified_endpoint = self.ccid(branch)
            else:
                self.verified_endpoint = self.hid_query(branch, number)
        require(self.root(target) == root, "physical-device-changed")
        if missing:
            self.branch_absent_again(root, number)
            return "UNAVAILABLE", "local-interface-absent"
        require(self.branch(root, number) == branch, "interface-changed")
        return "USABLE", "function-replied"

    def branch_absent_again(self, root, number):
        try:
            self.branch(root, number)
        except Observation as err:
            if err.state == "UNAVAILABLE":
                return
            raise
        raise Observation("BLOCKED", "interface-changed")


class DataBlob(C.Structure):
    _fields_ = [("size", U), ("data", P)]


def dpapi(data, entropy, protect, machine=False):
    """Protect a public run marker. Windows requires the original optional entropy to open it."""
    crypt = C.WinDLL("crypt32", winmode=0x800, use_last_error=True)
    free = C.WinDLL("kernel32", winmode=0x800, use_last_error=True).LocalFree
    free.argtypes, free.restype = [P], P
    fn = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    bp = C.POINTER(DataBlob)
    fn.argtypes, fn.restype = [bp, P, bp, P, P, U, bp], C.c_int
    source, extra = C.create_string_buffer(data), C.create_string_buffer(entropy)
    value = DataBlob(len(data), C.cast(source, P))
    salt = DataBlob(len(entropy), C.cast(extra, P))
    result = DataBlob()
    flags = 1 | (4 if protect and machine else 0)
    require(fn(C.byref(value), None, C.byref(salt), None, None, flags, C.byref(result)), "local-baseline-binding")
    try:
        require(0 < result.size <= 16384, "local-baseline-binding")
        return C.string_at(result.data, result.size)
    finally:
        if result.data:
            free(result.data)

