"""Observe one submitted CCID Interrupt-IN URB across an externally triggered xrdp disconnect."""
import argparse
from contextlib import ExitStack
import ctypes as C
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import stat
import struct
import subprocess
import sys
import time

import exercise_usb as probe
from check_disconnect import CurrentSession, ProbeError
from observe_owner import CONFIG_SHA256, DEVICE_SHA256, utc


class Urb(C.Structure):
    _fields_ = [("type", C.c_ubyte), ("endpoint", C.c_ubyte), ("status", C.c_int),
                ("flags", C.c_uint), ("buffer", C.c_void_p), ("buffer_length", C.c_int),
                ("actual_length", C.c_int), ("start_frame", C.c_int), ("number_of_packets", C.c_int),
                ("error_count", C.c_int), ("signr", C.c_uint), ("usercontext", C.c_void_p)]


# Verified against <linux/usbdevice_fs.h> on Fedora x86_64 by the native ABI test.
SUBMIT = 0x8038550a
REAP = 0x4008550d
CLAIM = 0x8004550f
CAPS = 0x8004551a
REAP_AFTER_DISCONNECT = 0x10
REMOVED = {-errno.ESHUTDOWN, -errno.ENODEV, -errno.ENOENT, -errno.ECONNRESET}
ioctl = C.CDLL(None, use_errno=True).ioctl
ioctl.argtypes = [C.c_int, C.c_ulong, C.c_void_p]
ioctl.restype = C.c_int


def call(fd, command, argument):
    rc = ioctl(fd, command, C.byref(argument))
    if rc == -1:
        number = C.get_errno()
        raise OSError(number, errno.errorcode.get(number, "IO"))
    probe.require(rc == 0, "unexpected-usbfs-result")


class Transfer:
    """The URB and its data outlive the dedicated file descriptor, also on errors."""
    def __init__(self, fd, endpoint, size):
        self.fd = fd
        self.data = C.create_string_buffer(size)
        self.urb = Urb(type=1, endpoint=endpoint, buffer=C.addressof(self.data), buffer_length=size)

    def claim(self):
        capability = C.c_uint()
        call(self.fd, CAPS, capability)
        probe.require(capability.value & REAP_AFTER_DISCONNECT, "cannot-reap-after-disconnect")
        call(self.fd, CLAIM, C.c_uint(2))

    def submit(self):
        call(self.fd, SUBMIT, self.urb)

    def reap(self):
        returned = C.c_void_p()
        try:
            call(self.fd, REAP, returned)
        except OSError as exc:
            if exc.errno == errno.EAGAIN:
                return None
            raise
        probe.require(returned.value == C.addressof(self.urb), "unexpected-urb-returned")
        return self.urb.status, self.urb.actual_length


def interrupt_endpoint(config):
    active = False
    matches = []
    pos = 0
    while pos < len(config):
        desc = config[pos:pos + config[pos]]
        probe.require(len(desc) >= 2 and len(desc) == desc[0], "invalid-descriptor")
        pos += len(desc)
        if desc[1] == 4:
            probe.require(len(desc) == 9, "invalid-interface")
            active = (desc[2], desc[3], desc[5]) == (2, 0, 0x0b)
        elif active and desc[1] == 5:
            probe.require(len(desc) >= 7, "invalid-endpoint")
            ep = desc[2]
            if 0x81 <= ep <= 0x8f and desc[3] & 3 == 3:
                size = int.from_bytes(desc[4:6], "little")
                probe.require(0 < size <= 64, "invalid-interrupt-packet-size")
                matches.append((ep, size))
    probe.require(len(matches) == 1, "unique-ccid-interrupt-in-required")
    return matches[0]


def original_exists(node, original):
    try:
        current = node.stat()
    except FileNotFoundError:
        return False
    return (current.st_dev, current.st_ino) == (original.st_dev, original.st_ino)


def monitor(transfer, channel, original_present, emit, report, deadline):
    started = time.monotonic()
    last_pending = started
    ready = False
    while time.monotonic() < deadline:
        if select.select([channel.sock], [], [], 0)[0]:
            probe.require(channel.read(4) == struct.pack("=I", 0), "expected-disconnect-notification")
            report["peer_disconnected"] = True
            age = time.monotonic() - last_pending
            report["last_pending_age_ms"] = round(age * 1000, 2)
            probe.require(ready and age <= 0.25, "missing-recent-pending-observation")
            overlap = transfer.reap()
            if overlap is not None:
                report["completion"] = {"status": overlap[0], "actual_length": overlap[1],
                                        "after_disconnect_event": None}
                raise probe.MeasurementError("completion-already-queued-order-unproven")
            report["pending_after_disconnect_observed"] = True
            break
        outcome = transfer.reap()
        if outcome is not None:
            report["completion"] = {"status": outcome[0], "actual_length": outcome[1], "after_disconnect_event": False}
            raise probe.MeasurementError("completed-before-disconnect-observed")
        last_pending = time.monotonic()
        if not ready and last_pending - started >= 0.25:
            probe.require(original_present(), "original-generation-replaced-before-ready")
            report["ready_issued"] = True
            emit("READY", {"submitted": True, "reap": "EAGAIN", "otp_feature": "PASS"})
            ready = True
        select.select([channel.sock], [], [], 0.025)
    else:
        raise probe.MeasurementError("disconnect-deadline")

    # Give the broker time to release the port after this generation's event.
    end = time.monotonic() + 10
    completion = None
    while time.monotonic() < end:
        if completion is None:
            completion = transfer.reap()
            if completion is not None:
                status, length = completion
                report["completion"] = {"status": status, "actual_length": length, "after_disconnect_event": True}
                probe.require(status in REMOVED and length == 0, "expected-terminal-cancellation")
        if completion is not None and not original_present():
            report["original_generation_gone"] = True
            return
        time.sleep(0.025)
    raise probe.MeasurementError("missing-terminal-urb-or-device-removal")


def run(timeout, emit, report):
    uid = os.getuid()
    probe.require(uid != 0 and uid == os.geteuid(), "nonroot-owner-required")
    probe.require(sys.platform == "linux" and platform.machine() == "x86_64" and C.sizeof(Urb) == 56
                  and C.sizeof(C.c_void_p) == 8, "unsupported-usbfs-abi")
    probe.require_owner_session(uid)
    with ExitStack() as stack:
        deadline = time.monotonic() + timeout
        channel = CurrentSession(stack, deadline).open(private=True)
        probe.require(channel.read(4) == struct.pack("=I", 1), "connected-xrdp-peer-required")
        node = probe.locate()
        pin = os.open(node, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, pin)
        original = os.fstat(pin)
        bus = int(probe.read_attr(node, "busnum"))
        address = int(probe.read_attr(node, "devnum"))
        major, minor = (int(x) for x in probe.read_attr(node, "dev").split(":"))
        usbpath = Path(f"/dev/bus/usb/{bus:03d}/{address:03d}")
        probe.check_owner(usbpath, uid)
        fd = os.open(usbpath, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        probe.require(stat.S_ISCHR(st.st_mode) and st.st_rdev == os.makedev(major, minor)
                      and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o600, "usbfs-owner-or-node-changed")
        report["status"] = "FAIL"
        raw = os.pread(fd, 169, 0)
        probe.require(len(raw) == 168 and hashlib.sha256(raw[:18]).hexdigest() == DEVICE_SHA256
                      and hashlib.sha256(raw[18:]).hexdigest() == CONFIG_SHA256, "workstation-descriptors-required")
        report["status"] = "BLOCKED"
        probe.require(int(probe.read_attr(node, "bConfigurationValue")) == 1
                      and int(probe.read_attr(node / (node.name + ":1.2"), "bAlternateSetting")) == 0,
                      "ccid-altsetting-not-active")
        endpoint, size = interrupt_endpoint(raw[18:])
        probe.check_owner(probe.hidraw_for(node, 0), uid)
        report["status"] = "FAIL"
        probe.otp_status(node)
        report["otp_feature"] = "PASS"
        probe.require_owner_session(uid)
        probe.require(probe.locate() == node and original_exists(node, original)
                      and int(probe.read_attr(node, "devnum")) == address, "original-generation-replaced-before-submit")
        probe.require(not select.select([channel.sock], [], [], 0)[0], "peer-changed-before-submit")
        transfer = Transfer(fd, endpoint, size)
        report["status"] = "BLOCKED"
        transfer.claim()
        report["status"] = "FAIL"
        transfer.submit()
        report.update(submitted=True, endpoint=endpoint, packet_bytes=size)
        monitor(transfer, channel, lambda: original_exists(node, original), emit, report, deadline)
    report["status"] = "PASS"


def main(args=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, required=True, help="New private JSONL record")
    cli.add_argument("--timeout", type=int, default=60, choices=range(5, 121), metavar="5..120")
    opt = cli.parse_args(args)
    try:
        fd = os.open(opt.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            def emit(event, data):
                row = dict(data, event=event, at_utc=utc(), id="OPEN-USBFS-IN-RDP-DISCONNECT")
                file.write(json.dumps(row, sort_keys=True) + "\n")
                file.flush()

            report = dict(status="BLOCKED", started_utc=utc(), submitted=False, ready_issued=False,
                          peer_disconnected=False, pending_after_disconnect_observed=False, original_generation_gone=False)
            try:
                run(opt.timeout, emit, report)
            except (probe.MeasurementError, ProbeError) as exc:
                report["reason"] = str(exc)
            except OSError as exc:
                report["reason"] = errno.errorcode.get(exc.errno, "system-error")
            except (ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                report["reason"] = type(exc).__name__
            emit("RESULT", report)
    except OSError:
        print("Measurement file unavailable.", file=sys.stderr)
        return 2
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
