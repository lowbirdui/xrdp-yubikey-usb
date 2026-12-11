"""Observe an externally triggered USB withdrawal, Xfce lock or pilot component failure."""
import argparse
from contextlib import ExitStack
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import struct
import subprocess
import sys
import time

import exercise_usb as probe
import observe_owner as owner
from check_disconnect import CurrentSession, ProbeError
from check_pending_in import original_exists


class ObservationDeadline(Exception):
    """Propagate an overall deadline through the nested owner measurement."""


def peer_connected(channel):
    probe.require(not select.select([channel.sock], [], [], 0)[0], "rdp-peer-changed")


def component_session(info, locker):
    peer_connected(info)
    probe.require(not locker.revoked(), "locker-changed-during-component-observation")


def locked(scope, uid):
    session = scope.removeprefix("session-").removesuffix(".scope")
    result = subprocess.run(["/usr/bin/loginctl", "show-session", session, "--all", "-p", "User",
                             "-p", "Scope", "-p", "Service", "-p", "Remote", "-p", "LockedHint"],
                            capture_output=True, timeout=2, check=False)
    props = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines() if "=" in line)
    hint = props.pop("LockedHint", "")
    probe.require(result.returncode == 0 and hint in ("yes", "no") and
                  props == {"User":str(uid), "Scope":scope, "Service":"xrdp-sesman", "Remote":"yes"},
                  "owner-lock-state-unavailable")
    return hint == "yes"


def profile(node):
    raw = (node / "descriptors").read_bytes()
    probe.require(len(raw) == 168 and hashlib.sha256(raw[:18]).hexdigest() == owner.DEVICE_SHA256
                  and hashlib.sha256(raw[18:]).hexdigest() == owner.CONFIG_SHA256, "workstation-profile-required")


def feature(fd):
    data = bytearray(9)
    count = fcntl.ioctl(fd, 0xc0094807, data, True)
    probe.require(count == 9 and data[0] == 0 and 0 < data[2] < 32, "invalid-otp-feature-response")


def native_edge_before_usb(watch, usb_fd, present, connected, deadline):
    events = select.poll()
    events.register(watch.socket, select.POLLIN | select.POLLHUP | select.POLLERR)
    events.register(usb_fd, select.POLLHUP | select.POLLERR)
    while time.monotonic() < deadline:
        connected()
        active = dict(events.poll(100))
        if not active:
            continue
        probe.require(watch.socket.fileno() in active and usb_fd not in active and watch.revoked(),
                      "native-lock-and-usb-order-unproven")
        probe.require(present() and usb_fd not in dict(events.poll(0)), "native-lock-and-usb-order-unproven")
        return
    raise probe.MeasurementError("native-lock-deadline")


def until_revoked(event, fd, poll, present, is_locked, connected, deadline, report, lock_generation=None):
    while time.monotonic() < deadline:
        connected()
        lock_state = is_locked()
        if event != "lock":
            probe.require(not lock_state, "unexpected-session-lock")
        elif not report.get("lock_observed") and lock_state:
            if lock_generation is None:
                probe.require(present() and not poll.poll(0), "lock-and-revocation-order-unproven")
            report["lock_observed"] = True
        elif report.get("lock_observed"):
            probe.require(lock_state, "unlock-before-revocation-confirmed")
        if not report.get("old_handle_error"):
            for observed, flags in poll.poll(100):
                probe.require(observed == fd and not flags & select.POLLNVAL, "invalid-monitored-fd")
                if flags & (select.POLLERR | select.POLLHUP):
                    report["old_hup_or_error"] = True
                    if event == "lock":
                        if lock_generation is None:
                            probe.require(report.get("lock_observed"), "handle-revoked-before-lock-observed")
                        else:
                            probe.require(lock_generation(), "usb-ended-before-lock-generation")
                            report["locker_watch_eof_at_usb_withdrawal"] = True
                    try:
                        feature(fd)
                    except OSError as exc:
                        probe.require(exc.errno in (errno.ENODEV, errno.ENXIO, errno.EIO), "unexpected-old-handle-error")
                        report["old_handle_error"] = errno.errorcode[exc.errno]
                        if event == "component":
                            report["old_handle_error_utc"] = owner.utc()
                    else:
                        raise probe.MeasurementError("old-handle-still-usable")
        else:
            time.sleep(0.1)
        if report.get("old_handle_error") and not present():
            connected()
            final_lock = is_locked()
            probe.require(event == "lock" or not final_lock, "unexpected-session-lock")
            if event == "lock" and lock_generation is not None:
                probe.require(lock_generation(), "locker-generation-still-open")
                if not final_lock and not report.get("lock_observed"):
                    # The locked window closes the watch before logind acknowledges its hint.
                    continue
            probe.require(event != "lock" or final_lock, "unlock-before-revocation-confirmed")
            report["lock_observed"] = final_lock
            report["original_generation_gone"] = True
            return
    raise probe.MeasurementError("revocation-deadline")


def ready_candidate(old, original, uid):
    try:
        node = probe.locate()
        if node == old and original_exists(old, original):
            return None
        bus = int(probe.read_attr(node, "busnum"))
        address = int(probe.read_attr(node, "devnum"))
        probe.check_owner(Path(f"/dev/bus/usb/{bus:03d}/{address:03d}"), uid)
        for iface in (0, 1):
            probe.check_owner(probe.hidraw_for(node, iface), uid)
    except FileNotFoundError:
        return None
    except probe.MeasurementError as exc:
        if str(exc) in ("unique-vhci-device-required", "owner-node-required", "hidraw-interface-missing-or-ambiguous"):
            return None
        raise
    return node


def measure_return(node, original, uid, connected, is_locked, deadline, emit, report):
    while time.monotonic() < deadline:
        connected()
        fresh = None if is_locked() else ready_candidate(node, original, uid)
        if fresh is None:
            time.sleep(0.15)
            continue
        pin = os.open(fresh, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            new = os.fstat(pin)
            probe.require((new.st_dev, new.st_ino) != (original.st_dev, original.st_ino), "original-instance-returned")
            profile(fresh)
            probe.require_owner_session(uid)
            connected()
            report["return_owner_attempts"] = 1
            evidence = owner.observe()
            emit("RETURN_OWNER", evidence)
            probe.require(evidence["status"] == "PASS" and evidence["same_kernel_generation"] is True,
                          "return-owner-observation-failed")
            probe.require(original_exists(fresh, new) and probe.locate() == fresh, "return-generation-changed")
            connected()
            probe.require(not is_locked(), "return-owner-locked")
        finally:
            os.close(pin)
        report["new_generation_functions"] = "PASS"
        return
    raise probe.MeasurementError("new-authorized-generation-deadline")


def run(options, emit, report):
    uid = os.getuid()
    probe.require(uid != 0 and uid == os.geteuid(), "nonroot-owner-required")
    probe.require_owner_session(uid)
    deadline = time.monotonic() + options.timeout
    with ExitStack() as stack:
        # Long human-operated lock/unlock windows do not enlarge the channel handshake timeout.
        session = CurrentSession(stack, min(deadline, time.monotonic() + 300))
        info = session.open(private=True)
        probe.require(info.read(4) == struct.pack("=I", 1) and not locked(session.scope, uid), "connected-unlocked-owner-required")
        node = probe.locate()
        pin = os.open(node, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, pin)
        original = os.fstat(pin)
        report["status"] = "FAIL"
        profile(node)
        report["status"] = "BLOCKED"
        hp = probe.hidraw_for(node, 0)
        probe.check_owner(hp, uid)
        sys_hid = Path("/sys/class/hidraw") / hp.name
        device_number = (sys_hid / "dev").read_text().strip()
        fd = os.open(hp, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        probe.require(stat.S_ISCHR(st.st_mode) and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o600
                      and f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}" == device_number
                      and probe.hidraw_for(node, 0) == hp, "opened-hidraw-identity-changed")
        report["status"] = "FAIL"
        feature(fd)
        poll = select.poll()
        poll.register(fd, select.POLLHUP | select.POLLERR)
        connected = lambda: peer_connected(info)
        is_locked = lambda: locked(session.scope, uid)
        connected()
        probe.require(not is_locked() and original_exists(node, original) and not poll.poll(0), "initial-generation-changed")
        report["positive_old_otp"] = True
        lock_generation = None
        if options.event == "lock" and options.xfce_watch:
            from observe_locker import observe_unlocked
            report["status"] = "BLOCKED"
            lock_generation = stack.enter_context(observe_unlocked(session.scope))
            report["status"] = "FAIL"
            report["locker_watch_initially_open"] = True
        elif options.event == "component":
            from observe_locker import observe_unlocked
            report["status"] = "BLOCKED"
            unchanged_locker = stack.enter_context(observe_unlocked(session.scope))
            report["status"] = "FAIL"
            report["locker_watch_initially_open"] = True
            report["cause_evidence"] = "separately-timed-external-component-event-required"
            connected = lambda: component_session(info, unchanged_locker)
            connected()
            probe.require_owner_session(uid)
            probe.require(original_exists(node, original) and not poll.poll(0), "initial-generation-changed")
        emit("READY", {"positive_old_otp": True, "locker_watch_initially_open": report.get("locker_watch_initially_open", False)})
        if lock_generation is not None:
            native_edge_before_usb(lock_generation, fd, lambda: original_exists(node, original), connected, deadline)
            report["locker_watch_eof_before_usb_hup"] = True
        until_revoked(options.event, fd, poll, lambda: original_exists(node, original), is_locked, connected,
                      deadline, report, lock_generation.revoked if lock_generation is not None else None)
        if options.event == "component":
            probe.require_owner_session(uid)
            connected()
            report["same_connected_unlocked_session"] = True
        else:
            emit("REVOKED", dict(report, status="OBSERVED"))
        if options.measure_return:
            measure_return(node, original, uid, connected, is_locked, deadline, emit, report)
            if lock_generation is not None:
                probe.require(lock_generation.revoked(), "old-locker-generation-reopened")
                with observe_unlocked(session.scope) as new_generation:
                    probe.require(new_generation.pid == lock_generation.pid and not new_generation.revoked()
                                  and lock_generation.revoked(),
                                  "same-locker-new-generation-required")
                report["new_unlocked_watch_confirmed"] = True
    report["status"] = "PASS"


def main(args=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--event", required=True, choices=("unplug", "lock", "component"))
    cli.add_argument("--timeout", type=int, default=120, choices=range(10, 901), metavar="10..900",
                     help="Maximum time for the externally operated lifecycle observation")
    cli.add_argument("--xfce-watch", action="store_true", help="Correlate the native 6.3 Xfce watch with USB withdrawal")
    cli.add_argument("--measure-return", action="store_true", help="Wait for a new authorized generation and run observe_owner once")
    cli.add_argument("--output", type=Path, required=True, help="New private JSONL record")
    opts = cli.parse_args(args)
    if opts.event == "component" and opts.measure_return:
        cli.error("--event component ends after the original handle and generation are withdrawn")
    if opts.xfce_watch and opts.event != "lock":
        cli.error("--xfce-watch requires --event lock")
    try:
        fd = os.open(opts.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            def emit(event, data):
                row = dict(data, event=event, at_utc=owner.utc(), observation="USB-OWNER-LIFECYCLE",
                           requested_external_event=opts.event)
                file.write(json.dumps(row, sort_keys=True) + "\n")
                file.flush()

            def timeout(signum, frame):
                raise ObservationDeadline

            report = dict(status="BLOCKED", started_utc=owner.utc(), positive_old_otp=False, lock_observed=False,
                          original_generation_gone=False, return_owner_attempts=0, return_requested=opts.measure_return)
            previous = signal.signal(signal.SIGALRM, timeout)
            signal.alarm(opts.timeout)
            try:
                run(opts, emit, report)
            except ObservationDeadline:
                report["reason"] = "observation-deadline"
            except (probe.MeasurementError, ProbeError) as exc:
                report["reason"] = str(exc)
            except OSError as exc:
                report["reason"] = errno.errorcode.get(exc.errno, "system-error")
            except (ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
                report["reason"] = type(exc).__name__
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
            emit("RESULT", report)
    except OSError:
        print("Measurement file unavailable.", file=sys.stderr)
        return 2
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
