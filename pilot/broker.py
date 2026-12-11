"""Root supervisor for precisely one authenticated workstation/connection generation."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from functools import partial
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import time

from .account import account_watch, configured_session
from .binding import Refused, begin_guard, choose_session, command, must, open_endpoint, session_watch, login_directory_watch
from .ipc import receive, send
from .locker import bind_origin, unique_locker, unlocked_watch
from .vhci import Attachment
from .worker import ATTACH, WIN_CONFIG, WIN_DEVICE

LAUNCH = "/usr/libexec/yubirdp-pilot/launch.py"


def emit(event, **facts):
    print(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "event": event, **facts},
                     separators=(",", ":")), flush=True)


def credentials(name):
    account = pwd.getpwnam(name)
    must(0 < account.pw_uid < 1000 and account.pw_gid > 0 and
         account.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin"), "invalid-service-identity")
    return account


def child(role, account, args, keep):
    return subprocess.Popen(["/usr/bin/python3", "-ISB", LAUNCH, role, *map(str, args)],
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                            stdin=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
                            cwd="/", umask=0o077, pass_fds=tuple(keep))


def stop_child(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def terminal_waiting(channel, workerfd, guards, reason):
    ready = select.select([channel, workerfd, *guards], [], [], 0)[0]
    must(not any(fd in ready for fd in guards), reason)
    if channel in ready:
        return True
    must(workerfd not in ready, reason)
    return False


def read_worker_release(channel):
    record, _ = receive(channel)
    must(record in (b"close-ack", b"close-unconfirmed"), "unexpected-attached-worker-record")
    return record == b"close-ack"


def await_release(channel, guards, seconds=6):
    # The transport itself bounds the two release acknowledgements to five seconds.
    ready = select.select([channel, *guards], [], [], seconds)[0]
    if channel not in ready or any(g in ready for g in guards):
        return False
    try:
        acknowledged = read_worker_release(channel)
        return acknowledged and not select.select(guards, [], [], 0)[0]
    except (OSError, Refused):
        return False


def run():
    must(os.getuid() == 0 and os.geteuid() == 0, "root-supervisor-required")
    worker_account = credentials("yubirdp-worker")
    guard_account = credentials("yubirdp-guard")
    must(worker_account.pw_uid != guard_account.pw_uid, "separate-service-identities-required")
    with ExitStack() as stack:
        runtime = Path("/run/yubirdp-pilot")
        runtime.mkdir(mode=0o700, exist_ok=True)
        s = runtime.lstat()
        must(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o700,
             "unsafe-runtime-dir")
        locker = os.open(runtime, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, locker)
        fcntl.flock(locker, fcntl.LOCK_EX | fcntl.LOCK_NB)
        inventory = login_directory_watch()
        stack.callback(os.close, inventory)
        must(Path("/sys/fs/selinux/enforce").read_text().strip() == "1", "selinux-enforcing-required")
        policy = account_watch()
        stack.callback(os.close, policy)
        session = configured_session()
        must(session.uid not in (worker_account.pw_uid, guard_account.pw_uid), "service-session-overlap")
        logind = session_watch(session)
        stack.callback(os.close, logind)
        info, pid, peerfd, parent = begin_guard(session)
        stack.callback(info.close)
        stack.callback(os.close, peerfd)
        lock_watch, lock_peer, locker_pid = stack.enter_context(unlocked_watch(session))
        confirm_locker = partial(unique_locker, session, locker_pid)
        confirm_locker()
        session_guards = [policy, logind, info, peerfd, lock_watch, lock_peer]
        must(not select.select(session_guards, [], [], 0)[0], "changed-during-binding")
        bind_origin(locker, session, locker_pid)
        must(not select.select(session_guards, [], [], 0)[0], "changed-during-binding")
        emit("authenticated-xrdp-peer")
        broker_sock, worker_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stack.callback(broker_sock.close)
        with worker_sock:
            worker = child("worker", worker_account, (os.getpid(), worker_sock.fileno(),
                           session.uid, pid, session.scope), (worker_sock.fileno(),))
        stack.callback(stop_child, worker)
        workerfd = os.pidfd_open(worker.pid)
        stack.callback(os.close, workerfd)
        guards = list(session_guards)
        watches = [*guards, workerfd]
        expected = [b"info", b"control", b"device"]
        endpoints = []
        attached = None
        guard = None
        running = False
        orderly = False
        release = False
        worker_ended = False
        deadline = time.monotonic() + 40
        try:
            while True:
                ready = select.select([broker_sock, inventory, *watches], [], [], 0.1)[0]
                must(not any(fd in ready for fd in guards), "session-worker-or-guard-ended")
                if inventory in ready:
                    os.read(inventory, 65536)
                    must(choose_session(session.id) == session, "login-inventory-changed")
                if attached is not None and broker_sock in ready:
                    # A queued final report remains readable after the worker exits.
                    # It can only end this generation and never grants another FD.
                    confirmed = read_worker_release(broker_sock)
                    must(not select.select(guards, [], [], 0)[0], "session-worker-or-guard-ended")
                    release = confirmed
                    worker_ended = True
                    break
                must(workerfd not in ready, "session-worker-or-guard-ended")
                if running:
                    confirm_locker()
                    attached.verify_nodes()
                else:
                    must(time.monotonic() < deadline, "pilot-setup-timeout")
                if broker_sock in ready:
                    packet, _ = receive(broker_sock)
                    if expected:
                        must(packet == expected.pop(0), "unexpected-channel-order")
                        opened, _, pin, _ = open_endpoint(session, (pid, parent))
                        endpoints.append(opened)
                        os.close(pin)
                        confirm_locker()
                        must(not select.select(watches, [], [], 0)[0], "session-changed-before-channel")
                        send(broker_sock, b"endpoint", opened.fileno())
                    else:
                        must(attached is None and len(packet) == ATTACH.size, "unexpected-attach-record")
                        tag, high, control, device, desc, config = ATTACH.unpack(packet)
                        must(tag == b"A" and high == 0 and control != device
                             and desc == WIN_DEVICE and config == WIN_CONFIG, "unverified-attach")
                        must(choose_session(session.id) == session, "session-changed-before-attach")
                        attached = Attachment()
                        attached.prepare()
                        confirm_locker()
                        must(not select.select(watches, [], [], 0)[0], "session-changed-before-attach")
                        endpoint = attached.attach(bool(high))
                        send(broker_sock, b"V" + attached.devid.to_bytes(4, "big"), endpoint.fileno())
                        deadline = time.monotonic() + 20
                        emit("vhci-attach-requested", control_dvc=control, device_dvc=device,
                             config_sha256=config.hex(), device_sha256=desc.hex())
                if attached is not None and not running and attached.device.is_dir():
                    paths = [p for _, p in attached.nodes()]
                    if (len([p for p in paths if p.name.startswith("hidraw")]) < 2 or
                            not any(p.name.startswith("event") for p in paths) or
                            not any(p.parent == Path("/dev/usb") for p in paths)):
                        continue
                    command("/usr/bin/udevadm", "settle", "--timeout=3", timeout=4)
                    confirm_locker()
                    if terminal_waiting(broker_sock, workerfd, guards, "session-changed-before-grant"):
                        continue
                    attached.authorize(session.uid)
                    own = os.pidfd_open(os.getpid())
                    rfd, wfd = os.pipe2(os.O_CLOEXEC)
                    try:
                        fds = (own, workerfd, attached.keyboard, attached.link.fileno(), wfd)
                        guard = child("guard", guard_account, fds, fds)
                    finally:
                        os.close(own)
                        os.close(wfd)
                    try:
                        must(select.select([rfd], [], [], 2)[0] and os.read(rfd, 1) == b"1",
                             "keyboard-watchdog-not-ready")
                    finally:
                        os.close(rfd)
                    guardfd = os.pidfd_open(guard.pid)
                    stack.callback(os.close, guardfd)
                    guards.append(guardfd)
                    watches.append(guardfd)
                    confirm_locker()
                    if terminal_waiting(broker_sock, workerfd, guards, "session-changed-before-input"):
                        continue
                    send(broker_sock, b"keyboard-grabbed")
                    running = True
                    emit("kernel-device-authorized", usb=1, hidraw=2, input=1, hiddev_root_only=1)
        except KeyboardInterrupt:
            orderly = True
        finally:
            if attached is not None:
                attached.stop_transfers()
            if orderly and attached is not None and not worker_ended:
                # USB/IP EOF asks the worker to stop and drives the orderly DVC close.
                # A session event during the acknowledgement window still wins.
                release = await_release(broker_sock, session_guards)
            emit("remote-channel-release", acknowledged=release, forced=not release)
            # Close every transport path before a new owner can claim the device.
            for endpoint in endpoints:
                shutdown(endpoint)
            if attached is not None:
                attached.close()
                emit("vhci-port-confirmed-free")
            stop_child(worker)
            if guard is not None:
                # The guard withholds its grab until the evdev device has vanished.
                guard.wait(timeout=5)
        if worker_ended:
            must(release, "worker-close-unconfirmed")
            emit("generation-ended", reason="worker-close-acknowledged")
            return 0
        must(orderly and release, "remote-channel-release-unconfirmed")
        return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", choices=("0407",), required=True)
    parser.parse_args(argv)
    try:
        return run()
    except Refused as e:
        emit("generation-ended", reason=str(e))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        emit("generation-ended", reason="system-operation-failed", error=type(e).__name__)
    except KeyboardInterrupt:
        emit("operator-stop")
        return 0
    return 1