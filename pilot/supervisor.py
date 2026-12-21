"""Gemeinsamer Lebenszyklus einer authentifizierten USB-Verbindung.

Der jeweilige Paketeinstieg übergibt genau eine Desktop-Implementierung.
Hier liegen Kanalreihenfolge, privates IPC, Wächterstart und Abbau.
"""
from contextlib import ExitStack
from datetime import datetime, timezone
from functools import partial
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import subprocess
import time

from .binding import Refused, begin_guard, command, login_directory_watch, must, open_endpoint
from .ipc import receive, send
from .origin import bind_origin
from .profiles import allowed
from .worker import ATTACH


def emit(event, **facts):
    try:
        print(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "event": event, **facts},
                         separators=(",", ":")), flush=True)
    except OSError:
        # A broken journal stream must not interrupt revocation or cleanup.
        pass


def credentials(name):
    account = pwd.getpwnam(name)
    must(0 < account.pw_uid < 1000 and account.pw_gid > 0 and
         account.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin"), "invalid-service-identity")
    return account


def child(launcher, role, account, args, keep):
    return subprocess.Popen(["/usr/bin/python3", "-ISB", launcher, role, *map(str, args)],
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


def check_packet(packet, device_profile):
    must(len(packet) == ATTACH.size, "unexpected-attach-record")
    tag, high, control, device, desc, config = ATTACH.unpack(packet)
    must(tag == b"A" and high == int(device_profile.high_speed) and 0 < control <= 255 and 0 < device <= 255
         and control != device and desc == device_profile.device_sha256
         and config == device_profile.config_sha256, "unverified-attach")
    return dict(control_dvc=control, device_dvc=device, config_sha256=config.hex(), device_sha256=desc.hex())


def run(desktop, profile_name):
    device_profile = allowed(profile_name)
    must(os.getuid() == 0 and os.geteuid() == 0, "root-supervisor-required")
    must(Path("/sys/fs/selinux/enforce").read_text().strip() == "1", "selinux-enforcing-required")
    worker_account, guard_account = desktop.identities()
    with ExitStack() as stack:
        inventory = login_directory_watch()
        stack.callback(os.close, inventory)
        session, policy, locker, pins = desktop.bind(stack)
        uid = session.uid
        must(uid not in (worker_account.pw_uid, guard_account.pw_uid), "service-session-overlap")
        logind = desktop.session_watch(session)
        stack.callback(os.close, logind)
        info, pid, peerfd, parent = begin_guard(session)
        stack.callback(info.close)
        stack.callback(os.close, peerfd)
        lock_watch, lock_peer, locker_pid = stack.enter_context(desktop.unlocked_watch(session))
        confirm_locker = partial(desktop.unique_locker, session, locker_pid)
        confirm_locker()
        session_guards = [policy, logind, *pins, info, peerfd, lock_watch, lock_peer]
        must(not select.select(session_guards, [], [], 0)[0], "changed-during-binding")
        bind_origin(locker, session, locker_pid)
        must(not select.select(session_guards, [], [], 0)[0], "changed-during-binding")
        emit("authenticated-xrdp-peer")
        broker_sock, worker_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stack.callback(broker_sock.close)
        with worker_sock:
            worker = child(desktop.launcher, "worker", worker_account, (os.getpid(), worker_sock.fileno(),
                           session.uid, pid, session.scope, device_profile.name), (worker_sock.fileno(),))
        stack.callback(stop_child, worker)
        workerfd = os.pidfd_open(worker.pid)
        stack.callback(os.close, workerfd)
        guards = list(session_guards)
        watches = [*guards, workerfd]
        expected = [b"info", b"control", b"control-ready", b"device"]
        endpoints = []
        attached = None
        guard = None
        running = False
        orderly = False
        release = False
        worker_ended = False
        interrupted = None
        deadline = time.monotonic() + 40
        check_at = time.monotonic() + 2

        def recheck():
            desktop.recheck_policy()
            must(desktop.current(session) == session, "session-changed")
            confirm_locker()
            must(not select.select(watches, [], [], 0)[0], "watch-revoked")

        def arm(nodes):
            nonlocal guard
            recheck()
            inherited, tail, retained = desktop.guard_fds(stack, session, nodes, session_guards,
                                                          attached.devid, device_profile)
            with ExitStack() as setup:
                own = os.pidfd_open(os.getpid())
                setup.callback(os.close, own)
                rfd, wfd = os.pipe2(os.O_CLOEXEC)
                setup.callback(os.close, rfd)
                try:
                    must((attached.keyboard is None) == (device_profile.keyboard_interface is None),
                         "unexpected-keyboard-binding")
                    evdev = 0 if attached.keyboard is None else attached.keyboard
                    fds = (own, workerfd, evdev, attached.link.fileno(), wfd, *inherited)
                    guard = child(desktop.launcher, "guard", guard_account, (*fds, *tail),
                                  tuple(fd for fd in fds if fd != 0) + retained)
                finally:
                    os.close(wfd)
                must(select.select([rfd], [], [], 2)[0] and os.read(rfd, 1) == b"1",
                     "keyboard-watchdog-not-ready")
            guardfd = os.pidfd_open(guard.pid)
            stack.callback(os.close, guardfd)
            guards.append(guardfd)
            watches.append(guardfd)
            recheck()
            must(not terminal_waiting(broker_sock, workerfd, guards, "revoked-before-acl"),
                 "worker-ended-before-acl")
            return True

        try:
            while True:
                ready = select.select([broker_sock, inventory, *watches], [], [], 0.1)[0]
                if any(fd in ready for fd in guards):
                    raise Refused("session-worker-or-guard-ended")
                if inventory in ready:
                    os.read(inventory, 65536)
                    must(desktop.current(session) == session, "login-inventory-changed")
                if attached is not None and broker_sock in ready:
                    # Abschlussmeldung auch nach Prozessende auswerten.
                    confirmed = read_worker_release(broker_sock)
                    must(not select.select(guards, [], [], 0)[0], "session-worker-or-guard-ended")
                    release = confirmed
                    worker_ended = True
                    break
                must(workerfd not in ready, "session-worker-or-guard-ended")
                if time.monotonic() >= check_at and broker_sock not in ready:
                    recheck()
                    check_at = time.monotonic() + 2
                if running:
                    confirm_locker()
                    attached.verify_nodes()
                else:
                    must(time.monotonic() < deadline, "pilot-setup-timeout")
                if broker_sock in ready:
                    packet, _ = receive(broker_sock)
                    if expected:
                        must(packet == expected.pop(0), "unexpected-channel-order")
                        if packet == b"control-ready":
                            recheck()
                            emit("urbdrc-control-ready")
                            continue
                        opened, _, pin, _ = open_endpoint(session, (pid, parent))
                        endpoints.append(opened)
                        os.close(pin)
                        confirm_locker()
                        must(not select.select(watches, [], [], 0)[0], "session-changed-before-channel")
                        send(broker_sock, b"endpoint", opened.fileno())
                    else:
                        facts = check_packet(packet, device_profile)
                        recheck()
                        attached = desktop.attachment(device_profile)
                        attached.prepare()
                        recheck()
                        endpoint = attached.attach(device_profile.high_speed)
                        send(broker_sock, b"V" + attached.devid.to_bytes(4, "big"), endpoint.fileno())
                        deadline = time.monotonic() + 20
                        emit("vhci-attach-requested", **facts)
                if attached is not None and not running and attached.device.is_dir():
                    if len(attached.nodes()) < len(device_profile.node_kinds):
                        continue
                    command("/usr/bin/udevadm", "settle", "--timeout=3", timeout=4)
                    confirm_locker()
                    if terminal_waiting(broker_sock, workerfd, guards, "session-changed-before-grant"):
                        continue
                    attached.authorize(uid, arm)
                    confirm_locker()
                    if terminal_waiting(broker_sock, workerfd, guards, "session-changed-before-input"):
                        continue
                    send(broker_sock, b"nodes-authorized")
                    running = True
                    emit("kernel-device-authorized", usb=1, hidraw=device_profile.hidraw_count,
                         input=int(device_profile.keyboard_interface is not None),
                         hiddev_root_only=device_profile.hiddev_count)
        except KeyboardInterrupt:
            orderly = True
        except Exception as exc:
            # Preserve the first failure even if guard or port cleanup also
            # fails. Report observed signals, never infer a screen lock.
            signaled = select.select([info, lock_watch, logind, lock_peer], [], [], 0)[0]
            interrupted = dict(
                phase="active" if running else "attaching" if attached is not None else "discovery",
                reason=str(exc) if isinstance(exc, Refused) else "system-operation-failed",
                rdp=info in signaled, lock_watch=lock_watch in signaled,
                logind=logind in signaled, locker_exit=lock_peer in signaled)
            raise
        finally:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            if attached is not None:
                attached.stop_transfers()
            if interrupted is not None:
                emit("broker-interrupted", **interrupted)
                if interrupted["rdp"]:
                    emit("rdp-status-ended")
                if interrupted["lock_watch"] or interrupted["logind"]:
                    emit("session-state-changed")
            if orderly and attached is not None and not worker_ended:
                # Maximal sechs Sekunden auf die Kanalbestätigung warten.
                release = await_release(broker_sock, session_guards)
            emit("remote-channel-release", acknowledged=release, forced=not release)
            # Alle Transportpfade vor der nächsten Bindung schließen.
            for endpoint in endpoints:
                shutdown(endpoint)
            try:
                if attached is not None:
                    had_port = attached.attached
                    try:
                        attached.close()
                    except Exception as exc:
                        reason = str(exc) if isinstance(exc, Refused) else "system-operation-failed"
                        emit("vhci-cleanup-failed", reason=reason)
                        raise
                    if had_port:
                        emit("vhci-port-confirmed-free")
            finally:
                try:
                    stop_child(worker)
                finally:
                    if guard is not None:
                        # Kein Zwangsende bei ungeklärtem Geräteabbau.
                        try:
                            must(guard.wait(timeout=5) == 0, "guard-release-unconfirmed")
                        except subprocess.TimeoutExpired:
                            raise Refused("guard-release-timeout") from None
        if worker_ended:
            must(release, "worker-close-unconfirmed")
            emit("generation-ended", reason="worker-close-acknowledged")
            return 0
        must(orderly and release, "remote-channel-release-unconfirmed")
        return 0
