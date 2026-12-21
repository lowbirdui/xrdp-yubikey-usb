"""Dauerhafte Sperrwache für eine bereits von plasma.binding geprüfte Sitzung.

Der Broker benötigt unter Fedora root, cgroup v2 und /proc. Ein kurzlebiger
Helfer unter der persönlichen UID meldet sich an beiden Bussen an. Der Broker
liest daraus keine Nutzdaten. Jede Lesbarkeit (auch EOF) beendet die Bindung
unwiderruflich. Der Kontext besitzt sämtliche FDs. Probe siehe test_locker.py.
"""

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import subprocess
import time

from pilot.binding import Refused, must
from pilot.ipc import receive
from . import binding


CLIENT = Path("/usr/libexec/yubirdp-plasma/plasma/locker_client.py")
KWIN = Path("/usr/bin/kwin_wayland")
MANAGER = Path("/usr/lib/systemd/systemd")


def trusted(path):
    s = path.lstat()
    must(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
         "untrusted-lock-watch-file")
    return s


def compositor(session):
    must(re.fullmatch(r"[a-zA-Z0-9]+", session.id) and session.scope == f"session-{session.id}.scope"
         and 1000 <= session.uid < 2**32 - 1 and session.uid != 65534
         and session.wrapper > 1 and session.leader > 1 and session.display == f"kde-{session.wrapper}",
         "invalid-lock-session")
    expected = trusted(KWIN)
    scope = Path("/sys/fs/cgroup/user.slice") / f"user-{session.uid}.slice" / session.scope
    owners = set()
    for member in (scope / "cgroup.procs").read_text().splitlines():
        must(re.fullmatch(r"[1-9][0-9]*", member), "invalid-lock-process-list")
        try:
            running = os.stat(f"/proc/{member}/exe")
        except FileNotFoundError:
            continue  # Kurzlebiger Prozess. KWin selbst muss immer gefunden werden.
        if os.path.samestat(expected, running):
            owners.add(int(member))
    must(len(owners) == 1, "ambiguous-or-absent-kwin")
    return owners.pop()


def unique_locker(session, pid):
    """Im laufenden Broker nur lokale Prozessprüfung, keine D-Bus-Abfragen."""
    try:
        must(compositor(session) == pid, "kwin-replaced")
        group = f"0::/user.slice/user-{session.uid}.slice/{session.scope}"
        must(binding._process(session.leader, "xrdp-sesexec", 0, group) == session.leader_start,
             "session-leader-replaced")
        must(binding._process(session.wrapper, "kwin_wayland_wrapper", session.uid, group,
                              session.leader) == session.wrapper_start, "kwin-wrapper-replaced")
        binding._process(pid, "kwin_wayland", session.uid, group, session.wrapper)
    except (OSError, ValueError):
        raise Refused("lock-process-unavailable") from None


def verify_bus(sock, uid, user_bus):
    path = f"/run/user/{uid}/bus" if user_bus else "/run/dbus/system_bus_socket"
    must(sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX
         and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
         and sock.getpeername() == path, "invalid-lock-watch-socket")
    if user_bus:
        # Bei Fedora gehört der abhörende Socket dem systemd-Nutzermanager.
        # Dem selbst beschreibbaren Pfad /run/user/UID/bus allein nicht vertrauen.
        pid, peer, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        must(pid > 1 and peer == uid and os.path.samestat(trusted(MANAGER), os.stat(f"/proc/{pid}/exe")),
             "untrusted-user-bus")
        scope = f"0::/user.slice/user-{uid}.slice/user@{uid}.service/init.scope"
        must(Path(f"/proc/{pid}/cgroup").read_text().splitlines() == [scope], "foreign-user-bus")


def bus_watches(stack, session, pid):
    import pwd

    trusted(CLIENT)
    account = pwd.getpwuid(session.uid)
    must(account.pw_uid == session.uid and account.pw_gid > 0, "invalid-lock-account")
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent, child:
        process = subprocess.Popen(
            ["/usr/bin/python3", "-IB", str(CLIENT), str(child.fileno()), session.id,
             str(session.leader), str(pid)], pass_fds=(child.fileno(),),
            user=session.uid, group=account.pw_gid, extra_groups=[], cwd="/", umask=0o077,
            env={"LC_ALL": "C", "PATH": "/usr/bin"}, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            child.close()
            deadline = time.monotonic() + 5
            sockets = []
            for tag in (b"K", b"L"):
                must(select.select([parent], [], [], max(0, deadline - time.monotonic()))[0],
                     "lock-watch-timeout")
                payload, fd = receive(parent, expect_fd=True)
                try:
                    must(payload == tag, "unexpected-lock-watch-record")
                    sock = stack.enter_context(socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM))
                finally:
                    os.close(fd)
                verify_bus(sock, session.uid, tag == b"K")
                sockets.append(sock)
            must(process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                 "lock-watch-helper-failed")
            return sockets
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)


@contextmanager
def unlocked_watch(session):
    with ExitStack() as stack:
        try:
            must(os.geteuid() == 0, "lock-watch-supervisor-required")
            pid = compositor(session)
            peer = os.pidfd_open(pid)
            stack.callback(os.close, peer)
            unique_locker(session, pid)
            buses = bus_watches(stack, session, pid)
            watch = stack.enter_context(select.epoll())
            for sock in buses:
                watch.register(sock, select.EPOLLIN | select.EPOLLRDHUP)
            unique_locker(session, pid)
            must(not select.select([watch, peer], [], [], 0)[0], "locked-or-locker-ended")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            raise Refused("lock-watch-unavailable") from None
        yield watch, peer, pid
