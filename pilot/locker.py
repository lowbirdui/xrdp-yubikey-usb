"""Authenticate a generation-bound Xfce lock watch before USB authorization."""
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import time

from .binding import Refused, must
from .ipc import receive


CLIENT = "/usr/libexec/yubirdp-pilot/pilot/locker_client.py"
SCREENSAVER = Path("/usr/bin/xfce4-screensaver")
# Linux UAPI asm-generic/socket.h, including Fedora x86_64.
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)


def request_fd(uid):
    account = pwd.getpwuid(uid)
    must(uid >= 1000 and account.pw_uid == uid and account.pw_gid > 0, "invalid-lock-watch-account")
    with ExitStack() as stack:
        channel, child_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stack.enter_context(channel)
        with child_end:
            process = subprocess.Popen(
                ["/usr/bin/python3", "-IB", CLIENT, str(child_end.fileno())],
                user=uid, group=account.pw_gid, extra_groups=[], env={"LC_ALL": "C", "PATH": "/usr/bin"},
                cwd="/", umask=0o077, pass_fds=(child_end.fileno(),), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 4
            must(select.select([channel], [], [], 4)[0], "locker-helper-timeout")
            payload, descriptor = receive(channel, expect_fd=True)
            try:
                must(payload == b"W", "invalid-lock-watch-record")
                must(process.wait(timeout=max(0, deadline - time.monotonic())) == 0, "locker-helper-failed")
                return descriptor
            except BaseException:
                os.close(descriptor)
                raise
        except subprocess.TimeoutExpired:
            raise Refused("locker-helper-timeout") from None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)


def scope_directory(session):
    return Path("/sys/fs/cgroup/user.slice") / f"user-{session.uid}.slice" / session.scope


def unique_locker(session, pid):
    executable = SCREENSAVER.lstat()
    members = (scope_directory(session) / "cgroup.procs").read_text().splitlines()
    found = set()
    for member in members:
        must(member.isascii() and member.isdecimal(), "invalid-locker-scope-members")
        try:
            running = os.stat(f"/proc/{member}/exe")
        except FileNotFoundError:
            # A member may have exited while the kernel list was being examined.
            continue
        if os.path.samestat(executable, running):
            found.add(int(member))
    must(found == {pid}, "ambiguous-or-absent-xfce-locker")


def verify_locker(pid, session):
    executable = SCREENSAVER.lstat()
    running = os.stat(f"/proc/{pid}/exe")
    must(stat.S_ISREG(executable.st_mode) and executable.st_uid == 0 and not executable.st_mode & 0o022
         and os.path.samestat(executable, running), "untrusted-xfce-locker")
    rows = Path(f"/proc/{pid}/status").read_text().splitlines()
    must([row.split()[1:] for row in rows if row.startswith("Uid:")] == [[str(session.uid)] * 4],
         "locker-uid-changed")
    scope = f"0::/user.slice/user-{session.uid}.slice/{session.scope}"
    must(Path(f"/proc/{pid}/cgroup").read_text().splitlines() == [scope], "foreign-locker-session")


@contextmanager
def unlocked_watch(session):
    with ExitStack() as stack:
        # Keep the received FD owned even when the descriptor is not a socket.
        descriptor = request_fd(session.uid)
        stack.callback(os.close, descriptor)
        must(stat.S_ISSOCK(os.fstat(descriptor).st_mode), "invalid-lock-watch-socket")
        watch = stack.enter_context(socket.fromfd(descriptor, socket.AF_UNIX, socket.SOCK_STREAM))
        must(watch.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX
             and watch.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
             and watch.getsockname() == "" and watch.getpeername() == "", "invalid-lock-watch-socket")
        pid, uid, _ = struct.unpack("3i", watch.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        must(pid > 1 and uid == session.uid, "foreign-lock-watch-peer")
        peer = watch.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
        stack.callback(os.close, peer)
        verify_locker(pid, session)
        must(not select.select([watch, peer], [], [], 0)[0], "locked-or-locker-ended")
        yield watch, peer, pid
