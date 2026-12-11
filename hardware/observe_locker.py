"""Observe an Xfce unlock descriptor from the owning desktop for the lifecycle test."""
from contextlib import contextmanager, ExitStack
from typing import NamedTuple, Callable
import os
from pathlib import Path
import select
import socket
import stat
import struct

import exercise_usb as probe


class LockWatch(NamedTuple):
    socket: socket.socket
    pid: int
    revoked: Callable[[], bool]


@contextmanager
def observe_unlocked(scope):
    try:
        from gi.repository import Gio, GLib
    except ImportError:
        raise probe.MeasurementError("gio-unix-fd-required") from None

    uid = os.getuid()
    probe.require(uid != 0 and uid == os.geteuid(), "nonroot-owner-required")
    try:
        bus = Gio.DBusConnection.new_for_address_sync(
            f"unix:path=/run/user/{uid}/bus",
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
            None, None)
        value, descriptors = bus.call_with_unix_fd_list_sync(
            "org.xfce.ScreenSaver", "/org/xfce/ScreenSaver", "org.xfce.ScreenSaver", "WatchUnlocked", None,
            GLib.VariantType.new("(h)"), Gio.DBusCallFlags.NO_AUTO_START, 2500, None, None)
    except GLib.Error:
        raise probe.MeasurementError("xfce-native-watch-unavailable") from None
    probe.require(value.unpack() == (0,) and descriptors is not None and descriptors.get_length() == 1,
                  "locker-watch-fd-missing")
    with ExitStack() as stack:
        fd = descriptors.get(0)
        stack.callback(os.close, fd)
        probe.require(stat.S_ISSOCK(os.fstat(fd).st_mode), "locker-watch-must-be-socket")
        sock = stack.enter_context(socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM))
        probe.require(sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX
                      and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
                      and sock.getsockname() == sock.getpeername() == "", "locker-watch-transport")
        pid, user, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        probe.require(user == uid and pid > 1, "locker-watch-owner")
        pin = sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERPIDFD", 77))
        stack.callback(os.close, pin)
        path = Path("/usr/bin/xfce4-screensaver").lstat()
        probe.require(stat.S_ISREG(path.st_mode) and path.st_uid == 0 and not path.st_mode & 0o022 and
                      os.path.samestat(path, os.stat(f"/proc/{pid}/exe")), "locker-watch-program")
        probe.require(Path(f"/proc/{pid}/cgroup").read_text().splitlines() ==
                      [f"0::/user.slice/user-{uid}.slice/{scope}"], "locker-watch-scope")

        def revoked():
            probe.require(not select.select([pin], [], [], 0)[0], "original-locker-ended")
            if not select.select([sock], [], [], 0)[0]:
                return False
            probe.require(sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b"", "locker-watch-unexpected-data")
            return True

        probe.require(not revoked(), "locker-already-revoked")
        yield LockWatch(sock, pid, revoked)
