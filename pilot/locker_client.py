"""One-shot unprivileged bridge to the owner's already running Xfce screensaver."""
import array
import os
import socket
import struct
import sys


def request_watch():
    from gi.repository import Gio, GLib

    uid = os.geteuid()
    if uid == 0 or os.getuid() != uid:
        raise ValueError("personal-user-required")
    bus = Gio.DBusConnection.new_for_address_sync(
        f"unix:path=/run/user/{uid}/bus",
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
        None, None)
    def daemon_query(method, value, signature):
        result = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                               method, GLib.Variant("(s)", (value,)), GLib.VariantType.new(signature),
                               Gio.DBusCallFlags.NO_AUTO_START, 1000, None)
        return result.unpack()[0]

    name = "org.xfce.ScreenSaver"
    owner = daemon_query("GetNameOwner", name, "(s)")
    sender_pid = daemon_query("GetConnectionUnixProcessID", owner, "(u)")
    response, descriptors = bus.call_with_unix_fd_list_sync(
        owner, "/org/xfce/ScreenSaver", "org.xfce.ScreenSaver", "WatchUnlocked",
        None, GLib.VariantType.new("(h)"), Gio.DBusCallFlags.NO_AUTO_START, 2500, None, None)
    if response.unpack() != (0,) or descriptors is None or descriptors.get_length() != 1:
        raise ValueError("invalid-watch-response")
    fd = descriptors.get(0)
    try:
        with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM) as observer:
            peer_pid, peer_uid, _ = struct.unpack("3i", observer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if (peer_pid, peer_uid) != (sender_pid, uid) or daemon_query("GetNameOwner", name, "(s)") != owner:
            raise ValueError("locker-bus-owner-changed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def main():
    with socket.socket(fileno=int(sys.argv[1])) as channel:
        descriptor = request_watch()
        try:
            return 0 if channel.sendmsg([b"W"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                  array.array("i", [descriptor]))]) == 1 else 1
        finally:
            os.close(descriptor)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(1)
