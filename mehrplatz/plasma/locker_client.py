"""Einmaliger D-Bus-Aufbau unter der persönlichen UID für locker.py.

Fedora mit python3-jeepney 0.9. Keine Aktivierung von Diensten, keine
Anmeldung, kein Entsperren. Der Broker übernimmt zwei abonnierte Sockets.
KDE 6.8.4: kscreenlocker/interface.cpp sowie dbus/org.kde.screensaver.xml
und dbus/org.freedesktop.ScreenSaver.xml. In ksldapp.cpp geht AboutToLock
dem Wechsel auf Locked und dem späteren SetLockedHint voraus.
"""

import array
from contextlib import contextmanager
import ctypes
import os
import re
import select
import socket
import sys


DBUS = "org.freedesktop.DBus"
DAEMON = (DBUS, "/org/freedesktop/DBus", DBUS)
SAVER = "org.freedesktop.ScreenSaver"
KDE = "org.kde.screensaver"
NAMES = (SAVER, KDE, "org.kde.KWin")
SCREEN = "/org/freedesktop/ScreenSaver"
LOGIN = "org.freedesktop.login1"
MANAGER = "/org/freedesktop/login1"
PROPERTIES = DBUS + ".Properties"


def require(condition):
    if not condition:
        raise ValueError("unconfirmed-lock-state")


class Bus:
    def __init__(self, connection, pending):
        self.connection = connection
        self.pending = pending

    def call(self, endpoint, method, result="", signature="", *args):
        from jeepney import DBusAddress, HeaderFields, MessageFlag, MessageType, new_method_call

        owner, path, interface = endpoint
        request = new_method_call(DBusAddress(path, owner, interface), method, signature or None, args)
        request.header.flags |= MessageFlag.no_auto_start
        reply = self.connection.send_and_get_reply(request, timeout=1)
        fields = reply.header.fields
        require(not self.pending and reply.header.message_type == MessageType.method_return
                and fields.get(HeaderFields.sender) == owner
                and fields.get(HeaderFields.signature, "") == result
                and not fields.get(HeaderFields.unix_fds)
                and len(reply.body) == int(bool(result)))
        return reply.body[0] if result else None

    def watch(self, **fields):
        # Nur feste Bezeichner, geprüfte Sitzungs-IDs und D-Bus-Objektpfade.
        require(all(re.fullmatch(r"[a-zA-Z0-9_./:-]+", v) for v in fields.values()))
        rule = "type='signal'," + ",".join(f"{k}='{v}'" for k, v in fields.items())
        self.call(DAEMON, "AddMatch", "", "s", rule)

    def descriptor(self):
        conn = self.connection
        require(not self.pending and not conn.parser.buf.bytes_buffered and not conn.parser.fds
                and not select.select([conn.sock], [], [], 0)[0])
        return conn.sock.fileno()


@contextmanager
def private_bus(address):
    from jeepney import MatchRule
    from jeepney.io.blocking import open_dbus_connection

    # Mit enable_fds liest Jeepney pro recvmsg höchstens bis zum Nachrichtenende.
    # Ein Signal hinter der letzten Antwort bleibt so für epoll im Kernel.
    with open_dbus_connection(address, enable_fds=True) as conn:
        conn.bus_proxy.GetId(_timeout=1)  # NameAcquired der eigenen Verbindung abwarten
        with conn.filter(MatchRule()) as pending:
            yield Bus(conn, pending)


def watch_name(bus, name):
    bus.watch(sender=DBUS, interface=DBUS, member="NameOwnerChanged", arg0=name)


def owner_of(bus, name):
    owner = bus.call(DAEMON, "GetNameOwner", "s", "s", name)
    require(re.fullmatch(r":[0-9]+\.[0-9]+", owner))
    return owner


def watch_kwin(bus, uid, pid):
    for name in NAMES:
        watch_name(bus, name)
    # Beide durch KScreenLocker exportierten Objektpfade erfassen.
    bus.watch(sender=KDE, interface=KDE, member="AboutToLock")
    bus.watch(sender=SAVER, interface=SAVER, member="ActiveChanged")
    owner = owner_of(bus, SAVER)
    require(all(owner_of(bus, name) == owner for name in NAMES[1:]))
    require(bus.call(DAEMON, "GetConnectionUnixUser", "u", "s", owner) == uid)
    require(bus.call(DAEMON, "GetConnectionUnixProcessID", "u", "s", owner) == pid)
    require(bus.call((owner, SCREEN, SAVER), "GetActive", "b") is False)
    require(all(owner_of(bus, name) == owner for name in NAMES))
    return owner


def watch_logind(bus, sid, uid, leader, pid):
    require(re.fullmatch(r"[a-zA-Z0-9]+", sid))
    watch_name(bus, LOGIN)
    owner = owner_of(bus, LOGIN)
    require(bus.call(DAEMON, "GetConnectionUnixUser", "u", "s", owner) == 0)
    manager = (owner, MANAGER, LOGIN + ".Manager")
    bus.watch(sender=owner, path=MANAGER, interface=manager[2], member="SessionRemoved", arg0=sid)
    path = bus.call(manager, "GetSession", "o", "s", sid)
    require(path.startswith(MANAGER + "/session/"))
    # Auch ein schnelles Lock/Unlock oder invalidierte Eigenschaften widerrufen.
    bus.watch(sender=owner, path=path, interface=LOGIN + ".Session")
    bus.watch(sender=owner, path=path, interface=PROPERTIES, member="PropertiesChanged")
    require(bus.call(manager, "GetSessionByPID", "o", "u", pid) == path)

    def prop(name):
        return bus.call((owner, path, PROPERTIES), "Get", "v", "ss", LOGIN + ".Session", name)

    require(prop("Id") == ("s", sid) and prop("Scope") == ("s", f"session-{sid}.scope"))
    require(prop("Leader") == ("u", leader) and prop("User") == ("(uo)", (uid, f"{MANAGER}/user/_{uid}")))
    require(prop("Active") == ("b", True) and prop("State") == ("s", "active")
            and prop("LockedHint") == ("b", False))
    require(owner_of(bus, LOGIN) == owner)


def main():
    uid = os.getuid()
    require(uid == os.geteuid() and uid >= 1000 and not os.getgroups())
    # Keine Einsicht anderer Prozesse der UID in die privaten Überwachungs-FDs.
    require(ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0)  # PR_SET_DUMPABLE
    _, fd, sid, leader, pid = sys.argv
    with socket.socket(fileno=int(fd)) as channel, \
            private_bus(f"unix:path=/run/user/{uid}/bus") as user, \
            private_bus("unix:path=/run/dbus/system_bus_socket") as system:
        watch_kwin(user, uid, int(pid))
        watch_logind(system, sid, uid, int(leader), int(pid))
        for label, bus in ((b"K", user), (b"L", system)):
            rights = array.array("i", [bus.descriptor()])
            require(channel.sendmsg([label], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)]) == 1)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
