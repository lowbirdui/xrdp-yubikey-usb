"""Unprivilegierter Wächter für einen einzigen Plasma-Port unter Linux.

Der Broker vererbt den BPF-Link und die Sperren bis zum bestätigten Abbau.
Mit Tastatur kommt der evdev-Grab hinzu. Nur status und der eigene
Gerätebaum werden gelesen. Kein Schreiben auf attach oder detach.
Prüfmodus ohne Hardware mit python3 -B -m unittest plasma.test_guard.
"""
import os
import re
import select
import signal
import socket
import stat
import time

from pilot import profiles, vhci
from pilot.binding import Refused, must
from pilot.worker import restrict


def _arguments(args):
    must(len(args) == 9 and all(re.fullmatch(r"[1-9][0-9]{0,9}", a) or (i == 2 and a == "0")
                                for i, a in enumerate(args[:8])),
         "invalid-guard-arguments")
    values = tuple(map(int, args[:8]))
    profile = profiles.allowed(args[8])
    # 0 ist ausschließlich ein Marker. FD 0 weder überwachen noch schließen.
    must((values[2] == 0) == (profile.keyboard_interface is None), "invalid-guard-profile")
    fds = tuple(fd for fd in values[:6] if fd)
    must(len(set(fds)) == len(fds) and all(3 <= fd < 2**31 for fd in fds)
         and values[6] in (1, 2, 3) and values[7] < 0xffffffff, "invalid-guard-binding")
    return values


def _port(slot):
    return vhci.port_state(slot - 1)


def _device(slot, devid):
    row = _port(slot)
    must(row and row[:2] == (6, devid), "guard-generation-mismatch")
    match = re.fullmatch(r"([1-9][0-9]*)-" + str(slot), row[2])
    must(match, "guard-port-mismatch")
    device = vhci.ROOT / ("usb" + match[1]) / row[2]
    must(stat.S_ISDIR(device.lstat().st_mode) and _port(slot) == row,
         "guard-generation-changed")
    return device


def _removed(slot, device):
    # Ein Lesefehler oder eine fremde Nachfolgegeneration ist keine Freigabe.
    try:
        return vhci.port_released(slot - 1, device)
    except (OSError, ValueError, Refused):
        return False


def _hold(evdev, slot, device):
    # Auch ein frühes evdev-HUP sagt nichts über USB-Parent und hidraw aus.
    if evdev:
        end = select.poll()
        end.register(evdev, select.POLLHUP | select.POLLERR)
        end.poll()
    while not _removed(slot, device):
        time.sleep(0.05)


def run_guard(args):
    broker, worker, evdev, transport, ready, watch, slot, devid = _arguments(args)
    restrict()
    with socket.socket(fileno=transport) as connection:
        must(connection.family == socket.AF_UNIX and connection.type == socket.SOCK_STREAM,
             "invalid-guard-transport")
        revoked = False

        def revoke(*_):
            nonlocal revoked
            revoked = True
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        # Eigener Dienstprozess. Auch ein Stoppsignal beendet zunächst nur
        # den Transport und lässt die beiden Schutzmechanismen bestehen.
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, revoke)
        device = None
        try:
            events = select.poll()
            for fd in (broker, worker, watch):
                events.register(fd, select.POLLIN | select.POLLERR | select.POLLHUP)
            if evdev:
                events.register(evdev, select.POLLERR | select.POLLHUP)
            events.register(transport, select.POLLRDHUP | select.POLLERR | select.POLLHUP)
            device = _device(slot, devid)
            # Das geerbte epoll-Objekt nur beobachten. Die Ereignisse bleiben
            # für den Broker lesbar. Keine Eingabedaten lesen oder übertragen.
            if not events.poll(0) and not revoked:
                must(os.write(ready, b"1") == 1, "guard-ready-failed")
                os.close(ready)
                ready = None
                while not revoked and not events.poll(1000):
                    pass
        finally:
            revoke()
            if ready is not None:
                os.close(ready)
            if device is not None:
                _hold(evdev, slot, device)
            if evdev:
                os.close(evdev)
