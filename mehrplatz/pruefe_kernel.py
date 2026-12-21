"""Nur in der flüchtigen, netzlosen T54-Testmaschine mit leerem Gast.

Prüft die echte cgroup-v2-Geräteentscheidung an zwölf eigens angelegten
PTY-Slaves, ohne Datenverkehr. Keine Produktion, keine Hardware-Abnahme.
Ohne --test nur Voraussetzungen prüfen. Ausführung als root im Labor.
"""
from contextlib import ExitStack
from pathlib import Path
import os
import pty
import sys
import errno
from types import SimpleNamespace

sys.path.insert(0, "/usr/libexec/yubirdp-plasma")
from plasma import filter as slot_filter
from plasma.vhci import Attachment, EMPTY, _inspect
from pilot.binding import must
from pilot.profiles import YUBIKEY

CG = Path("/sys/fs/cgroup/user.slice")


def probe(path, uid, group, expected):
    child = os.fork()
    if child == 0:
        if group:
            (group / "cgroup.procs").write_text(str(os.getpid()))
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError as e:
            os._exit(0 if not expected and e.errno == errno.EPERM else 7)
        os.close(fd)
        os._exit(0 if expected else 8)
    must(os.waitpid(child, 0) == (child, 0), "kernel-decision-mismatch")


def ports():
    """Beginnt drei USB/IP-Aufzählungen ohne einen Geräteeingang zu erzeugen.

    Nur die Kernelanforderungen stehen an. Kein emuliertes USB-Profil und
    keine Bestätigung der Deskriptoren. Abbruch schließt genau den Socket.
    """
    with ExitStack() as cleanup:
        devices = {}
        for i in (1, 2, 3):
            attached = devices[i] = Attachment(i, YUBIKEY)
            cleanup.callback(attached.close)
            attached.prepare()
        for attached in devices.values():
            attached.attach(False)
        for slot in (2, 1, 3):
            for other in devices.values():
                state, generation, _ = other._port()
                must(state in (5, 6) and generation in (0, other.devid), "vhci-not-occupied")
            current = devices.pop(slot)
            current.close()
            must(current._port() == EMPTY and _inspect(current.path) is None,
                 "port-or-rule-not-cleared")
            print("PASS54 Port", slot, "abgebaut, weitere aktiv", len(devices), flush=True)


def main():
    must(os.getuid() == 0 and Path("/etc/hostname").read_text().strip() == "t54-lab"
         and Path("/run/t54-softwaretest").is_file() and Path("/sys/fs/selinux/enforce").read_text().strip() == "1"
         and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}, "isolated-t54-only")
    if len(sys.argv) == 1:
        print("Isolierter Gast verfügbar")
        return
    must(sys.argv == [sys.argv[0], "--test"], "invalid-arguments")
    with ExitStack() as stack:
        cases = []
        for slot in (1, 2, 3):
            uid = 11000 + slot
            sid = f"t54{slot}"
            session = SimpleNamespace(uid=uid, id=sid, scope=f"session-{sid}.scope")
            group = CG / f"user-{uid}.slice" / session.scope
            for directory in (group.parent, group):
                directory.mkdir()
                stack.callback(directory.rmdir)
            nodes, paths = [], []
            for _ in range(YUBIKEY.grant_count):
                master, slave = pty.openpty()
                stack.callback(os.close, master)
                stack.callback(os.close, slave)
                path = os.ttyname(slave)
                n = os.fstat(slave).st_rdev
                nodes.append((os.major(n), os.minor(n)))
                # Nur die leeren Test-PTYs sind zunächst für alle drei zugänglich.
                os.fchmod(slave, 0o666)
                probe(path, uid, None, True)
                paths.append(path)
            cases.append((session, group, nodes, paths))
        with ExitStack() as filters:
            for session, group, nodes, paths in cases:
                fd = slot_filter.link(session, tuple(nodes), YUBIKEY.grant_count)
                filters.callback(os.close, fd)
            for owner, group, nodes, paths in cases:
                for path in paths:
                    probe(path, owner.uid, None, False)
                    for other, scope, _, _ in cases:
                        probe(path, other.uid, scope, owner == other)
            print("PASS54 drei Filter, 12 eigene, 24 fremde und 12 sitzungsfremde Oeffnungen", flush=True)
        # Kürzere Listen nur mit leeren Test-PTYs erproben. Kein zusätzliches
        # USB-Profil aktivieren. Unbenutzte Einträge müssen unbeeinflusst bleiben.
        owner, group, nodes, paths = cases[0]
        for count in range(1, YUBIKEY.grant_count):
            fd = slot_filter.link(owner, tuple(nodes[:count]), count)
            try:
                for index, path in enumerate(paths):
                    probe(path, owner.uid, group, True)
                    probe(path, owner.uid, None, index >= count)
                    probe(path, cases[1][0].uid, cases[1][1], index >= count)
            finally:
                os.close(fd)
        print("PASS kurze Filter und unbelegte Eintraege", flush=True)
        for owner, _, _, paths in cases:
            for path in paths:
                probe(path, owner.uid, None, True)
        print("PASS54 alle Test-PTYs nach Link-Ende wieder frei", flush=True)
    ports()


if __name__ == "__main__":
    main()
