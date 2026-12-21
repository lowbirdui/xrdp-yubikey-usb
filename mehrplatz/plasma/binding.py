"""Eine Plasma-Sitzung pro bereits freigegebener UID auswählen.

Nur lesend unter Fedora mit logind, cgroup v2 und Zugriff auf /proc.
Der Broker prüft die Kontenliste, beobachtet das Sitzungsverzeichnis und
prüft die Bildschirmsperre separat. LockedHint ist nur eine Vorbedingung.
Der Aufrufer schließt den von session_watch gelieferten Dateideskriptor.
"""

from dataclasses import dataclass
import os
from pathlib import Path
import re

from pilot import binding as pilot
from pilot.binding import Refused, begin_guard, must, open_endpoint, verify_peer


@dataclass(frozen=True)
class Session:
    id: str
    uid: int
    scope: str
    leader: int
    wrapper: int
    leader_start: int
    wrapper_start: int

    @property
    def display(self):
        # 59ca24e4, sesman/sesexec/session.c und sesman/startplasma.sh:
        # sesexec benennt den Kanal nach dem direkt gestarteten Prozess.
        return f"kde-{self.wrapper}"


def _owner(entries, uid, owner_id):
    matches = []
    for entry in entries:
        fields = pilot.session_properties(entry, owner_id)
        if int(fields["User"]) == uid and fields["Class"] not in (
                "manager", "manager-early", "manager-light"):
            matches.append(fields)
    must(matches, "owner-logind-object-ended")
    must(len(matches) == 1, "additional-logind-session-for-same-uid")
    owner = matches[0]
    sid = owner["Id"]
    must(owner_id is None or sid == owner_id, "owner-logind-object-changed")
    required = {"Type": "wayland", "Service": "xrdp-sesman", "Remote": "yes",
                "Active": "yes", "State": "active", "Class": "user",
                "Scope": f"session-{sid}.scope"}
    must(all(owner.get(k) == v for k, v in required.items())
         and re.fullmatch(r"[1-9][0-9]{0,9}", owner.get("Leader", ""))
         and int(owner["Leader"]) > 1, "invalid-wayland-session")
    must(owner.get("LockedHint") != "yes", "wayland-session-locked")
    must(owner.get("LockedHint") == "no", "invalid-wayland-session")
    return owner


def _start(pid):
    # Feld 22. Der Prozessname in Klammern darf Leerzeichen und ')' enthalten.
    _, sep, rest = Path(f"/proc/{pid}/stat").read_bytes().rpartition(b") ")
    tail = rest.split()
    must(sep and len(tail) >= 20 and tail[0] not in (b"Z", b"X")
         and tail[19].isdigit() and int(tail[19]) > 0, "invalid-process-start")
    return int(tail[19])


def _process(pid, executable, uid, group, parent=None):
    start = _start(pid)
    pilot.exe_is(pid, executable)
    root = Path(f"/proc/{pid}")
    status = (root / "status").read_bytes().splitlines()
    users = [line.split()[1:] for line in status if line.startswith(b"Uid:")]
    must(users == [[str(uid).encode()] * 4], "wrong-process-owner")
    if parent is not None:
        parents = [line.split()[1:] for line in status if line.startswith(b"PPid:")]
        must(parents == [[str(parent).encode()]], "wrong-wrapper-parent")
    must((root / "cgroup").read_text().splitlines() == [group], "foreign-session-scope")
    must(_start(pid) == start, "session-process-changed")
    return start


def _wrapper(leader):
    children = Path(f"/proc/{leader}/task/{leader}/children").read_text().split()
    matches = []
    for child in children:
        must(re.fullmatch(r"[1-9][0-9]{0,9}", child) and int(child) > 1,
             "invalid-session-child")
        if Path(os.readlink(f"/proc/{child}/exe")).name == "kwin_wayland_wrapper":
            matches.append(int(child))
    must(len(matches) == 1, "expected-one-kwin-wrapper")
    return matches[0]


def _session(owner, uid):
    leader = int(owner["Leader"])
    scope = owner["Scope"]
    group = f"0::/user.slice/user-{uid}.slice/{scope}"
    started = _process(leader, "xrdp-sesexec", 0, group)
    wrapper = _wrapper(leader)
    window_start = _process(wrapper, "kwin_wayland_wrapper", uid, group, leader)
    must(_wrapper(leader) == wrapper and _start(leader) == started,
         "session-process-changed")
    return Session(owner["Id"], uid, scope, leader, wrapper, started, window_start)


def choose_session(uid: int, owner_id=None) -> Session:
    """Die UID stammt aus der vom Broker geprüften Liste der drei Konten."""
    must(type(uid) is int and 1000 <= uid < 2**32 - 1 and uid != 65534,
         "personal-account-required")
    try:
        for _ in range(3):
            entries = pilot.session_entries()
            if owner_id is not None:
                must(any(e.name == owner_id for e in entries), "owner-logind-object-ended")
            try:
                owner = _owner(entries, uid, owner_id)
            except pilot.SessionVanished:
                continue
            if entries != pilot.session_entries():
                continue
            session = _session(owner, uid)
            if entries == pilot.session_entries():
                return session
    except (OSError, ValueError):
        raise Refused("session-inventory-unavailable") from None
    raise Refused("logind-inventory-unstable")


def session_watch(session):
    return pilot.watch_session(session, lambda: choose_session(session.uid, session.id))
