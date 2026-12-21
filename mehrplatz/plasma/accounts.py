"""Nur root darf drei fest zugeordnete Standardkonten konfigurieren."""

import ctypes
import fcntl
import grp
import os
from pathlib import Path
import pwd
import re
import stat

from pilot.binding import must, Refused


ETC = Path("/etc/yubirdp-plasma")
RUNTIME = Path("/run/yubirdp-plasma")
LEGACY = Path("/run/yubirdp-pilot")
CONFIG = "accounts"


def slot_number(value):
    must(type(value) is int and value in (1, 2, 3), "invalid-slot")
    return value


def validate(data):
    """Genau drei Zeilen mit Kontoname und genehmigter UID, in Portreihenfolge."""
    rows = data.split(b"\n")
    if rows[-1] == b"":
        rows.pop()
    must(len(rows) == 3, "three-accounts-required")
    users = []
    wheel = grp.getgrnam("wheel").gr_gid
    for row in rows:
        parsed = re.fullmatch(rb"([A-Za-z_][A-Za-z0-9_.-]{0,63}) ([1-9][0-9]{3,9})", row)
        must(parsed, "invalid-account-entry")
        name, uid = parsed[1].decode("ascii"), int(parsed[2])
        must(uid not in users and uid != 65534 and uid < 0xffffffff, "duplicate-or-reserved-uid")
        try:
            user = pwd.getpwnam(name)
            must(user.pw_name == name and user.pw_uid == uid and pwd.getpwuid(uid).pw_name == name
                 and user.pw_gid > 0 and user.pw_shell.startswith("/")
                 and Path(user.pw_shell).name not in ("false", "nologin")
                 and wheel not in os.getgrouplist(name, user.pw_gid), "standard-account-required")
        except KeyError:
            raise Refused("account-not-found") from None
        users.append(uid)
    return tuple(users)


def secure_dir(stack, path, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, fd)
    st = os.fstat(fd)
    must(st.st_uid == st.st_gid == 0 and stat.S_IMODE(st.st_mode) == 0o700, "unsafe-directory")
    return fd


def claim(stack, slot, uid):
    """Drei Leser schließen den alten Einplatzdienst mit seiner Schreibsperre aus."""
    slot_number(slot)
    legacy = secure_dir(stack, LEGACY, True)
    fcntl.flock(legacy, fcntl.LOCK_SH | fcntl.LOCK_NB)
    secure_dir(stack, RUNTIME, True)
    result = []
    for name in (f"slot-{slot}", f"uid-{uid}"):
        handle = secure_dir(stack, RUNTIME / name, True)
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result.append(handle)
    # Der Kindwächter erbt alle drei offenen Sperren, damit auch bei
    # Brokerverlust keine neue Generation vor der Entfernung beginnen kann.
    return (*result, legacy)


def policy(stack):
    """Änderungen während und nach dem Lesen widerrufen alle Zuordnungen."""
    directory = secure_dir(stack, ETC)
    libc = ctypes.CDLL(None, use_errno=True)
    watch = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    must(watch >= 0, "policy-monitor-unavailable")
    stack.callback(os.close, watch)
    # Änderungen im Verzeichnis, Dateischreibzugriff und Umbenennungen.
    for path in (ETC, ETC / CONFIG):
        must(libc.inotify_add_watch(watch, os.fsencode(path), 0x0FCE | 0x02000000) >= 0,
             "policy-watch-error")
    fd = os.open(CONFIG, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=directory)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        must(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0 and st.st_nlink == 1
             and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= 256, "unsafe-accounts")
        data = f.read(257)
        must(len(data) == st.st_size and os.path.samestat(st, (ETC / CONFIG).lstat())
             and os.path.samestat(os.fstat(directory), ETC.lstat()), "accounts-replaced")
    return watch, validate(data)
