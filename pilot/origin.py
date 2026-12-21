"""Identität des zuerst bestätigten Sperrprozesses für beide Desktoparten."""
import os
from pathlib import Path
import re
import secrets
import stat
import uuid

from .binding import must


def process_start(pid):
    # Field 22 follows the parenthesized comm, which may contain spaces and ')'.
    tail = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[-1].split()
    must(len(tail) >= 20 and tail[19].isascii() and tail[19].isdecimal(), "invalid-process-start")
    return int(tail[19])


def bind_origin(directory, session, pid):
    """Pin the first authenticated locker across broker restarts in this desktop session.

    The caller holds the root-owned runtime directory's exclusive flock. New session
    IDs receive separate records so returning to an older desktop cannot forget its pin.
    """
    must(re.fullmatch(r"[a-zA-Z0-9]+", session.id) and session.scope == f"session-{session.id}.scope",
         "invalid-locker-session")
    boot = uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    origin = (f"1 {boot} {session.uid} {session.scope} {session.leader} {process_start(session.leader)} "
              f"{pid} {process_start(pid)}\n").encode("ascii")
    name = "locker-" + session.id
    try:
        fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        # Publish only a fully written record. A failed operation cannot authorize USB.
        temporary = ".locker-" + secrets.token_hex(16)
        tmp = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_WRONLY, 0o600, dir_fd=directory)
        try:
            with os.fdopen(tmp, "wb") as stream:
                stream.write(origin)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass
        return
    with os.fdopen(fd, "rb") as stream:
        props = os.fstat(stream.fileno())
        must(stat.S_ISREG(props.st_mode) and props.st_uid == props.st_gid == 0
             and stat.S_IMODE(props.st_mode) == 0o600 and props.st_nlink == 1
             and props.st_size == len(origin) and stream.read(len(origin) + 1) == origin,
             "locker-origin-changed-or-unreadable")
