"""Read the root-controlled single-account policy and watch the active generation."""
import ctypes
import grp
import os
from pathlib import Path
import pwd
import re
import stat

from .binding import choose_session, must, Refused


ACCOUNT_DIR = Path("/etc/yubirdp-pilot")


def selected_uid():
    directory = os.open(ACCOUNT_DIR, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        mode = os.fstat(directory)
        must(mode.st_uid == 0 and not mode.st_mode & 0o022, "unsafe-account-directory")
        fd = os.open("account", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        try:
            st = os.fstat(fd)
            must(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_gid == 0
                 and stat.S_IMODE(st.st_mode) == 0o600, "unsafe-account-file")
            value = os.read(fd, 130)
            must(re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_.-]{0,63}\n?", value),
                 "one-personal-account-required")
            try:
                user = pwd.getpwnam(value.rstrip(b"\n").decode("ascii"))
            except KeyError:
                raise Refused("configured-account-unavailable") from None
            must(user.pw_uid >= 1000 and user.pw_uid != 65534 and user.pw_gid > 0
                 and user.pw_shell not in ("", "/bin/false", "/usr/bin/false", "/sbin/nologin",
                                           "/usr/sbin/nologin"), "personal-account-required")
            wheel = grp.getgrnam("wheel").gr_gid
            must(wheel not in os.getgrouplist(user.pw_name, user.pw_gid), "standard-account-required")
            return user.pw_uid
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def configured_session():
    uid = selected_uid()
    session = choose_session()
    must(session.uid == uid, "configured-account-not-active")
    return session


def account_watch():
    lib = ctypes.CDLL(None, use_errno=True)
    fd = lib.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    must(fd >= 0, "account-watch-open")
    try:
        # Watch the directory and file to cover atomic replacement, removal,
        # attribute changes and in-place edits, including transient changes.
        for path, mask in ((ACCOUNT_DIR, 0x0004 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x0400 | 0x0800),
                           (ACCOUNT_DIR / "account", 0x0002 | 0x0004 | 0x0008 | 0x0400 | 0x0800)):
            must(lib.inotify_add_watch(fd, os.fsencode(path), mask) >= 0, "account-watch-failed")
        return fd
    except BaseException:
        os.close(fd)
        raise
