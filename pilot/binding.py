"""Identify the single active xrdp session and pin the kernel-reported socket peer."""
from dataclasses import dataclass
import ctypes
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import subprocess


class Refused(Exception):
    """Fixed diagnostic codes with no private connection or USB data."""


def must(condition, code):
    if not condition:
        raise Refused(code)


def command(*args, timeout=3):
    # Only emit fixed operation names. Remaining arguments may identify a session.
    operation = {
        ("/usr/bin/loginctl", "show-session"): "logind-show-session",
        ("/usr/bin/udevadm", "control"): "udev-control",
        ("/usr/bin/udevadm", "verify"): "udev-rule-verify",
        ("/usr/bin/udevadm", "info"): "udev-info",
        ("/usr/bin/udevadm", "settle"): "udev-settle",
    }.get(args[:2], "system-query")
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                           check=False, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise Refused(operation + "-timeout") from None
    except OSError:
        raise Refused(operation + "-unavailable") from None
    must(p.returncode == 0, operation + "-failed")
    return p.stdout.decode("utf-8", "strict")


@dataclass(frozen=True)
class Session:
    id: str
    uid: int
    scope: str
    leader: int
    display: int


SESSION_FIELDS = frozenset(("Id", "User", "Leader", "Scope", "Service", "Type", "Class",
                            "Active", "Remote", "State", "LockedHint", "Display"))


def session_entries():
    return sorted(p for p in Path("/run/systemd/sessions").iterdir()
                  if re.fullmatch(r"[a-zA-Z0-9]+", p.name))


class SessionVanished(Exception):
    """Directory entry removed before logind could serve its properties."""


def choose_session(owner_id=None):
    for _ in range(3):
        entries = session_entries()
        if owner_id is not None:
            must(any(p.name == owner_id for p in entries), "owner-logind-object-ended")
        try:
            session = select_from_entries(entries, owner_id)
        except SessionVanished:
            continue
        # A concurrent addition may contain another session of the same UID.
        if entries == session_entries():
            must(owner_id is None or session.id == owner_id, "owner-logind-object-changed")
            return session
    raise Refused("logind-inventory-unstable")


def session_properties(entry, owner_id):
    try:
        reply = command("/usr/bin/loginctl", "show-session", entry.name, "--all")
    except Refused as exc:
        if str(exc) == "logind-show-session-failed" and entry.name != owner_id:
            try:
                entry.stat()
            except FileNotFoundError:
                raise SessionVanished from None
        raise
    fields = {}
    for row in reply.splitlines():
        key, sep, value = row.partition("=")
        if sep and key in SESSION_FIELDS:
            must(key not in fields, "ambiguous-logind-property")
            fields[key] = value
    must(fields.get("Id") == entry.name and fields.get("Class")
         and re.fullmatch(r"[0-9]{1,10}", fields.get("User", "")),
         "incomplete-logind-record")
    return fields


def select_from_entries(entries, owner_id):
    sessions = []
    user_logins = []
    for entry in entries:
        d = session_properties(entry, owner_id)
        if d.get("Class") not in ("manager", "manager-early", "manager-light") and d.get("User", "").isdigit():
            user_logins.append((d["User"], d.get("Id")))
        required = {"Id": entry.name, "Service": "xrdp-sesman", "Type": "x11", "Class": "user",
                    "Active": "yes", "Remote": "yes", "State": "active", "LockedHint": "no"}
        if not all(d.get(k) == v for k, v in required.items()):
            continue
        match = re.fullmatch(r":([0-9]{1,5})(?:\.0)?", d.get("Display", ""))
        must(match and d.get("Scope") == f"session-{entry.name}.scope"
             and d.get("User", "").isdigit() and d.get("Leader", "").isdigit(), "invalid-logind-record")
        sess = Session(entry.name, int(d["User"]), d["Scope"], int(d["Leader"]), int(match[1]))
        must(sess.uid > 0 and sess.leader > 1, "invalid-session-owner")
        sessions.append(sess)
    must(len(sessions) == 1, "expected-one-active-unlocked-xrdp-session")
    chosen = sessions[0]
    must([sid for uid, sid in user_logins if int(uid) == chosen.uid] == [chosen.id],
         "additional-logind-session-for-same-uid")
    return chosen


def login_directory_watch():
    lib = ctypes.CDLL(None, use_errno=True)
    fd = lib.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    must(fd >= 0, "logind-directory-open")
    if lib.inotify_add_watch(fd, b"/run/systemd/sessions", 0x0080 | 0x0100 | 0x0200 | 0x0400) < 0:
        os.close(fd)
        raise Refused("logind-directory-watch")
    return fd


def watch_session(session, current):
    """Bei einer Änderung der beobachteten logind-Datei die Bindung widerrufen."""
    must(re.fullmatch(r"[A-Za-z0-9]+", session.id), "invalid-session-id")
    lib = ctypes.CDLL(None, use_errno=True)
    fd = lib.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    must(fd >= 0, "logind-watch-open")
    try:
        path = f"/run/systemd/sessions/{session.id}".encode("ascii")
        mask = 0x0002 | 0x0004 | 0x0008 | 0x0400 | 0x0800
        must(lib.inotify_add_watch(fd, path, mask) >= 0, "logind-watch-add")
        must(current() == session
             and not select.select([fd], [], [], 0)[0], "logind-watch-race")
        return fd
    except BaseException:
        os.close(fd)
        raise


def session_watch(sess):
    return watch_session(sess, lambda: choose_session(sess.id))


def exe_is(pid, name):
    real = Path(os.readlink(f"/proc/{pid}/exe"))
    allowed = (Path("/usr/bin") / name, Path("/usr/sbin") / name,
               Path("/usr/libexec") / name, Path("/usr/libexec/xrdp") / name)
    must(real in allowed, "unexpected-peer-executable")
    trusted, proc = real.stat(), os.stat(f"/proc/{pid}/exe")
    must(stat.S_ISREG(trusted.st_mode) and trusted.st_uid == 0 and not trusted.st_mode & 0o022
         and (trusted.st_dev, trusted.st_ino) == (proc.st_dev, proc.st_ino), "untrusted-peer-executable")


def verify_peer(sock, session):
    pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    must(pid > 1 and uid == session.uid, "foreign-socket-owner")
    pidfd = os.pidfd_open(pid)
    try:
        exe_is(pid, "xrdp-chansrv")
        status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
        must([int(v) for v in status["Uid"].split()] == [uid] * 4, "peer-identity-changed")
        parent = int(status["PPid"])
        must(parent == session.leader, "peer-parent-is-not-logind-leader")
        exe_is(parent, "xrdp-sesexec")
        parent_status = Path(f"/proc/{parent}/status").read_text()
        must(re.search(r"^Uid:\s+0\s+0\s+0\s+0$", parent_status, re.M), "untrusted-session-executive")
        groups = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
        must(any(row.startswith("0::/") and session.scope in row.split("/") for row in groups),
             "foreign-session-scope")
        must(not select.select([pidfd], [], [], 0)[0], "peer-ended")
        return pid, pidfd, parent
    except BaseException:
        os.close(pidfd)
        raise


def open_endpoint(session, expected=None):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(2)
        sock.connect(f"/run/xrdp/{session.uid}/xrdpapi_{session.display}")
        pid, pidfd, parent = verify_peer(sock, session)
        if expected is not None and (pid, parent) != expected:
            os.close(pidfd)
            raise Refused("chansrv-replaced")
        return sock, pid, pidfd, parent
    except BaseException:
        sock.close()
        raise


def read_exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        must(chunk, "session-info-closed")
        buf.extend(chunk)
    return bytes(buf)


def begin_guard(session):
    sock, pid, pidfd, parent = open_endpoint(session)
    try:
        sock.sendall(struct.pack("=III372s", 1, 0x78726470, 0, b""))
        status, connected = struct.unpack("=II", read_exact(sock, 8))
        must(status == 0 and connected == 1, "xrdp-session-not-connected")
        sock.setblocking(False)
        return sock, pid, pidfd, parent
    except BaseException:
        sock.close()
        os.close(pidfd)
        raise
