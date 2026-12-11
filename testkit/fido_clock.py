"""Bracket a Windows observation with two clock samples on one interactive FIDO SSH connection."""
import argparse
import base64
import binascii
import ctypes
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import stat
import subprocess
import sys
import threading
import time
import uuid

# Support an isolated invocation with python -IBS and a trusted checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from clock_offset import REMOTE


SK = b"sk-ssh-ed25519@openssh.com"
HOST_KEY = b"ssh-ed25519"
OPTIONS = """GlobalKnownHostsFile=none StrictHostKeyChecking=yes VerifyHostKeyDNS=no
CheckHostIP=no UpdateHostKeys=no HostKeyAlgorithms=ssh-ed25519 IdentitiesOnly=yes
IdentityAgent=none CertificateFile=none AddKeysToAgent=no PreferredAuthentications=publickey
PubkeyAuthentication=yes PubkeyAcceptedAlgorithms=sk-ssh-ed25519@openssh.com SecurityKeyProvider=internal
PasswordAuthentication=no KbdInteractiveAuthentication=no GSSAPIAuthentication=no HostbasedAuthentication=no
BatchMode=no ControlMaster=no ControlPersist=no ControlPath=none ForwardAgent=no ForwardX11=no
ClearAllForwardings=yes EscapeChar=none ProxyCommand=none ProxyJump=none CanonicalizeHostname=no
PermitLocalCommand=no LogLevel=QUIET ConnectTimeout=12 ConnectionAttempts=1""".split()


class ClockError(ValueError):
    """A fixed diagnostic code that can safely be displayed."""


def require(condition, reason):
    if not condition:
        raise ClockError(reason)


def host_literal(name):
    if name.isascii() and "%" not in name:
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
            return len(name) <= 253 and re.fullmatch(rf"{label}(?:\.{label})*\.?", name) is not None
    return False


def fields(blob):
    cursor = 0
    while cursor < len(blob):
        require(cursor + 4 <= len(blob), "invalid-key-field")
        size = int.from_bytes(blob[cursor:cursor + 4], "big")
        cursor += 4
        require(size <= len(blob) - cursor, "invalid-key-field")
        yield memoryview(blob)[cursor:cursor + size]
        cursor += size


def pinned_key(path, prefix, fingerprint):
    rows = [line.split() for line in path.read_bytes().splitlines() if line.strip() and not line.lstrip().startswith(b"#")]
    require(len(rows) == 1 and rows[0][:len(prefix)] == prefix and len(rows[0]) > len(prefix), "public-key-record-mismatch")
    try:
        blob = base64.b64decode(rows[0][len(prefix)], validate=True)
    except binascii.Error:
        raise ClockError("invalid-public-key-encoding") from None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    require(fingerprint == "SHA256:" + digest, "public-key-pin-mismatch")
    parts = list(fields(blob))
    algorithm = prefix[-1]
    require(len(parts) == (3 if algorithm == SK else 2) and parts[0] == algorithm and len(parts[1]) == 32,
            "invalid-public-key-blob")
    if algorithm == SK:
        require(bytes(parts[2]).startswith(b"ssh:"), "invalid-fido-application")
    return blob


def check_stub(path, public):
    lines = path.read_bytes().strip().splitlines()
    require(len(lines) >= 3 and lines[0] == b"-----BEGIN OPENSSH PRIVATE KEY-----" and
            lines[-1] == b"-----END OPENSSH PRIVATE KEY-----", "invalid-fido-file")
    try:
        data = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except binascii.Error:
        raise ClockError("invalid-fido-file") from None
    magic = b"openssh-key-v1\x00"
    require(data.startswith(magic), "invalid-fido-file")
    offset = len(magic)
    # Skip cipher, KDF and KDF options, then inspect the public part of the handle.
    for index, value in enumerate(fields(memoryview(data)[offset:])):
        offset += 4 + len(value)
        if index == 2:
            break
    require(data[offset:offset + 4] == b"\0\0\0\1", "invalid-fido-key-count")
    parts = list(fields(memoryview(data)[offset + 4:]))
    require(len(parts) == 2 and parts[0] == public and len(parts[1]) > 0, "fido-identity-mismatch")


def system_ssh():
    require(os.name == "nt", "windows-console-required")
    import msvcrt
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    mode = ctypes.c_uint32()
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stderr.fileno()))
    require(kernel.GetConsoleMode(handle, ctypes.byref(mode)), "windows-console-required")
    return system_ssh_path()


def system_ssh_path():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    path = ctypes.create_unicode_buffer(32768)
    length = kernel.GetSystemDirectoryW(path, len(path))
    require(0 < length < len(path), "system-directory-unavailable")
    binary = Path(path.value) / "OpenSSH" / "ssh.exe"
    require(binary.is_file(), "system-openssh-unavailable")
    return binary


def ssh_command(opts, binary):
    require(host_literal(opts.host) and host_literal(opts.host_key_alias), "invalid-ssh-host-or-alias")
    require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", opts.user) and opts.user.lower() != "root",
            "personal-ssh-account-required")
    require(1 <= opts.port <= 65535, "invalid-ssh-port")
    # OpenSSH expands percent tokens and environment references in key paths.
    # Require explicit local filenames and avoid interpreting a second identity.
    known, identity = (path.resolve(strict=True) for path in (opts.known_hosts, opts.identity))
    for path in (known, identity):
        require(path.is_file() and not str(path).startswith("\\\\") and "%" not in str(path)
                and "${" not in str(path), "literal-local-key-path-required")
    pinned_key(known, [opts.host_key_alias.encode("ascii"), HOST_KEY], opts.host_fingerprint)
    public = pinned_key(identity.with_name(identity.name + ".pub"), [SK], opts.fido_fingerprint)
    check_stub(identity, public)
    env = os.environ.copy()
    env["CLOCK_KNOWN_HOSTS"] = str(known)
    env["SSH_ASKPASS_REQUIRE"] = "never"
    for variable in ("SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_SK_PROVIDER", "SSH_SK_HELPER", "SSH_PKCS11_HELPER"):
        env.pop(variable, None)
    args = [str(binary), "-T", "-F", "none", "-i", str(identity), "-o", "HostKeyAlias=" + opts.host_key_alias,
            "-o", "UserKnownHostsFile=${CLOCK_KNOWN_HOSTS}"]
    for option in OPTIONS:
        args.extend(("-o", option))
    args.extend(("-p", str(opts.port), "-l", opts.user, "--", opts.host, REMOTE))
    return args, env


def pump(stream, inbox):
    try:
        # One ready line and two sets of nine replies. Reject unexpected extra output.
        for _ in range(20):
            line = stream.readline(65)
            if not line:
                break
            if len(line) > 64 or not line.endswith(b"\n"):
                inbox.put(b"invalid")
                break
            inbox.put(line.rstrip(b"\r\n"))
    finally:
        inbox.put(None)


def remaining(deadline):
    left = deadline - time.monotonic()
    require(left > 0, "clock-deadline")
    return left


def receive(inbox, deadline, limit):
    try:
        return inbox.get(timeout=min(remaining(deadline), limit))
    except queue.Empty:
        raise ClockError("clock-reply-timeout") from None


def measure(proc, inbox, deadline, previous_received=0, previous_guest=0):
    rows = []
    for _ in range(9):
        m0, w0 = time.monotonic_ns(), time.time_ns()
        proc.stdin.write(b"sample\n")
        proc.stdin.flush()
        reply = receive(inbox, deadline, 2)
        w1, m1 = time.time_ns(), time.monotonic_ns()
        require(reply is not None and re.fullmatch(rb"[0-9]{17,20}", reply) and
                0 < w0 <= w1 and abs((m1-m0)-(w1-w0)) <= 2_000_000, "invalid-clock-sample")
        guest = int(reply)
        require(guest > 0 and previous_guest <= guest and previous_received <= w0, "clock-stepped-backwards")
        previous_received, previous_guest = w1, guest
        rows.append({"windows_send_ns": w0, "guest_reply_ns": guest, "windows_receive_ns": w1,
                     "offset_low_ns": guest-w1, "offset_high_ns": guest-w0})
    low = max(row["offset_low_ns"] for row in rows)
    high = min(row["offset_high_ns"] for row in rows)
    require(low <= high, "clock-offset-intervals-disagree")
    return {"id": "SSH-CLOCK-OFFSET", "status": "OBSERVED", "utc": datetime.now(timezone.utc).isoformat(),
            "guest_minus_windows_low_ns": low, "guest_minus_windows_high_ns": high, "samples": rows}


def publish(path, record):
    scratch = path.with_name("." + path.name + "." + uuid.uuid4().hex)
    content = (json.dumps(record, indent=2) + "\n").encode("utf-8")
    out = scratch.open("xb")
    try:
        with out:
            out.write(content)
        os.link(scratch, path)
    finally:
        scratch.unlink()
    return hashlib.sha256(content).hexdigest()


def collect(directory, args, env, seconds=720):
    lock = directory / "clock-active.lock"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_TEMPORARY", 0)
    try:
        fd = os.open(lock, flags, 0o600)
    except FileExistsError:
        raise ClockError("clock-run-already-active") from None
    try:
        collect_once(directory, args, env, seconds)
    finally:
        os.close(fd)
        if os.name != "nt":
            lock.unlink()


def collect_once(directory, args, env, seconds):
    before, gate, after = [directory / name for name in ("clock-before.json", "clock-after.go", "clock-after.json")]
    require(not any(os.path.lexists(path) for path in (before, gate, after)), "fresh-clock-run-required")
    deadline = time.monotonic() + seconds
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, env=env) as proc:
        inbox = queue.Queue()
        threading.Thread(target=pump, args=(proc.stdout, inbox), daemon=True).start()
        try:
            require(receive(inbox, deadline, seconds) == b"ready", "guest-clock-not-ready")
            first = measure(proc, inbox, deadline)
            require(not os.path.lexists(gate), "premature-after-gate")
            digest = publish(before, first)
            print("clock-before.json ready", flush=True)
            while not os.path.lexists(gate):
                require(proc.poll() is None and inbox.empty(), "ssh-clock-ended-before-gate")
                time.sleep(min(0.1, remaining(deadline)))
            info = gate.lstat()
            require(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400, "invalid-after-gate")
            with gate.open("rb") as signal:
                data = signal.read(68)
            require(data in {digest.encode(), (digest+"\n").encode(), (digest+"\r\n").encode()}, "after-gate-digest-mismatch")
            previous = first["samples"][-1]
            last = measure(proc, inbox, deadline, previous["windows_receive_ns"], previous["guest_reply_ns"])
            proc.stdin.close()
            require(proc.wait(timeout=min(3, remaining(deadline))) == 0, "ssh-clock-exit")
            require(receive(inbox, deadline, 2) is None, "unexpected-clock-output")
            publish(after, last)
            print("clock-after.json ready", flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main(argv=None):
    cli = argparse.ArgumentParser(
        description=__doc__,
        epilog=("Use an interactive Windows console and a private local run directory with hard-link support. "
                "After clock-before.json appears, run the observation. Then atomically publish clock-after.go "
                "containing the lowercase SHA256 hex digest of the complete clock-before.json in ASCII. "
                "Success writes clock-after.json. Both measurements use nine replies on the same connection "
                "within twelve minutes. PIN and touch follow the enrolled key and server policy."))
    cli.add_argument("--run-dir", type=Path, required=True, help="existing private directory below LOCALAPPDATA")
    cli.add_argument("--host", required=True, help="one Fedora IP address or DNS name")
    cli.add_argument("--user", required=True, help="Fedora standard account")
    cli.add_argument("--port", type=int, default=22)
    cli.add_argument("--host-key-alias", required=True, help="literal alias in the dedicated known_hosts file")
    cli.add_argument("--known-hosts", type=Path, required=True, help="one previously verified ssh-ed25519 host record")
    cli.add_argument("--identity", type=Path, required=True, help="dedicated ed25519-sk handle with adjacent .pub")
    cli.add_argument("--host-fingerprint", required=True, help="independently verified OpenSSH SHA256 fingerprint")
    cli.add_argument("--fido-fingerprint", required=True, help="approved FIDO public key's OpenSSH SHA256 fingerprint")
    opts = cli.parse_args(argv)
    try:
        binary = system_ssh()
        directory = opts.run_dir.resolve(strict=True)
        profile = Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
        require(directory.is_dir() and directory != profile and directory.is_relative_to(profile)
                and not str(directory).startswith("\\\\"), "existing-localappdata-run-directory-required")
        args, env = ssh_command(opts, binary)
        collect(directory, args, env)
        return 0
    except ClockError as exc:
        print("Clock measurement stopped:", str(exc), file=sys.stderr)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        print("Clock measurement stopped:", type(exc).__name__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
