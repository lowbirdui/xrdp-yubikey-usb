"""Identify the supplied RPM and compare its header to the installed package."""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path
import re
import subprocess
import sys


ACCOUNT = Path("/etc/yubirdp-pilot/account")


def query(*args, fds=()):
    try:
        p = subprocess.run(["rpm", *args], capture_output=True, stdin=subprocess.DEVNULL,
                           text=True, timeout=60, pass_fds=fds,
                           env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise ValueError("unavailable-rpm-query") from None
    return p


def rpm(*args, fds=()):
    p = query(*args, fds=fds)
    if p.returncode:
        raise ValueError("failed-rpm-query")
    return p.stdout.rstrip("\n")


def verify_files(result, account_mode):
    if result.returncode == 0 and not result.stdout.strip() and not result.stderr.strip():
        return
    # RPM's nine flags: size, mode, digest, rdev, link, user, group, time, caps.
    # Only size, digest and mtime of the single documented config may differ.
    allowed = r"[S.]\.[5.]\.\.\.\.[T.]\.\s+c /etc/yubirdp-pilot/account\n?"
    if (account_mode and result.returncode == 1 and not result.stderr.strip()
            and re.fullmatch(allowed, result.stdout)):
        return
    raise ValueError("installed-payload-mismatch")


def configured_account(expected):
    import grp
    import pwd
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", expected):
        raise ValueError("invalid-expected-account")
    try:
        user = pwd.getpwnam(expected)
        wheel = grp.getgrnam("wheel").gr_gid
    except KeyError:
        raise ValueError("unknown-expected-account") from None
    if (user.pw_uid < 1000 or user.pw_uid == 65534 or user.pw_gid <= 0
            or user.pw_shell in ("", "/bin/false", "/usr/bin/false", "/sbin/nologin", "/usr/sbin/nologin")
            or wheel in os.getgrouplist(expected, user.pw_gid)):
        raise ValueError("expected-account-not-personal")
    directory = os.open(ACCOUNT.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(directory)
        if st.st_uid or st.st_gid or stat.S_IMODE(st.st_mode) != 0o700:
            raise ValueError("unsafe-pilot-directory")
        fd = os.open(ACCOUNT.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid or before.st_gid or before.st_nlink != 1
                    or stat.S_IMODE(before.st_mode) != 0o600 or "system.posix_acl_access" in os.listxattr(fd)):
                raise ValueError("unsafe-pilot-account-file")
            value = os.read(fd, 130)
            now = os.stat(ACCOUNT.name, dir_fd=directory, follow_symlinks=False)
            if (value not in (expected.encode("ascii"), expected.encode("ascii") + b"\n")
                    or (before.st_dev, before.st_ino, before.st_ctime_ns) != (now.st_dev, now.st_ino, now.st_ctime_ns)):
                raise ValueError("pilot-account-mismatch-or-changed")
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def delivery(path, fmt):
    # The kernel handle identifies the same bytes across rpm checks and SHA-256.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("not-an-rpm-file")
        pinned = f"/proc/self/fd/{fd}"
        checks = rpm("-Kv", "--nosignature", "--", pinned, fds=(fd,))
        for part in ("Header", "Payload"):
            if not re.search(rf"^\s*{part} (?:SHA256|SHA384|SHA512|SHA3[-_](?:256|512)) digest: OK$",
                             checks, re.MULTILINE):
                raise ValueError("required-rpm-digest-missing")
        identity = rpm("-qp", "--qf", fmt, "--", pinned, fds=(fd,))
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        after = path.stat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns):
            raise ValueError("delivery-file-changed")
        return identity, digest.hexdigest()


def identify(path, expected=None):
    # The complete RPM digest identifies the delivery file. Header identity additionally
    # binds that file to the installed RPM database entry, even for equal NEVRAs.
    fmt = "%{NAME}\t%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\t%{SHA256HEADER}"
    path = path.resolve(strict=True)
    file_identity, digest = delivery(path, fmt)
    name, nevra, header = file_identity.split("\t")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]*", name) or not re.fullmatch("[0-9a-f]{64}", header):
        raise ValueError("invalid-rpm-header")
    installed = rpm("-q", "--qf", fmt, "--", name)
    if installed != file_identity:
        raise ValueError("installed-header-mismatch")
    # Verify the on-disk files against that rpmdb entry.
    if expected is not None:
        if name != "yubirdp-pilot":
            raise ValueError("pilot-option-on-another-package")
        flags = rpm("-q", "--qf", "[%{FILENAMES}\\t%{FILEFLAGS}\\n]", "--", name)
        expected_flags = [f for f in flags.splitlines() if f.split("\t")[0] == str(ACCOUNT)]
        if expected_flags != [str(ACCOUNT) + "\t17"]:
            raise ValueError("pilot-config-flag-mismatch")
    verify_files(query("-V", "--noscripts", "--", name), expected is not None)
    if expected is not None:
        configured_account(expected)
    return {"nevra": nevra, "sha256": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rpm_file", type=Path)
    policy = parser.add_mutually_exclusive_group()
    policy.add_argument("--pilot-account", metavar="ACCOUNT", help="Expected personal pilot account")
    policy.add_argument("--pilot-account-stdin", action="store_true", help="Read the expected account from stdin")
    args = parser.parse_args()
    try:
        expected = args.pilot_account
        if args.pilot_account_stdin:
            data = sys.stdin.buffer.read(130)
            expected = data.removesuffix(b"\n").decode("ascii")
        pkg = identify(args.rpm_file, expected)
    except (ValueError, OSError, ImportError):
        print(json.dumps({"status": "BLOCKED", "reason": "installed-rpm-not-verified"}))
        return 1
    print(json.dumps({"status": "OBSERVED", "package": pkg}))
    return 0


if __name__ == "__main__":
    sys.exit(main())