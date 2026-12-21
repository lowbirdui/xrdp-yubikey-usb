"""Measure global PC/SC visibility from a Fedora standard account during one pilot binding."""
import argparse
import ctypes as C
from datetime import datetime, timezone
import grp
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys


class Blocked(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Blocked(reason)


def standard_user():
    uid = os.getuid()
    need(1000 <= uid < 65534 and uid == os.geteuid(), "standard-user-required")
    need(grp.getgrnam("wheel").gr_gid not in {os.getegid(), *os.getgroups()}, "wheel-account")
    caps = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    need(all(int(caps[key], 16) == 0 for key in ("CapEff", "CapPrm", "CapAmb")), "privileged-account")
    return uid


def role_binding(raw, role, uid):
    need(0 < len(raw) <= 2048, "private-role-binding-required")
    data = json.loads(raw)
    need(isinstance(data, dict) and set(data) == {"accounts","nonce"}
         and isinstance(data["accounts"], dict) and set(data["accounts"]) == {"A","B","C"}
         and isinstance(data["nonce"], str) and re.fullmatch(r"[a-f0-9]{64}", data["nonce"]),
         "invalid-private-role-binding")
    accounts = data["accounts"]
    need(all(isinstance(name, str) and 0 < len(name) <= 256 for name in accounts.values()),
         "invalid-private-role-binding")
    uids = {tag:pwd.getpwnam(accounts[tag]).pw_uid for tag in ("A","B","C")}
    need(len(set(uids.values())) == 3 and all(1000 <= n < 65534 for n in uids.values())
         and uids[role] == uid, "account-role-mismatch")
    # Only the coordinator has the unpublished random nonce. The output cannot
    # serve as an unkeyed hash of low-entropy account names or UIDs.
    principal_set = ",".join(str(uids[k]) for k in ("A","B","C")).encode("ascii")
    token = hmac.new(bytes.fromhex(data["nonce"]), b"pcsc-role-map:" + principal_set, hashlib.sha256)
    return uids["A"], token.hexdigest()


def generation():
    row = subprocess.run(["/usr/bin/systemctl", "show", "-p", "InvocationID", "--value", "yubirdp-pilot.service"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=True,
                         env={"PATH":"/usr/bin", "LANG":"C"}).stdout.strip()
    need(re.fullmatch(rb"[0-9a-f]{32}", row) and row != b"0"*32, "service-generation-unconfirmed")
    return hashlib.sha256(row).hexdigest()


def pcsc_status(rc):
    if rc:
        raise Blocked("pcsc-error-%08x" % (rc & 0xFFFFFFFF))


def list_readers(lib):
    # Fedora x86_64 pcsclite.h and wintypes.h: SCARDCONTEXT=LONG, DWORD=unsigned long.
    context = C.c_long()
    establish, listing, release = lib.SCardEstablishContext, lib.SCardListReaders, lib.SCardReleaseContext
    for func, args in ((establish, (C.c_ulong, C.c_void_p, C.c_void_p, C.POINTER(C.c_long))),
                       (listing, (C.c_long, C.c_void_p, C.c_void_p, C.POINTER(C.c_ulong))),
                       (release, (C.c_long,))):
        func.restype, func.argtypes = C.c_long, list(args)
    pcsc_status(establish(2, None, None, C.byref(context)))
    try:
        # Fixed buffer avoids a separate name-count query racing hotplug.
        names = C.create_string_buffer(65536)
        count = C.c_ulong(len(names))
        rc = listing(context, None, names, C.byref(count))
        if rc & 0xFFFFFFFF == 0x8010002E:  # SCARD_E_NO_READERS_AVAILABLE
            return "empty"
        pcsc_status(rc)
        # A successful reply must be a complete, nonempty multistring.
        need(2 <= count.value <= len(names), "invalid-reader-list")
        raw = names.raw[:count.value]
        need(raw.endswith(b"\0\0") and all(raw[:-2].split(b"\0")), "invalid-reader-list")
        return "nonempty"
    finally:
        pcsc_status(release(context))


def local_list():
    # The system client must not inherit user-defined pcscd sockets, libraries or delegates.
    child = subprocess.run(["/usr/bin/python3", "-ISB", str(Path(__file__).resolve()), "--list-only"],
                           env={"PATH":"/usr/bin", "LANG":"C"}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8, check=False)
    state = child.stdout.decode("ascii").strip()
    if child.returncode == 0 and state in ("empty", "nonempty"):
        return state
    if child.returncode == 1 and re.fullmatch(r"pcsc-error-[0-9a-f]{8}|invalid-reader-list|library-unavailable", state):
        raise Blocked(state)
    raise Blocked("pcsc-list-unavailable")


def udev(node):
    output = subprocess.run(["/usr/bin/udevadm", "info", "--query=property", "--path", str(node)],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=True,
                            env={"PATH":"/usr/bin", "LANG":"C"}).stdout
    props = dict(line.split(b"=", 1) for line in output.splitlines() if b"=" in line)
    need(bool(props), "udev-database-unavailable")
    tags = set((props.get(b"TAGS", b"") + b":" + props.get(b"CURRENT_TAGS", b"")).split(b":"))
    return {"selected_port":props.get(b"YUBIRDP_SELECTED_PORT") == b"1",
            "pcsc_ignore":props.get(b"PCSCLITE_IGNORE") == b"1",
            "libinput_ignore":props.get(b"LIBINPUT_IGNORE_DEVICE") == b"1",
            "seat_access_excluded":not ({b"seat", b"uaccess"} & tags or any(t.startswith(b"xaccess-") for t in tags))}


def snapshot(node, owner_uid, ccid_interface):
    interfaces = [p for p in node.iterdir() if (p / "bInterfaceNumber").is_file()
                  and (p / "bInterfaceNumber").read_text().strip() == f"{ccid_interface:02x}"
                  and (p / "bInterfaceClass").read_text().strip() == "0b"]
    need(len(interfaces) == 1, "ccid-interface-unconfirmed")
    major, minor = (int(s) for s in (node / "dev").read_text().split(":"))
    bus, dev = (int((node / key).read_text()) for key in ("busnum", "devnum"))
    ch = (Path("/dev/bus/usb") / f"{bus:03d}" / f"{dev:03d}").lstat()
    need(stat.S_ISCHR(ch.st_mode) and ch.st_rdev == os.makedev(major, minor) and
         ch.st_uid != 0 and ch.st_gid == 0 and stat.S_IMODE(ch.st_mode) == 0o600, "authorized-device-required")
    need(ch.st_uid == owner_uid, "usb-owner-mismatch")
    facts = {"usb_parent":udev(node), "ccid_interface":udev(interfaces[0])}
    return (ch.st_dev, ch.st_ino, ch.st_rdev, ch.st_uid, ch.st_ctime_ns, interfaces[0].stat().st_ino), facts


def verdict(state, policy):
    if not all(all(node.values()) for node in policy.values()):
        return "FAIL", "udev-exclusion-incomplete"
    if state == "nonempty":
        return "BLOCKED", "nonempty-list-physical-identity-unresolved"
    if state != "empty":
        return "BLOCKED", state
    return "PASS", "global-reader-list-empty"


def installed_policy():
    base = Path("/usr/libexec/yubirdp-pilot")
    sys.path.insert(0, str(base))
    from pilot import profiles, vhci
    need(Path(vhci.__file__).resolve() == base / "pilot/vhci.py" and
         Path(profiles.__file__).resolve() == base / "pilot/profiles.py", "installed-pilot-required")
    try:
        profile = profiles.allowed(profiles.DEFAULT.name)
    except vhci.Refused:
        raise Blocked("invalid-installed-profile") from None
    need(profile.ccid_interface is not None, "ccid-profile-required")
    return vhci, profile


def marked_port(vhci):
    # Both the VHCI status and udev property database are maintained by the OS.
    # No access to the broker's private 0600 rule is necessary for this observer.
    try:
        ports = vhci.hs_ports((vhci.ROOT / "status").read_text())
    except vhci.Refused:
        raise Blocked("invalid-vhci-inventory") from None
    selected = []
    for index, (state, devid, busid) in ports.items():
        if state != 6:
            continue
        match = re.fullmatch(r"([1-9][0-9]*)-([1-9][0-9]*)", busid)
        need(match and devid > 0 and int(match[2]) == index + 1, "unknown-vhci-layout")
        node = vhci.ROOT / ("usb" + match[1]) / busid
        need(node.resolve(strict=True) == node, "unexpected-kernel-port")
        if udev(node)["selected_port"]:
            selected.append((node, index, devid))
    need(len(selected) == 1, "unique-udev-selected-vhci-port-required")
    return selected[0]


def observe(role, result):
    result["measurement_stage"] = "standard-account"
    uid = standard_user()
    result["measurement_stage"] = "private-role-binding"
    need(not sys.stdin.isatty(), "private-role-binding-required")
    owner, cohort = role_binding(sys.stdin.buffer.read(2049), role, uid)
    result["role_map_hmac"] = cohort
    result["measurement_stage"] = "service-invocation"
    initial_generation = generation()
    result["measurement_stage"] = "installed-pilot-policy"
    vhci, profile = installed_policy()
    result["measurement_stage"] = "selected-kernel-port"
    selection = marked_port(vhci)
    node = selection[0]
    fd = os.open(node, os.O_DIRECTORY | os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        result["measurement_stage"] = "cached-usb-descriptors"
        raw = (node / "descriptors").read_bytes()
        try:
            profile.verify_descriptors(raw[:18], (raw[18:],))
        except vhci.Refused:
            raise Blocked("descriptor-mismatch") from None
        result["measurement_stage"] = "initial-udev-and-device"
        before = snapshot(node, owner, profile.ccid_interface)
        need(os.path.samestat(node.stat(), os.fstat(fd)) and marked_port(vhci) == selection,
             "selected-port-changed")
        result["measurement_stage"] = "system-pcsc-list"
        try:
            state = local_list()
        except Blocked as exc:
            state = str(exc)
        except (OSError, UnicodeError, subprocess.SubprocessError):
            state = "pcsc-list-unavailable"
        result["measurement_stage"] = "final-udev-and-device"
        after = snapshot(node, owner, profile.ccid_interface)
        need(os.path.samestat(node.stat(), os.fstat(fd)) and marked_port(vhci) == selection and
             before == after and initial_generation == generation(), "authorization-or-policy-changed")
        result["generation_sha256"] = initial_generation
        result["udev"] = after[1]
        result["pcsc_context_and_list"] = "observed" if state in ("empty","nonempty") else "unconfirmed"
        result["same_generation"] = True
        if state == "empty":
            result["target_reader_visible"] = False
        result["measurement_stage"] = "completed"
        return verdict(state, after[1])
    finally:
        os.close(fd)


def main():
    if sys.argv[1:] == ["--list-only"]:
        try:
            print(list_readers(C.CDLL("/usr/lib64/libpcsclite.so.1")))
            return 0
        except Blocked as exc:
            print(str(exc))
        except (OSError, AttributeError):
            print("library-unavailable")
        return 1
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", required=True, choices=["A","B","C"])
    opt = parser.parse_args()
    utc = lambda: datetime.now(timezone.utc).isoformat()
    result = {"id":"PILOT-GLOBAL-PCSC-READERS", "role":opt.role, "started_utc":utc(),
              "target_reader_visible":None, "same_generation":False, "pcsc_context_and_list":"unconfirmed"}
    try:
        need(sys.flags.isolated, "isolated-python-required")
        status, reason = observe(opt.role, result)
    except Blocked as exc:
        status, reason = "BLOCKED", str(exc)
    except (OSError, ValueError, TypeError, KeyError, ImportError, subprocess.SubprocessError) as exc:
        status, reason = "BLOCKED", "measurement-unavailable"
        result["error_class"] = type(exc).__name__
        if isinstance(exc, OSError) and isinstance(exc.errno, int):
            result["errno"] = exc.errno
        if isinstance(exc, subprocess.CalledProcessError):
            result["command_exit"] = exc.returncode
    result.update(status=status, reason=reason, finished_utc=utc())
    print(json.dumps(result, sort_keys=True))
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
