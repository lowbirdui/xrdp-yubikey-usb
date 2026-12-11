"""Observe installed and listening PC/SC surfaces on the Fedora host without any socket connection."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys


class Unconfirmed(Exception):
    pass


def call(args, accepted=(0,)):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=6,
                            env={"LANG":"C","PATH":"/usr/bin:/usr/sbin"})
    if result.returncode not in accepted:
        raise Unconfirmed()
    return result.stdout


def unit(name):
    reply = call(["/usr/bin/systemctl","show","-p","LoadState","-p","ActiveState","-p","SubState",name], (0,1,4))
    values = dict(line.split(b"=",1) for line in reply.splitlines() if b"=" in line)
    if set(values) != {b"LoadState",b"ActiveState",b"SubState"} or not all(values.values()):
        raise Unconfirmed()
    return {"definition_absent":values[b"LoadState"] == b"not-found",
            "inactive_dead":values[b"ActiveState"] == b"inactive" and values[b"SubState"] == b"dead"}


def exists(path):
    try:
        Path(path).lstat()
    except FileNotFoundError:
        return False
    return True


def unix_listeners(text):
    lines = text.splitlines()
    if not lines or lines[0].split() != b"Num RefCount Protocol Flags Type St Inode Path".split():
        raise Unconfirmed()
    paths = []
    for line in lines[1:]:
        cols = line.split(None,7)
        if len(cols) < 7:
            raise Unconfirmed()
        flags, socktype = int(cols[3],16), int(cols[4],16)
        if len(cols) == 8 and flags & 0x10000 and socktype == 1:
            paths.append(cols[7])
    glob = (b"/run/pcscd/pcscd.comm",b"/var/run/pcscd/pcscd.comm")
    private = sum(re.search(rb"/\.pcsc[0-9]+/pcscd\.comm$", path) is not None for path in paths)
    global_count = sum(path in glob for path in paths)
    return {"default_pcscd":global_count, "xrdp_session_path_pattern":private,
            "other_pcscd_comm":sum(path.rsplit(b"/",1)[-1] == b"pcscd.comm" for path in paths)-global_count-private}


def daemon_running():
    # Process names are visible to non-root accounts with the standard proc mount.
    # An unprivileged observer behind hidepid cannot confirm host-wide absence.
    mounts = [line.split() for line in Path("/proc/mounts").read_bytes().splitlines()]
    proc, = [cols for cols in mounts if cols[1:3] == [b"/proc",b"proc"]]
    if os.geteuid() and any(opt.startswith(b"hidepid=") and opt not in (b"hidepid=0",b"hidepid=off")
                             for opt in proc[3].split(b",")):
        raise Unconfirmed()
    for pid in Path("/proc").iterdir():
        if pid.name.isdecimal():
            try:
                if (pid / "comm").read_bytes().strip() == b"pcscd":
                    return True
            except FileNotFoundError:
                continue
    return False


def library_present(cache):
    # Fedora pcsc-lite-libs ships both the delegating API and its loadable implementation.
    sonames = ("libpcsclite.so.1", "libpcsclite_real.so.1")
    if any(exists(directory + "/" + name) for directory in ("/usr/lib64","/usr/lib") for name in sonames):
        return True
    listed = {line.lstrip().split(None, 1)[0] for line in cache.splitlines() if line.strip()}
    return any(name.encode() in listed for name in sonames)


def inventory():
    packages = set(call(["/usr/bin/rpm","-qa","--qf","%{NAME}\\n","rpm","pcsc-lite","pcsc-lite-libs"]).splitlines())
    if b"rpm" not in packages:
        raise Unconfirmed()
    cache = call(["/usr/sbin/ldconfig","-p"])
    if not any(row.lstrip().startswith(b"libc.so.6 ") for row in cache.splitlines()):
        raise Unconfirmed()
    return {"daemon_rpm_installed":b"pcsc-lite" in packages,
            "client_rpm_installed":b"pcsc-lite-libs" in packages,
            "daemon_executable_present":any(exists(p) for p in ("/usr/bin/pcscd","/usr/sbin/pcscd")),
            "pcscd_process":daemon_running(),
            "client_library_present":library_present(cache),
            "default_socket_node_present":exists("/run/pcscd/pcscd.comm"),
            "service_unit":unit("pcscd.service"), "socket_unit":unit("pcscd.socket"),
            "listeners":unix_listeners(Path("/proc/net/unix").read_bytes())}


def classify(state):
    regular = ("daemon_rpm_installed","client_rpm_installed","daemon_executable_present",
               "pcscd_process","client_library_present","default_socket_node_present")
    absent = not any(state[k] for k in regular) and not state["listeners"]["default_pcscd"]
    if absent and all(all(state[k].values()) for k in ("service_unit","socket_unit")):
        return "other-endpoint-unclassified" if state["listeners"]["other_pcscd_comm"] else "absent"
    return "components-or-endpoint-present"


def main():
    utc = lambda:datetime.now(timezone.utc).isoformat()
    result = {"id":"FEDORA-PCSC-SURFACES","started_utc":utc(), "pcsc_context_and_list":"not-executed",
              "target_reader_visible":None, "default_system_surface":"unconfirmed"}
    try:
        first = inventory()
        if first != inventory():
            raise Unconfirmed()
        result.update(status="OBSERVED", default_system_surface=classify(first), observations=first)
    except (OSError,ValueError,Unconfirmed,subprocess.SubprocessError):
        result.update(status="BLOCKED", reason="host-inventory-unconfirmed")
    result["finished_utc"] = utc()
    print(json.dumps(result,sort_keys=True))
    return 0 if result["status"] == "OBSERVED" else 1


if __name__ == "__main__":
    sys.exit(main())
