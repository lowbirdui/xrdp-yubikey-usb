"""Prüft den installierten Guard unter echtem systemd, mit synthetischem Geräte-HUP."""
import argparse
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import subprocess
import sys
import tempfile
import uuid


PILOT = "/usr/libexec/yubirdp-pilot/launch.py"


def property_value(unit, key):
    return subprocess.check_output(["systemctl", "show", unit, "-p", key, "--value"],
                                   text=True).strip()


def fixture(folder):
    base = Path(PILOT).parent
    sys.path.insert(0, str(base))
    from pilot import profiles
    if Path(profiles.__file__).resolve() != base / "pilot/profiles.py":
        raise RuntimeError("installed-pilot-required")
    profile = profiles.allowed(profiles.DEFAULT.name)
    uid = pwd.getpwnam("yubirdp-guard")
    parent = os.pidfd_open(os.getpid())
    device = os.open(folder / "device-events", os.O_RDONLY | os.O_NONBLOCK)
    receive, ready = os.pipe()
    with socket.socket(socket.AF_UNIX) as link:
        link.connect(str(folder / "link"))
        fds = (parent, device, link.fileno(), ready)
        guard = subprocess.Popen(["/usr/bin/python3", "-ISB", PILOT, "guard", str(parent),
                                  str(parent), str(device), str(link.fileno()), str(ready),
                                  profile.name],
                                 pass_fds=fds, user=uid.pw_uid, group=uid.pw_gid, extra_groups=[])
        os.close(ready)
        if os.read(receive, 1) != b"1":
            raise RuntimeError("guard-not-ready")
        link.sendall(str(guard.pid).encode("ascii") + b"\n")
        while True:
            signal.pause()


def check(mode):
    base = "yubirdp-guard-proof-" + uuid.uuid4().hex[:12]
    unit = base + ".service"
    source = "yubirdp-pilot.service"
    props = {key: property_value(source, key) for key in ("KillMode", "SendSIGKILL", "Restart")}
    if props != {"KillMode": "mixed", "SendSIGKILL": "no", "Restart": "always"}:
        raise RuntimeError("unexpected-effective-kill-policy")
    with tempfile.TemporaryDirectory(prefix="guard-proof-", dir="/run") as tmp:
        folder = Path(tmp)
        os.mkfifo(folder / "device-events", 0o600)
        writer = os.open(folder / "device-events", os.O_RDWR | os.O_NONBLOCK)
        guardfd = None
        try:
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(folder / "link"))
                listener.listen(3)
                listener.settimeout(8)
                args = ["systemd-run", "--quiet", "--unit=" + base]
                args += ["--property=" + k + "=" + v for k, v in props.items()]
                args += ["--property=TimeoutStopSec=1s", "--property=RestartSec=200ms",
                         "/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--fixture", tmp]
                subprocess.run(args, check=True)
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(6)
                    guard = int(conn.makefile("rb").readline(32))
                    guardfd = os.pidfd_open(guard)
                    main = int(property_value(unit, "MainPID"))
                    if mode == "main-death":
                        os.kill(main, signal.SIGKILL)
                    else:
                        subprocess.run(["systemctl", "stop", "--no-block", unit], check=True)
                    if conn.recv(1) != b"":
                        raise RuntimeError("transport-not-revoked")
                    if select.select([guardfd, listener], [], [], 1.7)[0]:
                        raise RuntimeError("early-guard-exit-or-new-generation")
                    subprocess.run(["systemctl", "stop", "--no-block", unit], check=True)
                    os.close(writer)
                    writer = None
                    if not select.select([guardfd], [], [], 5)[0]:
                        raise RuntimeError("guard-not-released-after-hup")
                    print(json.dumps({"id": mode, "transport_shutdown": True,
                                      "guard_through_hup": True, "overlap": False, "result": "PASS"}))
        finally:
            if writer is not None:
                os.close(writer)
            if guardfd is not None:
                os.close(guardfd)
            subprocess.run(["systemctl", "stop", unit], check=False, capture_output=True, timeout=5)
            subprocess.run(["systemctl", "reset-failed", unit], check=False, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path)
    args = parser.parse_args()
    if not Path("/.dockerenv").is_file() or Path("/proc/1/comm").read_text().strip() != "systemd" or os.getuid() != 0:
        raise SystemExit("Use a disposable systemd container with the pilot installed.")
    if args.fixture:
        fixture(args.fixture)
    else:
        for mode in ("stop", "main-death"):
            check(mode)


if __name__ == "__main__":
    main()
