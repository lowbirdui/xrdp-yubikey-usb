"""Bound the guest-minus-Windows UTC offset on a pinned SSH connection."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import queue
import re
import subprocess
import threading
import time


REMOTE = """python3 -u -c 'import sys,time
print("ready")
for line in sys.stdin:
 if line.strip() == "sample": print(time.time_ns())
'"""


def measure(config, host, samples=9):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", host):
        raise ValueError("Invalid SSH profile alias")
    args = ["ssh", "-T", "-F", str(config), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=6", host, REMOTE]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, bufsize=1) as proc:
        replies = queue.Queue()
        def receive():
            for line in proc.stdout:
                replies.put(line.strip())
            replies.put(None)
        pump = threading.Thread(target=receive, daemon=True)
        pump.start()
        try:
            if replies.get(timeout=9) != "ready":
                raise ValueError("Guest clock observer unavailable")
            measurements = []
            for _ in range(samples):
                m0, w0 = time.monotonic_ns(), time.time_ns()
                proc.stdin.write("sample\n")
                proc.stdin.flush()
                line = replies.get(timeout=2)
                w1, m1 = time.time_ns(), time.monotonic_ns()
                if not line or not re.fullmatch(r"[0-9]{17,20}", line) or w1 < w0 or abs((m1-m0)-(w1-w0)) > 2_000_000:
                    raise ValueError("Unstable local clock or invalid guest sample")
                guest = int(line)
                measurements.append({"windows_send_ns": w0, "guest_reply_ns": guest, "windows_receive_ns": w1,
                                     "offset_low_ns": guest-w1, "offset_high_ns": guest-w0})
            low = max(x["offset_low_ns"] for x in measurements)
            high = min(x["offset_high_ns"] for x in measurements)
            if low > high:
                raise ValueError("Clock offset intervals disagree")
            return {"id":"SSH-CLOCK-OFFSET", "status":"OBSERVED", "utc":datetime.now(timezone.utc).isoformat(),
                    "guest_minus_windows_low_ns":low, "guest_minus_windows_high_ns":high, "samples":measurements}
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ssh-config", type=Path, required=True)
    cli.add_argument("--host", required=True, help="Verified alias in the SSH config")
    cli.add_argument("--output", type=Path, required=True, help="New public measurement JSON")
    opts = cli.parse_args()
    try:
        record = measure(opts.ssh_config, opts.host)
    except (OSError, ValueError, queue.Empty, subprocess.SubprocessError) as err:
        record = {"id":"SSH-CLOCK-OFFSET","status":"BLOCKED","error":type(err).__name__}
    with opts.output.open("x", encoding="utf-8") as file:
        json.dump(record, file, indent=2)
        file.write("\n")
    raise SystemExit(0 if record["status"] == "OBSERVED" else 1)
