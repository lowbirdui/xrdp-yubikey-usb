"""Collect separated functional USB samples in the Fedora owner's xrdp session."""
import argparse
import json
import math
import os
from pathlib import Path
import sys
import time


def positive_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("enter a finite positive number")
    return seconds


def collect(observe, duration, pause):
    deadline = time.monotonic() + duration
    samples = []
    while True:
        sample = observe()
        samples.append(sample)
        if sample["status"] != "PASS" or time.monotonic() + pause >= deadline:
            break
        # The correlator expands both ends of a sample by its timing uncertainty.
        # Measure the pause from completion, even when a USB transfer ran slowly.
        time.sleep(pause)
        if time.monotonic() >= deadline:
            break
    return {"id": "USB-OWNER-WINDOW", "pause_s": pause,
            "samples": samples, "status": samples[-1]["status"]}


def record(path, observe, duration, pause):
    pending = path.with_name(path.name + ".collecting")
    fd = os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            if os.path.lexists(path):
                raise FileExistsError(path)
            report = collect(observe, duration, pause)
            json.dump(report, out, sort_keys=True)
            out.write("\n")
        # Publish the completed report without overwriting an existing run.
        os.link(pending, path)
        return report["status"]
    finally:
        pending.unlink()


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, required=True, help="new report on a local Linux filesystem")
    cli.add_argument("--seconds", type=positive_seconds, default=16.0,
                     help="time window for starting samples (default: 16 seconds)")
    cli.add_argument("--pause-ms", type=positive_seconds, default=20.0,
                     help="minimum pause after a complete sample (default: 20 ms)")
    args = cli.parse_args(argv)
    if not sys.platform.startswith("linux"):
        cli.exit(2, "Run this probe in the owning Fedora xrdp desktop.\n")
    from observe_owner import observe
    try:
        status = record(args.output, observe, args.seconds, args.pause_ms / 1000)
    except FileExistsError:
        cli.exit(2, "Output exists or another collection owns this output name.\n")
    except OSError as error:
        cli.exit(2, f"Could not collect the USB window ({type(error).__name__}).\n")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
