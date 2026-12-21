#!/usr/bin/python3 -ISB
"""Installed entry point. Paths are fixed by the RPM and owned only by root."""
import asyncio
import os
import signal
import sys

# -I discards the script directory as well as environment-controlled paths.
# -S prevents site hooks; only the project's root-owned package tree is added.
sys.path.insert(0, "/usr/libexec/yubirdp-pilot")
from pilot import broker, worker, guard
from pilot.account import selected_uid
from pilot.binding import Refused


def stop(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    try:
        role = sys.argv[1]
        if role == "check-account":
            try:
                selected_uid()
            except Refused as e:
                broker.emit("configuration-refused", reason=str(e))
                sys.exit(1)
            except OSError:
                broker.emit("configuration-refused", reason="account-file-unavailable")
                sys.exit(1)
            sys.exit(0)
        if role == "broker":
            signal.signal(signal.SIGTERM, stop)
            sys.exit(broker.main(sys.argv[2:]))
        if role == "worker":
            asyncio.run(worker.run_worker(sys.argv[2:], broker.emit))
        elif role == "guard":
            guard.run_guard(sys.argv[2:])
        else:
            sys.exit(2)
    except Exception as e:
        # Keep raw USB messages, private paths and exception payloads out of logs.
        print("yubirdp-pilot: child-ended (" + type(e).__name__ + ")", file=sys.stderr, flush=True)
        sys.exit(1)
