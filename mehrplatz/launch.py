#!/usr/bin/python3 -ISB
"""RPM-Einstieg. Keine Benutzerpfade, Hook-Dateien oder Konfigurationsargumente."""
import asyncio
from contextlib import ExitStack
import signal
import sys

sys.path.insert(0, "/usr/libexec/yubirdp-plasma")
from pilot import worker
from pilot.supervisor import emit
from pilot.binding import Refused
from plasma import accounts, broker, guard


def stop(signum, frame):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


def main(args):
    if args == ["check"]:
        with ExitStack() as stack:
            accounts.policy(stack)
            emit("configuration-validated", slots=3)
            return 0
    if len(args) == 2 and args[0] == "broker" and args[1] in ("1", "2", "3"):
        signal.signal(signal.SIGTERM, stop)
        return broker.run(int(args[1]))
    if len(args) == 7 and args[0] == "worker":
        asyncio.run(worker.run_worker(args[1:], emit))
        return 0
    if len(args) == 10 and args[0] == "guard":
        guard.run_guard(args[1:])
        return 0
    return 2


if __name__ == "__main__":
    role = sys.argv[1] if sys.argv[1:2] and sys.argv[1] in ("broker", "worker", "guard", "check") else "unknown"
    try:
        sys.exit(main(sys.argv[1:]))
    except Refused as e:
        emit("generation-ended", role=role, reason=str(e))
    except KeyboardInterrupt:
        emit("operator-stop")
        sys.exit(0)
    except Exception as e:
        emit("generation-ended", role=role, reason="operation-failed", error=type(e).__name__)
    sys.exit(1)
