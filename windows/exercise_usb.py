"""Observe local YubiKey interface availability for a selected Windows RDP profile."""
import argparse
import base64
import hashlib
import hmac
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from win32_functions import Observation, Windows, dpapi, require

METHOD = {0: ("00:03:01:01", "HID-feature-read"), 1: ("01:03:00:00", "CTAP-getInfo"),
          2: ("02:0b:00:00", "PIV-getVersion")}
STATES = {"USABLE", "UNAVAILABLE", "BLOCKED"}


TARGET_PATTERN = re.compile(r"USB\\VID_1050&PID_([0-9A-F]{4})\\[^\\;\s*?\[\]]{1,200}")


def target_product(target):
    match = TARGET_PATTERN.fullmatch(target) if isinstance(target, str) else None
    return match.group(1) if match else None


def selected(data):
    require(len(data) <= 1024 * 1024, "profile-size")
    text = data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    rows = [line.strip() for line in text.splitlines()
            if re.match(r"^\s*usbdevicestoredirect\s*:", line, re.I)]
    prefix = "usbdevicestoredirect:s:"
    require(len(rows) == 1 and rows[0].lower().startswith(prefix), "profile-selector")
    entries = [item.strip().upper() for item in rows[0][len(prefix):].split(";") if item.strip()]
    require(len(entries) == 1 and target_product(entries[0]) == "0407", "profile-target")
    return entries[0]


def row(state, reason):
    return {"state": state, "reason": reason}


def read_target(profile):
    with profile.open("rb") as stream:
        return selected(stream.read(1024 * 1024 + 1))


def token_entropy(target, number, run_id):
    return hashlib.sha256(b"yubirdp/local-endpoint/v1" + uuid.UUID(run_id).bytes +
                          bytes([number]) + target.encode("utf-16le")).digest()


def pack_endpoint(point, target, number, run_id):
    data = json.dumps(point, ensure_ascii=True).encode("ascii")
    salt = token_entropy(target, number, run_id)
    return base64.b64encode(dpapi(dpapi(data, salt, True, True), salt, True)).decode("ascii")


def unpack_endpoint(token, target, number, run_id):
    require(isinstance(token, str) and 0 < len(token) < 32768, "private-endpoint-required")
    salt = token_entropy(target, number, run_id)
    sealed = base64.b64decode(token, validate=True)
    data = dpapi(dpapi(sealed, salt, False), salt, False)
    point = json.loads(data)
    expected = {"reader","instance"} if number == 2 else {"path"}
    require(isinstance(point, dict) and set(point) == expected
            and all(isinstance(v, str) and 0 < len(v) <= 8192 for v in point.values()),
            "private-endpoint-format")
    return point


def child(target, number, mode="measure", run_id=None, token=None):
    try:
        require(os.name == "nt", "windows-required")
        require(target_product(target) == "0407", "profile-target")
        native = Windows()
        if mode == "repeat":
            point = unpack_endpoint(token, target, number, run_id)
            try:
                return row(*native.retry_endpoint(target, number, point))
            except Observation as first:
                if first.state != "UNAVAILABLE":
                    raise
                try:
                    native.retry_endpoint(target, number, point)
                except Observation as second:
                    require((second.state, second.reason) == (first.state, first.reason),
                            "endpoint-state-changed")
                    current, why = native.fresh_function(target, number)
                    if current == "USABLE":
                        return row("USABLE", "new-local-endpoint-replied")
                    require(current == "UNAVAILABLE", "fresh-local-function-uncertain")
                    return row(first.state, first.reason)
                raise Observation("BLOCKED","endpoint-state-changed")
        require(mode in ("measure","capture"), "invalid-worker-mode")
        result = row(*native.measure(target, number))
        if mode == "capture" and result["state"] == "USABLE":
            result["reference"] = pack_endpoint(native.verified_endpoint, target, number, run_id)
        return result
    except Observation as err:
        return row(err.state, err.reason)
    except (OSError, ValueError, UnicodeError, AttributeError, KeyError, TypeError):
        return row("BLOCKED", "host-or-api-unavailable")


def bounded(target, number, mode="measure", run_id=None, token=None):
    command = [sys.executable, "-IB", str(Path(__file__).resolve()), "--interface", str(number)]
    request = json.dumps({"target":target,"mode":mode,"run":run_id,"token":token}).encode("utf-8")
    try:
        p = subprocess.run(command, input=request, capture_output=True, timeout=12, check=False)
        require(p.returncode == 0 and len(p.stdout) < 49152, "worker-failed")
        result = json.loads(p.stdout)
        require(isinstance(result, dict) and set(result) in ({"state","reason"}, {"state","reason","reference"})
                and result["state"] in STATES and re.fullmatch("[a-z0-9-]{1,64}", result["reason"]),
                "worker-result")
        if "reference" in result:
            require(mode == "capture" and result["state"] == "USABLE" and isinstance(result["reference"], str)
                    and re.fullmatch(r"[a-zA-Z0-9+/=]{1,32768}", result["reference"]), "worker-reference")
        return result
    except subprocess.TimeoutExpired:
        return row("BLOCKED", "operation-timeout")
    except (OSError, ValueError, TypeError, Observation):
        return row("BLOCKED", "worker-unavailable")


def binding_material(record, target):
    facts = {k:v for k,v in record.items() if k != "local_binding"}
    data = json.dumps(facts, ensure_ascii=True, sort_keys=True, separators=(",",":")).encode("ascii")
    entropy = hashlib.sha256(b"yubirdp/windows/selector/v1\0" + target.encode("utf-16le") + b"\0\0" + data).digest()
    marker = b"yubirdp/windows/run/v1\0" + uuid.UUID(record["run"]).bytes
    return entropy, marker


def seal(record, target, fn=dpapi):
    entropy, marker = binding_material(record, target)
    machine = fn(marker, entropy, True, True)
    return base64.b64encode(fn(machine, entropy, True)).decode("ascii")


def verify(record, target, fn=dpapi):
    require(isinstance(record, dict) and record.get("schema") == 1 and record.get("phase") == "before" and
            record.get("vid_pid") == "1050:0407" and isinstance(record.get("local_binding"), str),
            "before-record-required")
    entropy, marker = binding_material(record, target)
    user = base64.b64decode(record["local_binding"], validate=True)
    require(0 < len(user) <= 16384, "local-baseline-binding")
    machine = fn(user, entropy, False)
    require(hmac.compare_digest(fn(machine, entropy, False), marker), "local-baseline-binding")


def privilege():
    if os.name != "nt":
        return None
    import ctypes
    shell = ctypes.WinDLL("shell32", winmode=0x800)
    return bool(shell.IsUserAnAdmin())


def phase_result(phase, rows, baseline, elevated):
    if phase == "before":
        return "OBSERVED" if all(r["state"] == "USABLE" for r in rows.values()) else "BLOCKED"
    # Local availability while bound is a concrete exclusivity failure irrespective of
    # a missing operator baseline. Mere absence cannot establish its cause.
    if phase == "during" and any(r["state"] == "USABLE" for r in rows.values()):
        return "FAIL"
    if not baseline or baseline.get("phase") != "before" or baseline.get("elevated") != elevated:
        return "BLOCKED"
    before = baseline.get("interfaces", {})
    if not isinstance(before, dict) or set(before) != set(rows):
        return "BLOCKED"
    if any(not isinstance(before[k], dict) or before[k].get("state") != "USABLE"
           or before[k].get("operation") != r["operation"] for k, r in rows.items()):
        return "BLOCKED"
    expected = "UNAVAILABLE" if phase == "during" else "USABLE"
    if all(r["state"] == expected for r in rows.values()):
        return "OBSERVED"
    if phase == "after" and any(r["state"] == "UNAVAILABLE" for r in rows.values()):
        return "FAIL"
    return "BLOCKED"


def main(args=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rdp", type=Path)
    cli.add_argument("--phase", choices=("before", "during", "after"))
    cli.add_argument("--before", type=Path, help="Private JSON from the before measurement")
    cli.add_argument("--save-before", type=Path, help="Create a new private before record with sealed endpoints")
    cli.add_argument("--interface", type=int, choices=METHOD, help=argparse.SUPPRESS)
    arg = cli.parse_args(args)
    if arg.interface is not None:
        try:
            request = json.loads(sys.stdin.buffer.read(49153))
            result = child(request["target"], arg.interface, request["mode"], request["run"], request["token"])
        except (ValueError,TypeError,KeyError):
            result = row("BLOCKED","worker-input")
        print(json.dumps(result))
        return 0
    if not arg.phase or not arg.rdp:
        cli.error("--phase and --rdp are required")
    if arg.save_before and arg.phase != "before":
        cli.error("--save-before is limited to the before phase")
    before = None
    target = None
    problem = None
    try:
        require(os.name == "nt", "windows-required")
        target = read_target(arg.rdp)
        if arg.phase != "before":
            require(arg.before is not None, "before-record-required")
            with arg.before.open("rb") as stream:
                raw = stream.read(262145)
            require(len(raw) <= 262144, "before-record-size")
            before = json.loads(raw)
            verify(before, target)
    except Observation as err:
        problem = err.reason
    except (ValueError,TypeError,KeyError,AttributeError,OSError):
        problem = "before-or-profile-unavailable"
    start = datetime.now(timezone.utc).isoformat()
    elevated = privilege()
    rows, references = {}, {}
    run_id = before["run"] if before and problem is None else str(uuid.uuid4())
    if before and problem is None and before.get("elevated") != elevated:
        problem = "before-rights-changed"
    for number in (0, 2, 1):
        interface, operation = METHOD[number]
        if problem:
            probe = row("BLOCKED", problem)
        elif arg.phase == "during":
            saved = before.get("endpoint_references", {})
            token = saved.get(str(number)) if isinstance(saved, dict) else None
            if token and before.get("interfaces", {}).get(interface, {}).get("state") == "USABLE":
                probe = bounded(target, number, "repeat", run_id, token)
            else:
                probe = row("BLOCKED","private-endpoint-required")
        elif arg.phase == "before" and arg.save_before:
            probe = bounded(target, number, "capture", run_id)
            reference = probe.pop("reference", None)
            if reference is not None:
                references[str(number)] = reference
            elif probe["state"] == "USABLE":
                probe = row("BLOCKED","private-endpoint-required")
        else:
            probe = bounded(target, number)
        rows[interface] = dict(operation=operation, **probe)
    when = datetime.now(timezone.utc).isoformat()
    record = {"schema":1, "run":run_id, "phase":arg.phase, "started_utc":start, "finished_utc":when,
              "vid_pid":"1050:0407", "elevated":elevated, "interfaces":rows, "status":"BLOCKED"}
    try:
        if problem is None:
            require(target == read_target(arg.rdp), "selected-profile-changed")
            record["status"] = phase_result(arg.phase, rows, before, elevated)
            if arg.phase == "during" and record["status"] == "OBSERVED":
                record["scope"] = "local-endpoints-unavailable"
                record["required_correlation"] = "simultaneous-successful-owner-on-same-guest-binding"
            if arg.phase == "before":
                if arg.save_before:
                    private = dict(record, endpoint_references=references)
                    private["local_binding"] = seal(private, target)
                    with arg.save_before.open("x", encoding="utf-8") as file:
                        json.dump(private,file,sort_keys=True)
                else:
                    record["local_binding"] = seal(record, target)
    except Observation as err:
        problem = err.reason
    except FileExistsError:
        problem = "private-before-exists"
    except (OSError,ValueError,AttributeError):
        problem = "local-baseline-binding"
    if problem:
        record["status"] = "BLOCKED"
        record["reason"] = problem
    print(json.dumps(record, sort_keys=True))
    return 0 if record["status"] == "OBSERVED" else 1


if __name__ == "__main__":
    sys.exit(main())

