"""Evaluate the one-workstation, whole-device pilot independently of application acceptance."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import uuid

from acceptance import Invalid, checked_package, decode, fields, load_file, need, pattern, timestamp

STEPS = ("windows-before", "channels", "fedora-attached", "windows-during", "disconnect", "windows-after")
METHODS = {"HID-feature-read", "CTAP-getInfo", "CCID-slot-status", "PCSC-card-status", "PIV-getVersion",
           "HID-device-query", "vendor-readonly-query"}
EXPECTED = {
    "windows-before": "Each active interface supports its specified local read-only operation.",
    "channels": "An authenticated xrdp connection owns distinct ready control and device DVCs.",
    "fedora-attached": "One matching USB device returns the device descriptor and all interface operations.",
    "windows-during": "The same previously successful local operations are unavailable while bound.",
    "disconnect": "The channel, device binding, old handles and outstanding transfers have ended.",
    "windows-after": "Each original local interface operation succeeds again after detach.",
}


def compatible_operation(descriptor, operation):
    _, cls, subclass, protocol = descriptor.split(":")
    if operation in ("CCID-slot-status", "PCSC-card-status", "PIV-getVersion"):
        return cls == "0b"
    if operation == "CTAP-getInfo":
        return (cls, subclass, protocol) == ("03", "00", "00")
    if operation in ("HID-feature-read", "HID-device-query"):
        return cls == "03"
    return operation == "vendor-readonly-query" and cls == "ff"


def check_interface_snapshot(facts, result):
    keys = ("vid_pid", "interfaces")
    fields(facts, keys if result == "UNAVAILABLE" else (*keys, "bNumInterfaces"))
    need(pattern(facts["vid_pid"], "1050:[a-f0-9]{4}"), "test-vid-pid")
    entries = facts["interfaces"]
    need(type(entries) is dict and len(entries) > 0, "missing-interfaces")
    # Use the independent configuration-descriptor count for each accessible device.
    if result == "USABLE":
        n = facts["bNumInterfaces"]
        need(type(n) is int and 0 < n <= 255 and n == len(entries), "descriptor-interface-count")
    numbers = set()
    functions = set()
    for descriptor, probe in entries.items():
        need(pattern(descriptor, "[a-f0-9]{2}(:[a-f0-9]{2}){3}"), "interface-descriptor")
        number = descriptor[:2]
        need(number not in numbers, "duplicate-interface-number")
        numbers.add(number)
        fields(probe, ("operation", "result"))
        need(type(probe["operation"]) is str and probe["operation"] in METHODS, "interface-operation")
        need(compatible_operation(descriptor, probe["operation"]), "operation-interface-class")
        need(probe["result"] == result, "interface-probe-result")
        cls = descriptor.split(":")[1]
        if probe["operation"] == "CTAP-getInfo":
            functions.add(2)
        elif cls == "03" and descriptor.endswith(":01:01"):
            functions.add(1)
        elif cls == "0b":
            functions.add(4)
    # Yubico's published YK4 PID table (including YubiKey 5) enumerates these
    # seven modes as 0x0400 plus OTP=1, FIDO=2, CCID=4.
    pid = int(facts["vid_pid"][5:], 16)
    if 0x0401 <= pid <= 0x0407:
        need(sum(functions) == pid - 0x0400, "interfaces-inconsistent-with-yubico-mode")
    return facts["vid_pid"], {k: v["operation"] for k, v in entries.items()}


def load_pilot(root):
    h = decode(load_file(root, "pilot.json"))
    fields(h, ("schema", "run", "commit", "systems", "package", "records"))
    need(type(h["schema"]) is int and h["schema"] == 1, "schema")
    try:
        need(str(uuid.UUID(h["run"])) == h["run"], "run-id")
    except (TypeError, AttributeError, ValueError):
        raise Invalid("run-id") from None
    need(pattern(h["commit"], "[a-f0-9]{40}|[a-f0-9]{64}"), "commit")
    fields(h["systems"], ("windows", "mstsc", "fedora", "kernel", "xrdp", "key_model", "firmware"))
    need(all(pattern(v, "[A-Za-z0-9][A-Za-z0-9 ._+~^():-]{0,100}") for v in h["systems"].values()),
         "system-version")
    checked_package(h["package"])
    need(type(h["records"]) is dict and set(h["records"]) <= set(STEPS), "record-index")
    for digest in h["records"].values():
        need(pattern(digest, "[a-f0-9]{64}"), "record-digest")
    return h


def one(step, facts):
    if step.startswith("windows-"):
        return check_interface_snapshot(facts, "UNAVAILABLE" if step == "windows-during" else "USABLE")
    if step == "channels":
        fields(facts, ("protocol", "authenticated_owner", "connection", "generation",
                       "control_dvc_id", "device_dvc_id", "control_ready", "device_ready",
                       "accepted_offers", "verified_ipc_peer", "transport"))
        need(facts["protocol"] == "MS-RDPEUSB" and facts["transport"] == "mstsc-xrdp"
             and facts["authenticated_owner"] == "A" and facts["connection"] == "C1"
             and type(facts["generation"]) is int and facts["generation"] > 0
             and facts["control_ready"] is True and facts["device_ready"] is True
             and facts["verified_ipc_peer"] is True and type(facts["accepted_offers"]) is int
             and facts["accepted_offers"] == 1, "channel-binding")
        ids = (facts["control_dvc_id"], facts["device_dvc_id"])
        need(all(type(i) is int and 0 <= i < 2**32 for i in ids) and len(set(ids)) == 2,
             "distinct-dynamic-channels")
    elif step == "fedora-attached":
        fields(facts, ("snapshot", "owner", "connection", "generation", "device_dvc_id",
                       "device_descriptor_bytes", "config_descriptors_read", "test_keys_attached"))
        need(facts["owner"] == "A" and facts["connection"] == "C1"
             and type(facts["generation"]) is int and facts["generation"] > 0
             and type(facts["device_dvc_id"]) is int and 0 <= facts["device_dvc_id"] < 2**32
             and type(facts["device_descriptor_bytes"]) is int and facts["device_descriptor_bytes"] == 18
             and type(facts["config_descriptors_read"]) is int and facts["config_descriptors_read"] >= 1
             and type(facts["test_keys_attached"]) is int and facts["test_keys_attached"] == 1,
             "guest-usb-evidence")
        return check_interface_snapshot(facts["snapshot"], "USABLE")
    else:
        fields(facts, ("connection", "generation", "open_device_channels", "orphan_bindings",
                       "still_usable_old_handles", "pending_transfers", "test_keys_attached"))
        need(facts["connection"] == "C1" and type(facts["generation"]) is int
             and facts["generation"] > 0 and all(type(v) is int and v == 0 for k, v in facts.items()
             if k not in ("connection", "generation")), "cleanup")


def evaluate_pilot(root):
    root = root.resolve()
    rows = {step: {"status": "BLOCKED", "reason": "missing-measurement", "expected": EXPECTED[step],
                   "actual": None, "at": None, "sha256": None} for step in STEPS}
    report = {"scope": "one-workstation-usb-pilot", "checked_at": datetime.now(timezone.utc).isoformat(),
              "pilot_pass": False, "cases": rows, "run": None, "systems": None,
              "commit": None, "package": None}
    try:
        h = load_pilot(root)
    except (OSError, Invalid) as e:
        for row in rows.values():
            row["reason"] = str(e) if isinstance(e, Invalid) else "missing-or-unreadable-pilot-manifest"
        return report
    for key in ("run", "systems", "commit", "package"):
        report[key] = h[key]
    snapshots = {}
    observed = {}
    times = {}
    for step, row in rows.items():
        digest = h["records"].get(step)
        if digest is None:
            continue
        row["sha256"] = digest
        try:
            raw = load_file(root, f"records/{digest}.json")
            need(hashlib.sha256(raw).hexdigest() == digest, "record-hash-mismatch")
            record = decode(raw)
            fields(record, ("run", "id", "at", "commit", "package", "status", "facts"))
            need(record["id"] == step and record["run"] == h["run"] and record["commit"] == h["commit"]
                 and record["package"] == h["package"], "record-scope")
            t = timestamp(record["at"])
            row["at"] = record["at"]
            if record["status"] in ("BLOCKED", "FAIL", "SKIP"):
                fields(record["facts"], ())
                row.update(status=record["status"], reason="recorded-status")
                continue
            need(record["status"] == "MEASURED", "unmeasured-result")
            snap = one(step, record["facts"])
            if snap is not None:
                snapshots[step] = snap
            observed[step] = record["facts"]
            times[step] = t
            row.update(status="PASS", actual=record["facts"], reason="verified-measurements")
        except (Invalid, OSError, TypeError, RecursionError) as e:
            row.update(status="FAIL", reason=str(e) if isinstance(e, Invalid) else "invalid-or-unreadable-record")

    def fail(step, why):
        rows[step].update(status="FAIL", reason=why)

    before = snapshots.get("windows-before")
    if before:
        for step, snapshot in snapshots.items():
            if step == "fedora-attached":
                if snapshot[0] != before[0] or snapshot[1].keys() != before[1].keys():
                    fail(step, "device-interface-changed")
                else:
                    rows[step]["operations"] = {
                        k: {"windows": before[1][k], "fedora": snapshot[1][k]}
                        for k in sorted(snapshot[1])
                    }
            elif snapshot != before:
                fail(step, "device-interface-or-operation-changed")
    channels = observed.get("channels")
    if channels:
        for step in ("fedora-attached", "disconnect"):
            facts = observed.get(step)
            if facts and (facts["generation"] != channels["generation"] or (
                    step == "fedora-attached" and facts["device_dvc_id"] != channels["device_dvc_id"])):
                fail(step, "connection-instance-mismatch")
    for left, right in (("windows-before", "channels"), ("channels", "fedora-attached"),
                        ("channels", "windows-during"), ("fedora-attached", "disconnect"),
                        ("windows-during", "disconnect"), ("disconnect", "windows-after")):
        if left in times and right in times and times[left] >= times[right]:
            fail(right, "observation-order")
    report["pilot_pass"] = all(r["status"] == "PASS" for r in rows.values())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = evaluate_pilot(args.run_directory)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for step, row in report["cases"].items():
            print(f"{row['status']:7} {step:16} {row['reason']}")
        print("PILOT BESTANDEN" if report["pilot_pass"] else "PILOT OFFEN")
    return 0 if report["pilot_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())