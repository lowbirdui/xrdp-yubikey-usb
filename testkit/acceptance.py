"""Evaluate content-addressed, sanitized measurements against the acceptance matrix."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import uuid

from cases import ACTORS, PLASMA, PLATFORMS, STAGES, SURFACES, XFCE, matrix


PLASMA_VERSIONS = ("fedora", "kernel", "xrdp", "kwin", "plasma_workspace", "pipewire")
# Eigenständiger Sollwert des Abnahmekits, unabhängig vom laufenden Broker.
YUBIKEY_ID = "1050:0407"
YUBIKEY_INTERFACES = {"00:03:01:01", "01:03:00:00", "02:0b:00:00"}
YUBIKEY_NODES = {"usb": 1, "hidraw": 2, "input": 1}


class Invalid(ValueError):
    """Fixed public diagnostic code, safe for display."""


def need(condition, code):
    if not condition:
        raise Invalid(code)


def fields(value, names):
    need(type(value) is dict and set(value) == set(names), "fields")


def pattern(value, expr):
    return type(value) is str and re.fullmatch(expr, value, re.ASCII) is not None


def timestamp(value):
    need(pattern(value, r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z"), "timestamp")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise Invalid("timestamp") from None


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate-json-key")
        result[key] = value
    return result


def decode(data):
    try:
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_keys)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise Invalid("invalid-json") from None


def load_file(root, name):
    path = (root / name).resolve()
    need(path.is_relative_to(root), "outside-run-directory")
    return path.read_bytes()


def checked_package(value):
    fields(value, ("nevra", "sha256"))
    need(pattern(value["nevra"], r"[A-Za-z0-9+._~^:-]+-[0-9][A-Za-z0-9+._~^:-]*-[A-Za-z0-9+._~^]+\.(x86_64|noarch)"),
         "rpm-nevra")
    need(pattern(value["sha256"], "[0-9a-f]{64}"), "rpm-sha256")


def plasma_package(package, name, fedora):
    """Die Labor-RPMs haben Epoch 0, eine numerische Version und ein Fedora-Release."""
    checked_package(package)
    match = re.fullmatch(re.escape(name) + r"-(?:0:)?([0-9]+(?:\.[0-9]+)+-[0-9]+(?:\.[0-9]+)*\.fc"
                         + re.escape(fedora) + r")\.x86_64", package["nevra"])
    need(match is not None and len(package["nevra"]) <= 128, "platform-rpm")
    return match[1]


def plasma_order(release):
    # Nur die zuvor geprüften numerischen Versionen und Releases desselben Fedora.
    # Getrennte Tupel verhindern, dass die Release-Nummer die Version überstimmt.
    version, revision = release.rsplit(".fc", 1)[0].split("-")
    return tuple(tuple(map(int, field.split("."))) for field in (version, revision))


def header(value, cases, platform=XFCE):
    need(platform in PLATFORMS, "unknown-platform")
    plasma = platform == PLASMA
    names = ("schema", "run", "commit", "systems", "stages", "records")
    fields(value, names + (("platform", "xrdp_package") if plasma else ()))
    need(type(value["schema"]) is int and value["schema"] == (2 if plasma else 1), "schema")
    if plasma:
        need(value["platform"] == platform, "platform-mismatch")
    try:
        need(str(uuid.UUID(value["run"])) == value["run"], "run-id")
    except (TypeError, AttributeError, ValueError):
        raise Invalid("run-id") from None
    need(pattern(value["commit"], "[0-9a-f]{40}|[0-9a-f]{64}"), "commit")
    systems = value["systems"]
    common = ("windows_builds", "mstsc_versions", "app", "key_models", "firmwares")
    fields(systems, common + (PLASMA_VERSIONS if plasma else ("fedora", "kernel", "xrdp", "xorgxrdp")))
    for name in ("windows_builds", "mstsc_versions", "key_models", "firmwares"):
        fields(systems[name], ACTORS)
    for name, item in systems.items():
        values = item.values() if isinstance(item, dict) else [item]
        for version in values:
            need(pattern(version, r"[A-Za-z0-9][A-Za-z0-9 _.+~^():-]{0,100}"), "system-version")
    if plasma:
        need(pattern(systems["fedora"], r"[1-9][0-9]+"), "fedora-release")
        for component in ("kernel", "kwin", "plasma_workspace", "pipewire"):
            need(pattern(systems[component], r"[0-9]+(?:\.[0-9]+)+(?:[-+~.][A-Za-z0-9_.+~^-]+)?"),
                 "desktop-version")
        release = plasma_package(value["xrdp_package"], "xrdp-plasma-lab", systems["fedora"])
        need(systems["xrdp"] == release, "xrdp-version-mismatch")
    fields(value["stages"], STAGES)
    previous = None
    for stage in STAGES:
        info = value["stages"][stage]
        fields(info, ("start", "end", "package"))
        begin, end = timestamp(info["start"]), timestamp(info["end"])
        need(begin <= end and (previous is None or previous <= begin), "phase-order")
        previous = end
        if stage in ("setup", "removed"):
            need(info["package"] is None, "phase-package")
        else:
            checked_package(info["package"])
    packages = {name: info["package"] for name, info in value["stages"].items()}
    need(packages["initial"] == packages["reboot"] and packages["update"] == packages["final"],
         "phase-package-mismatch")
    # Keep package name and architecture fixed across the actual update.
    def package_lineage(package):
        name, _, release_arch = package["nevra"].rsplit("-", 2)
        return name, release_arch.rsplit(".", 1)[1]

    need(package_lineage(packages["initial"]) == package_lineage(packages["update"]),
         "changed-package-name-or-arch")
    for field in ("nevra", "sha256"):
        need(packages["initial"][field] != packages["update"][field], "no-package-update")
    if plasma:
        versions = [plasma_package(packages[s], "yubirdp-plasma", systems["fedora"])
                    for s in ("initial", "update")]
        need(plasma_order(versions[0]) < plasma_order(versions[1]), "no-package-upgrade")
        need(all(packages[s]["sha256"] != value["xrdp_package"]["sha256"]
                 for s in ("initial", "update")), "shared-package-digest")
    need(type(value["records"]) is dict and set(value["records"]) <= set(cases), "record-index")
    for digest in value["records"].values():
        need(pattern(digest, "[0-9a-f]{64}"), "record-digest")


def exact(actual, expected):
    fields(actual, expected)
    for key, target in expected.items():
        need(type(actual[key]) is type(target) and actual[key] == target, "unexpected-measurement")


def owner_set(value, allowed):
    need(type(value) is list and all(type(x) is str for x in value)
         and len(set(value)) == len(value) and set(value) <= set(allowed), "value-list")
    return set(value)


CHANNELS = {"raw": "URBDRC", "smartcard": "RDPDR-SCARD", "webauthn": "WEBAUTHN"}


def reference(facts):
    fields(facts, ("baseline_function_transport", "trials"))
    transport = facts["baseline_function_transport"]
    need(type(transport) is str and transport in CHANNELS.values(), "reference-transport")
    trials = facts["trials"]
    fields(trials, ("baseline", "raw", "smartcard", "webauthn", "disabled"))
    for name, item in trials.items():
        fields(item, ("fresh_connections", "negotiated", "app_accepted", "local_before",
                      "local_during", "local_after", "operation_transport"))
        channels = owner_set(item["negotiated"], CHANNELS.values())
        need(type(item["fresh_connections"]) is int and item["fresh_connections"] == 1
             and type(item["app_accepted"]) is bool and type(item["local_during"]) is bool
             and item["local_before"] is True and item["local_after"] is True, "reference-trial")
        if name != "baseline":
            allowed = {CHANNELS[name]} if name in CHANNELS else set()
            need(channels <= allowed, "reference-channel-conflict")
        if item["app_accepted"]:
            need(type(item["operation_transport"]) is str and item["operation_transport"] in channels,
                 "reference-operation")
        else:
            need(item["operation_transport"] is None, "reference-operation")
    need(trials["baseline"]["app_accepted"] and trials["baseline"]["operation_transport"] == transport
         and any(trials[k]["app_accepted"] for k, channel in CHANNELS.items() if channel == transport)
         and not trials["disabled"]["app_accepted"], "reference-causality")


def measured_inventory(root, record, info):
    """Ein eigener Beleg je Eigentümer und Phase bzw. Wiederherstellung."""
    digest = record["facts"]["inventory_sha256"]
    need(pattern(digest, "[0-9a-f]{64}"), "inventory-digest")
    data = load_file(root, f"records/{digest}.json")
    need(hashlib.sha256(data).hexdigest() == digest, "inventory-hash-mismatch")
    inventory = decode(data)
    fields(inventory, ("platform", "run", "commit", "package", "id", "at", "status", "facts"))
    prefix, _, pair = record["id"].partition(".isolation.")
    owner = pair.split(".")[-1]
    need(inventory["id"] == f"{prefix}.inventory.{owner}" and inventory["status"] == "MEASURED"
         and all(inventory[k] == record[k] for k in ("platform", "run", "commit", "package")),
         "inventory-scope")
    need(timestamp(info["start"]) <= timestamp(inventory["at"]) <= timestamp(record["at"]),
         "inventory-time")
    fields(inventory["facts"], ("pcsc", "services"))
    for surface, alias in (("pcsc", "R"), ("services", "S")):
        entry = inventory["facts"][surface]
        fields(entry, ("method", "exit", "targets"))
        methods = ("pcsc-readers", "pcsc-not-installed") if surface == "pcsc" else ("system-and-user-services",)
        need(entry["method"] in methods and type(entry["exit"]) is int and entry["exit"] == 0,
             "inventory-incomplete")
        aliases = entry["targets"]
        need(type(aliases) is list and all(pattern(k, alias + "[1-9][0-9]{0,4}") for k in aliases)
             and len(set(aliases)) == len(aliases)
             and not (entry["method"] == "pcsc-not-installed" and aliases), "inventory-targets")
        need(len(aliases) == record["facts"]["surfaces"][surface]["discovered"],
             "inventory-count-mismatch")
    return inventory["id"], digest


def assess(case_id, kind, expected, facts, run, info):
    plasma = run.get("platform") == PLASMA
    if kind == "counters":
        exact(facts, expected)
    elif kind == "plasma-desktop":
        fields(facts, set(expected) | {"versions", "xrdp_package"})
        exact({k: facts[k] for k in expected}, expected)
        exact(facts["versions"], {k: run["systems"][k] for k in PLASMA_VERSIONS})
        exact(facts["xrdp_package"], run["xrdp_package"])
    elif kind == "actors":
        fields(facts, set(expected) | {"vid_pid"})
        exact({k: facts[k] for k in expected}, expected)
        need(facts["vid_pid"] == YUBIKEY_ID, "test-vid-pid")
    elif kind == "reference":
        reference(facts)
    elif kind == "challenge":
        fields(facts, ("operation", "test_keys", "distinct_verified_test_identities",
                       "expected_result_matches", "real_fedora_app_accepted"))
        need(facts["operation"] in ("OTP-HMAC-SHA1", "PIV", "FIDO", "other-measured"), "app-function")
        exact({k: v for k, v in facts.items() if k != "operation"},
              dict(test_keys=2, distinct_verified_test_identities=2,
                   expected_result_matches=2, real_fedora_app_accepted=1))
    elif kind == "interfaces":
        fields(facts, ("owner", "windows", "fedora", "used", "authenticated_connections"))
        need(facts["owner"] == expected["owner"] and type(facts["authenticated_connections"]) is int
             and facts["authenticated_connections"] == 1, "interface-owner")
        for key in ("windows", "fedora", "used"):
            items = facts[key]
            need(type(items) is list and len(items) > 0 and
                 all(pattern(i, r"[0-9a-f]{2}(:[0-9a-f]{2}){3}") for i in items)
                 and len(set(items)) == len(items), "interface-descriptors")
        need(all(set(facts[key]) == YUBIKEY_INTERFACES for key in ("windows", "fedora", "used")),
             "incomplete-interface-set")
    elif kind == "parallel":
        fields(facts, ("timebase", "operations"))
        need(facts["timebase"] == "single-monotonic-us", "clock-source")
        operations = facts["operations"]
        fields(operations, ACTORS)
        for a, operation in operations.items():
            fields(operation, ("start", "end", "accepted_identity", "application"))
            need(all(type(operation[t]) is int and operation[t] >= 0 for t in ("start", "end")),
                 "operation-interval")
            need(operation["accepted_identity"] == a and operation["application"] == run["systems"]["app"],
                 "app-identity")
        need(max(v["start"] for v in operations.values()) < min(v["end"] for v in operations.values()),
             "no-parallel-overlap")
    elif kind == "isolation":
        names = ("visitor", "owner", "surfaces", "foreign_automatic_grants")
        fields(facts, names + (("inventory_sha256",) if plasma else ()))
        need(all(facts[k] == v for k, v in expected.items()), "account-pair")
        need(type(facts["foreign_automatic_grants"]) is int and facts["foreign_automatic_grants"] == 0,
             "automatic-grant")
        fields(facts["surfaces"], SURFACES)
        for surface, entry in facts["surfaces"].items():
            fields(entry, ("discovered", "owner_success", "foreign_denied", "foreign_success"))
            need(all(type(v) is int and v >= 0 for v in entry.values()), "surface-count")
            n = entry["discovered"]
            need(n == entry["owner_success"] == entry["foreign_denied"] and entry["foreign_success"] == 0,
                 "missing-owner-control-or-foreign-access")
            if surface in ("usb", "hidraw", "app"):
                need(n >= 1, "missing-required-surface")
            if surface in YUBIKEY_NODES:
                need(n == YUBIKEY_NODES[surface], "unexpected-yubikey-node-count")
    elif kind == "transition":
        fields(facts, ("action", "previous", "installed", "transaction_exit", "rpm_verify_exit"))
        is_upgrade = case_id.startswith("update.")
        need(facts["action"] == ("upgrade" if is_upgrade else "install")
             and facts["previous"] == (run["stages"]["reboot"]["package"] if is_upgrade else None)
             and facts["installed"] == info["package"], "package-transition")
        exact({k: facts[k] for k in ("transaction_exit", "rpm_verify_exit")},
              dict(transaction_exit=0, rpm_verify_exit=0))
    elif kind == "review":
        fields(facts, ("reviewer", "tested_commit", "tested_package", "independent_runs",
                       "open_findings", "regressions_failed"))
        need(facts["reviewer"] == case_id.rsplit(".", 1)[1]
             and facts["tested_commit"] == run["commit"] and facts["tested_package"] == info["package"],
             "review-scope")
        exact({k: facts[k] for k in ("independent_runs", "open_findings", "regressions_failed")},
              dict(independent_runs=1, open_findings=0, regressions_failed=0))
    else:
        raise Invalid("unsupported-measurement")


def evaluate(root, platform=XFCE):
    root = root.resolve()
    cases = matrix(platform)
    checked = datetime.now(timezone.utc).isoformat()
    report = {"checked_at": checked, "schema": 1, "run": None, "commit": None, "systems": None,
              "stages": None, "cases": {}, "release": False}
    if platform == PLASMA:
        report.update(schema=2, platform=platform, xrdp_package=None)
    run = None
    precondition = "no-run-manifest"
    try:
        candidate = decode(load_file(root, "run.json"))
        header(candidate, cases, platform)
        run = candidate
        for key in ("run", "commit", "systems", "stages"):
            report[key] = run[key]
        if platform == PLASMA:
            report["xrdp_package"] = run["xrdp_package"]
    except FileNotFoundError:
        pass
    except (Invalid, OSError) as exc:
        precondition = str(exc) if isinstance(exc, Invalid) else "unreadable-manifest"

    inventories = {}
    for case_id, (stage, kind, expected) in cases.items():
        row = dict(status="BLOCKED", reason=precondition, kind=kind, expected=expected,
                   measured_at=None, sha256=None, actual=None)
        report["cases"][case_id] = row
        if run is None:
            continue
        digest = run["records"].get(case_id)
        if digest is None:
            row["reason"] = "missing-record"
            continue
        row["sha256"] = digest
        try:
            data = load_file(root, f"records/{digest}.json")
            need(hashlib.sha256(data).hexdigest() == digest, "record-hash-mismatch")
            record = decode(data)
            names = ("run", "id", "at", "commit", "package", "status", "facts")
            fields(record, names + (("platform",) if platform == PLASMA else ()))
            if platform == PLASMA:
                need(record["platform"] == platform, "record-platform")
            info = run["stages"][stage]
            need(record["run"] == run["run"] and record["id"] == case_id
                 and record["commit"] == run["commit"] and record["package"] == info["package"],
                 "record-scope")
            t = timestamp(record["at"])
            need(timestamp(info["start"]) <= t <= timestamp(info["end"]), "outside-phase")
            row["measured_at"] = record["at"]
            if record["status"] in ("BLOCKED", "FAIL", "SKIP"):
                fields(record["facts"], ())
                row.update(status=record["status"], reason="recorded-status")
                continue
            need(record["status"] == "MEASURED", "unmeasured-result")
            plasma_isolation = platform == PLASMA and kind == "isolation"
            if plasma_isolation and type(record["facts"]) is dict and "inventory_sha256" not in record["facts"]:
                row["reason"] = "missing-inventory"
                continue
            assess(case_id, kind, expected, record["facts"], run, info)
            if plasma_isolation:
                try:
                    inventory_id, inventory_digest = measured_inventory(root, record, info)
                except FileNotFoundError:
                    row["reason"] = "missing-inventory"
                    continue
                inventories.setdefault(inventory_id, []).append((inventory_digest, row))
            row.update(status="PASS", reason="verified-measurements", actual=record["facts"])
        except (Invalid, OSError, TypeError, RecursionError) as exc:
            code = str(exc) if isinstance(exc, Invalid) else "invalid-or-unreadable-record"
            row.update(status="FAIL", reason=code)
    # Beide Gegenproben betreffen denselben Bestand. Keine Leserichtung bevorzugen.
    for references in inventories.values():
        if len({digest for digest, _ in references}) > 1:
            for _, row in references:
                row.update(status="FAIL", reason="conflicting-inventory", actual=None)
    report["release"] = all(row["status"] == "PASS" for row in report["cases"].values())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path)
    parser.add_argument("--platform", choices=PLATFORMS, default=XFCE,
                        help="Abnahmeprofil. Ohne Angabe gilt das bisherige Xfce-Schema.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = evaluate(args.run_directory, args.platform)
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        for case_id, row in report["cases"].items():
            print(f"{row['status']:7} {case_id:39} {row['reason']}")
        print("FREIGABE" if report["release"] else "GESPERRT")
    return 0 if report["release"] else 1


if __name__ == "__main__":
    sys.exit(main())
