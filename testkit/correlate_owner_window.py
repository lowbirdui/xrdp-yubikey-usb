"""Correlate a complete owner sample with a Windows observation using two SSH clock brackets."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys


class EvidenceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def utc_ns(text):
    require(isinstance(text, str), "invalid-timestamp")
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", text)
    require(match is not None, "invalid-timestamp")
    try:
        dt = datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00"))
        delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        raise EvidenceError("invalid-timestamp") from None
    return (delta.days*86400 + delta.seconds)*1_000_000_000 + int((match[2] or "").ljust(9, "0"))


def calibration(record):
    require(record["id"] == "SSH-CLOCK-OFFSET" and record["status"] == "OBSERVED", "unobserved-clock")
    samples = record["samples"]
    require(isinstance(samples, list) and samples, "empty-clock-series")
    lower, upper = [], []
    previous = None
    for sample in samples:
        sent, guest, received, low, high = (sample[k] for k in ("windows_send_ns", "guest_reply_ns",
                                            "windows_receive_ns", "offset_low_ns", "offset_high_ns"))
        require(all(type(v) is int for v in (sent, guest, received, low, high))
                and 0 < sent <= received and guest > 0 and (previous is None or previous <= sent),
                "invalid-clock-sample")
        require((low, high) == (guest-received, guest-sent), "inconsistent-clock-sample")
        lower.append(low)
        upper.append(high)
        previous = received
    low, high = max(lower), min(upper)
    require(low <= high and type(record["guest_minus_windows_low_ns"]) is int
            and type(record["guest_minus_windows_high_ns"]) is int
            and (low, high) == (record["guest_minus_windows_low_ns"], record["guest_minus_windows_high_ns"]),
            "inconsistent-clock-summary")
    return low, high, samples[0]["windows_send_ns"], previous


WINDOWS = {"00:03:01:01":"HID-feature-read", "01:03:00:00":"CTAP-getInfo", "02:0b:00:00":"PIV-getVersion"}
FEDORA = {"OTP":"HID-feature-read", "FIDO":"CTAP-getInfo", "CCID":"CCID-slot-status"}
DEVICE = "2bd99b4b77badbe508f089b39341845e53280d1355dcc804398abd10c6d8febf"
CONFIG = "3c33f09304f04a2664403b4ac013c2045b7d8f7fce0ee394a39fa1eec8d01cb3"


def owner_times(sample):
    require(sample["id"] == "USB-OWNER-FUNCTIONS" and sample["status"] == "PASS"
            and sample["same_kernel_generation"] is True, "incomplete-owner-sample")
    require((sample["device_descriptor_bytes"], sample["device_sha256"], sample["config_bytes"], sample["config_sha256"])
            == (18, DEVICE, 150, CONFIG), "owner-descriptor-mismatch")
    interfaces = sample["interfaces"]
    require(interfaces.keys() == FEDORA.keys() and all(interfaces[k]["status"] == "PASS"
            and interfaces[k]["operation"] == op for k, op in FEDORA.items()), "incomplete-owner-functions")
    start, finish = utc_ns(sample["started_utc"]), utc_ns(sample["finished_utc"])
    require(start < finish, "invalid-owner-window")
    # observe_owner records UTC in microseconds inside the two monotonic reads.
    # A long scheduling pause makes this time correlation inconclusive.
    elapsed = sample.get("elapsed_ns")
    require(type(elapsed) is int and elapsed > 0, "missing-monotonic-duration")
    extra = elapsed - (finish - start)
    require(-1000 <= extra <= 2_000_000, "inconsistent-monotonic-duration")
    margin = max(0, extra) + 1000
    return start - margin, finish + margin


def correlate(clock_before, windows_during, owner_window, clock_after):
    lo1, hi1, _, before_end = calibration(clock_before)
    lo2, hi2, after_start, _ = calibration(clock_after)
    start, finish = utc_ns(windows_during["started_utc"]), utc_ns(windows_during["finished_utc"])
    require(before_end <= start < finish <= after_start, "windows-window-not-bracketed")
    require(windows_during["phase"] == "during" and windows_during["status"] == "OBSERVED"
            and windows_during["scope"] == "local-endpoints-unavailable" and windows_during["vid_pid"] == "1050:0407"
            and windows_during["required_correlation"] == "simultaneous-successful-owner-on-same-guest-binding",
            "windows-during-not-observed")
    interfaces = windows_during["interfaces"]
    require(interfaces.keys() == WINDOWS.keys() and all(interfaces[k]["state"] == "UNAVAILABLE"
            and interfaces[k]["operation"] == op for k, op in WINDOWS.items()), "incomplete-windows-functions")
    require(owner_window["id"] == "USB-OWNER-WINDOW" and isinstance(owner_window["samples"], list)
            and owner_window["samples"], "empty-owner-series")
    low, high = min(lo1, lo2), max(hi1, hi2)
    # A guest timestamp g can be as early as g-high or as late as g-low on Windows.
    matches = []
    previous = None
    for index, sample in enumerate(owner_window["samples"], 1):
        a, b = owner_times(sample)
        require(previous is None or a >= previous, "duplicate-or-overlapping-owner-samples")
        previous = b
        require(before_end <= a-high and b-low <= after_start, "owner-window-not-bracketed")
        if a-high >= start and b-low <= finish:
            matches.append(dict(sample=index, guaranteed_start_margin_ns=a-high-start,
                                guaranteed_finish_margin_ns=finish-(b-low)))
    return dict(id="POSTBOOT-OWNER-WINDOW-CORRELATION", status="OBSERVED" if matches else "INCOMPLETE",
                scope="containment-of-recorded-intervals", total_complete_samples=len(owner_window["samples"]),
                max_capture_overhead_ns=2_000_000, owner_utc_quantization_ns=1000,
                clock_assumption="guest-minus-windows offset stayed inside the two-calibration envelope between measurements",
                guest_minus_windows_low_ns=low, guest_minus_windows_high_ns=high,
                complete_samples_inside=matches)


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate-json-key")
        result[key] = value
    return result


def main(args=None):
    cli = argparse.ArgumentParser(description=__doc__)
    roles = ("clock-before", "windows-during", "owner-window", "clock-after")
    for role in roles:
        cli.add_argument("--" + role, required=True, type=Path)
    cli.add_argument("--output", type=Path, help="new JSON report; default stdout")
    opts = cli.parse_args(args)
    hashes, records = {}, []
    try:
        for role in roles:
            data = getattr(opts, role.replace("-", "_")).read_bytes()
            hashes[role] = hashlib.sha256(data).hexdigest()
            records.append(json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_pairs))
        result = correlate(*records)
    except EvidenceError as exc:
        result = {"status":"INCOMPLETE", "reason":str(exc)}
    except (KeyError, AttributeError, IndexError, TypeError, OSError, ValueError):
        result = {"status":"INCOMPLETE", "reason":"invalid-or-missing-input"}
    result["input_sha256"] = hashes
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    try:
        if opts.output is None:
            sys.stdout.write(text)
        else:
            with opts.output.open("x", encoding="utf-8", newline="\n") as out:
                out.write(text)
    except OSError:
        return 2
    return 0 if result["status"] == "OBSERVED" else 1


if __name__ == "__main__":
    sys.exit(main())
