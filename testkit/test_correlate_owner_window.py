import copy
import json
from pathlib import Path
import tempfile
import unittest

import correlate_owner_window as c


BASE = 1_767_225_600_000_000_000


def stamp(ns):
    # The fixture occupies the first second of 2026 UTC.
    return "2026-01-01T00:00:00." + f"{ns-BASE:09d}" + "Z"


def calibration(t, low, high):
    sent = BASE + t
    received = sent + high - low
    guest = sent + high
    return dict(id="SSH-CLOCK-OFFSET", status="OBSERVED", guest_minus_windows_low_ns=low,
                guest_minus_windows_high_ns=high, samples=[dict(windows_send_ns=sent,
                windows_receive_ns=received, guest_reply_ns=guest, offset_low_ns=low, offset_high_ns=high)])


def inputs(low, high):
    before = calibration(0, low, high)
    after = calibration(800_000_000, low-100, high+100)
    windows = dict(phase="during", status="OBSERVED", vid_pid="1050:0407", scope="local-endpoints-unavailable",
                   required_correlation="simultaneous-successful-owner-on-same-guest-binding",
                   started_utc=stamp(BASE+200_000_000), finished_utc=stamp(BASE+400_000_000),
                   interfaces={key:dict(state="UNAVAILABLE", operation=op) for key, op in c.WINDOWS.items()})
    start, finish = BASE+250_000_000+high, BASE+350_000_000+low
    sample = dict(id="USB-OWNER-FUNCTIONS", status="PASS", same_kernel_generation=True,
                  device_descriptor_bytes=18, device_sha256=c.DEVICE, config_bytes=150, config_sha256=c.CONFIG,
                  interfaces={key:dict(status="PASS", operation=op) for key, op in c.FEDORA.items()},
                  started_utc=stamp(start), finished_utc=stamp(finish), elapsed_ns=finish-start+12_000)
    return [before, windows, dict(id="USB-OWNER-WINDOW", samples=[sample]), after]


class CorrelationTests(unittest.TestCase):
    def test_both_signs_and_conservative_hull(self):
        for low, high in ((50_000_000,50_020_000),(-50_020_000,-50_000_000),
                          (-10_000,10_000)):
            data = inputs(low, high)
            result = c.correlate(*data)
            self.assertEqual(result["status"], "OBSERVED")
            self.assertEqual((result["guest_minus_windows_low_ns"],result["guest_minus_windows_high_ns"]),
                             (low-100, high+100))
            row, = result["complete_samples_inside"]
            self.assertEqual((row["sample"], row["guaranteed_start_margin_ns"], row["guaranteed_finish_margin_ns"]),
                             (1, 49_986_900, 49_986_900))

    def test_partial_or_clock_and_duration_boundary_never_counts(self):
        for offset in (-5_000_000, 0, 1000):
            data = inputs(0, 20_000)
            sample = data[2]["samples"][0]
            start = BASE+200_000_000+20_100+offset
            stop = c.utc_ns(sample["finished_utc"])
            sample.update(started_utc=stamp(start), elapsed_ns=stop-start+12_000)
            result = c.correlate(*data)
            self.assertEqual(result["complete_samples_inside"], [])
            self.assertEqual(result["status"], "INCOMPLETE")

    def test_missing_functions_identity_and_generation(self):
        changes = (("status", "FAIL"), ("device_sha256", "0"*64), ("config_bytes", 149),
                   ("same_kernel_generation", False), ("interfaces", {}))
        for key, value in changes:
            data = inputs(0, 20)
            data[2]["samples"][0][key] = value
            with self.assertRaises(c.EvidenceError):
                c.correlate(*data)
        data = inputs(30, 40)
        data[1]["interfaces"]["02:0b:00:00"]["state"] = "BLOCKED"
        with self.assertRaises(c.EvidenceError):
            c.correlate(*data)

    def test_monotonic_duration_required_and_checked_against_outer_reads(self):
        for mode in ("missing","short","long","bool"):
            data = inputs(0, 20)
            row = data[2]["samples"][0]
            if mode == "missing":
                del row["elapsed_ns"]
            else:
                row["elapsed_ns"] = {"short":1,"long":5_000_000_000,"bool":True}[mode]
            with self.assertRaisesRegex(c.EvidenceError, "monotonic-duration"):
                c.correlate(*data)

    def test_clock_summary_raw_fields_order_and_complete_owner_series(self):
        for case in range(5):
            data = inputs(0, 1000)
            if case == 0:
                data[0]["samples"][0]["guest_reply_ns"] += 1
            if case == 1:
                data[-1]["guest_minus_windows_high_ns"] += 1
            if case == 2:
                data[0], data[-1] = data[-1], data[0]
            if case == 3:
                data[2]["samples"].append(copy.deepcopy(data[2]["samples"][0]))
            if case == 4:
                data[2]["samples"] = []
            with self.assertRaises(c.EvidenceError):
                c.correlate(*data)

    def test_cli_writes_new_report_and_fail_closed(self):
        data = inputs(2000, 5000)
        data[1]["status"] = "BLOCKED"
        with tempfile.TemporaryDirectory() as work:
            args = []
            for name, row in zip(("clock-before","windows-during","owner-window","clock-after"), data):
                path = Path(work) / name
                path.write_text(json.dumps(row), encoding="utf-8")
                args.extend(["--"+name, str(path)])
            result = Path(work) / "result"
            args.extend(["--output", str(result)])
            self.assertEqual(c.main(args),1)
            first = result.read_bytes()
            self.assertEqual(json.loads(first)["reason"], "windows-during-not-observed")
            self.assertEqual(c.main(args),2)
            self.assertEqual(result.read_bytes(),first)

if __name__ == "__main__":
    unittest.main()
