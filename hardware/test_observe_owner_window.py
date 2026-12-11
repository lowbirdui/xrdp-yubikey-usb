"""Regression tests for timed, non-overwriting Fedora owner observations."""
import argparse
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import observe_owner_window as window


class OwnerWindowTests(unittest.TestCase):
    def test_slow_usb_calls_are_followed_by_the_full_pause(self):
        now = 0.0
        starts = []

        def observe():
            nonlocal now
            starts.append(now)
            now += 0.15
            return {"status": "PASS", "sequence": len(starts)}

        def sleep(seconds):
            nonlocal now
            self.assertEqual(seconds, 0.020)
            now += seconds

        with patch.object(window.time, "monotonic", lambda: now), patch.object(window.time, "sleep", sleep):
            report = window.collect(observe, 0.4, 0.020)
        self.assertEqual(len(starts), 3)
        for actual, expected in zip(starts, (0.0, 0.17, 0.34)):
            self.assertAlmostEqual(actual, expected)
        self.assertEqual([s["sequence"] for s in report["samples"]], [1, 2, 3])
        self.assertEqual((report["id"], report["status"], report["pause_s"]),
                         ("USB-OWNER-WINDOW", "PASS", 0.020))

    def test_missed_deadline_never_starts_an_extra_sample(self):
        with patch.object(window.time, "monotonic", side_effect=[0, 0.01, 1.01]), patch.object(window.time, "sleep"):
            report = window.collect(lambda: {"status": "PASS"}, 1, 0.02)
        self.assertEqual(len(report["samples"]), 1)

    def test_failure_retains_the_evidence_and_stops_the_series(self):
        for status in ("BLOCKED", "FAIL"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as folder:
                path = Path(folder, "run.json")
                samples = [{"status": "PASS"}, {"status": status, "reason": "device-changed"}]
                replies = iter(samples)
                result = window.record(path, lambda: next(replies), 10, 0.001)
                self.assertEqual(result, status)
                self.assertEqual(json.loads(path.read_bytes())["samples"], samples)
                self.assertEqual(list(path.parent.iterdir()), [path])

    def test_existing_or_concurrent_output_prevents_device_access(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder, "run.json")
            for reserved in (out, Path(folder, "run.json.collecting")):
                with self.subTest(name=reserved.name):
                    reserved.write_bytes(b"existing run")
                    with self.assertRaises(FileExistsError):
                        window.record(out, lambda: self.fail("device accessed"), 1, 0.02)
                    self.assertEqual(reserved.read_bytes(), b"existing run")
                    reserved.unlink()

    def test_competing_publisher_wins_without_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder, "run.json")

            def compete():
                out.write_bytes(b"another run")
                return {"status": "BLOCKED"}

            with self.assertRaises(FileExistsError):
                window.record(out, compete, 1, 0.02)
            self.assertEqual(out.read_bytes(), b"another run")
            self.assertEqual(list(out.parent.iterdir()), [out])

    def test_interruption_releases_name_without_publishing_a_partial_run(self):
        def interrupt():
            raise KeyboardInterrupt

        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(KeyboardInterrupt):
                window.record(Path(folder, "run.json"), interrupt, 1, 0.02)
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_duration_and_pause_must_be_finite_and_positive(self):
        for bad in ("nan", "inf", "0", "-1"):
            with self.subTest(value=bad), self.assertRaises(argparse.ArgumentTypeError):
                window.positive_seconds(bad)


if __name__ == "__main__":
    unittest.main()
