import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from unittest.mock import patch

from acceptance import Invalid, evaluate, header
from cases import ACTORS, STAGES, SURFACES, matrix
from fedora_inventory import usb_inventory


def manifest():
    versions = {a: "1.2" for a in ACTORS}
    initial = {"nevra": "usb-test-0:1.0-1.fc45.x86_64", "sha256": "1" * 64}
    final = {"nevra": "usb-test-0:1.1-1.fc45.x86_64", "sha256": "2" * 64}
    return {
        "schema": 1, "run": "7ff1938b-d975-4237-81dd-500484a02abc", "commit": "a" * 40,
        "systems": {"windows_builds": versions, "mstsc_versions": versions, "fedora": "45",
                    "kernel": "test", "xrdp": "test", "xorgxrdp": "test", "app": "fixture",
                    "key_models": versions, "firmwares": versions},
        "stages": {s: {"start": f"2025-01-0{i}T00:00:00Z", "end": f"2025-01-0{i}T23:00:00Z",
                       "package": p} for i, (s, p) in enumerate(zip(
                           STAGES, [None, initial, initial, final, None, final]), 1)}, "records": {},
    }


class Acceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.run = manifest()

    def save(self):
        (self.root / "run.json").write_text(json.dumps(self.run), encoding="utf-8")
        return evaluate(self.root)

    def put(self, case, facts, **changes):
        stage = self.run["stages"][case.split(".")[0]]
        item = {"id": case, "run": self.run["run"], "commit": self.run["commit"],
                "package": stage["package"], "at": stage["end"], "status": "MEASURED", "facts": facts}
        item.update(changes)
        data = json.dumps(item).encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        records = self.root / "records"
        records.mkdir(exist_ok=True)
        (records / (digest + ".json")).write_bytes(data)
        self.run["records"][case] = digest

    def test_missing_and_partial_are_blocked(self):
        report = evaluate(self.root)
        self.assertFalse(report["release"])
        self.assertTrue(all(v["status"] == "BLOCKED" for v in report["cases"].values()))
        case = "reboot.boot"
        self.put(case, {"guest_boot_id_changed": 1, "successful_guest_boots": 1})
        partial = self.save()
        self.assertEqual(partial["cases"][case]["status"], "PASS")
        self.assertFalse(partial["release"])

    def test_no_checkbox_pass_or_wrong_build(self):
        case = "reboot.boot"
        self.put(case, {}, status="PASS")
        self.assertEqual(self.save()["cases"][case]["status"], "FAIL")
        self.put(case, {}, status="SKIP", commit="0" * 40)
        self.assertEqual(self.save()["cases"][case]["reason"], "record-scope")

    def test_record_tampering(self):
        self.put("reboot.boot", {}, status="SKIP")
        path = next((self.root / "records").iterdir())
        path.write_bytes(b"{}")
        self.assertEqual(self.save()["cases"]["reboot.boot"]["reason"], "record-hash-mismatch")

    def test_duplicate_keys(self):
        (self.root / "run.json").write_text('{"run":0,"run":1}', encoding="utf-8")
        self.assertEqual(evaluate(self.root)["cases"]["reboot.boot"]["reason"], "duplicate-json-key")

    def test_missing_package_update(self):
        self.run["stages"]["initial"]["package"]["nevra"] = self.run["stages"]["final"]["package"]["nevra"]
        with self.assertRaises(Invalid):
            header(self.run, matrix())

    def test_update_of_an_unrelated_package_fails(self):
        self.run["stages"]["update"]["package"]["nevra"] = "unrelated-utils-0:1.1-1.fc45.x86_64"
        with self.assertRaisesRegex(Invalid, "changed-package-name-or-arch"):
            header(self.run, matrix())

    def test_denials_require_owner_and_present_mandatory_nodes(self):
        case = "final.isolation.A.B"
        counter = dict(discovered=1, owner_success=1, foreign_denied=1, foreign_success=0)
        facts = dict(visitor="A", owner="B", foreign_automatic_grants=0,
                     surfaces={s: dict(counter) for s in SURFACES})
        self.put(case, facts)
        self.assertEqual(self.save()["cases"][case]["status"], "PASS")
        facts["surfaces"]["usb"]["owner_success"] = 0
        self.put(case, facts)
        self.assertEqual(self.save()["cases"][case]["status"], "FAIL")
        facts["surfaces"]["usb"] = dict.fromkeys(counter, 0)
        self.put(case, facts)
        self.assertEqual(self.save()["cases"][case]["status"], "FAIL")

    def test_parallel_overlap_measured_on_one_clock(self):
        case = "final.parallel"
        ops = {a: {"start": i, "end": i + 3, "accepted_identity": a, "application": "fixture"}
               for i, a in enumerate(ACTORS)}
        facts = dict(timebase="single-monotonic-us", operations=ops)
        self.put(case, facts)
        self.assertEqual(self.save()["cases"][case]["status"], "PASS")
        ops["C"]["start"] = 3
        self.put(case, facts)
        self.assertEqual(self.save()["cases"][case]["reason"], "no-parallel-overlap")

    def test_denied_foreign_access_not_a_bool_counter(self):
        case = "final.binding.wrong-ipc-peer"
        facts = dict(matrix()[case][2])
        facts["denied_attempts"] = True
        self.put(case, facts)
        self.assertEqual(self.save()["cases"][case]["status"], "FAIL")

    def test_nongrant_status_retained(self):
        for status in ("SKIP", "BLOCKED", "FAIL"):
            self.put("reboot.boot", {}, status=status)
            report = self.save()
            self.assertFalse(report["release"])
            self.assertEqual(report["cases"]["reboot.boot"]["status"], status)

    def test_sysfs_yubico_inventory(self):
        node = self.root / "1-1"
        node.mkdir()
        (node / "idVendor").write_text("1050")
        (node / "idProduct").write_text("0407")
        # Windows filesystems reserve the colon used in Linux interface names.
        intf = self.root / "interface-files"
        intf.mkdir()
        for f, v in zip(("bInterfaceNumber", "bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"),
                        ("00", "03", "01", "01")):
            (intf / f).write_text(v)
        class Interface:
            name = "1-1:1.0"

            def __truediv__(self, filename):
                return intf / filename

        with patch.object(Path, "iterdir", return_value=iter([node, Interface()])):
            self.assertEqual(usb_inventory(self.root)["yubico"][0]["interfaces"], ("00:03:01:01",))

    def test_required_directions_each_stage(self):
        cases = matrix()
        for s in ("initial", "reboot", "update", "final"):
            self.assertEqual(6, sum(k.startswith(s + ".isolation.") for k in cases))
        self.assertEqual(18, sum(k.startswith("final.recover.") and ".isolation." in k for k in cases))


if __name__ == "__main__":
    unittest.main()