import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from pilot import compatible_operation, evaluate_pilot, METHODS, STEPS


class Pilot(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "records").mkdir()
        self.h = {"schema": 1, "run": "7ff1938b-d975-4237-81dd-500484a02abc",
                  "commit": "a" * 40, "systems": {k: "fixture" for k in (
                      "windows", "mstsc", "fedora", "kernel", "xrdp", "key_model", "firmware")},
                  "package": {"nevra": "xrdp-0:1.0-1.fc45.x86_64", "sha256": "1" * 64}, "records": {}}

    def snapshot(self, result="USABLE"):
        result_count = {} if result == "UNAVAILABLE" else {"bNumInterfaces": 3}
        return {"vid_pid": "1050:0407", **result_count, "interfaces": {
            "00:03:01:01": {"operation": "HID-feature-read", "result": result},
            "01:0b:00:00": {"operation": "CCID-slot-status", "result": result},
            "02:03:00:00": {"operation": "CTAP-getInfo", "result": result}}}

    def put(self, step, facts):
        record = {"run": self.h["run"], "commit": self.h["commit"], "package": self.h["package"],
                  "id": step, "status": "MEASURED", "at": f"2025-01-01T00:00:0{STEPS.index(step)}Z",
                  "facts": facts}
        raw = json.dumps(record).encode()
        digest = hashlib.sha256(raw).hexdigest()
        self.h["records"][step] = digest
        (self.root / "records" / (digest + ".json")).write_bytes(raw)
        (self.root / "pilot.json").write_text(json.dumps(self.h), encoding="utf-8")

    def populate(self):
        for step in ("windows-before", "windows-during", "windows-after"):
            self.put(step, self.snapshot("UNAVAILABLE" if step == "windows-during" else "USABLE"))
        self.put("channels", dict(protocol="MS-RDPEUSB", authenticated_owner="A", connection="C1",
                 generation=1, control_dvc_id=4, device_dvc_id=5, control_ready=True,
                 device_ready=True, accepted_offers=1, verified_ipc_peer=True, transport="mstsc-xrdp"))
        self.attached = dict(snapshot=self.snapshot(), owner="A", connection="C1", generation=1,
                             device_dvc_id=5, device_descriptor_bytes=18, config_descriptors_read=1,
                             test_keys_attached=1)
        self.put("fedora-attached", self.attached)
        self.put("disconnect", dict(connection="C1", generation=1, open_device_channels=0,
                 orphan_bindings=0, still_usable_old_handles=0, pending_transfers=0, test_keys_attached=0))

    def test_synthetic_complete_only(self):
        self.populate()
        self.assertTrue(evaluate_pilot(self.root)["pilot_pass"])
        self.assertFalse("release" in evaluate_pilot(self.root))

    def test_empty_pilot(self):
        self.assertFalse(evaluate_pilot(self.root)["pilot_pass"])

    def test_interface_missing_and_generation_mismatch(self):
        self.populate()
        self.attached["generation"] = 2
        self.put("fedora-attached", self.attached)
        self.assertEqual(evaluate_pilot(self.root)["cases"]["fedora-attached"]["reason"],
                         "connection-instance-mismatch")
        self.attached["generation"] = 1
        self.attached["snapshot"]["interfaces"].pop("01:0b:00:00")
        self.put("fedora-attached", self.attached)
        self.assertEqual(evaluate_pilot(self.root)["cases"]["fedora-attached"]["reason"],
                         "descriptor-interface-count")

    def test_hid_operation_cannot_prove_ccid(self):
        self.populate()
        wrong = self.snapshot()
        wrong["interfaces"]["01:0b:00:00"]["operation"] = "HID-feature-read"
        self.put("windows-before", wrong)
        self.assertEqual(evaluate_pilot(self.root)["cases"]["windows-before"]["reason"],
                         "operation-interface-class")

    def test_distinct_guest_ccid_operation_and_strict_windows_phase(self):
        self.populate()
        ccid = "01:0b:00:00"
        for step in ("windows-before", "windows-during", "windows-after"):
            snapshot = self.snapshot("UNAVAILABLE" if step == "windows-during" else "USABLE")
            snapshot["interfaces"][ccid]["operation"] = "PIV-getVersion"
            self.put(step, snapshot)
        report = evaluate_pilot(self.root)
        self.assertTrue(report["pilot_pass"])
        self.assertEqual(report["cases"]["fedora-attached"]["operations"][ccid],
                         {"windows": "PIV-getVersion", "fedora": "CCID-slot-status"})
        self.put("windows-during", self.snapshot("UNAVAILABLE"))
        report = evaluate_pilot(self.root)
        self.assertFalse(report["pilot_pass"])
        self.assertEqual(report["cases"]["windows-during"]["reason"],
                         "device-interface-or-operation-changed")

    def test_piv_version_requires_ccid(self):
        self.assertIn("PIV-getVersion", METHODS)
        self.assertTrue(compatible_operation("02:0b:00:00", "PIV-getVersion"))
        for desc in ("00:03:01:01", "01:03:00:00", "03:ff:00:00"):
            self.assertFalse(compatible_operation(desc, "PIV-getVersion"))

    def test_known_composite_mode_missing_fido(self):
        self.populate()
        before = self.snapshot()
        before["interfaces"].pop("02:03:00:00")
        before["bNumInterfaces"] = 2
        self.put("windows-before", before)
        self.assertEqual(evaluate_pilot(self.root)["cases"]["windows-before"]["reason"],
                         "interfaces-inconsistent-with-yubico-mode")

    def test_interface_numbers_must_be_unique(self):
        self.populate()
        before = self.snapshot()
        before["interfaces"]["00:03:00:00"] = before["interfaces"].pop("02:03:00:00")
        self.put("windows-before", before)
        self.assertEqual(evaluate_pilot(self.root)["cases"]["windows-before"]["reason"],
                         "duplicate-interface-number")

    def test_local_during_still_available(self):
        self.populate()
        self.put("windows-during", self.snapshot())
        self.assertEqual(evaluate_pilot(self.root)["cases"]["windows-during"]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()