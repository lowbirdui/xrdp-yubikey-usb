import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

from unittest.mock import patch

import fedora_inventory
from acceptance import Invalid, evaluate, header, main
from cases import ACTORS, PLASMA, STAGES, SURFACES, XFCE, matrix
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


def plasma_manifest():
    run = manifest()
    run.update(schema=2, platform=PLASMA, xrdp_package={
        "nevra": "xrdp-plasma-lab-0:0.10.80-2.fc45.x86_64", "sha256": "3" * 64})
    del run["systems"]["xorgxrdp"]
    run["systems"].update(kernel="7.3.9-300.fc45.x86_64", xrdp="0.10.80-2.fc45",
                          kwin="6.8.4", plasma_workspace="6.8.4", pipewire="1.6.12")
    for stage, release in (("initial", 1), ("update", 2)):
        run["stages"][stage]["package"]["nevra"] = f"yubirdp-plasma-0:0.2.0-{release}.fc45.x86_64"
    return run


def desktop_facts(run):
    return dict(matrix(PLASMA)["initial.desktop"][2], xrdp_package=dict(run["xrdp_package"]),
                versions={k: run["systems"][k] for k in
                          ("fedora", "kernel", "kwin", "plasma_workspace", "xrdp", "pipewire")})


class Acceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.run = manifest()

    def save(self, platform=XFCE):
        (self.root / "run.json").write_text(json.dumps(self.run), encoding="utf-8")
        return evaluate(self.root, platform)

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
        self.assertEqual(self.save()["cases"][case]["status"], "FAIL")
        facts["surfaces"]["hidraw"].update(discovered=2, owner_success=2, foreign_denied=2)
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

    def test_inventory_preserves_xfce_and_exposes_matching_plasma_versions(self):
        packages = {"xrdp-plasma-lab": "0.10.80-2.fc45", "kwin": "6.8.4-1.fc45",
                    "plasma-workspace": "6.8.4-1.fc45", "pipewire": "1.6.12-1.fc45",
                    "yubirdp-plasma": "0.2.0-2.fc45"}

        def observe(args, **kwargs):
            command = args[0]
            if command == "rpm":
                key = args[-1]
                value = "45" if args[1] == "-E" else f"{key}-{packages.get(key,'1.2-1.fc45')}.x86_64"
            else:
                value = {"systemctl":"active", "getenforce":"Enforcing", "modinfo":"vhci_hcd"}[command]
            return fedora_inventory.subprocess.CompletedProcess(args, 0, stdout=value)

        def capture(*extra):
            with patch.object(fedora_inventory.platform, "system", return_value="Linux"), \
                    patch.object(fedora_inventory.platform, "release", return_value="7.3.9-300.fc45.x86_64"), \
                    patch.object(fedora_inventory.subprocess, "run", side_effect=observe), \
                    patch.object(Path, "iterdir", return_value=[]), \
                    patch.object(sys, "argv", ["fedora_inventory.py", *extra]), \
                    patch.object(sys, "stdout", io.StringIO()) as output:
                code = fedora_inventory.main()
                return code, json.loads(output.getvalue())

        code, old = capture()
        self.assertEqual(code, 0)
        self.assertEqual(set(old["packages"]), {"xrdp", "xorgxrdp", "xfce4-session"})
        self.assertNotIn("platform", old)
        code, desktop = capture("--platform", PLASMA)
        self.assertEqual(code, 0)
        self.assertEqual(desktop["versions"], desktop_facts(plasma_manifest())["versions"])
        self.assertEqual(set(desktop["packages"]), set(packages))
        self.assertIn("yubirdp-plasma@3.service", desktop["active"])
        packages["kwin"] = "unknown"
        code, incomplete = capture("--platform", PLASMA)
        self.assertEqual(code, 1)
        self.assertIsNone(incomplete["versions"]["kwin"])
        self.assertEqual(incomplete["status"], "INCOMPLETE")

    def test_required_directions_each_stage(self):
        cases = matrix()
        for s in ("initial", "reboot", "update", "final"):
            self.assertEqual(6, sum(k.startswith(s + ".isolation.") for k in cases))
        self.assertEqual(18, sum(k.startswith("final.recover.") and ".isolation." in k for k in cases))

    def test_platform_selection_preserves_all_existing_cases(self):
        baseline = matrix()
        self.assertEqual(baseline, matrix(XFCE))
        with self.assertRaises(ValueError):
            matrix("automatic")
        plasma = matrix(PLASMA)
        self.assertEqual(set(plasma), set(baseline))
        for case, (stage, kind, expected) in baseline.items():
            if not case.endswith(".desktop"):
                self.assertEqual(plasma[case], (stage, kind, expected))
                continue
            self.assertEqual(expected["distinct_xfce_desktops"], 3)
            self.assertNotIn("distinct_xfce_desktops", plasma[case][2])
            self.assertEqual(plasma[case][2]["distinct_plasma_wayland_desktops"], 3)
            for key, value in expected.items():
                if key != "distinct_xfce_desktops":
                    self.assertEqual(plasma[case][2][key], value)

    def test_platform_manifest_is_never_guessed(self):
        self.put("initial.desktop", matrix()["initial.desktop"][2])
        self.assertEqual(self.save()["cases"]["initial.desktop"]["status"], "PASS")
        self.assertEqual(self.save(PLASMA)["cases"]["initial.desktop"]["status"], "BLOCKED")
        self.run = plasma_manifest()
        self.put("initial.desktop", desktop_facts(self.run), platform=PLASMA)
        self.assertEqual(self.save()["cases"]["initial.desktop"]["status"], "BLOCKED")
        self.run["platform"] = XFCE
        self.assertEqual(self.save(PLASMA)["cases"]["initial.desktop"]["reason"], "platform-mismatch")

    def test_plasma_desktop_needs_version_proof_in_each_phase(self):
        self.run = plasma_manifest()
        for stage in ("initial", "reboot", "update", "final"):
            self.put(stage + ".desktop", desktop_facts(self.run), platform=PLASMA)
        report = self.save(PLASMA)
        for stage in ("initial", "reboot", "update", "final"):
            self.assertEqual(report["cases"][stage + ".desktop"]["status"], "PASS")
        self.assertFalse(report["release"])
        self.assertEqual(report["cases"]["final.parallel"]["status"], "BLOCKED")
        for bad in ("kwin", "missing", "foreign", "processes", "xfce"):
            facts = desktop_facts(self.run)
            if bad == "kwin":
                facts["versions"]["kwin"] = "6.8.3"
            elif bad == "missing":
                del facts["versions"]["plasma_workspace"]
            elif bad == "foreign":
                facts["xrdp_package"]["sha256"] = "4" * 64
            elif bad == "processes":
                facts["distinct_kwin_processes"] = 2
            else:
                facts = matrix()["initial.desktop"][2]
            with self.subTest(bad=bad):
                self.put("final.desktop", facts, platform=PLASMA)
                self.assertEqual(self.save(PLASMA)["cases"]["final.desktop"]["status"], "FAIL")

    def test_missing_or_unrelated_platform_versions_block_all_cases(self):
        for field in ("kwin", "plasma_workspace", "pipewire", "xrdp", "fedora", "kernel"):
            with self.subTest(missing=field):
                run = plasma_manifest()
                del run["systems"][field]
                with self.assertRaises(Invalid):
                    header(run, matrix(PLASMA), PLASMA)
        for key, replacement in (("kwin", "unknown"), ("pipewire", {}), ("xrdp", "0.10.80-1.fc45"),
                                 ("fedora", "46")):
            with self.subTest(key=key):
                run = plasma_manifest()
                run["systems"][key] = replacement
                with self.assertRaises(Invalid):
                    header(run, matrix(PLASMA), PLASMA)
        for bad in ("xrdp", "digest", "usb", "epoch"):
            run = plasma_manifest()
            if bad == "xrdp":
                run["xrdp_package"]["nevra"] = "xrdp-0:0.10.80-2.fc45.x86_64"
            elif bad == "digest":
                del run["xrdp_package"]["sha256"]
            elif bad == "usb":
                for stage in ("initial", "update"):
                    pkg = run["stages"][stage]["package"]
                    pkg["nevra"] = pkg["nevra"].replace("yubirdp-plasma", "yubirdp-pilot")
            else:
                run["stages"]["initial"]["package"]["nevra"] = "yubirdp-plasma-0.2.0-2.fc45.x86_64"
            with self.subTest(bad=bad), self.assertRaises(Invalid):
                header(run, matrix(PLASMA), PLASMA)

    def test_plasma_rejects_relabelled_records_and_cli_fails_incomplete_runs(self):
        self.run = plasma_manifest()
        facts = matrix()["reboot.boot"][2]
        self.put("reboot.boot", facts)
        self.assertEqual(self.save(PLASMA)["cases"]["reboot.boot"]["status"], "FAIL")
        self.put("reboot.boot", facts, platform=XFCE)
        self.assertEqual(self.save(PLASMA)["cases"]["reboot.boot"]["reason"], "record-platform")
        self.put("reboot.boot", facts, platform=PLASMA)
        self.save(PLASMA)
        args = ["acceptance.py", str(self.root), "--platform", PLASMA, "--json"]
        with patch.object(sys, "argv", args), patch.object(sys, "stdout", io.StringIO()) as output:
            self.assertEqual(main(), 1)
            report = json.loads(output.getvalue())
        self.assertEqual(report["platform"], PLASMA)
        self.assertEqual(report["schema"], 2)
        self.assertEqual(report["cases"]["reboot.boot"]["status"], "PASS")
        self.assertFalse(report["release"])

    def test_plasma_only_accepts_a_numeric_upgrade(self):
        run = plasma_manifest()
        for before in ("0.2.0-999", "0.2.0-02", "0.3.0-1", "0.2.1-1", "0.2.0-2.1"):
            run["stages"]["initial"]["package"]["nevra"] = f"yubirdp-plasma-0:{before}.fc45.x86_64"
            with self.subTest(before=before), self.assertRaisesRegex(Invalid, "no-package-upgrade"):
                header(run, matrix(PLASMA), PLASMA)
        run["stages"]["initial"]["package"]["nevra"] = "yubirdp-plasma-0:0.2.0-9.fc45.x86_64"
        run["stages"]["update"]["package"]["nevra"] = "yubirdp-plasma-0:0.2.0-10.fc45.x86_64"
        header(run, matrix(PLASMA), PLASMA)

    def test_approved_device_and_all_measured_interfaces_on_both_desktops(self):
        full = ["00:03:01:01", "01:03:00:00", "02:0b:00:00"]
        for platform in (PLASMA, XFCE):
            self.run = plasma_manifest() if platform == PLASMA else manifest()
            options = {"platform": PLASMA} if platform == PLASMA else {}
            for product, result in (("1050:0001", "FAIL"), ("1050:0407", "PASS")):
                facts = dict(matrix(platform)["setup.platform"][2], vid_pid=product)
                self.put("setup.platform", facts, **options)
                self.assertEqual(self.save(platform)["cases"]["setup.platform"]["status"], result)
            for declared, used, result in ((full[:1], full[:1], "FAIL"), (full, full[:1], "FAIL"),
                                           (full, full, "PASS")):
                facts = dict(owner="A", authenticated_connections=1, windows=declared,
                             fedora=declared, used=used)
                self.put("final.usb.A", facts, **options)
                self.assertEqual(self.save(platform)["cases"]["final.usb.A"]["status"], result)

    def test_locked_session_must_release_and_recover_its_key(self):
        self.run = plasma_manifest()
        case = "final.cycle.B.lock"
        facts = dict(matrix(PLASMA)[case][2])
        for bad in (dict(remaining_old_bindings=1), dict(usable_old_handles_after=1),
                    dict(new_bindings_while_locked=1), dict(successful_new_owner_operations_after_unlock=0), {}):
            self.put(case, dict(facts, **bad), platform=PLASMA)
            self.assertEqual(self.save(PLASMA)["cases"][case]["status"], "FAIL" if bad else "PASS")

    def inventory(self, inventory_id, readers=(), services=(), exit_code=0, **changes):
        stage = self.run["stages"][inventory_id.split(".")[0]]
        record = dict(id=inventory_id, run=self.run["run"], platform=PLASMA, commit=self.run["commit"],
                      package=stage["package"], at=stage["start"], status="MEASURED", facts={
                          "pcsc": dict(method="pcsc-readers", exit=exit_code, targets=readers),
                          "services": dict(method="system-and-user-services", exit=0, targets=services)})
        record.update(changes)
        data = json.dumps(record).encode()
        digest = hashlib.sha256(data).hexdigest()
        folder = self.root / "records"
        folder.mkdir(exist_ok=True)
        (folder / (digest + ".json")).write_bytes(data)
        return digest

    def test_plasma_requires_inventory_for_empty_and_populated_surfaces(self):
        self.run = plasma_manifest()
        case = "initial.isolation.B.C"
        counts = dict(usb=1, hidraw=2, input=1, services=0, pcsc=0, app=1)
        facts = dict(visitor="B", owner="C", foreign_automatic_grants=0, surfaces={
            k: dict(discovered=v, owner_success=v, foreign_denied=v, foreign_success=0)
            for k, v in counts.items()})

        def verify(expected, digest=None):
            if digest is not None:
                facts["inventory_sha256"] = digest
            self.put(case, facts, platform=PLASMA)
            row = self.save(PLASMA)["cases"][case]
            self.assertEqual(row["status"], expected, row["reason"])

        key = "initial.inventory.C"
        verify("BLOCKED")
        verify("BLOCKED", "f"*64)
        verify("FAIL", self.inventory(key, exit_code=1))
        verify("FAIL", self.inventory(key, status="SKIP"))
        verify("FAIL", self.inventory(key, commit="0"*40))
        verify("FAIL", self.inventory(key, at="2025-01-01T01:00:00Z"))
        verify("FAIL", self.inventory("initial.inventory.A"))
        verify("FAIL", self.inventory(key, readers=["R1"]))
        verify("FAIL", self.inventory(key, services=["S1"]))
        verify("PASS", self.inventory(key))
        facts["surfaces"]["pcsc"].update(discovered=2, owner_success=2, foreign_denied=2)
        verify("FAIL", self.inventory(key))
        verify("FAIL", self.inventory(key, readers=["R1", "R1"]))
        digest = self.inventory(key, readers=["R1", "R2"])
        verify("PASS", digest)
        (self.root / "records" / (digest + ".json")).write_bytes(b"{}")
        verify("FAIL", digest)

    def test_plasma_both_visitors_must_share_one_inventory_per_phase_and_owner(self):
        self.run = plasma_manifest()
        counts = dict(usb=1, hidraw=2, input=1, services=1, pcsc=0, app=1)
        surfaces = {k: dict(discovered=v, owner_success=v, foreign_denied=v, foreign_success=0)
                    for k, v in counts.items()}
        for prefix in ("initial", "final.recover.A"):
            inventory_id = prefix + ".inventory.C"
            original = self.inventory(inventory_id, services=["S1"])
            changed = self.inventory(inventory_id, services=["S2"])
            cases = [f"{prefix}.isolation.{visitor}.C" for visitor in ("A", "B")]
            for second in (changed, original):
                for case, visitor, digest in zip(cases, ("A", "B"), (original, second)):
                    facts = dict(visitor=visitor, owner="C", foreign_automatic_grants=0,
                                 surfaces=surfaces, inventory_sha256=digest)
                    self.put(case, facts, platform=PLASMA)
                report = self.save(PLASMA)
                for case in cases:
                    row = report["cases"][case]
                    if second == changed:
                        self.assertEqual((row["status"], row["reason"]), ("FAIL", "conflicting-inventory"))
                    else:
                        self.assertEqual(row["status"], "PASS")
                if prefix != "initial":
                    self.assertEqual(report["cases"]["initial.isolation.A.C"]["status"], "PASS")

    def test_plasma_all_nodes_required_even_when_remaining_counts_match(self):
        self.run = plasma_manifest()
        case = "final.recover.A.isolation.B.C"
        for key, n in (("hidraw", 1), ("input", 0), ("usb", 2), ("pcsc", 0), ("services", 1)):
            counts = dict(usb=1, hidraw=2, input=1, services=0, pcsc=0, app=1)
            counts[key] = n
            facts = dict(visitor="B", owner="C", foreign_automatic_grants=0, surfaces={
                k: dict(discovered=v, owner_success=v, foreign_denied=v, foreign_success=0)
                for k, v in counts.items()})
            facts["inventory_sha256"] = self.inventory("final.recover.A.inventory.C",
                                                        services=["S1"] if counts["services"] else [])
            self.put(case, facts, platform=PLASMA)
            expected = "PASS" if key in ("services", "pcsc") else "FAIL"
            with self.subTest(key=key):
                self.assertEqual(self.save(PLASMA)["cases"][case]["status"], expected)


if __name__ == "__main__":
    unittest.main()
