"""Quellpakete im Speicher prüfen, ohne Git, RPM-Bau oder Ausgabedateien."""
from contextlib import nullcontext
import io
from pathlib import Path
import sys
import tarfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_archive as archive


def build_bytes(profile):
    buffer = io.BytesIO()
    target = Mock()
    target.open.return_value = nullcontext(buffer)
    count = archive.build(profile, target)
    target.open.assert_called_once_with("xb")
    return count, buffer.getvalue()


class ArchiveTest(unittest.TestCase):
    def test_license_and_attribution(self):
        for profile in (archive.XFCE, archive.PLASMA):
            with self.subTest(profile=profile):
                files = archive.sources(profile)
                self.assertIn(b"Version 2.0, January 2004", files["backend/LICENSE"])
                self.assertIn(b"Cong Zhang", files["backend/NOTICE"])
                self.assertIn(b"b156e51b6e6528a23bb622ca8ae46b75b3924f7e", files["backend/NOTICE"])
                spec = ("packaging/pilot/yubirdp-pilot.spec" if profile == archive.XFCE
                        else "mehrplatz/yubirdp-plasma.spec")
                lines = (archive.ROOT / spec).read_text(encoding="utf-8").splitlines()
                self.assertEqual([s.split() for s in lines if s.startswith("License:")],
                                 [["License:", "Apache-2.0"]])
                self.assertIn("%license backend/LICENSE backend/NOTICE", lines)
                if profile == archive.PLASMA:
                    for path, data in files.items():
                        if path.startswith("filter/"):
                            self.assertIn(b"SPDX-License-Identifier: Apache-2.0", data.splitlines()[0])
                    self.assertIn(b'SEC("license") = "Apache-2.0";', files["filter/slot.bpf.c"])

    def test_profiles(self):
        for profile in (archive.XFCE, archive.PLASMA):
            with self.subTest(profile=profile):
                count, data = build_bytes(profile)
                self.assertEqual((count, data), build_bytes(profile))
                self.assertEqual(count, archive.build(profile))
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                    members = tar.getmembers()
                    self.assertTrue(all(m.isfile() and m.mode == 0o644 and m.size > 0
                                        and m.name.startswith(profile + "/") for m in members))
                    files = {m.name.split("/", 1)[1]: tar.extractfile(m).read() for m in members}
                self.assertEqual(len(files), count)
                self.assertFalse(any(name.endswith(".spec") for name in files))
                for directory in ("pilot", "transport", "backend"):
                    tests = {f"{directory}/{p.name}" for p in (archive.ROOT / directory).glob("test_*.py")}
                    self.assertTrue(tests and tests <= files.keys())
                for name in ("supervisor", "guard", "origin", "locker_client"):
                    self.assertIn(f"pilot/{name}.py", files)
                if profile == archive.XFCE:
                    self.assertIn("pilot/launch.py", files)
                    self.assertIn("packaging/pilot/yubirdp-pilot.service", files)
                    self.assertNotIn("launch.py", files)
                    self.assertFalse(any(f.startswith("plasma/") for f in files))
                else:
                    self.assertTrue({"launch.py", "plasma/broker.py", "laborlauf.sh",
                                     "pruefe_kernel.py", "test_diagnose.py",
                                     "testkit/rpm_identity.py", "testkit/fedora_inventory.py"} <= files.keys())
                    self.assertNotIn("pilot/launch.py", files)
                    self.assertFalse(any(f.startswith("mehrplatz/") for f in files))
                for name, body in files.items():
                    base = archive.ROOT
                    if profile == archive.PLASMA and not name.startswith(("pilot/", "transport/", "backend/", "testkit/")):
                        base = base / "mehrplatz"
                    expected = (base / name).read_bytes().replace(b"\r\n", b"\n")
                    self.assertNotIn(b"\r\n", body, name)
                    self.assertEqual(body, expected, name)

    def test_one_shared_runtime_without_channel_test_peers(self):
        packages = [archive.sources(profile) for profile in (archive.XFCE, archive.PLASMA)]
        for path in ("pilot/supervisor.py", "pilot/worker.py", "pilot/vhci.py",
                     "transport/session_transport.py", "backend/usbip_backend.py"):
            self.assertEqual(packages[0][path], packages[1][path], path)
        for files in packages:
            self.assertNotIn("transport/check_chansrv.py", files)
            self.assertNotIn("transport/check_idle.py", files)

    def test_local_edit_reaches_both_profiles(self):
        read_bytes = Path.read_bytes
        edited = ("transport/session_transport.py", "backend/usbip_backend.py")

        def changed(path):
            if path.relative_to(archive.ROOT).as_posix() in edited:
                return b"# Teststand\r\n"
            return read_bytes(path)

        with patch.object(Path, "read_bytes", changed):
            for profile in (archive.XFCE, archive.PLASMA):
                files = archive.sources(profile)
                for name in edited:
                    self.assertEqual(files[name], b"# Teststand\n", name)

    def test_invalid_inputs_never_create_archive(self):
        target = Mock()
        for check in (patch.object(Path, "is_file", return_value=False),
                      patch.object(Path, "read_bytes", return_value=b""),
                      patch.object(Path, "resolve", return_value=archive.ROOT / "anderer-ort")):
            with check, self.assertRaises(ValueError):
                archive.build(archive.PLASMA, target)
        with self.assertRaises(ValueError):
            archive.build("anderes-profil", target)
        target.open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
