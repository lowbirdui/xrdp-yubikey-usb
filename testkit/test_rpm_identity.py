import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from rpm_identity import delivery, rpm, verify_files


def result(flags, *, rc=1, stderr=""):
    return SimpleNamespace(returncode=rc, stdout=flags, stderr=stderr)


class FileVerification(unittest.TestCase):
    @unittest.skipUnless(shutil.which("rpmbuild") and Path("/proc/self/fd").is_dir(),
                         "requires a Fedora RPM builder")
    def test_native_digest_rejects_damaged_payload_with_valid_header(self):
        with tempfile.TemporaryDirectory() as work:
            top = Path(work)
            (top / "SOURCES").mkdir()
            payload = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(512))
            (top / "SOURCES/sample.bin").write_bytes(payload)
            spec = top / "sample.spec"
            spec.write_text("""Name: pkg-digest-test
Version: 1
Release: 1
Summary: Local verification fixture
License: MIT
BuildArch: noarch
Source0: sample.bin
%description
Private RPM verification fixture.
%install
install -Dm0644 %{SOURCE0} %{buildroot}/usr/share/pkg-digest-test/sample.bin
%files
/usr/share/pkg-digest-test/sample.bin
""", encoding="ascii")
            subprocess.run(["rpmbuild", "--define", f"_topdir {top}", "-bb", str(spec)],
                           check=True, capture_output=True, timeout=60)
            original = next((top / "RPMS").rglob("*.rpm"))
            fmt = "%{NAME}-%{VERSION}-%{RELEASE}"
            package = original.read_bytes()
            identity, digest = delivery(original, fmt)
            self.assertEqual(digest, hashlib.sha256(package).hexdigest())
            damaged = bytearray(package)
            damaged[-32] ^= 1
            for name, body in (("flipped.rpm", damaged), ("short.rpm", package[:-1024])):
                other = top / name
                other.write_bytes(body)
                self.assertEqual(rpm("-qp", "--qf", fmt, "--", str(other)), identity)
                with self.assertRaises(ValueError):
                    delivery(other, fmt)

    def test_strict_and_active_config(self):
        verify_files(result("", rc=0), False)
        changed = result("S.5....T.  c /etc/yubirdp-pilot/account\n")
        verify_files(changed, True)
        with self.assertRaises(ValueError):
            verify_files(changed, False)

    def test_config_exceptions_are_confined(self):
        expected = "/etc/yubirdp-pilot/account"
        for flags in ("SM5....T.", "S.5..U.T.", "S.5...GT.", "S.5.L..T.", "?.5....T."):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                verify_files(result(f"{flags}  c {expected}\n"), True)
        for findings in ("missing   c " + expected, "S.5....T.    " + expected,
                         "S.5....T.  c " + expected + ".other",
                         "S.5....T.  c " + expected + "\nS.5....T.    /usr/bin/test"):
            with self.subTest(findings=findings), self.assertRaises(ValueError):
                verify_files(result(findings + "\n"), True)
        with self.assertRaises(ValueError):
            verify_files(result("S.5....T.  c " + expected, stderr="additional verification failure"), True)
