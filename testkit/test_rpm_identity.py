import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import rpm_identity as identity
from rpm_identity import delivery, rpm, verify_files


def result(flags, *, rc=1, stderr=""):
    return SimpleNamespace(returncode=rc, stdout=flags, stderr=stderr)


class FileVerification(unittest.TestCase):
    rows = "alpha 11001\nbeta 11002\ngamma 11003"

    def test_plasma_exception_requires_exact_path_and_flags(self):
        changes = "S.5....T.  c /etc/yubirdp-plasma/accounts\n"
        verify_files(result(changes), True, platform=identity.PLASMA)
        with self.assertRaises(ValueError):
            verify_files(result(changes), True)
        with self.assertRaises(ValueError):
            verify_files(result(changes), False, platform=identity.PLASMA)
        for invalid in ("SM5....T.", "S.5..U.T.", "S.5...GT.", "S.5.L..T.", "S.5....TP"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify_files(result(invalid + changes[9:]), True, platform=identity.PLASMA)
        for bad in (changes.replace("plasma/accounts", "pilot/account"), changes * 2,
                    changes.rstrip() + ".bak\n", changes + "S.5....T.    /usr/bin/test\n"):
            with self.assertRaises(ValueError):
                verify_files(result(bad), True, platform=identity.PLASMA)

    def test_account_policy_and_reverse_lookup(self):
        users = {name: SimpleNamespace(pw_name=name, pw_uid=11001+i, pw_gid=11001+i,
                                       pw_shell="/bin/sh") for i, name in enumerate(("alpha", "beta", "gamma"))}
        lookup = {u.pw_uid: u for u in users.values()}
        pwd = SimpleNamespace(getpwnam=users.__getitem__, getpwuid=lookup.__getitem__)
        grp = SimpleNamespace(getgrnam=lambda _: SimpleNamespace(gr_gid=10))
        with patch.dict(sys.modules, {"pwd": pwd, "grp": grp}), \
                patch.object(os, "getgrouplist", create=True, return_value=[11001]) as groups:
            identity.validate_accounts("alpha", identity.XFCE)
            identity.validate_accounts(self.rows, identity.PLASMA)
            for bad in ("alpha", self.rows+"\n", self.rows.replace("beta", "alpha"),
                        self.rows.replace("11002", "11002 "), self.rows.replace("11002", "11003"),
                        self.rows.replace("beta 11002", "alpha 11001")):
                with self.assertRaises(ValueError):
                    identity.validate_accounts(bad, identity.PLASMA)
            lookup[11001] = users["beta"]
            with self.assertRaises(ValueError):
                identity.validate_accounts(self.rows, identity.PLASMA)
            lookup[11001] = users["alpha"]
            groups.return_value = [10]
            with self.assertRaises(ValueError):
                identity.validate_accounts(self.rows, identity.PLASMA)

    def test_exact_package_header_and_noreplace_flag(self):
        path = Path(__file__)
        key = "yubirdp-plasma\tyubirdp-plasma-0:0.2.0-2.fc45.x86_64\t" + "1"*64
        allowed = result("S.5....T.  c /etc/yubirdp-plasma/accounts\n")
        flags = "/etc/yubirdp-plasma/accounts\t17"
        with patch.object(identity, "delivery", return_value=(key, "2"*64)) as supplied, \
                patch.object(identity, "rpm") as rpm_read, patch.object(identity, "query", return_value=allowed), \
                patch.object(identity, "configured_account") as configured:
            rpm_read.side_effect = [key, flags]
            observed = identity.identify(path, self.rows, platform=identity.PLASMA)
            self.assertEqual(observed, dict(nevra=key.split("\t")[1], sha256="2"*64))
            configured.assert_called_once_with(self.rows, platform=identity.PLASMA)
            for bad in (flags[:-1], "", flags+"\n"+flags):
                rpm_read.side_effect = [key, bad]
                with self.assertRaises(ValueError):
                    identity.identify(path, self.rows, platform=identity.PLASMA)
            other = key.replace("yubirdp-plasma", "xrdp-plasma-lab")
            supplied.return_value = (other, "3"*64)
            rpm_read.side_effect = [other]
            with self.assertRaises(ValueError):
                identity.identify(path, self.rows, platform=identity.PLASMA)
            configured.assert_called_once()

    def test_plasma_stdin_has_no_implicit_profile_or_account_output(self):
        for option in ([], ["--platform", identity.PLASMA]):
            args = ["rpm_identity.py", "sample.rpm", "--plasma-accounts-stdin", *option]
            with patch.object(sys, "argv", args), patch.object(sys, "stdout", io.StringIO()) as out, \
                    patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO((self.rows+"\n").encode()))), \
                    patch.object(identity, "identify", side_effect=ValueError("alpha")) as check:
                self.assertEqual(identity.main(), 1)
                self.assertEqual(json.loads(out.getvalue())["status"], "BLOCKED")
                self.assertNotIn("alpha", out.getvalue())
                if option:
                    check.assert_called_once_with(Path("sample.rpm"), self.rows, platform=identity.PLASMA)
                else:
                    check.assert_not_called()

    @unittest.skipUnless(hasattr(os, "O_DIRECTORY") and hasattr(os, "listxattr"), "Linux")
    def test_configured_file_enforces_exact_order_mode_and_link_count(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "accounts"
            path.write_bytes((self.rows + "\n").encode())
            path.chmod(0o600)
            real = os.fstat

            def synthetic_root(fd):
                info = real(fd)
                return SimpleNamespace(st_uid=0, st_gid=0, st_dev=info.st_dev, st_ino=info.st_ino,
                                       st_size=info.st_size, st_ctime_ns=info.st_ctime_ns,
                                       st_nlink=info.st_nlink, st_mode=info.st_mode)

            with patch.object(identity, "ACCOUNTS", path), patch.object(os, "fstat", synthetic_root), \
                    patch.object(identity, "validate_accounts"):
                identity.configured_account(self.rows, platform=identity.PLASMA)
                with self.assertRaises(ValueError):
                    identity.configured_account("\n".join(reversed(self.rows.splitlines())), platform=identity.PLASMA)
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    identity.configured_account(self.rows, platform=identity.PLASMA)
                path.chmod(0o600)
                os.link(path, path.parent / "other")
                with self.assertRaises(ValueError):
                    identity.configured_account(self.rows, platform=identity.PLASMA)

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
