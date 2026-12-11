"""Prepare a fresh Fedora rpmbuild tree for the Xfce lock notification backport."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


PACKAGE = "xfce4-screensaver"
BASE_SRPM_SHA256 = "d6bd1ec8e6dc711291383647ad4a3195be353cd0a74bd4900f72786e34d447cc"
TARBALL = PACKAGE + "-4.20.2.tar.xz"


def replace_once(spec, original, replacement):
    if spec.count(original) != 1:
        raise ValueError(f"Unexpected Fedora spec at {original.splitlines()[0]}")
    return spec.replace(original, replacement)


def prepare(base, top):
    with base.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != BASE_SRPM_SHA256:
        raise ValueError("Unexpected Fedora source RPM digest")
    source = Path(__file__).resolve().parent / "patches"
    patches = (source / "series").read_text(encoding="ascii").splitlines()
    if not patches or len(patches) != len(set(patches)) or not all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.patch", name) for name in patches):
        raise ValueError("Invalid patch series")
    if set(patches) != {p.name for p in source.glob("*.patch")}:
        raise ValueError("Patch series differs from the patch directory")
    if top.exists() and any(top.iterdir()):
        raise ValueError("Use an empty RPM build directory")
    with tempfile.TemporaryDirectory() as working:
        work = Path(working)
        archive = work / "fedora.cpio"
        with archive.open("xb") as out:
            subprocess.run(["rpm2cpio", base], check=True, stdout=out)
        with archive.open("rb") as inp:
            subprocess.run(["cpio", "--quiet", "-id", "./" + TARBALL, "./" + PACKAGE + ".spec"],
                           cwd=work, stdin=inp, check=True)
        spec = (work / (PACKAGE + ".spec")).read_text(encoding="utf-8")
        spec = replace_once(spec, "Release:        %autorelease", "Release:        2.1.yubirdp%{?dist}")
        fields = "\n".join(f"Patch{i}:         {name}" for i, name in enumerate(patches, start=1))
        spec = replace_once(spec, "\nBuildRequires:  desktop-file-utils", "\n" + fields +
                            "\nProvides:       xfce4-screensaver-unlocked-monitor = 1\n"
                            "BuildRequires:  xorg-x11-server-Xvfb dbus-daemon xfconf python3-dbus python3-gobject-base\n"
                            "\nBuildRequires:  desktop-file-utils")
        spec = replace_once(spec, "\n%autosetup\n", "\n%autosetup -p1\n")
        spec = replace_once(spec, "\n%install\n", "\n%check\n%meson_test\n\n%install\n")
        spec = replace_once(spec, "\n%changelog\n", "\n%changelog\n"
                            "* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 4.20.2-2.1.yubirdp\n"
                            "- Report confirmed desktop locks and expire unlocked-session watches.\n\n")
        sources = top / "SOURCES"
        specs = top / "SPECS"
        sources.mkdir(parents=True)
        specs.mkdir()
        shutil.copyfile(work / TARBALL, sources / TARBALL)
        for name in patches:
            shutil.copyfile(source / name, sources / name)
        (specs / (PACKAGE + ".spec")).write_text(spec, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("fedora_srpm", type=Path)
    cli.add_argument("topdir", type=Path)
    args = cli.parse_args()
    prepare(args.fedora_srpm.resolve(), args.topdir.resolve())
