"""Rebuild the pilot xrdp packages from the unmodified Fedora 45 source RPM."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess


FEDORA_SRPMSHA = "5d78ba87bdb5e362d48d82e243ce4cab57e66c7f36dff0d91e25fac70329b715"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("srpm", type=Path)
    parser.add_argument("workdir", type=Path, help="new directory for this build")
    parser.add_argument("--release", choices=("3.3", "3.4", "3.5"), default="3.5")
    args = parser.parse_args()
    source = args.srpm.resolve(strict=True)
    with source.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != FEDORA_SRPMSHA:
            parser.error("Fedora 45 source RPM checksum mismatch")
    patch_names = ["xrdp-framed-dvc.patch"]
    if args.release == "3.5":
        patch_names.append("xrdp-close-partial-frame.patch")
    top = args.workdir.resolve()
    top.mkdir(parents=True, exist_ok=False)
    defines = ["--define", f"_topdir {top}"]
    subprocess.run(["rpm", "-i", *defines, str(source)], check=True)
    spec = top / "SPECS" / "xrdp.spec"
    original = spec.read_text(encoding="utf-8")
    release = "Release:   3%{?dist}\n"
    position = "Patch0:    xrdp-0.10.2-sesman.patch\n"
    if original.count(release) != 1 or original.count(position) != 1:
        raise RuntimeError("unexpected Fedora spec")
    newrelease = f"Release:   {args.release}.yubirdp%{{?dist}}\n"
    if args.release != "3.3":
        newrelease += "Provides:  xrdpapi-framed-dvc = 2\n"
    declarations = []
    for number, name in enumerate(patch_names, start=99):
        source_patch = Path(__file__).with_name(name).resolve(strict=True)
        shutil.copyfile(source_patch, top / "SOURCES" / name)
        declarations.append(f"Patch{number}:   {name}\n")
    spec.write_text(original.replace(release, newrelease).replace(
        position, "".join(declarations) + position), encoding="utf-8")
    subprocess.run(["rpmbuild", "-ba", *defines, str(spec)], check=True)


if __name__ == "__main__":
    main()
