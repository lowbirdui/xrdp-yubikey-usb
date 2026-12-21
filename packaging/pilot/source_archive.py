"""Quellarchiv aus der lokalen Projektwurzel für rpmbuild, Python ab 3.11.

Ohne Ziel nur Dateien prüfen. Ein vorhandenes Archiv bleibt unverändert.
Kein Git-Aufruf, Netzwerkzugriff oder Paketbau.
"""
import argparse
import gzip
import io
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[2]
XFCE = "yubirdp-pilot-0.1.0"
PLASMA = "yubirdp-plasma-0.2.0"
MTIME = {XFCE: 1796860800, PLASMA: 1797811200}

# Beide Quellpakete enthalten auch die drei gemeinsamen Testsuiten.
# Die Auswahl für die Installation trifft jeweils die RPM-Spezifikation.
PILOT = ("profiles.py", "test_profiles.py", "account.py", "binding.py", "broker.py", "ipc.py", "vhci.py", "worker.py")
PILOT_EXTRA = ("locker.py", "locker_client.py", "test_broker.py", "test_worker_close.py",
               "test_locker.py", "supervisor.py", "origin.py", "guard.py")
TRANSPORT = ("rdpeusb.py", "scope.py", "descriptor_probe.py", "session_transport.py",
             "test_descriptor_probe.py", "test_session_transport.py")
BACKEND = ("ts_urb.py", "usbip_backend.py", "test_usbip_backend.py", "test_ccid_configuration.py",
           "LICENSE", "NOTICE")
XFCE_FILES = ("packaging/pilot/yubirdp-pilot.conf", "packaging/pilot/yubirdp-pilot.service")
LAB_TOOLS = ("testkit/rpm_identity.py", "testkit/fedora_inventory.py")
PLASMA_FILES = (
    "diagnose.py", "launch.py", "test_diagnose.py", "laborlauf.sh", "pruefe_kernel.py",
    "filter/link.c", "filter/policy.h", "filter/slot.bpf.c", "filter/test_policy.c",
    "plasma/accounts.py", "plasma/binding.py", "plasma/broker.py", "plasma/filter.py",
    "plasma/guard.py", "plasma/locker.py", "plasma/locker_client.py", "plasma/vhci.py",
    "plasma/test_binding.py", "plasma/test_broker.py", "plasma/test_guard.py",
    "plasma/test_locker.py", "plasma/test_vhci.py",
    "yubirdp-plasma.conf", "yubirdp-plasma@.service",
)


def manifest(profile):
    """Paare aus Archivziel und Quelle relativ zur gemeinsamen Projektwurzel."""
    # Der Xfce-Einstieg bleibt an seiner bisherigen Position im Archiv.
    launcher = ("launch.py",) if profile == XFCE else ()
    shared = [f"pilot/{name}" for name in PILOT + launcher + PILOT_EXTRA]
    shared.extend(f"transport/{name}" for name in TRANSPORT)
    shared.extend(f"backend/{name}" for name in BACKEND)
    entries = [(name, name) for name in shared]
    if profile == XFCE:
        return entries + [(name, name) for name in XFCE_FILES]
    if profile == PLASMA:
        return sorted(entries + [(name, name) for name in LAB_TOOLS]
                      + [(name, f"mehrplatz/{name}") for name in PLASMA_FILES])
    raise ValueError("Unbekanntes RPM-Profil")


def sources(profile):
    result = {}
    for member, relative in manifest(profile):
        source = ROOT / relative
        if member in result or not source.is_file() or source.resolve(strict=True) != source:
            raise ValueError(f"Fehlende, verlinkte oder doppelte Quelle: {relative}")
        data = source.read_bytes().replace(b"\r\n", b"\n")
        if not data:
            raise ValueError(f"Leere Quelle: {relative}")
        result[member] = data
    return result


def build(profile, destination=None):
    files = sources(profile)
    if destination is not None:
        with destination.open("xb") as target, gzip.GzipFile(
                filename="", fileobj=target, mode="wb", mtime=0, compresslevel=9) as zipped, tarfile.open(
                fileobj=zipped, mode="w") as archive:
            for name, body in files.items():
                entry = tarfile.TarInfo(f"{profile}/{name}")
                entry.mtime = MTIME[profile]
                entry.size = len(body)
                entry.mode = 0o644
                archive.addfile(entry, io.BytesIO(body))
    return len(files)


def main(profile=XFCE):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    if profile == PLASMA:
        parser.add_argument("--ausgabe", type=Path, help="Vorhandenes Verzeichnis ohne gleichnamiges Archiv")
        directory = parser.parse_args().ausgabe
        destination = directory / (profile + ".tar.gz") if directory else None
    else:
        parser.add_argument("destination", type=Path, nargs="?", help="Neues .tar.gz-Archiv")
        destination = parser.parse_args().destination
    try:
        count = build(profile, destination)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    except (OSError, tarfile.TarError) as exc:
        raise SystemExit(f"Quellen und Archivziel prüfen ({type(exc).__name__})") from None
    print(f"{count} freigegebene Quelldateien geprüft")
    if destination:
        print("Quellarchiv erstellt")


if __name__ == "__main__":
    main()
