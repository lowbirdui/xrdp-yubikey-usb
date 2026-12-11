"""Create the source input for rpmbuild from an explicit list of project files."""
import argparse
import gzip
import io
from pathlib import Path
import tarfile


FILES = {
    "pilot": ("account.py", "binding.py", "broker.py", "ipc.py", "vhci.py", "worker.py", "launch.py",
              "locker.py", "locker_client.py", "test_broker.py", "test_worker_close.py", "test_locker.py"),
    "transport": ("rdpeusb.py", "descriptor_probe.py", "session_transport.py",
                  "test_descriptor_probe.py", "test_session_transport.py"),
    "backend": ("ts_urb.py", "usbip_backend.py", "test_usbip_backend.py", "test_ccid_configuration.py", "LICENSE"),
    "packaging/pilot": ("yubirdp-pilot.conf", "yubirdp-pilot.service"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    with args.destination.open("xb") as target, gzip.GzipFile(
            filename="", fileobj=target, mode="wb", mtime=0, compresslevel=9) as zipped, tarfile.open(
            fileobj=zipped, mode="w") as archive:
        for directory, files in FILES.items():
            for name in files:
                source = project / directory / name
                rel = f"yubirdp-pilot-0.1.0/{directory}/{name}"
                entry = tarfile.TarInfo(rel)
                entry.mtime = 1796860800
                data = source.read_bytes().replace(b"\r\n", b"\n")
                # Release 6.1 shipped the original three backend modules with CRLF.
                # Preserve the shipped bytes independently of Git checkout settings.
                if directory == "backend" and name.endswith(".py"):
                    data = data.replace(b"\n", b"\r\n")
                entry.size = len(data)
                entry.mode = 0o644
                archive.addfile(entry, io.BytesIO(data))


if __name__ == "__main__":
    main()
