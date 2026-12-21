# Build and operate the historical Fedora 45 pilot

For the current Xfce and Plasma Wayland packages, see [the build guide](T57.md).
The instructions and package checksums below apply only to the historical
Xfce release. Start from a checkout of tag `pilot-0.1.0-6.4.1`.

Use a Fedora 45 x86_64 build environment with Python 3.11 or newer, rpm-build,
cpio, systemd development macros and the Fedora build dependencies of xrdp
and xfce4-screensaver. The xrdp and locker patches provide interfaces required
by the broker. Keep SELinux enforcing and the xrdp SELinux package installed.

From the project root obtain Fedora's signed xrdp-0.10.6.1-3.fc45.src.rpm
and xfce4-screensaver-4.20.2-2.fc45.src.rpm. Verify their Fedora signatures.
The helpers check the expected SHA-256 digests before using them.

```bash
set -eu
mkdir -p build
xrdp_srpm=/path/to/xrdp-0.10.6.1-3.fc45.src.rpm
xfce_srpm=/path/to/xfce4-screensaver-4.20.2-2.fc45.src.rpm
rpmkeys --checksig "$xrdp_srpm" "$xfce_srpm"
sudo dnf builddep "$xrdp_srpm"
python3 -B transport/build_xrdp.py "$xrdp_srpm" "$PWD/build/xrdp"
python3 -B packaging/xfce-lock/prepare.py "$xfce_srpm" "$PWD/build/xfce"
sudo dnf builddep "$PWD/build/xfce/SPECS/xfce4-screensaver.spec"
rpmbuild --define "_topdir $PWD/build/xfce" --define "_buildhost yubirdp-build.invalid" -ba build/xfce/SPECS/xfce4-screensaver.spec
top="$PWD/build/broker"
mkdir -p "$top/SOURCES" "$top/SPECS"
python3 -B packaging/pilot/source_archive.py "$top/SOURCES/yubirdp-pilot-0.1.0.tar.gz"
cp packaging/pilot/yubirdp-pilot.spec "$top/SPECS/"
sudo dnf builddep "$top/SPECS/yubirdp-pilot.spec"
rpmbuild --define "_topdir $top" -ba "$top/SPECS/yubirdp-pilot.spec"
```

To reproduce the archived pilot RPM byte-for-byte, use Fedora 45 with
rpm-build 6.1.0, Python 3.15.2 and a build-user-writable /build/pilot641/top.
Run `rpmbuild --define '_topdir /build/pilot641/top' -ra ./yubirdp-pilot-0.1.0-6.4.1.fc45.src.rpm`.
Compare the resulting RPMs with the release SHA256SUMS. The published Xfce source RPM was regenerated from the Fedora source RPM. Its source payload differs from the lab source package only in the public author identity in one patch header. The Xfce binary is the original tested binary. The recorded
uncompressed broker Source0 tar SHA-256 is
`ef2d9f5fcc422daf695b8fbdbfa685bff8278ae32b0ca2c50acf4d31cd7ac638`.

## Install and configure

Arrange a maintenance window, release the test key and log out active xrdp
desktops. Keep an administrative channel available. In a directory containing
the release RPMs and SHA256SUMS, verify the checksums. Install the xrdp, SELinux,
Xfce locker and broker binary RPMs together. Include the same-version xrdp-devel
if it is installed. These pilot packages are local builds. Obtain the running
kernel's vhci_hcd module (Fedora kernel-modules-extra where applicable), plus
systemd/udev, kmod and python3-gobject-base. Resolve any missing dependencies from the signed Fedora repositories before stopping the services. The one-command RPM digest policy below applies only to the independently checksum-verified local artifacts.

```bash
set -eu
sha256sum --check SHA256SUMS
packages=(./xrdp-0.10.6.1-3.5.yubirdp.fc45.x86_64.rpm
          ./xrdp-selinux-0.10.6.1-3.5.yubirdp.fc45.x86_64.rpm
          ./xfce4-screensaver-4.20.2-2.1.yubirdp.fc45.x86_64.rpm
          ./yubirdp-pilot-0.1.0-6.4.1.fc45.noarch.rpm)
if rpm -q xrdp-devel >/dev/null 2>&1; then
    packages+=(./xrdp-devel-0.10.6.1-3.5.yubirdp.fc45.x86_64.rpm)
fi
sudo rpm --define '_pkgverify_level digest' --test -U "${packages[@]}"
sudo systemctl stop xrdp.service xrdp-sesman.service
sudo rpm --define '_pkgverify_level digest' -Uvh "${packages[@]}"
sudo systemctl start xrdp.service
modinfo vhci_hcd >/dev/null
sudoedit /etc/yubirdp-pilot/account
sudo /usr/bin/python3 -ISB /usr/libexec/yubirdp-pilot/launch.py check-account
sudo systemctl enable --now yubirdp-pilot.service
```

Put only the dedicated personal standard account name on one line in the
root-owned mode 0600 account file. Use a fresh Xfce login after replacing
the locker. Verify ordinary password locking and a successful unlock.
Connect from mstsc with the physical USB device selected. Check
`sudo journalctl -b -u yubirdp-pilot.service` for `kernel-device-authorized`.
Run the interface operations described in [Testing](TESTING.md).

## Updates and removal

Stop the service before changing the account or updating the companion packages.
Verify the VHCI port is free and the physical key works locally on Windows.
After an update start a fresh desktop and repeat the lock, reconnect and
interface tests. For removal, run `sudo systemctl disable --now yubirdp-pilot.service`,
verify device return, then remove yubirdp-pilot and reinstall the matching signed
Fedora xrdp, xrdp-selinux and xfce4-screensaver packages (including xrdp-devel
if installed). Use an explicit downgrade when reinstalling the older Fedora
release. Restart the xrdp services in the maintenance window and verify a fresh
login, lock, unlock and desktop reconnect with the Fedora packages.
