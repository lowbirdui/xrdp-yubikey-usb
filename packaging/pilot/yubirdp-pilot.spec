# Use the changelog epoch for the header and a stable, non-identifying build host.
%global use_source_date_epoch_as_buildtime 1
%global _buildhost yubirdp-build.invalid

Name:           yubirdp-pilot
Version:        0.1.0
Release:        6.4.1%{?dist}
Summary:        Explicitly configured single-workstation xrdp USB pilot
License:        Apache-2.0 AND LicenseRef-Project
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
BuildRequires:  python3 >= 3.11
BuildRequires:  systemd-udev systemd-rpm-macros coreutils
Requires:       python3 >= 3.11
Requires:       systemd-udev systemd kmod xrdp
Requires:       xrdpapi-framed-dvc = 2
Requires:       python3-gobject-base
Requires:       xfce4-screensaver-unlocked-monitor = 1

%description
Private worker and supervisor for one premeasured YubiKey on a verified xrdp
connection. The xrdp channel server must implement the v2 framed DVC API.
An opt-in systemd service starts a fresh supervisor for the configured account.

%prep
%setup -q

%check
python3 -B -m unittest discover -s pilot -p 'test_*.py' -v
python3 -B -m unittest discover -s backend -p 'test_*.py' -v
python3 -B -m unittest discover -s transport -p 'test_*.py' -v
python3 -B -c 'from pilot.vhci import make_rule; print(make_rule("/devices/platform/vhci_hcd.0/usb2/2-1"), end="")' > 72-yubirdp-pilot.rules
udevadm verify 72-yubirdp-pilot.rules

%install
root=%{buildroot}%{_libexecdir}/%{name}
install -d "$root"/{pilot,transport,backend} %{buildroot}%{_sysusersdir}
install -m 0644 pilot/launch.py "$root"/
for path in pilot/account.py pilot/binding.py pilot/broker.py pilot/ipc.py pilot/locker.py pilot/locker_client.py pilot/vhci.py pilot/worker.py \
    transport/rdpeusb.py transport/descriptor_probe.py transport/session_transport.py \
    backend/ts_urb.py backend/usbip_backend.py; do
    install -m 0644 "$path" "$root/$path"
done
install -m 0644 packaging/pilot/yubirdp-pilot.conf %{buildroot}%{_sysusersdir}/%{name}.conf

install -D -m 0644 packaging/pilot/yubirdp-pilot.service %{buildroot}%{_unitdir}/%{name}.service
install -d -m 0700 %{buildroot}%{_sysconfdir}/%{name}
install -m 0600 /dev/null %{buildroot}%{_sysconfdir}/%{name}/account

%preun
%systemd_preun %{name}.service

%postun
%systemd_postun %{name}.service

%files
%attr(0700,root,root) %dir %{_sysconfdir}/%{name}
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/%{name}/account
%{_unitdir}/%{name}.service
%license backend/LICENSE
%{_libexecdir}/%{name}/
%{_sysusersdir}/%{name}.conf

%changelog
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-6.4.1
- Validate the VHCI direction before a standard configuration or interface select.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-6.4
- Synchronize selected CCID bulk pipes before exposing the pinned configuration.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-6.3
- Require a session-owned Xfce lock watch for each USB generation.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-6.2
- Recognize terminal worker reports after attach and retain revocation precedence.
- Run the private seqpacket and worker-exit regression when rebuilding the SRPM.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-6.1
- Retain the input guard until device removal across systemd main-process death.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-6
- Ship an explicitly enabled service for one root-configured personal account.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-5
- Recheck a changed logind inventory while keeping the owner's session pinned.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-4
- Protect the measured legacy hiddev node as root-only without opening its driver.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-3
- Read logind session properties without an ambiguous multi-property filter.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-2
- Include bounded orderly close with outstanding transfers and verify the VHCI generation before grants.
* Thu Dec 10 2026 USB Pilot <usb-pilot@localhost.invalid> - 0.1.0-1
- Initial single-workstation integration.