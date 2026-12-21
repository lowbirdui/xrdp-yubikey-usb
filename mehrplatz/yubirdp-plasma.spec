# Fedora-45-Testpaket. rpmbuild -ba baut und prüft ohne Hardware.
# Der Filter braucht seine Symbole, Relokationen und BTF-Daten. Vor der
# Installation wie brp-strip nur DWARF entfernen. Danach das BPF-Objekt
# byteweise mit dem Ergebnis der RPM-Hooks vergleichen.
%global use_source_date_epoch_as_buildtime 1
%global _buildhost yubirdp-build.invalid
%global debug_package %{nil}

Name:           yubirdp-plasma
Version:        0.2.0
Release:        7%{?dist}
Summary:        Sitzungsgebundene USB-Weiterleitung für drei Plasma-Arbeitsplätze
License:        Apache-2.0
Source0:        %{name}-%{version}.tar.gz
ExclusiveArch:  x86_64
BuildRequires:  binutils clang coreutils diffutils gcc grep kernel-headers libbpf-devel
BuildRequires:  python3 >= 3.13
BuildRequires:  systemd-rpm-macros systemd-udev
Requires:       python3 >= 3.13
Requires:       python3-jeepney >= 0.9
Requires:       systemd systemd-udev kmod libbpf xrdp
Conflicts:      yubirdp-pilot
Requires:       /usr/bin/kwin_wayland_wrapper
Requires:       /usr/bin/kwin_wayland
Requires:       xrdpapi-framed-dvc = 2
Requires:       xrdp-wlup-kwin = 1

%description
Jede Dienstinstanz betreut genau einen der drei festen USB-Ports.
Die Installation legt sechs gesperrte Systemkonten und eine leere
Kontendatei an. Der Betreiber prüft die Belegung vor dem ersten Start
mit /usr/bin/python3 -ISB /usr/libexec/yubirdp-plasma/launch.py check.
Die Dienste bleiben bis zur ausdrücklichen Aktivierung inaktiv.

%prep
%setup -q

%build
clang -target bpf -O2 -g -Wall -Werror -fdebug-prefix-map="$PWD"=. \
    -c filter/slot.bpf.c -o slot.bpf.o
strip -g slot.bpf.o
gcc %{build_cflags} -fPIC -shared filter/link.c -o link.so %{build_ldflags} -Wl,-z,defs -lbpf
strip --strip-unneeded link.so
gcc %{build_cflags} -UNDEBUG filter/test_policy.c -o test_policy %{build_ldflags}

%install
root=%{buildroot}%{_libexecdir}/%{name}
install -d -m 0755 "$root" "$root/pilot" "$root/backend" "$root/transport" "$root/plasma"
for path in pilot/binding.py pilot/supervisor.py pilot/profiles.py pilot/ipc.py pilot/origin.py \
            pilot/vhci.py pilot/worker.py backend/ts_urb.py backend/usbip_backend.py \
            transport/rdpeusb.py transport/scope.py transport/session_transport.py \
            launch.py diagnose.py plasma/accounts.py plasma/binding.py plasma/broker.py plasma/filter.py \
            plasma/guard.py plasma/locker.py plasma/locker_client.py plasma/vhci.py; do
    install -m 0644 "$path" "$root/$path"
done
install -m 0644 slot.bpf.o "$root/"
install -m 0755 link.so "$root/"
install -D -m 0644 %{name}.conf %{buildroot}%{_sysusersdir}/%{name}.conf
install -D -m 0644 %{name}@.service %{buildroot}%{_unitdir}/%{name}@.service
install -d -m 0700 %{buildroot}%{_sysconfdir}/%{name}
install -m 0600 /dev/null %{buildroot}%{_sysconfdir}/%{name}/accounts

%check
root=%{buildroot}%{_libexecdir}/%{name}
test ! -e "$root/transport/descriptor_probe.py"
cmp slot.bpf.o "$root/slot.bpf.o"
readelf -SW "$root/slot.bpf.o" > sections.txt
grep -Fq ' .BTF ' sections.txt
grep -Fq ' cgroup/dev ' sections.txt
grep -Fq ' .maps ' sections.txt
readelf -p license "$root/slot.bpf.o" > license.txt
grep -Eq '^[[:space:]]*\[[[:space:]]*0\][[:space:]]+Apache-2\.0$' license.txt
./test_policy
for suite in pilot transport backend; do
    python3 -B -m unittest discover -s "$suite" -p 'test_*.py' -v
done
for port in 1 2 3; do
    python3 -B -c 'from pilot.vhci import make_rule; import sys; print(make_rule("/devices/platform/vhci_hcd.0/usb2/2-"+sys.argv[1], generation=int(sys.argv[1])), end="")' "$port" > "72-yubirdp-plasma-$port.rules"
    udevadm verify "72-yubirdp-plasma-$port.rules"
done
for module in broker account guard locker locker_client; do
    test ! -e "$root/pilot/$module.py"
done
python3 -B -m unittest discover -s plasma -p 'test_*.py' -v
python3 -B -m unittest test_diagnose -v
cd "$root"
test -s launch.py
python3 -ISB - <<'PY'
import sys
sys.path.insert(0, ".")
import plasma.broker, plasma.guard, plasma.locker_client, plasma.vhci, diagnose
import pilot.supervisor, pilot.worker, pilot.profiles, pilot.vhci
import backend.usbip_backend, transport.session_transport
PY

# Nur beim Entfernen laufende Instanzen abmelden. Kein automatischer
# Start, kein Neustart bei einem Update und keine Änderung am Pilot.
%preun
%systemd_preun %{name}@1.service %{name}@2.service %{name}@3.service

%postun
%systemd_postun %{name}@.service

%files
%license backend/LICENSE backend/NOTICE
%dir %attr(0700,root,root) %{_sysconfdir}/%{name}
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/%{name}/accounts
%{_unitdir}/%{name}@.service
%{_sysusersdir}/%{name}.conf
%{_libexecdir}/%{name}/

%changelog
* Mon Dec 21 2026 USB Plasma <usb-plasma@localhost.invalid> - 0.2.0-7
- Only report channel release to the broker after an attach request

* Mon Dec 21 2026 USB Plasma <usb-plasma@localhost.invalid> - 0.2.0-6
- Preserve teardown diagnostics and verify denial while the Wayland session is locked

* Mon Dec 21 2026 USB Plasma <usb-plasma@localhost.invalid> - 0.2.0-5
- Apache-2.0 für RPM und Filter ausweisen, ELF-Kennung prüfen und NOTICE mitliefern.

* Mon Dec 21 2026 USB Plasma <usb-plasma@localhost.invalid> - 0.2.0-4
- Einheitliche gerahmte Deskriptordiagnose und Prüfung der installierten Module.
- Nur die externe RPM-Spezifikation verwenden.

* Mon Dec 21 2026 USB Plasma <usb-plasma@localhost.invalid> - 0.2.0-3
- Gemeinsames Geräteprofil für Transport, Broker und Gerätefreigabe.

* Mon Dec 21 2026 USB Plasma <usb-plasma@localhost.invalid> - 0.2.0-2
- Gemeinsamer Supervisor, ein Quellbaum und Kanalprüfung über die laufenden Dienste.

* Mon Dec 21 2026 USB Plasma <usb-plasma@localhost.invalid> - 0.2.0-1
- Drei getrennte Dienstinstanzen und ein Gerätefilter für Plasma auf Wayland.
