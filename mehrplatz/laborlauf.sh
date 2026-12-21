#!/bin/bash
# Ausschließlich im netzlosen T55-Wegwerfgast. Ein frischer Start nutzt eine
# flüchtige Schreibschicht. Alle Konten, Pakete und Pseudoterminals bleiben dort.
set -euo pipefail
net=$(ls -1A /sys/class/net) || exit 92
test "$PWD" = /var/tmp/t54 && test "$(id -u)" = 0 && test "$(cat /etc/hostname)" = t54-lab && test "$net" = lo && test "$(getenforce)" = Enforcing && test -b /dev/vdb || exit 92
test ! -e /run/t54-softwaretest && test ! -e /run/t54 || exit 92
test "$(stat -c '%u:%a' .)" = "0:700"
sessions=$(loginctl list-sessions --no-legend) || exit 92
test -z "$sessions" || exit 92
for i in 1 2 3; do
    for key in "t54-$i" "1100$i"; do
        if getent passwd "$key" >/dev/null; then
            echo "Testkonto oder UID ist bereits belegt." >&2
            exit 92
        else
            test "$?" = 2 || exit 92
        fi
    done
    test ! -e "/home/t54-$i" && test ! -L "/home/t54-$i" || exit 92
done
for pkg in xrdp-plasma-lab yubirdp-plasma xrdp; do
    if rpm -q --quiet "$pkg"; then exit 92; fi
done
for d in /etc/xrdp /usr/lib64/xrdp /usr/libexec/xrdp; do
    test ! -e "$d" && test ! -L "$d" || exit 92
done
paketfehler() {
    echo "Laborpakete unvollständig, unerwartet oder nicht bestätigt." >&2
    exit 92
}
pruefe_rpm() {
    local header
    header=$(rpm -qp --nosignature --qf '%{NAME} %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$1") || paketfehler
    [[ $header == "$2 ${1##*/}" ]] || paketfehler
}
# Nur die zwei geprüften Laborpakete und die signierte Grafikbibliothek.
xrdp_rpm= usb_rpm= grafik_rpm=
shopt -s globstar nullglob dotglob
for datei in ./**; do
    [[ ! -L $datei ]] || paketfehler
    [[ $datei == *.rpm ]] || continue
    [[ -f $datei ]] || paketfehler
    case "${datei%/*}:${datei##*/}" in
        .:xrdp-plasma-lab-*.fc45.x86_64.rpm) [[ -z $xrdp_rpm ]] || paketfehler; xrdp_rpm=$datei ;;
        .:yubirdp-plasma-*.fc45.x86_64.rpm) [[ -z $usb_rpm ]] || paketfehler; usb_rpm=$datei ;;
        ./grafik:libglvnd-gles-*.x86_64.rpm) [[ -z $grafik_rpm ]] || paketfehler; grafik_rpm=$datei ;;
        *) paketfehler ;;
    esac
done
shopt -u globstar nullglob dotglob
[[ $xrdp_rpm && $usb_rpm && $grafik_rpm && -f SHA256SUMS ]] || paketfehler
declare -A belege=()
format='^[[:xdigit:]]{64} [ *](\./)?([a-zA-Z0-9_+./~-]+)$'
while IFS= read -r zeile || [[ $zeile ]]; do
    [[ $zeile =~ $format ]] || paketfehler
    datei=./${BASH_REMATCH[2]}
    case "$datei" in
        "$xrdp_rpm"|"$usb_rpm"|./laborlauf.sh|./pruefe_kernel.py|./testkit/fedora_inventory.py|./testkit/rpm_identity.py) ;;
        *) paketfehler ;;
    esac
    [[ -f $datei && ! ${belege[$datei]+ja} ]] || paketfehler
    belege[$datei]=$zeile
done < SHA256SUMS
# Die Liste enthält genau beide Binärpakete und die vier tatsächlich ausgeführten Werkzeuge.
[[ ${#belege[@]} == 6 ]] || paketfehler
sha256sum --strict -c SHA256SUMS || paketfehler
rpm --define '_pkgverify_level all' -K "$grafik_rpm" || paketfehler
pruefe_rpm "$grafik_rpm" libglvnd-gles
pruefe_rpm "$xrdp_rpm" xrdp-plasma-lab
pruefe_rpm "$usb_rpm" yubirdp-plasma
if [[ $# = 0 ]]; then
    echo "Voraussetzungen im Testgast geprüft. --test installiert nur hier, meldet drei Testkonten an und schaltet den Testgast am Ende aus."
    exit 0
fi
test "$#" = 1 && test "$1" = --test || exit 92
touch /run/t54-softwaretest
cleanup54() {
    rc=$?
    if [ "$rc" != "0" ]; then
        journalctl -b --no-pager -u 'yubirdp-plasma@*' -u xrdp -u xrdp-sesman -o cat -n 25 |cut -c1-165 || :
        tail -9 /run/t54/front.log 2>/dev/null |cut -c1-168 || :
        tail -7 /var/log/xrdp-sesman.log 2>/dev/null |cut -c1-168 || :
    fi
    echo T55-EXIT="$rc"
    journalctl -b --no-pager -o cat |grep -E 'avc:  denied'|cut -c1-160|tail -6 || :
    systemctl poweroff
}
trap cleanup54 EXIT
echo RUN55
modprobe vhci-hcd
test -c /dev/udmabuf
chmod 700 .
rpm --define '_pkgverify_level all' -U "$grafik_rpm"
rpm -Uvh --nosignature "$xrdp_rpm" "$usb_rpm" >/run/rpm.log 2>&1 || { tail -12 /run/rpm.log; exit 4; }
rpm -q xrdp-plasma-lab yubirdp-plasma
id -u ypl-worker-1; id -u ypl-guard-3
rpm -V yubirdp-plasma xrdp-plasma-lab
for rpm_file in "$xrdp_rpm" "$usb_rpm"; do
    python3 -ISB testkit/rpm_identity.py --platform plasma-wayland "$rpm_file"
done
echo PASS55-RPM
python3 -IB pruefe_kernel.py --test
echo T55-login
test "$(cat /proc/1/comm)" = systemd
umask 077
getent passwd xrdp >/dev/null || useradd -M -r -s /sbin/nologin xrdp
for i in 1 2 3; do useradd -m -u "1100$i" "t54-$i"; done
install -m750 -d -g xrdp /run/t54 /run/xrdp
cd /run/t54
for i in 1 2 3; do
    setfacl -m "u:t54-$i:rw" /dev/udmabuf
    echo "t54-$i 1100$i" >>/etc/yubirdp-plasma/accounts
done
/usr/bin/python3 -ISB /usr/libexec/yubirdp-plasma/launch.py check
(
    cd /var/tmp/t54
    printf '%s\n' 't54-1 11001' 't54-2 11002' 't54-3 11003' |
        python3 -ISB testkit/rpm_identity.py --platform plasma-wayland --plasma-accounts-stdin "$usb_rpm"
)
echo PASS55-Kontenpruefung

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout key.pem -out cert.pem 2>/dev/null
chgrp xrdp key.pem cert.pem
chmod 640 key.pem cert.pem
sed -e 's/^port=3389$/port=tcp:\/\/127.0.0.1:33891/' \
    -e 's/^security_layer=.*/security_layer=tls/' \
    -e 's|^certificate=.*|certificate=/run/t54/cert.pem|' \
    -e 's|^key_file=.*|key_file=/run/t54/key.pem|' \
    -e 's|^LogFile=.*|LogFile=/run/t54/front.log|' \
    -e '/^#\[KDE\]/,/^#backend=kwin/s/^#//' \
    -e 's/^autorun=.*/autorun=KDE/' /etc/xrdp/xrdp.ini >front.ini
grep -qx 'port=tcp://127.0.0.1:33891' front.ini
grep -qx 'backend=kwin' front.ini
grep -E '^(runtime_|autorun|require_credentials)' front.ini
chmod 640 front.ini; chgrp xrdp front.ini
if [ ! -e /etc/xrdp/rsakeys.ini ]; then
    /usr/bin/xrdp-keygen xrdp /etc/xrdp/rsakeys.ini >/dev/null 2>&1
    chown root:xrdp /etc/xrdp/rsakeys.ini
    chmod 640 /etc/xrdp/rsakeys.ini
fi
install -m 600 -o xrdp /dev/null front.log
sed -i 's/^AllowRootLogin=.*/AllowRootLogin=false/;s/^MaxSessions=.*/MaxSessions=3/;s/^SessionSockdirGroup=.*/SessionSockdirGroup=xrdp/;s/^EnableUserWindowManager=.*/EnableUserWindowManager=false/' /etc/xrdp/sesman.ini
grep -A6 -E '^#?\[KDE\]' /etc/xrdp/sesman.ini
sed -i 's/^StartupWaitTime=.*/StartupWaitTime=8000/' /etc/xrdp/sesman.ini
sed -i '/^exec kwin_wayland_wrapper/i export LP_NUM_THREADS=2\nexec >> "$HOME/t54-session.log" 2>\&1' /etc/xrdp/startplasma.sh
install -m640 -o root -g xrdp front.ini /etc/xrdp/xrdp.ini
restorecon /etc/xrdp/xrdp.ini
systemctl start xrdp-sesman.service xrdp.service
systemd-run --quiet --unit=lab-x -- /usr/bin/Xvfb :200 -screen 0 1280x900x24 -nolisten tcp
sleep 3
if ! systemctl is-active --quiet xrdp.service; then
    journalctl --no-pager -u xrdp.service -n 12 -o cat
    tail -10 front.log
    exit 6
fi
echo PASS55-Front
cd /run/t54
cat >client.py <<'PY'
import os,subprocess,secrets,sys,hashlib,time
from pathlib import Path
assert Path('/run/t54-softwaretest').exists() and os.getuid()==0
pin=hashlib.sha256(subprocess.check_output(['openssl','x509','-in','cert.pem','-outform','DER'])).hexdigest()
user="t54-"+str(int(sys.argv[1]))
assert user in ('t54-1','t54-2','t54-3')
password=secrets.token_urlsafe(27)+'7Aa!'
subprocess.run(['/usr/sbin/chpasswd'],input=(user+':'+password+'\n').encode(),check=True)
with open(user+'.log','wb') as out:
    def start():
        process=subprocess.Popen(['/usr/bin/xfreerdp','/v:127.0.0.1:33891','/sec:tls','/cert:fingerprint:sha256:'+pin,'/d:','/u:'+user,'/from-stdin:force','/size:1024x768','/usb:id:1050:0407','-auto-reconnect','-clipboard','/log-level:WARN'],stdin=subprocess.PIPE,stdout=out,stderr=out,env={'DISPLAY':':200','HOME':'/run/t54','PATH':'/usr/bin'})
        process.stdin.write((password+'\n').encode())
        process.stdin.close()
        return process
    process=start()
    if user=='t54-2':
        while not Path("reconnect-2").exists() and process.poll() is None:
            time.sleep(.2)
        assert process.poll() is None
        process.terminate()
        process.wait(timeout=10)
        while not Path("start-2").exists():
            time.sleep(.2)
        process=start()
    sys.exit(process.wait())
PY
chmod 600 client.py
cd /run/t54;systemd-run --quiet --collect --unit=test-client-1 --working-directory=/run/t54 /usr/bin/python3 -ISB client.py 1
sleep 31
echo CHECK55
tail -6 /run/t54/front.log|cut -c1-159
if [ -e /home/t54-1/t54-session.log ];then tail -15 /home/t54-1/t54-session.log |cut -c1-160;fi
ps -eo uid,pid,ppid,comm|grep -E 'kwin|xrdp|plasmashell' || :
cd /run/t54;systemd-run --quiet --collect --unit=test-client-2 --working-directory=/run/t54 /usr/bin/python3 -ISB client.py 2
sleep 31
echo CHECK55
tail -6 /run/t54/front.log|cut -c1-159
if [ -e /home/t54-1/t54-session.log ];then tail -15 /home/t54-1/t54-session.log |cut -c1-160;fi
ps -eo uid,pid,ppid,comm|grep -E 'kwin|xrdp|plasmashell' || :
cd /run/t54;systemd-run --quiet --collect --unit=test-client-3 --working-directory=/run/t54 /usr/bin/python3 -ISB client.py 3
for i in $(seq 1 18); do
    if test "$(pgrep -xc plasmashell || :)" = 3;then break;fi
    sleep 4
done
sleep 14
loginctl list-sessions --no-legend; journalctl -u xrdp.service -u test-client-1 -n 8 --no-pager -o cat|cut -c1-144; tail -4 /run/t54/t54-1.log |cut -c1-160 || :
ps -eo uid,pid,ppid,comm|grep -E 'xfreerdp|kwin|xrdp|plasmashell' || :
grep -E 'ERROR|wlup/kwin|login was|TLS connection|is available' /run/t54/front.log |tail -34 || :
tail -4 /home/t54-3/t54-session.log|cut -c1-166 || :
tail -6 /var/log/xrdp-sesman.log || :
test "$(pgrep -xc plasmashell || :)" = 3
test "$(grep -c 'wlup/kwin: stream streaming' /run/t54/front.log)" = 3
test "$(grep -c 'TLS connection established .* TLSv1.3 ' /run/t54/front.log)" = 3
echo PASS55-3xTLS13-Wayland
systemctl start yubirdp-plasma@{1,2,3}.service
# Den regulären Dienst beobachten. Dieser Prüfer öffnet keinen Kanal.
python3 -ISBu - <<'PY'
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time

sys.path.insert(0, "/usr/libexec/yubirdp-plasma")
from plasma import binding

slots = (1, 2, 3)
units = {i: f"yubirdp-plasma@{i}.service" for i in slots}


def output(*args):
    return subprocess.check_output(args, text=True, timeout=10)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait(check, timeout, message):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        result = check()
        if result:
            return result
        time.sleep(.25)
    raise RuntimeError(message)


# Ein Client ohne Gerät wartet nur begrenzt auf das USB-Angebot.
# Beginn der einzelnen Worker-Generationen aus dem aktuellen Boot übernehmen.
started = {}


def events():
    data = output("journalctl", "-b", "--no-pager", "-o", "json",
                  "--output-fields=MESSAGE,_PID,_UID,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID",
                  "-u", "yubirdp-plasma@*")
    result = {}
    for line in data.splitlines():
        row = json.loads(line)
        if row.get("_UID") != "0" or not row.get("MESSAGE", "").startswith("{"):
            continue
        key = (row["_SYSTEMD_UNIT"], row["_SYSTEMD_INVOCATION_ID"], row["_PID"])
        event = json.loads(row["MESSAGE"])["event"]
        if event == "authenticated-xrdp-peer":
            started[key] = int(row["__MONOTONIC_TIMESTAMP"]) / 1e6
        result.setdefault(key, []).append(event)
    return result


def active(indices):
    reply = output("systemctl", "show", "-p", "Id,MainPID,InvocationID,ActiveState",
                   *(units[i] for i in indices))
    result = {}
    records = events()
    for block in reply.strip().split("\n\n"):
        state = dict(line.split("=", 1) for line in block.splitlines())
        if state["ActiveState"] != "active" or state["MainPID"] == "0":
            return None
        key = (state["Id"], state["InvocationID"], state["MainPID"])
        if records.get(key, []) != ["authenticated-xrdp-peer", "urbdrc-control-ready"]:
            return None
        result[state["Id"]] = key
    return {i: result[units[i]] for i in indices}


def pidfd(name, uid):
    pid = output("pgrep", "-x", "-u", str(uid), name).strip()
    return os.pidfd_open(int(pid))


def alive(fds):
    return not select.select(fds, [], [], 0)[0]


def session_b():
    entries = output("loginctl", "list-sessions", "--no-legend").splitlines()
    matches = [r.split()[0] for r in entries if r.split()[1] == "11002" and "manager" not in r]
    require(len(matches) == 1, "session-B-ambiguous")
    return matches[0]


def ended(key, fd, event):
    return not alive([fd]) and event in events().get(key, [])


# Die Paket- und Dienstabfragen überlappen mit dem Start der Worker.
# Vor der ersten Trennung müssen Inventur und alle drei Handshakes vorliegen.
inventory = subprocess.Popen(["python3", "-ISB", "/var/tmp/t54/testkit/fedora_inventory.py",
                             "--platform", "plasma-wayland"])
sid = session_b()
desktop = [pidfd(name, 11002) for name in ("kwin_wayland", "plasmashell", "xrdp-chansrv")]
initial = wait(lambda: active(slots), 25, "missing-service-handshake")
fds = {i: os.pidfd_open(int(initial[i][2])) for i in slots}
unchanged = {i: initial[i] for i in (1, 3)}


def verify_others():
    elapsed = time.monotonic() - min(started[key] for key in unchanged.values())
    print("A/C seit erster Peer-Prüfung", round(elapsed, 2), "s, ohne Geräteangebot endet der Aufbau nach 30 s")
    require(alive([fds[1], fds[3]]) and active((1, 3)) == unchanged, "A-or-C-restarted")


print("PASS55 drei laufende Broker mit ausgehandeltem URBDRC")
require(inventory.wait(timeout=20) == 0, "inventory-incomplete")
print("PASS55 Plasma-Inventur")
Path("/run/t54/reconnect-2").touch()
wait(lambda: ended(initial[2], fds[2], "rdp-status-ended"), 12, "disconnect-B")
verify_others()
print("PASS55 Dienst B erkannte Trennung, A und C unverändert")
Path("/run/t54/start-2").touch()
wait(lambda: Path("/run/t54/front.log").read_text().count("wlup/kwin: stream streaming") == 4,
     25, "no-resume-stream")
require(session_b() == sid and alive(desktop), "desktop-replaced")
resumed = wait(lambda: active((2,)), 20, "resume-B")[2]
require(resumed[1] != initial[2][1], "stale-invocation")
second = os.pidfd_open(int(resumed[2]))
verify_others()
print("PASS55 gleicher Desktop, neue Dienstinstanz B mit URBDRC")
subprocess.run(["loginctl", "lock-session", sid], check=True)
wait(lambda: ended(resumed, second, "session-state-changed"), 10, "lock-B")
wait(lambda: output("loginctl", "show-session", sid, "-p", "LockedHint").strip()
     == "LockedHint=yes", 6, "lock-not-confirmed")
try:
    binding.choose_session(11002, sid)
except binding.Refused as exc:
    require(str(exc) == "wayland-session-locked", "unexpected-lock-reason")
else:
    raise RuntimeError("locked-session-accepted")
require("broker-interrupted" in events().get(resumed, []), "missing-broker-diagnostic")
verify_others()
print("PASS55 Sperre B erkannt, erneute Freigabe verweigert, A und C unverändert")
PY
systemctl stop yubirdp-plasma@{1,2,3}.service
cd /var/tmp/t54
desktops=$(pgrep -xc plasmashell || :)
rpm -e yubirdp-plasma
test ! -f /usr/libexec/yubirdp-plasma/launch.py
test ! -f /usr/lib/systemd/system/yubirdp-plasma@.service
[[ -f $usb_rpm && ! -L $usb_rpm ]] || paketfehler
sha256sum --strict -c <<< "${belege[$usb_rpm]}" || paketfehler
rpm -U --nosignature "$usb_rpm"
rpm -V yubirdp-plasma
echo PASS55 USB-Neuinstallation
test "$desktops" = 3
test "$(pgrep -xc plasmashell || :)" = 3
echo ENDTEST55
