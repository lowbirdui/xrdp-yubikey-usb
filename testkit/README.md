# USB-Prüfwerkzeuge

Python 3.9 oder neuer genügt für die Auswertung. Der Ein-PC-Pilot hat seinen eigenen Runner. Er benötigt einen Windows-Arbeitsplatz, eine xrdp-Verbindung und einen zugeordneten Testschlüssel. Die Drei-Platz-Abnahme ist separat aufrufbar.

## Ein Arbeitsplatz

1. Vor dem Verbinden auf dem Windows-Arbeitsplatz mit Windows PowerShell `testkit\windows_inventory.ps1 -RdpFile <lokale-RDP-Datei>` ausführen. Erfasst werden Windows-/mstsc-Version, anwesende Yubico-USB-Eltern und die von Windows gemeldeten Klassen ihrer Composite-Schnittstellen. PnP kann unvollständige Schnittstellendaten liefern. Die vollständige Liste anhand der USB-Konfigurationsdeskriptoren des Schlüssels prüfen. Die RDP-Einstellungen dokumentieren die Vorauswahl. Der Kanalnachweis entsteht erst bei der Verbindung.
2. Pro aktiver Schnittstelle einen verfügbaren, lesenden Funktionsaufruf mit dem Testschlüssel bestätigen. Für OTP/HID kommt z. B. das Lesen der Geräteinformationen in Betracht, für CTAP die Informationsabfrage und für CCID die Abfrage des Slot-Status. Modell/Firmware, UTC-Zeit und Erfolg protokollieren. Für den weiteren Vergleich identische Operationen verwenden.
3. Über das vorgesehene mstsc-Profil anmelden. Am Server die authentifizierte Verbindung, deren aktuelle Bindungsgeneration, die DVC-IDs des bereiten Kontroll- und Gerätekanals, das akzeptierte Geräteangebot und den geprüften IPC-Aufrufer am tatsächlichen xrdp-Transport erfassen.
4. Im Gast `python3 -B testkit/fedora_inventory.py` ausführen. Die Ausgabe enthält öffentliche USB-Klassen, VID/PID und Anzahlen. Das Gerätedeskriptor-Lesen und die Schnittstellenaufrufe in der gebundenen Sitzung gesondert messen. Zugleich die vorab erfolgreichen Operationen am Windows-PC wiederholen. Einen Gerätefehler oder eine abgebrochene Messung als offenen Befund erfassen. Ein beobachteter Exklusivitätsnachweis benötigt genau die zugeordneten lokalen Operationen.
5. Trennen, Ende der alten Transfers, Handles und Bindung am Server beobachten. Anschließend die ursprüngliche lokale Funktion jeder Schnittstelle erneut ausführen. Rohdaten, USB-Instanzpfade, Seriennummern, Kennwörter, PINs und Antworten bleiben aus den veröffentlichten Befunden.
6. Den vorbereiteten Lauf mit `python -B testkit/pilot.py LAUF` oder maschinenlesbar mit zusätzlichem `--json` auswerten. Exit 0 bedeutet, dass alle sechs Pilotbefunde zur gleichen Verbindung und zum selben Prüfling passen. Jede Lücke und jeder Widerspruch ergeben Exit 1. Der Pilot benötigt keine Fach-App.

### Pilotdaten

`LAUF/pilot.json` enthält `schema` (1), `run` (neue UUID), `commit` (voller geprüfter Git-Hash), `systems` (öffentliche Versionsangaben zu `windows`, `mstsc`, `fedora`, `kernel`, `xrdp`, `key_model`, `firmware`), `package` und `records`. Der Paketwert ist ein Objekt mit `nevra` und `sha256` der installierten Prüflings-RPM. Im Gast bindet `python3 -B testkit/rpm_identity.py DATEI.rpm` den SHA-256 der Lieferdatei an den identischen SHA-256-Header in der RPM-Datenbank. Der Prüfer fordert zusätzlich positive native Header- und Payload-Digests mit `rpm -Kv --nosignature` am selben geöffneten Lieferstand und prüft die installierten Paketdateien mittels `rpm -V --noscripts`. Für Vorversuche ohne installierte Liefer-RPM die Inventuren einzeln ausführen und den Projektpaketstand offen lassen.

Jede Messdatei enthält `id`, `run`, `at` (UTC in ISO-8601 mit abschließendem Z), `commit`, `package`, `status` und `facts`. Der Hash der unveränderten Dateibytes ergibt ihren Namen `LAUF/records/<sha256>.json`. Im Manifest ordnet `records` die Fall-ID diesem Hex-Digest zu. Beispielsweise liefert `(Get-FileHash -Algorithm SHA256 -LiteralPath $messdatei).Hash.ToLowerInvariant()` den Digest auf Windows. `MEASURED` kennzeichnet ausgeführte Messungen. `FAIL`, `BLOCKED` und `SKIP` haben ein leeres Objekt als `facts` und verhindern einen erfolgreichen Exit. Fehlende Messungen dürfen im Index fehlen.

| ID | Inhalt des Messobjekts `facts` |
|---|---|
| `windows-before`, `windows-during`, `windows-after` | `vid_pid` und `interfaces`. Bei verfügbarem Gerät kommt das am Konfigurationsdeskriptor gemessene `bNumInterfaces` hinzu. Im gebundenen Windows-Zustand stammen die Zieloperationen aus der Vorhermessung. Das Objekt `interfaces` ordnet jeder aktiven USB-Schnittstelle als `Nummer:Klasse:Unterklasse:Protokoll` (je zwei kleine Hexziffern) die Felder `operation` und `result` zu. Davor und danach gilt `USABLE`, während der Bindung `UNAVAILABLE`. Der Runner prüft die Operationsklasse, eindeutige Interface-Nummern und für die YK4/YK5-PIDs 0401–0407 die zugehörigen aktiven Funktionen. Für FIDO in diesen Modi ist CTAP-getInfo vorgesehen. Die Modellzuordnung folgt [Yubicos PID-Tabelle](https://developers.yubico.com/yubikey-manager/API_Documentation/_modules/yubikit/core.html#PID). |
| `channels` | `protocol` = MS-RDPEUSB, `transport` = mstsc-xrdp, `authenticated_owner` = A, `connection` = C1, positive `generation`, unterschiedliche numerische `control_dvc_id` und `device_dvc_id`, `control_ready`, `device_ready`, `verified_ipc_peer` und die Anzahl `accepted_offers`. A und C1 sind lauflokale, anonymisierte Zuordnungen realer Identitäten. |
| `fedora-attached` | `snapshot` im Format der Windows-Messung, dazu `owner`, `connection`, `generation`, `device_dvc_id`, `device_descriptor_bytes`, `config_descriptors_read` und `test_keys_attached`. |
| `disconnect` | `connection`, `generation` und die gemessenen Restzahlen `open_device_channels`, `orphan_bindings`, `still_usable_old_handles`, `pending_transfers` und `test_keys_attached`. |

Die Messzeitpunkte kommen von synchronisierten Beobachtern oder einem gemeinsamen Zeitgeber. Nur Ergebnisse realer Messwerkzeuge oder zugeordneter Bedienversuche verwenden. Die Hashes prüfen Integrität und Kontext. Herkunft, Vollständigkeit des Geräteinventars und richtige Zuordnung zum physischen Schlüssel prüfen beide Prüfer anhand der Originalmessungen. Die synthetischen Testdaten in den Python-Unittests dienen ausschließlich der Runnerprüfung.

## Drei Arbeitsplätze und Wartung

`python -B testkit/acceptance.py LAUF` zeigt alle Pflichtfälle mit Status und Begründung. `--json` liefert das Protokoll mit Lauf, Commit, Systemen, Paketständen, Soll-Messwerten, geprüften Ist-Werten, Zeitpunkten und Beleg-Hashes. Bei fehlendem Manifest werden sämtliche Fälle als BLOCKED ausgegeben. Ein Pflichtfall ohne PASS ergibt Exit 1.

`LAUF/run.json` enthält `schema`, `run`, `commit`, `systems`, `stages` und `records`. Die Systemfelder `windows_builds`, `mstsc_versions`, `key_models` und `firmwares` ordnen A, B und C jeweils Versionswerte zu. Daneben gehören `fedora`, `kernel`, `xrdp`, `xorgxrdp` und `app` mit deren jeweiligen Versionen in das Objekt. Die aufeinanderfolgenden Phasen `setup`, `initial`, `reboot`, `update`, `removed`, `final` enthalten `start`, `end` (UTC) und `package`. In Vorbereitung und Deinstallation ist der Paketwert null. Ein echtes Update verlangt geänderte NEVRA und geänderten RPM-Hash. Nach Neuinstallation muss der finale Paketstand dem des Updates entsprechen. Unterlagen zum Build und zum Ausgangspaket mit dem Lauf archivieren.

Fall-IDs, Prüfphasen und Sollwerte stehen in `cases.py`. Das Belegformat entspricht den Pilotdaten. Der Runner prüft bei der Windows-Referenz Baseline und neue Einzelverbindungen für Roh-USB, Smartcard, WebAuthn sowie abgeschaltete Umleitungen. Pro Versuch müssen der ausgehandelte Kanal und die tatsächlich die App-Operation tragende Umleitung aus einer Messung hervorgehen. Die Parallelprüfung verwendet Zeitintervalle der einzelnen App-Vorgänge auf derselben monotonen Uhr und prüft deren gemeinsame Überschneidung. Jeder Fremdzugriff umfasst separat USB, hidraw, Input, PC/SC, Dienste und Fach-App. Pro ermitteltem Zugriffspunkt sind erfolgreicher Eigentümertest und abgewiesener Fremdtest erforderlich. Null ermittelte optionale Zugriffspunkte sind nur mit geprüfter Bestandsaufnahme begründet. Für USB, hidraw und App ist mindestens ein Zugriffspunkt erforderlich. EACCES/EPERM oder explizite Dienst-/Anwendungsverweigerungen erfassen. Ein fehlender Knoten, ein defekter Dienst oder ein fehlender positiver Eigentümertest bleiben offene Fälle.

Für Geräteknoten kann das jeweilige Standardkonto `python3 -B testkit/node_access.py --actor A --owner B usb /dev/bus/usb/BBB/DDD` verwenden. `hidraw`, `input` und `hiddev` wählen den jeweiligen Knotentyp. Für den gemessenen Legacy-Knoten `/dev/usb/hiddevN` verifiziert der Prüfer zusätzlich die sysfs-Klasse `usbmisc` und den Gerätenamen. Im Einplatzpiloten müssen sowohl das persönliche Standardkonto als auch jedes Fremdkonto für beide Öffnungsarten EACCES oder EPERM erhalten. Der Eintrag muss `root_owned: true` und `mode: "0600"` zeigen. Ein erfolgreiches OPENED belegt einen Rechtefehler. Der administrative O_PATH-Nachweis des Brokers und der positive Eigentümertest über USB, hidraw und direktes CCID ergänzen diese Kontrolle. Den realen Pfad im laufenden Gast mittels gesicherter Gerätebindung ermitteln. Das Werkzeug prüft über sysfs den Yubico-Elternknoten, öffnet den Knoten lesend bzw. zum Lesen/Schreiben und schließt sofort. Es überträgt keine Gerätebefehle und liest keine Eingabeereignisse. Exit 0 meldet eine verwertbare Beobachtung einschließlich eines tatsächlich gelungenen Fremdöffnens. Für die Abnahme sind die gemeldeten Ergebnisse beider Öffnungsmodi sowie die zugehörige Eigentümerkontrolle auszuwerten. PC/SC, Dienste und Fach-App benötigen eigene Funktionsproben.

Die Fedora-/Windows-Inventuren und die RPM-/Knotenprüfungen sind eigenständig ausführbar. Das Kit kann den App-Dialog, gerätespezifische Funktionsaufrufe, DVC-Telemetrie, Hardwarewechsel und Wartungsvorgänge erst mit den dafür verfügbaren Komponenten und Testplätzen belegen.

Der Einplatzläufer vergleicht VID/PID und vollständige Interface-Deskriptoren zwischen Fedora und Windows. Pro Interface zeigt er die beiden ausgeführten Methoden an. Für CCID sind beispielsweise ein direktes GetSlotStatus auf Fedora und PIV GET VERSION über PC/SC auf Windows gültig. Vor, während und nach der USB-Bindung verlangt der Läufer auf Windows pro Interface denselben konkreten Aufruf.

Bei aktiv eingerichtetem Pilot-RPM kann `testkit/rpm_identity.py DATEI.rpm --pilot-account-stdin` den erwarteten persönlichen Standardkontonamen über die Standardeingabe entgegennehmen. Die Erwartung muss aus der Testplatzzuordnung stammen. Nur Inhalt, Größe und Zeitstempel von `/etc/yubirdp-pilot/account` dürfen dann abweichen. Die Datei muss als reguläre, root-eigene %config(noreplace) im RPM geführt sein, Modus 0600 haben und exakt das erwartete Konto enthalten. Das Verzeichnis und alle übrigen Paketdateien werden überprüft. Das Ergebnis enthält NEVRA und Paket-SHA-256.

### Plasma auf Wayland

Für bestehende Xfce-Läufe bleibt Schema 1 unverändert. Ohne Plattformangabe oder mit `--platform xfce-x11` prüft der Runner weiterhin Xfce. Für Plasma den gleichen Runner ausdrücklich mit `python -B testkit/acceptance.py LAUF --platform plasma-wayland --json` aufrufen. Der Runner erkennt die Plattform nicht automatisch. Ein fehlender oder widersprüchlicher Nachweis sperrt die Freigabe.

Für Plasma gelten dieselben Fall-IDs und Pflichtphasen. Die folgenden Angaben ergänzen die oben beschriebenen Messungen.

* Das Manifest enthält `schema` mit dem Zahlenwert 2 sowie `platform` mit dem Wert `plasma-wayland`. Jede Messdatei enthält ebenfalls `platform` mit diesem Wert, auch bei SKIP, BLOCKED oder FAIL.
* Unter `systems` ersetzen die gemessenen Versionszeichenketten `kwin`, `plasma_workspace` und `pipewire` das Feld `xorgxrdp`. Für `fedora` die Release-Nummer wie `45`, für `kernel` die Kernelversion und für `xrdp` die vollständige Version samt Release wie `0.10.80-2.fc45` eintragen. Die Angaben zu Windows, mstsc, Fach-App, Schlüsselmodell und Firmware bleiben erforderlich.
* Auf oberster Ebene identifiziert `xrdp_package` die verwendete xrdp-RPM durch `nevra` und `sha256`. Die Phasen führen unter `package` die jeweilige USB-RPM. Beispiele für die beiden Paketnamen mit Version sind `xrdp-plasma-lab-0:0.10.80-2.fc45.x86_64` und `yubirdp-plasma-0:0.2.0-2.fc45.x86_64`. Ein Durchlauf hält die xrdp-Version fest und verlangt weiterhin ein echtes USB-Paketupdate und die anschließende Neuinstallation.
* In `initial.desktop`, `reboot.desktop`, `update.desktop` und `final.desktop` die Zähler `distinct_plasma_wayland_desktops`, `distinct_kwin_processes` und `distinct_xrdp_channel_servers` mit je drei gemessenen Instanzen anstelle von `distinct_xfce_desktops` vorlegen. Alle übrigen Desktopzähler bleiben gleich. Unter `facts.versions` jeweils die in der Phase festgestellten Werte für `fedora`, `kernel`, `xrdp`, `kwin`, `plasma_workspace` und `pipewire` dokumentieren. Unter `facts.xrdp_package` die in der Phase festgestellte Paketidentität angeben. Beide Nachweise müssen mit dem Manifest übereinstimmen.

Die Auswertung prüft die vorgelegten Belege. Sie startet keine Sitzung und ermittelt keine Version selbst. Die Labormessungen mit FreeRDP ersetzen keine der drei mstsc-Sitzungen, Hardwareprüfungen oder Fach-App-Vorgänge.

Für beide Desktopvarianten erfordert die Drei-Platz-Prüfung das vermessene Profil `1050:0407`. In `windows` und `fedora` stehen die ermittelten Schnittstellen. In `used` stehen die tatsächlich erfolgreich aufgerufenen Schnittstellen einschließlich der lesenden Kontrollen für OTP, FIDO und CCID. Alle drei Listen müssen vollständig sein. Der Anwendungsnachweis wird gesondert geführt.

Bei `final.cycle.<Konto>.lock` müssen nach dem Sperren alle alten Bindungen und nutzbaren Alt-Handles verschwunden sein. Solange die Sitzung gesperrt ist, darf keine neue Bindung entstehen. Nach Entsperrung ist eine neue erfolgreiche Eigentümeroperation erforderlich. Der historische Fall `setup.shadow` erfasst den isolierten Vorversuch aus dem Prüfplan. Er startet keinen weiteren Dienst und ersetzt keinen Nachweis der drei installierten Dienste.

Windows und Fedora müssen die drei Schnittstellen `00:03:01:01`, `01:03:00:00` und `02:0b:00:00` melden. Je Fremdzugriffsrichtung werden ein USB-Gerät, zwei hidraw-Knoten und ein Input-Knoten mit positiver Eigentümerkontrolle verlangt. Die Bestandsaufnahme entscheidet, welche PC/SC- und Dienstzugriffe zusätzlich zu prüfen sind. Nur die Zahl null einzutragen belegt keine Abwesenheit. Für die numerischen Fedora-Laborpakete mit Epoch 0 muss die USB-Version steigen oder bei gleicher Version das Release. Eine kleinere Version mit größerem Release, derselbe Stand mit führenden Nullen oder allein ein anderer Hash reichen nicht.

### Inventarbeleg für die Plasma-Isolationsprüfung

Jede Plasma-Isolationsmessung verweist unter `facts.inventory_sha256` auf den SHA-256 der unveränderten Inventardatei in `LAUF/records/<sha256>.json`. Das gilt auch bei null Zugriffspunkten. Der Beleg gehört zur jeweiligen Messung und erhält keinen zusätzlichen Eintrag in `run.json`. Für denselben Eigentümer und dieselbe Phase oder Wiederherstellung müssen beide fremden Konten exakt denselben Inventarbeleg verwenden. Verweisen A→C und B→C für dieselbe Inventar-ID auf unterschiedliche SHA-256-Werte, scheitern beide Prüfungen mit `conflicting-inventory`. Gleiche Zähler allein reichen nicht aus.

Der Beleg übernimmt `platform`, `run`, `commit` und `package` aus dem Lauf bzw. der Phase. `status` muss `MEASURED` sein. `at` bezeichnet den Zeitpunkt der Bestandsaufnahme in der Phase vor oder spätestens bei der Zugriffsprüfung. Für `initial.isolation.B.C` lautet die Beleg-ID `initial.inventory.C`, für `final.recover.A.isolation.B.C` entsprechend `final.recover.A.inventory.C`. Nach einer Wiederherstellung ist die Bestandsaufnahme zu wiederholen.

Das folgende Beispiel zeigt ausschließlich `facts` einer Inventur mit keinem erreichbaren Leser und einem Dienst.

```json
{
  "pcsc": {"method": "pcsc-readers", "exit": 0, "targets": []},
  "services": {"method": "system-and-user-services", "exit": 0, "targets": ["S1"]}
}
```

`pcsc-readers` erfasst die für den jeweiligen Schlüssel ermittelten Leser. Bei nachgewiesen fehlender PC/SC-Installation ist `pcsc-not-installed` mit leerer Liste zulässig. `system-and-user-services` erfasst die tatsächlich zugänglichen Schnittstellen von System- und Benutzerdiensten für diesen Schlüssel. `exit` ist der Rückgabewert der Inventur. Ein nicht erreichbarer oder defekter Dienst gilt als unvollständig. Je Zugriffspunkt nur einen eindeutigen lauflokalen Alias wie `R1` oder `S1` verwenden. Die Listenlänge muss jeweils mit `discovered`, erfolgreichen Eigentümerprüfungen und abgewiesenen Fremdzugriffen übereinstimmen. Fehlende Belege sperren die Freigabe. Der Runner prüft die Belege, führt die Leser- und Dienstsuche aber nicht selbst aus.

### Inventur und RPM-Prüfung für Plasma

`python3 -B testkit/fedora_inventory.py --platform plasma-wayland` erfasst im Gast die beiden Laborpakete, KWin, Plasma Workspace und PipeWire sowie die beiden regulären xrdp-Dienste und alle drei USB-Dienstinstanzen. `versions` hat die Form der in den Desktopmessungen benötigten Versionswerte. Fehlende Pakete oder inaktive Instanzen führen zu `INCOMPLETE` und Exit 1. Die Inventur belegt keine aktiven Gerätesitzungen. Ein Labor mit abweichenden temporären Dienstnamen erfüllt diese Dienstprüfung nicht. Ohne Profil gilt weiterhin die bisherige Xfce-Inventur.

Die folgenden Aufrufe prüfen jeweils eine bereits installierte Lieferung. Beim eingerichteten USB-Paket die drei unabhängigen Sollzeilen über die Standardeingabe übergeben. Die Variable `SOLLDATEI` verweist auf eine geschützte Vorgabe der Testplatzzuordnung. Die zu überprüfende installierte Datei selbst darf nicht als Vorgabe dienen.

```sh
python3 -B testkit/rpm_identity.py "$XRDP_RPM" --platform plasma-wayland
python3 -B testkit/rpm_identity.py "$USB_RPM" --platform plasma-wayland --plasma-accounts-stdin < "$SOLLDATEI"
```

Jede Sollzeile enthält Kontoname, ein Leerzeichen und UID in Portreihenfolge. Der Prüfer vergleicht die Zuordnung mit der lokalen Kontendatenbank. Nur bei `yubirdp-plasma` darf die root-eigene Datei `/etc/yubirdp-plasma/accounts` mit Modus 0600 im Verzeichnis 0700 in Größe, Digest und Zeitstempel abweichen. Die Option `--pilot-account-stdin` bleibt dem Einplatzpiloten vorbehalten. Ohne Kontooption ist die RPM-Prüfung strikt. Für xrdp gilt keine Konfigurationsausnahme. Die Paketidentität deshalb vor Änderungen an dessen Konfiguration erfassen und geänderte Stände gesondert nachweisen.

## Regression aus sauberem Checkout

Im Checkout-Stamm mit `python -B -m unittest discover -s testkit -p "test_*.py" -v` ausführen. Unter Fedora `python3` verwenden. Die Tests erzeugen temporäre Software-Fixtures und prüfen unter anderem fehlende Messungen, manipulierte Belege, fehlende Eigentümerkontrolle, unvollständige Schnittstellen, weiter lokal nutzbare Gerätefunktionen und fehlende zeitliche Überschneidung.
