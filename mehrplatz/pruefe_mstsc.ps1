# Windows-Prüfung mit dem vorhandenen PnP-Modul. Keine Treiberänderung,
# keine Gerätebefehle und keine RDP-Anmeldung. Ohne -Profil nur Inventar.
# Ein mitgegebenes RDP-Profil bleibt unverändert. Keine Ausgabe seiner Werte.
[CmdletBinding()]
param([string]$Profil)
$ErrorActionPreference = 'Stop'
try {
    $client = Get-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\mstsc.exe')
    $devices = @(Get-PnpDevice -PresentOnly | Where-Object {
        $_.InstanceId -match '^USB\\VID_1050&PID_0407\\'
    })
    Write-Output ("mstsc {0}, passende USB-Geräte {1}" -f $client.VersionInfo.FileVersion, $devices.Count)
    if ($devices.Count -ne 1 -or $devices[0].Status -ne 'OK') {
        Write-Output 'Genau ein betriebsbereiter Testschlüssel je Arbeitsplatz erforderlich.'
        exit 2
    }
    if ($Profil) {
        $item = Get-Item -LiteralPath $Profil
        if ($item.Extension -ine '.rdp' -or $item.Length -gt 1048576) { exit 2 }
        $rows = @([IO.File]::ReadAllLines($item.FullName) | Where-Object {
            $_ -match '^\s*usbdevicestoredirect\s*:'
        })
        if ($rows.Count -ne 1 -or $rows[0] -notmatch '^\s*usbdevicestoredirect:s:(.*)$') {
            Write-Output 'Die USB-Geräteauswahl fehlt oder ist mehrdeutig.'
            exit 2
        }
        $entries = @($Matches[1] -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($entries.Count -ne 1 -or $entries[0] -ine $devices[0].InstanceId) {
            Write-Output 'Keine eindeutige positive Auswahl der vorhandenen USB-Instanz bestätigt.'
            exit 2
        }
        Write-Output 'Die vorhandene Geräteinstanz ist in der USB-Liste ausgewählt.'
    }
    Write-Output 'Nur Vorprüfung. Die Übertragung und die Freigabe im Windows-Dialog bleiben zu prüfen.'
    exit 0
} catch {
    Write-Output 'Die lokale Vorprüfung war nicht möglich. PnP-Zugriff und gegebenenfalls RDP-Datei prüfen.'
    exit 2
}
