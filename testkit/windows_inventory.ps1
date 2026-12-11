[CmdletBinding()]
param([string] $RdpFile)
$ErrorActionPreference = 'Stop'
try {
    $system = Get-CimInstance -ClassName Win32_OperatingSystem
    $mstsc = Get-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\mstsc.exe')
    $keys = @{}
    $parents = @{}
    $nodes = @(Get-PnpDevice -PresentOnly)
    # Count present physical USB parents only. Composite interface IDs contain &MI_.
    foreach ($node in $nodes) {
        if ($node.InstanceId -match '^USB\\VID_1050&PID_([a-fA-F0-9]{4})(?:&REV_[a-fA-F0-9]{4})?\\') {
            $pair = '1050:' + $Matches[1].ToLowerInvariant()
            $keys[$pair] = 1 + [int]$keys[$pair]
            $parents[$node.InstanceId] = [ordered]@{vid_pid=$pair; pnp_interfaces=@()}
        }
    }
    # Resolve each MI child to its own composite parent. Only the public interface
    # number and class tuple leave this process. A missing property is inconclusive.
    foreach ($node in $nodes) {
        if ($node.InstanceId -notmatch '^USB\\VID_1050&PID_[a-fA-F0-9]{4}&MI_([a-fA-F0-9]{2})\\') { continue }
        $number = $Matches[1].ToLowerInvariant()
        $parent = (Get-PnpDeviceProperty -InstanceId $node.InstanceId -KeyName 'DEVPKEY_Device_Parent').Data
        if (-not $parents.ContainsKey($parent)) { throw 'unmatched-parent' }
        $compat = @((Get-PnpDeviceProperty -InstanceId $node.InstanceId -KeyName 'DEVPKEY_Device_CompatibleIds').Data)
        foreach ($id in $compat) {
            if ($id -match '^USB\\Class_([0-9a-f]{2})&SubClass_([0-9a-f]{2})&Prot_([0-9a-f]{2})$') {
                $descriptor = ('{0}:{1}:{2}:{3}' -f $number, $Matches[1], $Matches[2], $Matches[3]).ToLowerInvariant()
                $parents[$parent]['pnp_interfaces'] += $descriptor
                break
            }
        }
    }
    $result = [ordered]@{
        status = 'OBSERVED'
        at = [DateTime]::UtcNow.ToString('o')
        windows_build = $system.BuildNumber
        mstsc_version = $mstsc.VersionInfo.FileVersionRaw.ToString()
        present_yubico_parent_counts = $keys
        present_yubico_devices = @($parents.Values)
    }
    if ($RdpFile) {
        $lines = @(Get-Content -LiteralPath $RdpFile)
        $public = @{}
        foreach ($setting in 'redirectsmartcards', 'redirectwebauthn') {
            $selected = @($lines | Where-Object { $_ -match "^\s*${setting}:i:" })
            $public[$setting] = 'unspecified'
            if ($selected.Count -eq 1 -and $selected[0] -match ':i:([01])\s*$') {
                $public[$setting] = $Matches[1]
            } elseif ($selected.Count -gt 0) {
                $public[$setting] = 'ambiguous'
            }
        }
        $usb = @($lines | Where-Object { $_ -match '^\s*usbdevicestoredirect:s:' })
        $public['usb_selector_lines'] = $usb.Count
        $public['usb_selector_mentions_yubico'] = [bool]($usb -match 'VID_1050')
        $result['rdp_settings'] = $public
    }
    $result | ConvertTo-Json -Depth 4
    exit 0
} catch {
    [ordered]@{ status = 'BLOCKED'; reason = 'inventory-incomplete' } | ConvertTo-Json
    exit 1
}