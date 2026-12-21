[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RdpFile)
$ErrorActionPreference = 'Stop'
try {
    $item = Get-Item -LiteralPath $RdpFile
    if ($item.Length -gt 1048576) { throw 'usb-selector-size' }
    $selector = @([IO.File]::ReadAllLines($item.FullName) | Where-Object { $_ -match '^\s*usbdevicestoredirect\s*:' })
    if ($selector.Count -ne 1 -or $selector[0] -notmatch '^\s*usbdevicestoredirect:s:(.*)$') {
        throw 'usb-selector-lines'
    }
    $entries = @($Matches[1] -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($entries.Count -ne 1 -or $entries[0] -notmatch '^USB\\VID_1050&PID_0407\\[^\\;\s*?\[\]]{1,200}$') {
        throw 'usb-selector-target'
    }
    $target = $entries[0]
    $product = [Convert]::ToUInt16(([regex]::Match($target, '(?i)PID_([0-9a-f]{4})')).Groups[1].Value,16)
    function Get-Binding {
        $device = @(Get-PnpDevice -PresentOnly -InstanceId $target -ErrorAction Stop)
        if ($device.Count -ne 1 -or $device[0].InstanceId -ine $target -or $device[0].Status -ne 'OK') {
            throw 'usb-selected-device-unavailable'
        }
        $props = @{}
        foreach ($name in 'Parent','Address','Driver') {
            $props[$name] = (Get-PnpDeviceProperty -InstanceId $target -KeyName ('DEVPKEY_Device_' + $name)).Data
        }
        if (!$props.Parent -or !$props.Driver -or !$props.Address) { throw 'usb-port-unresolved' }
        return $props
    }
    $binding = Get-Binding
    Add-Type -Path (Join-Path $PSScriptRoot 'HubDescriptors.cs')
    $descriptors = [RdpUsbMeasurement.HubDescriptors]::Read($binding.Parent, $binding.Address, $binding.Driver, $product)
    $after = Get-Binding
    foreach ($name in $binding.Keys) { if ($binding[$name] -ne $after[$name]) { throw 'usb-selected-device-changed' } }
    [ordered]@{
        status = 'OBSERVED'
        at = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'")
        operation = 'USB-GET-DESCRIPTOR'
        descriptor = $descriptors
    } | ConvertTo-Json -Depth 7
    exit 0
} catch {
    $reason = $_.Exception.GetBaseException().Message
    if ($reason -cnotmatch '^usb-[a-z-]+(:[0-9]+)?$') { $reason = 'usb-probe-incomplete' }
    [ordered]@{status='BLOCKED'; reason=$reason} | ConvertTo-Json
    exit 1
}
