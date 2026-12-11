# Synthetic descriptor-parser tests. No access to PnP, USB hubs, or a token.
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'HubDescriptors.cs')
function Must-Reject([byte[]]$data, [string]$reason) {
    try { $null = [RdpUsbMeasurement.HubDescriptors]::ParseConfiguration($data, 0) }
    catch {
        if ($_.Exception.GetBaseException().Message -ceq $reason) { return }
        throw
    }
    throw "Expected $reason"
}
[byte[]]$raw = @(9,2,18,0,1,1,0,128,50, 9,4,0,0,0,3,1,1,0)
$cfg = [RdpUsbMeasurement.HubDescriptors]::ParseConfiguration($raw, 0)
if ($cfg.bytes -ne 18 -or $cfg.bNumInterfaces -ne 1 -or $cfg.interfaces[0] -cne '00:03:01:01') { throw 'valid-fixture' }
$bad = $raw.Clone(); $bad[2]=17; Must-Reject $bad 'usb-config-header'
$bad = $raw.Clone(); $bad[9]=0; Must-Reject $bad 'usb-config-framing'
$bad = $raw.Clone(); $bad[9]=10; Must-Reject $bad 'usb-config-framing'
$bad = $raw.Clone(); $bad[4]=2; Must-Reject $bad 'usb-interface-count'
$bad = $raw.Clone(); $bad[12]=1; Must-Reject $bad 'usb-interface-count'
[byte[]]$two = $raw + $raw[9..17]; $two[2]=27; Must-Reject $two 'usb-duplicate-interface'
$two[21]=1
$cfg = [RdpUsbMeasurement.HubDescriptors]::ParseConfiguration($two, 0)
if ($cfg.bNumInterfaces -ne 1 -or $cfg.interfaces.Count -ne 1 -or $cfg.bytes -ne 27) { throw 'alternate-setting' }
'8 synthetic Windows descriptor-parser checks passed'
