# Measure USB availability on Windows and Fedora in the same interval

Run the Windows probes on the workstation whose RDP profile selects the test YubiKey. Run the Fedora probe in the owning user's unlocked xrdp desktop. Use the same Windows account and elevation level for all three Windows USB readings. Reading the local FIDO endpoint can require elevation. The clock collector can run in a separate ordinary Windows console.

## Prepare the clocks and the Windows baseline

Choose a new private run directory under `LOCALAPPDATA` on a local filesystem supporting hard links. In PowerShell, from the public repository root:

```powershell
$run = (New-Item -ItemType Directory -Path (Join-Path $env:LOCALAPPDATA ("usb-measure-" + [guid]::NewGuid()))).FullName
```

Set `$guest`, `$sshUser`, `$aliasName`, `$knownHosts`, `$identity`, `$hostPin` and `$fidoPin` for the deployment. The dedicated known-hosts file must have one verified `ALIAS ssh-ed25519 PUBLIC_KEY` entry. The identity must be a local OpenSSH Ed25519-SK handle with its matching `.pub` file. Use the approved host and FIDO fingerprints in OpenSSH's `SHA256:` format. Compare them with previously trusted records. The SSH account needs permission to run Python 3 on the guest. Keep the token local for this login.

```powershell
python -IBS testkit/fido_clock.py --run-dir "$run" --host "$guest" --user "$sshUser" --host-key-alias "$aliasName" --known-hosts "$knownHosts" --identity "$identity" --host-fingerprint "$hostPin" --fido-fingerprint "$fidoPin"
```

The optional `--port` defaults to 22. Confirm the login in the local Windows console. The helper establishes one pinned SSH connection and writes nine raw time samples to `clock-before.json`. Leave this console open. Its total deadline is 12 minutes.

In a second PowerShell window, use the same `$run` path and set `$profilePath` to the RDP profile that selects the physical key. With the device still available locally, run:

```powershell
$result = python -IB windows/exercise_usb.py --rdp "$profilePath" --phase before --save-before "$run/private-before.json"
if ($LASTEXITCODE -ne 0) { throw "Windows before probe did not observe all three local functions" }
[IO.File]::WriteAllText((Join-Path $run 'windows-before.json'), ($result -join [Environment]::NewLine))
```

Continue when the Windows probe reports `OBSERVED` and the clock file is present. The private baseline contains sealed endpoint references. Keep it on this workstation.

## Measure the owner's USB functions while Windows has released the device

Connect using the same profile in mstsc and confirm USB redirection. From a terminal in the owning Fedora desktop, run the following command from the public repository root. Choose a new output filename on a local Linux filesystem that supports hard links.

```sh
python3 -B hardware/observe_owner_window.py --output "$HOME/owner-window.json" --seconds 16 --pause-ms 20
```

The collector samples for 16 seconds by default. After each finished sample it waits at least 20 ms before starting the next. The gap keeps adjacent samples apart when the correlator expands their bounds for clock-reading uncertainty. Each sample uses the existing USB descriptor, OTP, FIDO and CCID checks for the pilot device. A failed or blocked sample ends the series and is retained in the JSON file. Exit 0 means the guest samples passed, 1 indicates an unsuccessful sample, and 2 indicates a setup or output error. An interrupted process can leave a `.collecting` file. Choose a fresh output name for a new run.

While the guest collector is running, return to the second Windows console and run:

```powershell
$result = python -IB windows/exercise_usb.py --rdp "$profilePath" --phase during --before "$run/private-before.json"
if ($LASTEXITCODE -ne 0) { throw "Windows during probe did not observe exclusion" }
[IO.File]::WriteAllText((Join-Path $run 'windows-during.json'), ($result -join [Environment]::NewLine))
```

## Close the interval and replay the proof

Once **both** the guest series and the Windows during probe have finished, write the SHA-256 of the completed before file as lowercase hexadecimal ASCII. Publish the gate by renaming it in the same directory.

```powershell
$before = Join-Path $run 'clock-before.json'
$staged = Join-Path $run ("signal-" + [guid]::NewGuid() + ".tmp")
[IO.File]::WriteAllText($staged, (Get-FileHash -LiteralPath $before -Algorithm SHA256).Hash.ToLowerInvariant(), [Text.Encoding]::ASCII)
[IO.File]::Move($staged, (Join-Path $run 'clock-after.go'))
```

Wait for `clock-after.json` and a successful clock-helper exit. Disconnect RDP normally and verify the three local Windows functions again.

```powershell
$result = python -IB windows/exercise_usb.py --rdp "$profilePath" --phase after --before "$run/private-before.json"
if ($LASTEXITCODE -ne 0) { throw "Windows after probe did not observe all three local functions" }
[IO.File]::WriteAllText((Join-Path $run 'windows-after.json'), ($result -join [Environment]::NewLine))
```

Transfer the completed guest `owner-window.json` to `$run` using an approved path. Replay the immutable input files from the repository root:

```powershell
python -B testkit/correlate_owner_window.py --clock-before "$run/clock-before.json" --windows-during "$run/windows-during.json" --owner-window "$run/owner-window.json" --clock-after "$run/clock-after.json"
```

Exit 0 identifies a complete guest sample inside the Windows exclusion interval under the reported clock-offset assumption. If the run is incomplete, retain its inputs and status. Repeat with a fresh run directory and start the Windows during probe well inside the guest window. This check covers one owner, one device and the measured interval.
