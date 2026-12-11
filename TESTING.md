# Validation

The installed Fedora 45 pilot RPM 0.1.0-6.4.1 was exercised on one Windows 11
workstation with a YubiKey 5 series in USB mode 1050:0407. The published run
uses anonymized owner and connection labels. The six records retain their
original SHA-256 file identities. From the repository root, reproduce the
one-seat result with:

```sh
python3 -B testkit/pilot.py validation/one-seat
```

The six cases cover functional Windows measurements before, during and after
redirection, both RDP dynamic channels, use of all three interfaces on Fedora,
and release after disconnect. Fedora completed 34 three-interface samples;
three complete samples fell inside the interval of measured Windows exclusion.
The pilot uses direct CCID on Fedora. Guest PC/SC reader lists could not be
tested because the client library was absent. The three-seat and business
application acceptance run still requires its hardware and application.

## Offline software checks

Install gcc, kernel-headers, python3-pyusb and rpm-build on Fedora. The offline USB tests compile a small helper against the system USB headers, and the RPM identity regression builds a temporary RPM. Run the suites separately from the repository root:

```sh
set -eu
for suite in pilot backend transport hardware testkit; do
    python3 -B -m unittest discover -s "$suite" -p 'test_*.py'
done
```

The Windows probes use the local Windows USB and smart-card APIs. Run
`python -B -m unittest discover -s windows` and
`powershell -NoProfile -File windows/test_descriptors.ps1` on Windows for
the offline tests. Only run functional probes on the designated physical test
key. For a live run use your own local RDP profile selecting exactly that key,
collect before/during/after observations and replay the recorded proof with
the runner. See [test-kit instructions](testkit/README.md) for record formats,
inter-account checks and the separate full-acceptance runner.
For the Linux functional probe install PyUSB and the fido2-token utility.
Use the Windows and Fedora tools' --help output for arguments.
The historic internal raw captures are excluded from this public dataset.

For a new timed run, follow [the Windows and Fedora measurement procedure](testkit/MEASURING.md).
