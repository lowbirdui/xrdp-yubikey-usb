# YubiKey USB forwarding for xrdp

Forward one physical YubiKey from Windows Remote Desktop Connection (mstsc.exe)
into a Fedora session. Select the key under **Local Resources → More →
Other supported RemoteFX USB devices** for that connection. Windows must offer
the composite USB device through MS-RDPEUSB. The client needs no additional
agent.

The xrdp channel server carries two dynamic channels for device negotiation and
USB requests. A Linux worker translates the requests between RDP and USB/IP.
A supervisor checks the authenticated xrdp session, binds the device to a VHCI
port and revokes access when the screen locks or the connection ends.

See [build instructions and test limits](T57.md) for the current experimental
packages for one Xfce session or three separate Plasma Wayland sessions.
Each session accepts one device matching an [approved profile](pilot/profiles.py).
Only the measured YubiKey profile `1050:0407` is enabled. Plasma needs a
separate experimental xrdp build. Idle and lock behavior needs further testing.

## Historical Xfce results for `pilot-0.1.0-6.4.1`

Fedora 45 x86_64, xrdp/Xfce, one personal standard account, one Windows 11 PC
and one physical key. With the 6.4.1 pilot RPM, Windows and Fedora each used
all three interfaces during their respective ownership periods. After
disconnect, Windows regained all three. Six anonymized evidence records and their
software verifier are included in [Testing](TESTING.md).

Three concurrent workstations, the business application and guest PC/SC reader
enumeration remain unverified. Device-node ownership uses the Linux UID.
Dedicate the pilot account to its RDP session. See [Build and operation](BUILD.md)
for required companion packages, configuration and removal.

## Source and licenses

Original code is available under [Apache-2.0](LICENSE).
[NOTICE](NOTICE) identifies third-party code and the upstream patch licenses.
The Fedora packaging retains the source inputs of the measured pilot.
The project is independent of Yubico, Microsoft, Fedora, Xfce and xrdp.

See [upstream contributions](contributions/README.md) for the independent FreeRDP fixes and the rebased Xfce changes.
