# IRVIO Uninstaller (Windows 11 x64)

1. Copy `IRVIO-Uninstall.exe` to the laptop.
2. Run it and approve the administrator/UAC prompt.
3. Confirm removal. IRVIO UI windows close and VPN/sharing stops.
4. Wait for the completion dialog before installing the new MSI.

The connection profile, identity and Private VPN access are retained. This is
not a profile reset. Do not run another installer simultaneously.

This unsigned development recovery utility supports the IRVIO desktop MSI
family only. It refuses foreign, modified or unowned files/services. It uses
the existing maintenance backend to verify network cleanup before removing
application files. It never force-kills the daemon or blindly removes WFP rules.

Old MSI registrations can refer to a different payload after a script-based
update. After verified application removal, the utility backs up that product's
cached MSI, disables only its now-redundant custom removal callbacks, and asks
Windows Installer to remove the registration/cache. On MSI failure the cached
package is restored. It does not delete Windows Installer registry keys by hand.

Logs and recovery copies are kept in:
`C:\ProgramData\IRVIO-Uninstall-<timestamp>\`

If removal fails, send `uninstall.log` and `msi-uninstall.log` from that folder.
Do not manually delete the remaining daemon/protection or MSI registry entries.
Configuration/diagnostics and protected recovery copies are intentionally kept.

Build on Windows from the Windows source root:
`go test ./cmd/irvio-uninstall`
`go build -trimpath -ldflags "-H windowsgui" -o IRVIO-Uninstall.exe ./cmd/irvio-uninstall`

The embedded support scripts must match `packaging/windows`; the unit test
checks this. `--unattended` is only for an already elevated controlled test.
