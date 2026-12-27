# IRVIO 2.0.1108 Windows recovery installer

For an older or damaged desktop MSI installation, launch
`IRVIO-2.0.1108-Recovery-Setup.exe` and confirm UAC and recovery.
It removes the previous MSI safely, retains the profile and installs the
embedded new MSI sequentially. No nested MSI transaction is used.

For a clean system, `IRVIO-2.0.1108-windows-x64.msi` can be used directly.
The new MSI also closes its UI before uninstall and can restore missing
payload files/repair the narrowly supported root ACL before removal.
This is an unsigned development preview, with BSE enabled by default and
the network-generation fix from 75f1baa. The daemon SHA-256 remains:
e9944515d245ca86c1ebf7da6441904dfa9b2f21c94f8d615e579f417020be40

Recovery requires one registered IRVIO desktop MSI, canonical owned services,
the installation metadata and the exact matching intact MSI payload cache.
It accepts only SYSTEM/Administrators ownership of the data root and removes
an extra ACL entry for the recorded enabled desktop account. It does not
grant a user access to system data, overwrite modified payload files, follow
reparse points or ignore a failed network-clean check. Other damage, missing
services/cache/metadata or unfinished maintenance requires diagnosis.

Profiles are preserved, not reset. Because the root was user-writable, the
tool cannot certify the historical authenticity of profile contents.

Logs/recovery copies:
- C:\ProgramData\IRVIO-Recovery-Setup-<timestamp>\
- C:\ProgramData\IRVIO-Uninstall-<timestamp>\

No reboot or VPN connect is initiated automatically. If a step fails, retain
the logs and do not manually remove the remaining protection or MSI keys.

Build on the Windows VM with the current Go/module cache:
1. Build MSI with packaging/windows/build-msi.ps1, version 2.0.1108.
2. Build cmd/irvio-uninstall to assets/IRVIO-Recovery-Uninstall.exe.
3. Copy the MSI to assets/IRVIO-2.0.1108.msi.
4. Run go build -trimpath -ldflags "-H windowsgui" ./cmd/irvio-recovery-setup.

Binary assets are build inputs, not source files to commit. Embedded support
scripts are checked against packaging/windows by the uninstaller unit test.
