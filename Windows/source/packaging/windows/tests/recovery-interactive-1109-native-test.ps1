# IRVIO Project
# Copyright (C) 2026 IRVIO Project contributors
# SPDX-License-Identifier: AGPL-3.0-only
# https://irvio.net
# irvio@proton.me

$ErrorActionPreference='Stop'
if($env:IRVIO_RECOVERY_LAB -cne 'DISPOSABLE_WIN11_PEER'){throw 'Explicit disposable VM gate required'}
if(-not(Test-Path 'C:\IrvioBSELab\ui-current-04545ac\Windows')){throw 'Not disposable IRVIO VM'}
$sid=(Get-LocalUser IrvioLab).SID.Value
$program='C:\Program Files\IRVIO'
$driver='C:\Program Files\IRVIO Exit Driver'
Get-Process irvio,irvio-ui-bridge -ErrorAction SilentlyContinue | Where-Object {$_.Path -like "$program\ui\*"} | Stop-Process -Force
Stop-Service IRVIO -ErrorAction Stop
if((Get-Service IRVIO).Status -ne 'Stopped'){throw 'Daemon still active'}
if(-not(Test-Path 'C:\ProgramData\IRVIO\installation.json')){throw 'No ownership record'}
Copy-Item 'C:\ProgramData\IRVIO\profile' 'C:\IrvioBSELab\traffic-profile-backup-1109' -Recurse
Remove-Item -LiteralPath $program -Recurse -Force
foreach($p in @('C:\ProgramData\IRVIO',$driver,(Join-Path $driver 'WinDivert64.sys'))){
 $acl=Get-Acl $p
 $rule=New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','Allow')
 $acl.AddAccessRule($rule);Set-Acl $p $acl
}
foreach($p in @('C:\Users\Public\Desktop\IRVIO.lnk','C:\ProgramData\Microsoft\Windows\Start Menu\Programs\IRVIO.lnk')){if(Test-Path $p){Remove-Item -LiteralPath $p -Force}}
$action=New-ScheduledTaskAction -Execute 'C:\IrvioBSELab\IRVIO-Recovery-Uninstall-1109.exe' -Argument '--unattended'
$principal=New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName IRVIO-Recovery-1109-Test -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask IRVIO-Recovery-1109-Test
'INTERACTIVE_ADMIN_DAMAGED_UNINSTALL_STARTED'
