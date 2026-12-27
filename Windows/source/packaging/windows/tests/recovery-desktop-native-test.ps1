$ErrorActionPreference='Stop'
if($env:IRVIO_RECOVERY_LAB -cne 'DISPOSABLE_WIN11_PEER'){throw 'This test deliberately damages the disposable VM installation; explicit lab gate required'}
$sid=(Get-LocalUser IrvioLab).SID.Value
$setup='C:\IrvioBSELab\IRVIO-2.0.1108-Recovery-Setup.exe'
$msi='C:\IrvioBSELab\ui-current-04545ac\msi-recovery-1108\irvio-2.0.1108-preview-x64.msi'
function Run-Setup {
 $p=Start-Process $setup -ArgumentList @('--unattended-for',$sid) -Wait -PassThru
 if($p.ExitCode){throw "Setup failed $($p.ExitCode)"}
 if((Get-FileHash 'C:\Program Files\IRVIO\daemon\irviod.exe').Hash -ne 'E9944515D245CA86C1EBF7DA6441904DFA9B2F21C94F8D615E579F417020BE40'){throw 'Network-fix daemon missing'}
}
function Damage-Lab {
 Get-Process irvio,irvio-ui-bridge -ErrorAction SilentlyContinue | Where-Object {$_.Path -like 'C:\Program Files\IRVIO\ui\*'} | Stop-Process -Force
 Start-Sleep -Seconds 2
 Remove-Item -Force -LiteralPath 'C:\Program Files\IRVIO\ui\irvio.exe','C:\Program Files\IRVIO\ui\flutter_windows.dll'
 $acl=Get-Acl 'C:\ProgramData\IRVIO'
 $rule=New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','Allow')
 $acl.AddAccessRule($rule);Set-Acl 'C:\ProgramData\IRVIO' $acl
}
Run-Setup
'FRESH_SETUP_PASS'
Damage-Lab
Run-Setup
'DAMAGED_INSTALL_TO_NEW_SETUP_PASS'
Damage-Lab
$i=New-Object -ComObject WindowsInstaller.Installer
$products=@($i.RelatedProducts('{677B6D80-1DC9-4496-887E-B7EBC71B277D}'))
if($products.Count -ne 1){throw 'Unexpected registrations'}
$p=Start-Process msiexec.exe -ArgumentList @('/x',$products[0],'/qn','/norestart','/L*V','C:\IrvioBSELab\recovery-new-msi-remove.log') -Wait -PassThru
if($p.ExitCode -notin @(0,3010)){throw "New MSI damaged uninstall failed $($p.ExitCode)"}
if(Get-Service IRVIO -ErrorAction SilentlyContinue){throw 'Service remains'}
if(Test-Path 'C:\Program Files\IRVIO'){throw 'Application remains'}
if(-not(Test-Path 'C:\ProgramData\IRVIO\profile')){throw 'Profile lost'}
'NEW_MSI_DAMAGED_UNINSTALL_PASS'
Run-Setup
Start-Service IRVIO
Start-ScheduledTask 'IRVIO-BSE-UI-Preview'
Copy-Item $setup 'C:\Users\IrvioLab\Desktop\IRVIO-2.0.1108-Recovery-Setup.exe'
Copy-Item $msi 'C:\Users\IrvioLab\Desktop\IRVIO-2.0.1108-windows-x64.msi'
'FINAL_REINSTALL_UI_RESTORED_PASS'
