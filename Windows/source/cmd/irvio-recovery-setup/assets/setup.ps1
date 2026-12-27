# IRVIO Project
# Copyright (C) 2026 IRVIO Project contributors
# SPDX-License-Identifier: AGPL-3.0-only
# https://irvio.net
# irvio@proton.me
param([Parameter(Mandatory=$true)][ValidatePattern('^S-1-5-21-\d+-\d+-\d+-\d+$')][string]$DesktopSID)
$ErrorActionPreference='Stop'
try {
 $installer=New-Object -ComObject WindowsInstaller.Installer
 $products=@($installer.RelatedProducts('{677B6D80-1DC9-4496-887E-B7EBC71B277D}'))
 if($products.Count -gt 1){throw 'Multiple IRVIO MSI registrations require inspection'}
 if($products.Count -eq 1){
  $p=Start-Process (Join-Path $PSScriptRoot 'IRVIO-Recovery-Uninstall.exe') -ArgumentList '--unattended' -Wait -PassThru
  if($p.ExitCode){throw "Recovery/uninstall failed: $($p.ExitCode)"}
 }
 $msi=Join-Path $PSScriptRoot 'IRVIO-2.0.1109.msi'
 $log=Join-Path $PSScriptRoot 'msi-install.log'
 $p=Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart',('IRVIODESKTOPSID='+$DesktopSID),'DESKTOPSHORTCUT=1','STARTMENUSHORTCUT=1','/L*V',('"'+$log+'"')) -Wait -PassThru
 if($p.ExitCode -notin @(0,3010)){throw "MSI installation failed: $($p.ExitCode)"}
 Write-Output 'IRVIO_RECOVERY_SETUP_COMPLETE'
 exit 0
}catch{Write-Output $_.Exception.Message;exit 1}
