# IRVIO Project
# Copyright (C) 2026 IRVIO Project contributors
# SPDX-License-Identifier: AGPL-3.0-only
# https://irvio.net
# irvio@proton.me

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
try {
 $installer=New-Object -ComObject WindowsInstaller.Installer
 $products=@($installer.RelatedProducts('{677B6D80-1DC9-4496-887E-B7EBC71B277D}'))
 if($products.Count -ne 1){throw "Expected one registered IRVIO MSI, found $($products.Count). No files or registrations were removed."}
 $product=[string]$products[0]
 if($product -notmatch '^\{[A-Fa-f0-9-]{36}\}$'){throw 'Invalid MSI product identity'}
 if($installer.ProductInfo($product,'ProductName') -cne 'IRVIO (Preview)' -or $installer.ProductInfo($product,'Publisher') -cne 'IRVIO Project'){throw 'Unexpected MSI product ownership'}
 Write-Output "Removing registered IRVIO product $product"
 $service=Get-CimInstance Win32_Service -Filter "Name='IRVIO'"
 if($null -ne $service){
  if($service.PathName -notmatch '^"(.+\\daemon\\irviod\.exe)"$'){throw 'Nonstandard daemon service command; refusing automatic changes'}
  $program=Split-Path (Split-Path $Matches[1] -Parent) -Parent
  $ui=Join-Path $program 'ui\irvio.exe'
  $bridge=Join-Path $program 'ui\irvio-ui-bridge.exe'
  foreach($p in @(Get-CimInstance Win32_Process | Where-Object {$_.ExecutablePath -and ($_.ExecutablePath -ieq $ui -or $_.ExecutablePath -ieq $bridge)})){
   Write-Output "Closing installed UI process $($p.ProcessId)"
   Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
  }
 }
 . (Join-Path $env:IRVIO_UNINSTALL_LOGDIR 'uninstall.ps1')
 $root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'IRVIO'
 $cached=$installer.ProductInfo($product,'LocalPackage')
 Assert-IRVIOInstallerACL $cached
 $modified=Join-Path $env:IRVIO_UNINSTALL_LOGDIR 'registration-cleanup.msi'
 Copy-Item -LiteralPath $cached -Destination $modified
 $db=$installer.OpenDatabase($modified,1)
 foreach($action in @('RemoveBackend','RollbackRemoveBackend','CommitBackend','SetRemoveBackend','SetRollbackRemoveBackend','SetCommitBackend')){
  $view=$db.OpenView("SELECT ``Action`` FROM ``InstallExecuteSequence`` WHERE ``Action``='$action'")
  $view.Execute(); if($null -eq $view.Fetch()){throw "Unsupported MSI layout: $action missing"}; $view.Close()
  $view=$db.OpenView("UPDATE ``InstallExecuteSequence`` SET ``Condition``='0' WHERE ``Action``='$action'")
  $view.Execute(); $view.Close()
 }
 $db.Commit()
 [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
 [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
 if(Test-Path (Join-Path $root 'installation.json')){
  try{$installed=Read-IRVIOInstallation}catch{
   $cache=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'IRVIO Installer\payload'
   Assert-IRVIOInstallParent $cache
   $db=$installer.OpenDatabase($cached,0)
   $view=$db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='irvioManifestHash'")
   $view.Execute();$row=$view.Fetch()
   if($null -eq $row){throw 'Registered MSI has no trusted payload hash'}
   $digest=$row.StringData(1)
   $view.Close()
   [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($row)
   [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
   [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
   . (Join-Path $env:IRVIO_UNINSTALL_LOGDIR 'recover-desktop.ps1')
   Restore-IRVIOMissingInstallation $cache $digest
   $installed=Read-IRVIOInstallation
  }
  $payload=Join-Path $env:IRVIO_UNINSTALL_LOGDIR 'payload'
  New-UpdateDirectory $payload
  foreach($file in $installed.manifest.files){
   $parts=$file.path.Split('/',2)
   $base=switch($parts[0]){'daemon'{Join-Path $installed.program 'daemon'};'ui'{Join-Path $installed.program 'ui'};'driver'{$installed.driver};'geo'{Join-Path $installed.root 'geo'};'licenses'{Join-Path $installed.program 'licenses'}}
   if($file.path -ceq 'geo/country.mmdb'){
    $base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'IRVIO Installer\payload\geo'
    Assert-IRVIOInstallerACL (Join-Path $base $parts[1])
   }
   $target=Join-Path $payload $file.path
   [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
   Copy-Item -LiteralPath (Join-Path $base $parts[1]) -Destination $target
  }
  Copy-Item -LiteralPath (Join-Path $installed.program 'payload-manifest.json') -Destination (Join-Path $payload 'payload-manifest.json')
  & (Join-Path $env:IRVIO_UNINSTALL_LOGDIR 'uninstall-desktop.ps1') -Payload $payload -ManifestSHA256 $installed.record.manifest_sha256 -DevelopmentUnsigned:$installed.record.development_unsigned -DesktopSID $installed.record.desktop_sid
 }
 $receipt=Read-UninstallJournal (Join-Path $root 'uninstalled.json')
 if($receipt.phase -cne 'completed' -or -not $receipt.retain_profile){throw 'Safe application removal not confirmed'}
 foreach($name in @('IRVIO','IRVIO-Recovery','WinDivert')){if($null -ne (Get-UninstallSCMService $name)){throw 'Owned services still present; MSI cleanup refused'}}
 foreach($path in @((Get-IRVIOProgramDirectory $receipt.record),(Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'IRVIO Exit Driver'),(Join-Path $root 'geo'))){if(Test-Path $path){throw 'Application files remain; MSI cleanup refused'}}
 $backup=Join-Path $env:IRVIO_UNINSTALL_LOGDIR 'original-registration.msi'
 Copy-Item -LiteralPath $cached -Destination $backup
 $backupHash=(Get-FileHash $backup).Hash
 if((Get-FileHash $cached).Hash -ne $backupHash){throw 'MSI changed during recovery'}
 Copy-Item -LiteralPath $modified -Destination $cached -Force
 $log=Join-Path $env:IRVIO_UNINSTALL_LOGDIR 'msi-uninstall.log'
 try {
  $msi=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/x',$product,'/qn','/norestart','/L*V',('"'+$log+'"')) -PassThru -Wait
 }catch{
  Copy-Item -LiteralPath $backup -Destination $cached -Force
  throw
 }
 Write-Output "MSI exit code: $($msi.ExitCode)"
 if($msi.ExitCode -notin @(0,3010)){
  Copy-Item -LiteralPath $backup -Destination $cached -Force
  throw "MSI removal refused (exit $($msi.ExitCode)); original registration package restored. See msi-uninstall.log."
 }
 if(@($installer.RelatedProducts('{677B6D80-1DC9-4496-887E-B7EBC71B277D}')).Count){throw 'IRVIO MSI registration still present'}
 foreach($name in @('IRVIO','IRVIO-Recovery')){
  if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw "Service $name remains; restart may be required"}
 }
 if($msi.ExitCode -eq 3010){Write-Output 'Windows requested a reboot.'}
 Write-Output 'IRVIO_UNINSTALL_COMPLETE_PROFILE_RETAINED'
 exit 0
}catch{
 Write-Error -ErrorAction Continue $_
 exit 1
}
