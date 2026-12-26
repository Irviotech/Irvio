# IRVIO Project
# Copyright (C) 2026 IRVIO Project contributors
# SPDX-License-Identifier: AGPL-3.0-only
# https://irvio.net
# irvio@proton.me

. (Join-Path $PSScriptRoot 'installation.ps1')

function Assert-IRVIORecoveryACL([string]$Path,[string]$DesktopSID) {
 Assert-IRVIOPlainPath $Path
 $acl=Get-Acl -LiteralPath $Path
 $trusted=@('S-1-5-18','S-1-5-32-544')
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw "Untrusted recovery owner: $Path"}
 $writes=[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
 foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($ace.AccessControlType -eq 'Allow' -and ($ace.FileSystemRights -band $writes) -and $ace.IdentityReference.Value -notin ($trusted+@($DesktopSID))){throw "Unexpected recovery writer: $Path"}
 }
}

function Protect-IRVIORecoveryPath([string]$Path,[bool]$Directory) {
 if($Directory){$acl=New-Object Security.AccessControl.DirectorySecurity;$inherit='OICI'}else{$acl=New-Object Security.AccessControl.FileSecurity;$inherit=''}
 $acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;$inherit;FA;;;SY)(A;$inherit;FA;;;BA)(A;$inherit;0x1200a9;;;BU)")
 Set-Acl -LiteralPath $Path -AclObject $acl
}

function Restore-IRVIOMissingInstallation([string]$Payload,[string]$ManifestSHA256) {
 $manifest=Read-IRVIOPayload $Payload $ManifestSHA256 $true
 foreach($f in $manifest.files){Assert-IRVIOInstallerACL (Join-Path $Payload $f.path)}
 $root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'IRVIO'
 Assert-IRVIOPlainPath $root
 $recordPath=Join-Path $root 'installation.json'
 Assert-IRVIOPlainPath $recordPath
 if((Get-Item $recordPath).Length -gt 16KB){throw 'Recovery metadata oversized'}
 $record=Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
 Assert-IRVIOInstallationRecord $record
 if($record.manifest_sha256 -ine $ManifestSHA256){throw 'Recovery requires the exact installed payload; refusing an unverified replacement'}
 $program=Get-IRVIOProgramDirectory $record
 Assert-IRVIOInstallParent ([IO.Path]::GetDirectoryName($program))
 $driver=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'IRVIO Exit Driver'
 $layout=[pscustomobject]@{program=$program;driver=$driver}
 Assert-IRVIOInstalledServices $layout (Get-CimInstance Win32_Service -Filter "Name='IRVIO'") (Get-CimInstance Win32_Service -Filter "Name='IRVIO-Recovery'") (Get-CimInstance Win32_SystemDriver -Filter "Name='WinDivert'")
 if(@(Get-LocalUser | Where-Object {$_.SID.Value -eq $record.desktop_sid -and $_.Enabled}).Count -ne 1){throw 'Recovery desktop identity missing'}
 $acl=Get-Acl -LiteralPath $root
 $trusted=@('S-1-5-18','S-1-5-32-544')
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Recovery root owner is not trusted'}
 foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($ace.IdentityReference.Value -notin ($trusted+@($record.desktop_sid))){throw 'Unexpected root ACL principal; manual inspection required'}
 }
 Write-Output ('RECOVERY_ROOT_ACL_BEFORE '+$acl.Sddl)
 $safe=New-Object Security.AccessControl.DirectorySecurity
 $safe.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
 Set-Acl -LiteralPath $root -AclObject $safe
 Assert-IRVIOInstallerACL $root $true
 Assert-IRVIOInstallerACL $recordPath $true
 if((Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json | ConvertTo-Json -Compress) -cne ($record | ConvertTo-Json -Compress)){throw 'Recovery metadata changed while fencing root'}
 foreach($name in @('software-update','uninstall.json','maintenance.json')){
  if(Test-Path (Join-Path $root $name)){throw "Pending transaction $name requires inspection before recovery"}
 }
 $restore=New-Object 'System.Collections.Generic.List[object]'
 $repair=New-Object 'System.Collections.Generic.HashSet[string]'
 foreach($base in @($program,$driver)){
  if(Test-Path -LiteralPath $base){Assert-IRVIORecoveryACL $base $record.desktop_sid;[void]$repair.Add($base)}
  else{Assert-IRVIOInstallParent ([IO.Path]::GetDirectoryName($base))}
 }
 foreach($f in $manifest.files){
  $parts=$f.path.Split('/',2)
  $base=switch($parts[0]){'daemon'{Join-Path $program 'daemon'};'ui'{Join-Path $program 'ui'};'driver'{$driver};'geo'{Join-Path $root 'geo'};'licenses'{Join-Path $program 'licenses'}}
  $path=Join-Path $base $parts[1]
  if(Test-Path -LiteralPath $path){
   Assert-IRVIORecoveryACL $path $record.desktop_sid
   if($f.path -ceq 'geo/country.mmdb'){
    Get-IRVIOGeoDataFile $base 'country.mmdb' | Out-Null
    continue
   }
   if((Get-Item $path).Length -ne $f.size -or (Get-FileHash $path).Hash -ine $f.sha256){throw "Modified file must not be executed or overwritten: $path"}
   [void]$repair.Add($path)
  }else{
   $parent=[IO.Path]::GetDirectoryName($path)
   while(-not(Test-Path -LiteralPath $parent)){$parent=[IO.Path]::GetDirectoryName($parent)}
   if($parent -ieq ([IO.Path]::GetDirectoryName($program)) -or $parent -ieq ([IO.Path]::GetDirectoryName($driver))){Assert-IRVIOInstallParent $parent}
   else{Assert-IRVIORecoveryACL $parent $record.desktop_sid;[void]$repair.Add($parent)}
   $restore.Add([pscustomobject]@{source=(Join-Path $Payload $f.path);target=$path;sha256=$f.sha256})
  }
 }
 foreach($path in $repair){Protect-IRVIORecoveryPath $path (Get-Item -LiteralPath $path).PSIsContainer}
 foreach($base in @($program,$driver)){
  if(-not(Test-Path -LiteralPath $base)){
   $dirACL=New-Object Security.AccessControl.DirectorySecurity
   $dirACL.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
   [IO.Directory]::CreateDirectory($base,$dirACL) | Out-Null
  }
  Assert-IRVIOInstallerACL $base $true
 }
 foreach($f in $restore){
  [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($f.target)) | Out-Null
  Assert-IRVIOInstallerACL ([IO.Path]::GetDirectoryName($f.target))
  $input=[IO.File]::OpenRead($f.source)
  try{$output=[IO.File]::Open($f.target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$input.CopyTo($output)}finally{$output.Dispose()}}finally{$input.Dispose()}
  Assert-IRVIOInstallerACL $f.target
  if((Get-FileHash $f.target).Hash -ine $f.sha256){throw 'Recovered file digest mismatch'}
  Write-Output ('RECOVERY_FILE_RESTORED '+$f.target)
 }
 $installedManifest=Join-Path $program 'payload-manifest.json'
 if(-not(Test-Path $installedManifest)){Copy-Item -LiteralPath (Join-Path $Payload 'payload-manifest.json') -Destination $installedManifest}
 Read-IRVIOInstallation | Out-Null
 $shell=New-Object -ComObject WScript.Shell
 try {
  foreach($path in @(Get-IRVIOShortcutPaths $record)){
   if(-not(Test-Path -LiteralPath $path)){
    $link=$shell.CreateShortcut($path)
    try{$link.TargetPath=Join-Path $program 'ui\irvio.exe';$link.WorkingDirectory=Join-Path $program 'ui';$link.Description='IRVIO';$link.Save()}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($link)}
    Protect-IRVIORecoveryPath $path $false
   }
  }
 }finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)}
 Write-Output 'IRVIO_RECOVERY_IMAGE_VERIFIED'
}
