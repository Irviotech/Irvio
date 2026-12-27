# IRVIO Project
# Copyright (C) 2026 IRVIO Project contributors
# SPDX-License-Identifier: AGPL-3.0-only
# https://irvio.net
# irvio@proton.me

param([Parameter(Mandatory)][string]$Helper,[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. $Helper
New-UpdateDirectory $Evidence
$geo=Join-Path $Evidence 'geo'
New-UpdateDirectory $geo
$copy=Join-Path $Evidence 'manifest.json'
[IO.File]::WriteAllText($copy,'test manifest')
$meta=[pscustomobject]@{role='desktop';manifest_sha256=(Get-FileHash $copy).Hash}
$layout=[pscustomobject]@{root=$Evidence;program=$Evidence;driver=$Evidence;record=$meta}
$manifest=[pscustomobject]@{files=@([pscustomobject]@{path='geo/country.mmdb';size=1;sha256=('0'*64)})}
foreach($name in @('country.mmdb','country.mmdb.bak','country.mmdb.weekly')){
 [IO.File]::WriteAllText((Join-Path $geo $name),'ok')
}
$files=@(Get-UninstallFiles $layout $manifest $copy)
if($files.Count -ne 4){throw 'Missing updater data in deletion allowlist'}
Assert-UninstallTree $geo $files
[IO.File]::WriteAllText((Join-Path $geo 'foreign.txt'),'keep')
try{Assert-UninstallTree $geo $files; throw 'Unknown file accepted'}catch{if($_.Exception.Message -notmatch 'Unowned file'){throw}}
if(!(Test-Path (Join-Path $geo 'foreign.txt'))){throw 'Unowned file removed'}
'PASS: rotated DB and sidecars accepted; unknown file refused and retained'
