# IRVIO Project
# Copyright (C) 2026 IRVIO Project contributors
# SPDX-License-Identifier: AGPL-3.0-only
# https://irvio.net
# irvio@proton.me

param([Parameter(Mandatory)][string]$BaselineMsi,[Parameter(Mandatory)][string]$UpdatedMsi,[Parameter(Mandatory)][string]$WixDirectory,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
$Output=[IO.Path]::GetFullPath($Output)
New-Item -ItemType Directory $Output -ErrorAction Stop | Out-Null
if((Get-FileHash $BaselineMsi).Hash -ine '2d231afd4d864bbe2cd58f0b4fcecd9ebc9b3dcfcddafb6efd1af714e8cfc995'){throw 'Not the released 2.0.1226 MSI'}
function Expand-AdminImage([string]$Msi,[string]$Target){
 $r=Start-Process msiexec.exe -ArgumentList ('/a "{0}" /qn TARGETDIR="{1}"' -f $Msi,$Target) -Wait -PassThru
 if($r.ExitCode){throw "Administrative image failed: $($r.ExitCode)"}
 return (Join-Path $Target ([IO.Path]::GetFileName($Msi)))
}
$before=Expand-AdminImage $BaselineMsi "$Output\before"
$after=Expand-AdminImage $UpdatedMsi "$Output\after"
& "$WixDirectory\torch.exe" -nologo -p -ax "$Output\bins" -xo $before $after -out "$Output\delta.wixmst"
if($LASTEXITCODE){throw 'WiX baseline comparison failed'}
& "$WixDirectory\candle.exe" -nologo "$PSScriptRoot\servicing-1226.wxs" -out "$Output\servicing.wixobj"
if($LASTEXITCODE){throw 'WiX patch compilation failed'}
& "$WixDirectory\light.exe" -nologo "$Output\servicing.wixobj" -out "$Output\servicing.wixmsp"
if($LASTEXITCODE){throw 'WiX patch linking failed'}
& "$WixDirectory\pyro.exe" -nologo "$Output\servicing.wixmsp" -t Desktop1226 "$Output\delta.wixmst" -out "$Output\IRVIO-2.0.1226-to-2.0.1227-x64.msp"
if($LASTEXITCODE){throw 'WiX patch binding failed'}
