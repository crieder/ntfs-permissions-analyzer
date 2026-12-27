# Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
# Paket aus dem committeten Stand bauen (Version aus src\VERSION).
#   .\build.ps1          -> out\ntfs-permissions-analyzer-<Version>.zip
#   .\build.ps1 -Testbau -> dasselbe mit "-testbau" in der Version, nur für Testläufe, nicht zum Veröffentlichen
param([switch] $Testbau)
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'out'
[void](New-Item -ItemType Directory -Force $out)
$version = (git -C $PSScriptRoot show HEAD:src/VERSION | Out-String).Trim()
if ($LASTEXITCODE -or -not $version) { throw 'src\VERSION nicht lesbar' }
if ($Testbau) { $version += '-testbau' }
$zip = Join-Path $out "ntfs-permissions-analyzer-$version.zip"
git -C $PSScriptRoot archive --format=zip -o $zip HEAD
if ($LASTEXITCODE) { throw "git archive fehlgeschlagen ($LASTEXITCODE)" }
if ($Testbau) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::Open($zip, 'Update')
    try {
        $z.GetEntry('src/VERSION').Delete()
        $w = New-Object IO.StreamWriter $z.CreateEntry('src/VERSION').Open()
        try { $w.Write($version) } finally { $w.Dispose() }
    }
    finally { $z.Dispose() }
}
Write-Host "OK: $zip  SHA256 $((Get-FileHash $zip).Hash)"
