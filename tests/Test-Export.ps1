# Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
# Prüft, dass Namen in keinem Export als Excel-Formel ankommen. Exitcode 0 = bestanden, 1 = Fehler.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Import-Module (Join-Path $root 'src\NTFSPermissionsAnalyzer.psm1') -Force
$dir = Join-Path $env:TEMP "NTFSPermissionsAnalyzer-Export-$PID"
$fail = 0
function Test-Same([string] $Name, $Is, $Want) { if ($Is -cne $Want) { $script:fail++; Write-Host "FEHLER $Name`: <$Is> statt <$Want>" -ForegroundColor Red } else { Write-Host "ok $Name" } }
try {
    [void](New-Item -ItemType Directory "$dir\in\A\=1+1", "$dir\in\A\-x", "$dir\in\B\@y")
    # Zellen einzeln: Zeilen wie aus einem Bericht, Zahlen bleiben Zahlen
    $bad = '=1+1', '+1', '-1', '@SUM(1)', " =1", "`t=1", "`r=1", "`n=1"
    foreach ($lang in 'de', 'en') {
        Set-NPALanguage $lang
        $bad + 'normal', 'a=b', '' | ForEach-Object { [pscustomobject]@{ Pfad = $_; Tiefe = -1 } } | Export-NPACsv -Path "$dir\c-$lang.csv"
        $rows = @(Import-Csv "$dir\c-$lang.csv" -Delimiter ';')
        $col = T 'Pfad'; $num = T 'Tiefe'
        for ($i = 0; $i -lt $bad.Count; $i++) { Test-Same "CSV $lang Fall $i" $rows[$i].$col "'$($bad[$i])" }
        Test-Same "CSV $lang normal" $rows[$bad.Count].$col 'normal'
        Test-Same "CSV $lang a=b" $rows[$bad.Count + 1].$col 'a=b'
        Test-Same "CSV $lang Zahl" $rows[0].$num '-1'
    }
    # Ganzer Weg: Ordner mit solchen Namen vergleichen und in allen Formaten ausgeben
    Set-NPALanguage de
    $res = Invoke-NPACompare -PathA "$dir\in\A" -PathB "$dir\in\B"
    foreach ($ext in 'csv', 'html', 'xlsx') { Export-NPAReport -Result $res -Path "$dir\r.$ext" }
    $cells = @(Import-Csv "$dir\r.csv" -Delimiter ';' | ForEach-Object { $_.PSObject.Properties.Value })
    $cells += [regex]::Matches([IO.File]::ReadAllText("$dir\r.html"), '<td>(.*?)</td>', 'Singleline') | ForEach-Object { [Net.WebUtility]::HtmlDecode($_.Groups[1].Value) }
    Test-Same 'Bericht enthält Zeilen' ($cells.Count -gt 0) $true
    Test-Same 'CSV und HTML ohne Formeln' @($cells | Where-Object { $_ -match '^\s*[=+@]|^\s*-(?!\d+$)' }).Count 0
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead("$dir\r.xlsx")
    try {
        foreach ($e in $z.Entries | Where-Object FullName -like 'xl/worksheets/*') {
            $r = New-Object IO.StreamReader $e.Open(); $x = $r.ReadToEnd(); $r.Dispose()
            Test-Same "XLSX $($e.Name) nur Text" ($x -notmatch '<f[ >]' -and $x -notmatch '<c (?!t="inlineStr")') $true
        }
    }
    finally { $z.Dispose() }
}
catch { $fail++; Write-Host "FEHLER $_ $($_.InvocationInfo.PositionMessage)" -ForegroundColor Red }
finally { if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force } }
Write-Host "Fehler: $fail"
exit [int]($fail -gt 0)
