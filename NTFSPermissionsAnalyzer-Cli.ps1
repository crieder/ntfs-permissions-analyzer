# Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
#Requires -Version 5.1
<#
.SYNOPSIS
    NTFS Permissions Analyzer - CLI: vergleicht die NTFS-Berechtigungen zweier Shares/Ordner.

.DESCRIPTION
    Scannt Pfad A und Pfad B rekursiv (parallel, nur lesend) und vergleicht pro relativem Pfad:
      - Ordner/Dateien nur in A oder nur in B
      - ACE-Unterschiede (Identität, Zulassen/Verweigern, Rechte, Vererbungs-/Weitergabe-Flags, geerbt/explizit)
      - Owner und Schalter "Vererbung deaktiviert"
    Lange Pfade (> 260 Zeichen) werden über \\?\UNC\ gelesen. Zugriffsfehler werden geloggt, der Scan läuft weiter.
    Strg+C bricht den Scan sauber ab.

.PARAMETER PathA / PathB
    UNC-Pfade (\\server\share\ordner) oder lokale Pfade.
.PARAMETER MaxDepth
    Tiefenbegrenzung (0 = nur Wurzel, -1 = unbegrenzt).
.PARAMETER IncludeFiles
    Auch Dateien vergleichen (sonst nur Ordner).
.PARAMETER ExplicitOnly
    Pfade ausblenden, deren Abweichungen nur aus geerbten ACEs bestehen.
.PARAMETER LokaleKontenGleich
    Lokale Konten beider Server gleichsetzen: feste Konten (RID bis 999) über die RID, eigene lokale Konten über den Namen.
.PARAMETER LokaleKontenAus
    BUILTIN- und maschinenlokale Konten (ACEs und Owner) nicht vergleichen.
.PARAMETER Csv
    Exportiert die Abweichungen als CSV (Semikolon, UTF-8, Excel-tauglich).
.PARAMETER LogFile
    Logdatei (Standard: %TEMP%\NTFSPermissionsAnalyzer-<Zeit>.log).
.PARAMETER Principal
    Benutzer oder Gruppe (DOMÄNE\name, name oder SID): zeigt Gruppenpfade und effektive Rechte für A und B.
.PARAMETER MockDirectory
    JSON-Datei mit Test-Konten statt AD (Beispiel im GitHub-Repository: tests\mock-directory.json).
.PARAMETER Domain
    Domäne oder DC für die LDAP-Abfrage (Standard: Domäne dieses PCs).
.PARAMETER AllPaths
    Effektive Rechte für alle Pfade zeigen (Standard: nur Verluste und A/B-Unterschiede).

.PARAMETER Language
    Sprache der Ausgabe und der Spaltennamen im Export: Auto (Systemsprache, Standard), de oder en.
    Skripte, die den Export weiterverarbeiten, sollten die Sprache fest angeben.

.PARAMETER Path / PrincipalX / PrincipalY
    X/Y-Modus: effektive Rechte zweier Benutzer/Gruppen im selben Pfad nebeneinander, Unterschiede mit Grund und Gruppenpfad.
.PARAMETER Export
    Export nach .xlsx, .html oder .csv (Format aus der Endung), in beiden Modi.

.EXAMPLE
    .\NTFSPermissionsAnalyzer-Cli.ps1 -PathA \\srv1\daten\Projekte -PathB \\srv2\daten\Projekte -MaxDepth 3 -Csv .\diff.csv
.EXAMPLE
    .\NTFSPermissionsAnalyzer-Cli.ps1 -Path \\srv1\daten\Projekte -PrincipalX FIRMA\max -PrincipalY FIRMA\eva -Export .\xy.xlsx

.NOTES
    Exitcode: 0 = identisch, 1 = Abweichungen, 2 = Fehler/Abbruch.
#>
[CmdletBinding(DefaultParameterSetName = 'AB')]
param(
    [Parameter(Mandatory, ParameterSetName = 'AB')] [string] $PathA,
    [Parameter(Mandatory, ParameterSetName = 'AB')] [string] $PathB,
    [Parameter(Mandatory, ParameterSetName = 'XY')] [string] $Path,
    [Parameter(Mandatory, ParameterSetName = 'XY')] [string] $PrincipalX,
    [Parameter(Mandatory, ParameterSetName = 'XY')] [string] $PrincipalY,
    [string] $Export,
    [int] $MaxDepth = -1,
    [switch] $IncludeFiles,
    [switch] $ExplicitOnly,
    [Parameter(ParameterSetName = 'AB')] [switch] $LokaleKontenGleich,
    [Parameter(ParameterSetName = 'AB')] [switch] $LokaleKontenAus,
    [string] $Csv,
    [string] $LogFile = (Join-Path $env:TEMP ("NTFSPermissionsAnalyzer-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))),
    [string] $Principal,
    [string] $MockDirectory,
    [string] $Domain,
    [switch] $AllPaths,
    [ValidateSet('Auto', 'de', 'en')] [string] $Language = 'Auto'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'src\NTFSPermissionsAnalyzer.psm1') -Force
Set-NPALanguage $Language

# ===================================================== X/Y-Modus: zwei Principals im selben Pfad
if ($PSCmdlet.ParameterSetName -eq 'XY') {
    $scan = Invoke-NPAScan -Path $Path -MaxDepth $MaxDepth -IncludeFiles:$IncludeFiles -LogFile $LogFile
    if ($null -eq $scan) { Write-Warning (T 'Abgebrochen.'); exit 2 }
    $dir = New-NPADirectory -MockFile $MockDirectory -Domain $Domain
    $pc = Invoke-NPAPrincipalCompare -Scan $scan -PrincipalX $PrincipalX -PrincipalY $PrincipalY -Directory $dir -MockFile $MockDirectory
    Write-Host ''
    Write-Host ((T 'Pfad: {0}  ({1} Einträge, {2} Fehler, {3:0.0} s) - Quelle: {4}') -f $scan.RootDisplay, $scan.Entries.Count, $scan.ErrorCount, $scan.Duration.TotalSeconds, $dir.Description)
    if ($scan.Cancelled) { Write-Warning (T 'Scan wurde abgebrochen - Ergebnis ist unvollständig.') }
    foreach ($side in 'X', 'Y') {
        $tok = $pc."Token$side"
        Write-Host ''
        Write-Host "=== $side = $($pc."Principal$side".Name) ($($pc."Principal$side".Kind))" -ForegroundColor Green
        foreach ($m in $tok.Ordered()) { Write-Host ("  {0}{1}" -f $tok.PathTo($m.Sid), $(if ($m.Unresolved) { (T '  [unauflösbar]') } else { '' })) }
        foreach ($cy in $tok.Cycles) { Write-Host "$(T '  Zirkelbezug: ')$cy" -ForegroundColor Red }
    }
    if ($pc.Share -and -not $pc.Share.Error) {
        Write-Host ((T 'Freigabe {0}: X {1} | Y {2}. Effektiv über Netzwerk = Schnittmenge aus NTFS und Freigabe.') -f $pc.Share.Share,
            [NTFSPermissionsAnalyzer.Rights]::ToText([NTFSPermissionsAnalyzer.EffectiveRights]::EvaluateShare($pc.Share, $pc.TokenX)),
            [NTFSPermissionsAnalyzer.Rights]::ToText([NTFSPermissionsAnalyzer.EffectiveRights]::EvaluateShare($pc.Share, $pc.TokenY)))
    }
    elseif ($pc.Share) { Write-Host "$(T 'Freigabe: ')$($pc.Share.Error)" -ForegroundColor Yellow }
    Write-Host ''
    Write-Host (T '=== Effektive Rechte X / Y') -ForegroundColor Green
    $rep = @($pc | ConvertTo-NPAPrincipalReport -ChangesOnly:(-not $AllPaths))
    foreach ($l in $rep) {
        $col = if ($l.VerlustX -or $l.VerlustY) { 'Red' } elseif ($l.UnterschiedXY) { 'Yellow' } else { 'Gray' }
        Write-Host ("{0}{1}" -f $l.Pfad, $(if ($l.Vererbung) { "  [$($l.Vererbung)]" })) -ForegroundColor $col
        Write-Host "   X: $($l.RechteX)$(if ($l.NetzX) { "$(T ' | Netz: ')$($l.NetzX)" })"
        if ($l.VerlustX) { Write-Host "$(T '      Verlust: ')$($l.VerlustX)$(T ' - Grund: ')$($l.GrundX)" -ForegroundColor Red }
        Write-Host "   Y: $($l.RechteY)$(if ($l.NetzY) { "$(T ' | Netz: ')$($l.NetzY)" })"
        if ($l.VerlustY) { Write-Host "$(T '      Verlust: ')$($l.VerlustY)$(T ' - Grund: ')$($l.GrundY)" -ForegroundColor Red }
        if ($l.UnterschiedXY) {
            Write-Host "   X/Y: $($l.UnterschiedXY)" -ForegroundColor Yellow
            $row = $pc.Rows | Where-Object { $_.DisplayPath -eq $l.Pfad } | Select-Object -First 1
            foreach ($side in 'X', 'Y') { foreach ($s in $row.$side.Sources) { Write-Host "      $side$(T ' Quelle: ')$s" -ForegroundColor DarkGray } }
        }
        elseif ($l.NurNtfs) { Write-Host "   X/Y: $($l.NurNtfs)" -ForegroundColor DarkYellow }
    }
    $nDiff = @($pc.Rows | Where-Object { $_.Difference }).Count
    $nNtfs = @($pc.Rows | Where-Object { $_.NtfsOnly }).Count
    Write-Host ''
    Write-Host "$(T 'Unterschiedlich: ')$nDiff$(T ' von ')$($pc.Rows.Count)$(T ' Pfaden')$(if ($nNtfs) { " ($(T 'dazu nur NTFS verschieden, über die Freigabe gleich:') $nNtfs)" })"
    if ($Export) { Export-NPAReport -PrincipalCompare $pc -Path $Export; Write-Host "Export: $((Resolve-Path $Export).Path)" }
    Write-Host "Log: $LogFile"
    if ($scan.Cancelled -or $scan.ErrorCount) { exit 2 }
    if ($nDiff) { exit 1 }
    exit 0
}

if ($LokaleKontenGleich -and $LokaleKontenAus) { Write-Warning (T '-LokaleKontenGleich und -LokaleKontenAus schließen sich aus.'); exit 2 }
$lm = if ($LokaleKontenGleich) { 'Equate' } elseif ($LokaleKontenAus) { 'Hide' } else { 'Off' }
$res = Invoke-NPACompare -PathA $PathA -PathB $PathB -MaxDepth $MaxDepth -IncludeFiles:$IncludeFiles -LocalAccounts $lm -LogFile $LogFile
if ($null -eq $res.Rows) { Write-Warning (T 'Abgebrochen.'); exit 2 }

# --- Zusammenfassung
$stat = $res.Rows | Group-Object { $_.StatusText } -NoElement
$inhOnly = @($res.Rows | Where-Object { $_.OnlyInheritedDiffs }).Count
Write-Host ''
Write-Host ((T 'A: {0}  ({1} Einträge, {2} Fehler, {3} versch. ACLs, {4:0.0} s)') -f $res.A.RootDisplay, $res.A.Entries.Count, $res.A.ErrorCount, $res.A.UniqueAcls, $res.A.Duration.TotalSeconds)
Write-Host ((T 'B: {0}  ({1} Einträge, {2} Fehler, {3} versch. ACLs, {4:0.0} s)') -f $res.B.RootDisplay, $res.B.Entries.Count, $res.B.ErrorCount, $res.B.UniqueAcls, $res.B.Duration.TotalSeconds)
Write-Host ('Status: ' + (($stat | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ') + "  ($(T 'davon nur geerbte Abweichungen:') $inhOnly)")
if ($lm -ne 'Off') { Write-Host "Filter: $(Get-NPALocalModeText $res)" }
if ($res.Cancelled) { Write-Warning (T 'Scan wurde abgebrochen - Ergebnis ist unvollständig.') }

# --- Abweichungen
$report = @($res | ConvertTo-NPAReport -ExplicitOnly:$ExplicitOnly)
$colors = @{ (T 'abweichend') = 'Yellow'; (T 'nur in A') = 'Cyan'; (T 'nur in B') = 'Magenta'; (T 'Fehler') = 'Red' }
$last = $null
foreach ($l in $report) {
    if ($l.Pfad -ne $last) {
        $cp = ''
        if ($l.AenderungA -or $l.AenderungB) { $cp = "  [A: $($l.AenderungA)  B: $($l.AenderungB)]" }
        Write-Host ''
        Write-Host ("{0} ({1}, {2}){3}" -f $l.Pfad, $l.Typ, $l.Status, $cp) -ForegroundColor $colors[$l.Status]
        $last = $l.Pfad
    }
    Write-Host ("   {0,-9} {1,-3} {2}" -f $l.Kategorie, $l.Seite, $l.Detail)
}

# --- Verwaiste SIDs
$orph = @(foreach ($s in @($res.A, $res.B)) {
    foreach ($e in $s.Entries.Values) {
        if (-not $e.Acl) { continue }
        foreach ($a in $e.Acl.Aces) { if ($a.Unresolved) { [pscustomobject]@{ Seite = $(if ($s -eq $res.A) { 'A' } else { 'B' }); Pfad = $e.DisplayPath; SID = $a.Sid } } }
        if ($e.Acl.OwnerUnresolved) { [pscustomobject]@{ Seite = $(if ($s -eq $res.A) { 'A' } else { 'B' }); Pfad = $e.DisplayPath; SID = "$($e.Acl.OwnerSid) (Owner)" } }
    }
})
if ($orph.Count) {
    Write-Host ''
    Write-Host "$(T 'Verwaiste/unauflösbare SIDs: ')$($orph.Count)" -ForegroundColor Red
    $orph | Sort-Object Seite, Pfad | ConvertTo-NPALocalized | Format-Table -AutoSize | Out-String | Write-Host
}

if ($Csv) {
    $all = @($res | ConvertTo-NPAReport -ExplicitOnly:$ExplicitOnly -IncludeIdentical)
    $all | Export-NPACsv -Path $Csv
    Write-Host "CSV: $((Resolve-Path $Csv).Path) ($($all.Count) $(T 'Zeilen'))"
}
# --- Stufe 2: Gruppenaufloesung und effektive Rechte
if ($Principal) {
    $dir = New-NPADirectory -MockFile $MockDirectory -Domain $Domain
    $eff = Invoke-NPAEffective -Result $res -Principal $Principal -Directory $dir -MockFile $MockDirectory
    Write-Host ''
    Write-Host "$(T '=== Gruppenauflösung: ')$($eff.Principal.Name) ($($eff.Principal.Kind), $($eff.Principal.Sid)) $(T '- Quelle:') $($dir.Description)" -ForegroundColor Green
    foreach ($m in $eff.TokenA.Ordered()) {
        $flag = if ($m.Unresolved) { (T '  [unauflösbar]') } else { '' }
        Write-Host ("  {0}{1}" -f $eff.TokenA.PathTo($m.Sid), $flag)
    }
    foreach ($c in $eff.TokenA.Cycles) { Write-Host "$(T '  Zirkelbezug: ')$c" -ForegroundColor Red }
    foreach ($w in $eff.TokenA.Warnings) { Write-Host "$(T '  Hinweis: ')$w" -ForegroundColor Yellow }
    if ($res.A.Server -ne $res.B.Server) {
        $lb = @($eff.TokenB.Sids.Values | Where-Object Reason -eq 'lokale Gruppe' | ForEach-Object Name) -join ', '
        Write-Host "  ($(T 'Oben: Gruppen auf Server A. Lokale Gruppen auf Server B:') $(if ($lb) { $lb } else { (T 'keine') }))"
    }
    if ($dir -is [NTFSPermissionsAnalyzer.WindowsDirectory]) { foreach ($e in $dir.Errors) { Write-Host "$(T '  Verzeichnisfehler: ')$e" -ForegroundColor Yellow } }

    foreach ($side in 'A', 'B') {
        $sh = $eff."Share$side"
        if (-not $sh) { Write-Host "$(T 'Freigabe ')${side}$(T ': keine (lokaler Pfad) - effektiv = NTFS')"; continue }
        if ($sh.Error) { Write-Host "$(T 'Freigabe ')${side}: $($sh.Error)" -ForegroundColor Yellow; continue }
        $tok = $eff."Token$side"
        $sm = [NTFSPermissionsAnalyzer.EffectiveRights]::EvaluateShare($sh, $tok)
        $txt = if ($sm) { [NTFSPermissionsAnalyzer.Rights]::ToText($sm) } else { (T 'kein Zugriff') }
        Write-Host "$(T 'Freigabe ')${side} ($($sh.Share)): $(($sh.Aces | ForEach-Object { "$($_.Name) $(if ($_.Deny) {(T 'Verweigern')} else {(T 'Zulassen')}) $($_.Right)" }) -join ', ')$(T ' -> für ')$($eff.Principal.Name): $txt$(T '. Effektiv über Netzwerk = Schnittmenge aus NTFS und Freigabe.')"
    }

    Write-Host ''
    Write-Host (T '=== Effektive Rechte') -ForegroundColor Green
    $er = @($eff | ConvertTo-NPAEffectiveReport -ChangesOnly:(-not $AllPaths))
    foreach ($l in $er) {
        $col = if ($l.VerlustA -or $l.VerlustB) { 'Red' } elseif ($l.UnterschiedAB) { 'Yellow' } else { 'Gray' }
        Write-Host $l.Pfad -ForegroundColor $col
        $na = if ($l.NetzA) { "$(T ' | Netz: ')$($l.NetzA)" } else { '' }
        $nb = if ($l.NetzB) { "$(T ' | Netz: ')$($l.NetzB)" } else { '' }
        Write-Host "   A: $($l.RechteA)$na"
        if ($l.VerlustA) { Write-Host "$(T '      Verlust: ')$($l.VerlustA)$(T ' - Grund: ')$($l.GrundA)" -ForegroundColor Red }
        Write-Host "   B: $($l.RechteB)$nb"
        if ($l.VerlustB) { Write-Host "$(T '      Verlust: ')$($l.VerlustB)$(T ' - Grund: ')$($l.GrundB)" -ForegroundColor Red }
        if ($l.UnterschiedAB) { Write-Host "   A/B: $($l.UnterschiedAB)" -ForegroundColor Yellow }
        # Herkunft der Rechte (welches ACE ueber welchen Gruppenpfad)
        foreach ($side in 'A', 'B') {
            $row = $eff.Rows | Where-Object { $_.DisplayPath -eq $l.Pfad } | Select-Object -First 1
            $ee = $row.$side
            if ($ee -and ($l."Verlust$side" -or $l.UnterschiedAB)) { foreach ($s in $ee.Sources) { Write-Host "      $side$(T ' Quelle: ')$s" -ForegroundColor DarkGray } }
        }
    }
    if ($Csv) {
        $effCsv = [IO.Path]::ChangeExtension($Csv, $null).TrimEnd('.') + '-effektiv.csv'
        $eff | ConvertTo-NPAEffectiveReport | Export-NPACsv -Path $effCsv
        Write-Host "$(T 'CSV effektive Rechte: ')$((Resolve-Path $effCsv).Path)"
    }
}

if ($Export) { Export-NPAReport -Result $res -Effective $(if ($Principal) { $eff }) -Path $Export -ExplicitOnly:$ExplicitOnly; Write-Host "Export: $((Resolve-Path $Export).Path)" }
Write-Host "Log: $($res.LogFile)"

if ($res.Cancelled -or $res.A.ErrorCount -or $res.B.ErrorCount) { exit 2 }
if (@($res.Rows | Where-Object { $_.Status -ne 'Identical' }).Count) { exit 1 }
exit 0
