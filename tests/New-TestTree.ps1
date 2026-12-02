# Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
#Requires -Version 5.1
<#
.SYNOPSIS
    Legt zwei kleine Testbaeume A und B unter %TEMP%\NTFSPermissionsAnalyzer-Test an (oder entfernt sie mit -Remove).

.DESCRIPTION
    Nur fuer Tests: Dieses Skript (nicht das Werkzeug!) setzt ACLs, und zwar ausschliesslich
    innerhalb seines eigenen Testordners unter %TEMP%. Keine Konten werden angelegt; verwendet
    werden Well-known SIDs und eine absichtlich verwaiste SID.

    Eingebaute Unterschiede:
      \Projekte\Alpha         A: Benutzer Aendern | B: Benutzer Lesen    -> ACE-Rechte abweichend, Kinder "nur geerbt"
      \Projekte\Beta          B: Vererbung deaktiviert, Benutzer entfernt
      \Archiv                 A: Verweigern Jeder Schreiben | B: verwaiste SID Lesen
      \NurA, \NurB            existieren nur auf einer Seite
      \Projekte\Alpha\Doku\plan.txt   B: explizites ACE (nur mit -IncludeFiles sichtbar)
      \Lang\...               Pfad > 260 Zeichen in A und B (Langpfad-Test), in B mit Zusatz-ACE
#>
[CmdletBinding()]
param(
    [string] $Root = (Join-Path $env:TEMP 'NTFSPermissionsAnalyzer-Test'),
    [switch] $Remove
)
$ErrorActionPreference = 'Stop'

# Sicherheitsnetz: nur innerhalb von %TEMP% arbeiten
$tempFull = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
$rootFull = [IO.Path]::GetFullPath($Root)
if (-not $rootFull.StartsWith($tempFull, [StringComparison]::OrdinalIgnoreCase)) { throw "Testordner muss unter %TEMP% liegen: $rootFull" }

if (Test-Path -LiteralPath $rootFull) {
    # Erst die Test-ACLs zuruecksetzen (Verweigern-ACEs blockieren sonst das Loeschen),
    # dann loeschen; rd kann ueber \\?\ auch lange Pfade entfernen.
    & icacls.exe "\\?\$rootFull" /reset /T /C /Q 2>&1 | Out-Null
    cmd /c "rd /s /q `"\\?\$rootFull`"" 2>&1 | Out-Null
    if (Test-Path -LiteralPath $rootFull) { throw "Testordner nicht entfernbar: $rootFull" }
}
if ($Remove) { Write-Host "Entfernt: $rootFull"; return }

if (-not ('SRTest.Native' -as [type])) {
    Add-Type -Namespace SRTest -Name Native -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool CreateDirectoryW(string p, System.IntPtr sa);'
}

function Invoke-Icacls { param([string]$Path, [string[]]$Arguments)
    $out = & icacls.exe $Path @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls $Path $Arguments : $out" }
}

$users    = '*S-1-5-32-545'                                        # VORDEFINIERT\Benutzer
$everyone = '*S-1-1-0'                                             # Jeder
$orphan   = '*S-1-5-21-1111111111-2222222222-3333333333-4711'      # absichtlich verwaist

foreach ($side in 'A', 'B') {
    $s = Join-Path $rootFull $side
    foreach ($d in 'Projekte\Alpha\Doku', 'Projekte\Beta\Intern', 'Archiv\2024') { New-Item -ItemType Directory -Force (Join-Path $s $d) | Out-Null }
    New-Item -ItemType Directory -Force (Join-Path $s "Nur$side") | Out-Null
    Set-Content -LiteralPath (Join-Path $s 'Projekte\Alpha\Doku\plan.txt') -Value 'Test'

    # Langer Pfad: 7 Ebenen a 40 Zeichen -> deutlich ueber 260 Zeichen
    $p = "\\?\$s\Lang"
    [void][SRTest.Native]::CreateDirectoryW($p, [IntPtr]::Zero)
    for ($i = 1; $i -le 7; $i++) {
        $p += '\' + ("Ebene{0}_" -f $i).PadRight(40, 'x')
        if (-not [SRTest.Native]::CreateDirectoryW($p, [IntPtr]::Zero)) { throw "Langpfad nicht anlegbar: $p" }
    }
    Set-Variable -Name "long$side" -Value $p
}
$A = Join-Path $rootFull 'A'; $B = Join-Path $rootFull 'B'

# Wurzeln von %TEMP% entkoppeln, damit nur bekannte ACEs wirken (Admins, SYSTEM, ich: Voll; Benutzer: Lesen/Ausfuehren)
$me = '*' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($r in $A, $B) {
    Invoke-Icacls $r @('/inheritance:r', '/grant', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', "${me}:(OI)(CI)F", "${users}:(OI)(CI)RX")
}

# ACE mit beliebiger (auch unaufloesbarer) SID ueber .NET setzen - nur in diesem Testordner
function Set-TestAce { param([string]$Path, [string]$Sid, [string]$Rights, [string]$Inherit = 'ContainerInherit,ObjectInherit', [string]$Type = 'Allow', [switch]$Purge)
    $acl = Get-Acl -LiteralPath $Path
    $id = New-Object Security.Principal.SecurityIdentifier $Sid
    if ($Purge) { $acl.PurgeAccessRules($id) }
    else { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, $Rights, $Inherit, 'None', $Type))) }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

Invoke-Icacls "$A\Projekte\Alpha" @('/grant', "${users}:(OI)(CI)M")
Invoke-Icacls "$B\Projekte\Alpha" @('/grant', "${users}:(OI)(CI)R")
Invoke-Icacls "$B\Projekte\Beta"  @('/inheritance:d')
Invoke-Icacls "$B\Projekte\Beta"  @('/remove:g', $users)
# Nur Schreibrechte verweigern (WD,AD,WEA,WA). Ein "W" wuerde auch SYNCHRONIZE/READ_CONTROL sperren.
Invoke-Icacls "$A\Archiv"         @('/deny', "${everyone}:(OI)(CI)(WD,AD,WEA,WA)")
# icacls nimmt keine unaufloesbare SID an, daher ueber .NET
Set-TestAce "$B\Archiv" $orphan.TrimStart('*') 'ReadAndExecute'
Invoke-Icacls "$B\Projekte\Alpha\Doku\plan.txt" @('/grant', "${users}:R")
Invoke-Icacls $longB              @('/grant', "${users}:(OI)(CI)RX")

# --- Stufe 2: ACEs fuer die Mock-Domaene CORP (tests\mock-directory.json)
$corp = 'S-1-5-21-1000000001-2000000002-3000000003'
Set-TestAce "$A\Projekte" "$corp-1103" 'Modify'                       # Projekt-RW aendern
Set-TestAce "$B\Projekte" "$corp-1103" 'ReadAndExecute'               # Projekt-RW nur lesen
#   B\Projekte\Beta ist seit oben geschuetzt (Vererbung deaktiviert) und erbt Projekt-RW deshalb nicht -> Vererbungsbruch
Set-TestAce "$A\Projekte\Alpha\Doku" "$corp-1102" 'WriteData,AppendData,WriteExtendedAttributes,WriteAttributes' -Type Deny   # GrpB -> Deny
Set-TestAce "$A\Archiv" "$corp-1103" 'Modify' -Inherit 'None'         # nur dieser Ordner -> fehlt in \Archiv\2024

Write-Host "Testbaeume angelegt:"
Write-Host "  A = $A"
Write-Host "  B = $B"
Write-Host ("  Langpfad-Laenge: {0} Zeichen" -f ($longA.Length - 4))
