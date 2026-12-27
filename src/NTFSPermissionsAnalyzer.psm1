# Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
#Requires -Version 5.1
<#
    NTFSPermissionsAnalyzer.psm1 - PowerShell-Schicht ueber dem C#-Kern (NTFSPermissionsAnalyzer.Core.cs).
    Stufe 1: Scan und Vergleich zweier Baeume, Fortschritt, Abbruch (Strg+C), CSV-Export.
    Stufe 2: Gruppenaufloesung, effektive Rechte, Verlustgruende, SMB-Freigaberechte.
    Das Werkzeug liest nur. Es aendert keine ACLs.
#>

Set-StrictMode -Version 2.0

# C#-Kern einmal pro Sitzung kompilieren (csc aus .NET Framework, kein SDK noetig)
if (-not ('NTFSPermissionsAnalyzer.GroupResolver' -as [type])) {
    Add-Type -AssemblyName System.DirectoryServices
    $refs = @([System.DirectoryServices.DirectoryEntry].Assembly.Location)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        # PowerShell 7: -ReferencedAssemblies ersetzt die Standardverweise, daher die noetigen .NET-Assemblys nennen
        $refs += 'System.Runtime', 'System.Collections', 'System.Collections.Concurrent', 'System.Collections.NonGeneric',
                 'Microsoft.Win32.Primitives', 'System.Security.AccessControl', 'System.Security.Principal.Windows',
                 'System.IO.FileSystem.AccessControl', 'System.ComponentModel.Primitives', 'System.ComponentModel',
                 'System.Runtime.InteropServices', 'System.Threading', 'System.Threading.Tasks', 'System.Text.Encoding.Extensions',
                 'System.ObjectModel', 'System.Net.Primitives', 'System.Net.NameResolution'
    }
    $src = 'Lang', 'Core', 'Groups', 'Gui' | ForEach-Object { Join-Path $PSScriptRoot "NTFSPermissionsAnalyzer.$_.cs" }
    Add-Type -Path $src -ReferencedAssemblies $refs -ErrorAction Stop
}

# Texte: Deutsch steht im Code, Englisch in lang-en.txt. Vorgabe ist die Systemsprache; GUI und Kommandozeile setzen sie selbst.
function T([string] $Text) { [NTFSPermissionsAnalyzer.Lang]::T($Text) }
# Legende: im Englischen klein wie die übrigen Einträge
function Get-NPALossLabel { if ([NTFSPermissionsAnalyzer.Lang]::English) { (T 'Rechteverlust').ToLowerInvariant() } else { 'Rechteverlust' } }

function Set-NPALanguage {
    <# .SYNOPSIS Sprache setzen: Auto (Systemsprache, alles ausser Deutsch wird Englisch), de oder en. #>
    param([ValidateSet('Auto', 'de', 'en')] [string] $Language = 'Auto')
    [NTFSPermissionsAnalyzer.Lang]::English = if ($Language -eq 'Auto') { (Get-UICulture).TwoLetterISOLanguageName -ne 'de' } else { $Language -eq 'en' }
}

if (-not [NTFSPermissionsAnalyzer.Lang]::Loaded) {
    [NTFSPermissionsAnalyzer.Lang]::Load((Join-Path $PSScriptRoot 'lang-en.txt'))
    Set-NPALanguage
}

function ConvertTo-NPALocalized {
    <# .SYNOPSIS Spaltennamen in der gewaehlten Sprache (fuer Konsole und CSV). #>
    param([Parameter(ValueFromPipeline)] $InputObject)
    process {
        if (-not [NTFSPermissionsAnalyzer.Lang]::English) { return $InputObject }
        $o = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) { $o[(T $p.Name)] = $p.Value }
        [pscustomobject]$o
    }
}

# Excel liest Zellen mit = + - @ am Anfang als Formel (CSV, HTML), auch nach Leerraum. Namen aus fremden Freigaben
# bekommen deshalb ein Hochkomma vorangestellt; Zahlen und Wahrheitswerte bleiben unveraendert.
function Protect-NPACell($Value) { if ($Value -is [string] -and $Value -match '^(\s*[=+\-@]|[\t\r\n])') { "'$Value" } else { $Value } }

function Export-NPACsv {
    <# .SYNOPSIS Zeilen als CSV schreiben (Semikolon, UTF-8, Spaltennamen in der gewaehlten Sprache, ohne Formeln). #>
    param([Parameter(Mandatory, ValueFromPipeline)] $InputObject, [Parameter(Mandatory)] [string] $Path)
    begin { $rows = New-Object Collections.Generic.List[object] }
    process {
        $o = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) { $o[$p.Name] = Protect-NPACell $p.Value }
        $rows.Add(([pscustomobject]$o | ConvertTo-NPALocalized))
    }
    end { $rows | Export-Csv -Path $Path -Delimiter ';' -NoTypeInformation -Encoding UTF8 }
}

function Invoke-NPACompare {
    <#
    .SYNOPSIS
        Scannt zwei Pfade parallel und vergleicht die NTFS-Berechtigungen pro relativem Pfad.
    .OUTPUTS
        PSCustomObject mit A, B (ScanResult), Rows (CompareRow-Liste), Cancelled, LogFile.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $PathA,
        [Parameter(Mandatory)] [string] $PathB,
        [int] $MaxDepth = -1,
        [switch] $IncludeFiles,
        [NTFSPermissionsAnalyzer.LocalAccountMode] $LocalAccounts = 'Off',
        [string] $LogFile = (Join-Path $env:TEMP ("NTFSPermissionsAnalyzer-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date)))
    )
    $log = New-Object NTFSPermissionsAnalyzer.Logger $LogFile
    $job = New-Object NTFSPermissionsAnalyzer.CompareJob
    $job.LocalMode = $LocalAccounts
    $done = $false
    try {
        $log.Info("$(T 'Vergleich A=')$PathA B=$PathB$(T ' Lokale Konten=')$LocalAccounts")
        $job.Start($PathA, $PathB, $MaxDepth, [bool]$IncludeFiles, $log)
        # Fortschritt abfragen; Strg+C beendet die Schleife, finally bricht den Scan sauber ab
        while (-not $job.Task.Wait(250)) {
            $n = $job.ScannerA.Count + $job.ScannerB.Count
            $cur = [NTFSPermissionsAnalyzer.LongPath]::Display($job.ScannerA.CurrentPath)
            Write-Progress -Activity 'NTFS Permissions Analyzer' -Status ((T '{0}: {1} Einträge (A {2} / B {3}), Fehler {4}') -f $job.Phase, $n, $job.ScannerA.Count, $job.ScannerB.Count, ($job.ScannerA.Errors + $job.ScannerB.Errors)) -CurrentOperation $cur
        }
        $done = $true
    }
    finally {
        Write-Progress -Activity 'NTFS Permissions Analyzer' -Completed
        if (-not $done) {
            $job.Cancel()
            $log.Warn((T 'Abbruch durch Benutzer'))
            try { [void]$job.Task.Wait(5000) } catch { }
        }
    }
    $rows = $job.Task.Result
    $log.Info("$(T 'Vergleich fertig: ')$($rows.Count)$(T ' Pfade')")
    $log.Dispose()
    [pscustomobject]@{
        A         = $job.ResultA
        B         = $job.ResultB
        Rows      = $rows
        LocalMode = $LocalAccounts
        Cancelled = ($job.ResultA.Cancelled -or $job.ResultB.Cancelled)
        Resolver  = $job.Resolver
        LogFile   = $LogFile
    }
}

function ConvertTo-NPAReport {
    <#
    .SYNOPSIS
        Flacht das Vergleichsergebnis auf eine Zeile pro Abweichung ab (fuer CSV/Konsole).
    .PARAMETER ExplicitOnly
        Blendet Pfade aus, deren Abweichungen nur aus geerbten ACEs bestehen (Ursache liegt im Elternordner).
    .PARAMETER IncludeIdentical
        Gibt auch identische Pfade aus (eine Zeile ohne Detail).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)] $Result,
        [switch] $ExplicitOnly,
        [switch] $IncludeIdentical
    )
    process {
        foreach ($r in $Result.Rows) {
            if ($r.Status -eq 'Identical' -and -not $IncludeIdentical) { continue }
            if ($ExplicitOnly -and $r.OnlyInheritedDiffs) { continue }
            $base = [ordered]@{
                Pfad         = $r.DisplayPath
                Typ          = if ($r.IsDirectory) { (T 'Ordner') } else { (T 'Datei') }
                Tiefe        = $r.Depth
                Status       = $r.StatusText
                AenderungA   = if ($r.A) { $r.A.ChangePoint } else { '' }
                AenderungB   = if ($r.B) { $r.B.ChangePoint } else { '' }
                OwnerA       = if ($r.A -and $r.A.Acl) { $r.A.Acl.OwnerDisplay } else { '' }
                OwnerB       = if ($r.B -and $r.B.Acl) { $r.B.Acl.OwnerDisplay } else { '' }
            }
            if ($r.Diffs.Count -eq 0) {
                $o = Copy-NPARow $base; $o.Kategorie = ''; $o.Seite = ''; $o.NurGeerbt = ''; $o.Detail = ''
                [pscustomobject]$o
                continue
            }
            foreach ($d in $r.Diffs) {
                $o = Copy-NPARow $base
                $o.Kategorie = $d.Category
                $o.Seite     = $d.Side
                $o.NurGeerbt = if ($d.InheritedOnly) { (T 'ja') } else { (T 'nein') }
                $o.Detail    = $d.Detail
                [pscustomobject]$o
            }
        }
    }
}

function Copy-NPARow([System.Collections.Specialized.OrderedDictionary] $Row) {
    # Kopie einer geordneten Zeile (OrderedDictionary unterstuetzt kein +)
    $o = [ordered]@{}
    foreach ($k in $Row.Keys) { $o[$k] = $Row[$k] }
    $o
}

function Get-NPAAceTable {
    <#
    .SYNOPSIS
        Listet die ACEs eines Pfades aus einem Scan (A oder B) in lesbarer Form.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Scan,
        [Parameter(Mandatory)] [string] $RelPath
    )
    $key = $RelPath.Trim('\')
    $e = $null
    if (-not $Scan.Entries.TryGetValue($key, [ref]$e)) { Write-Warning "$(T 'Pfad nicht im Scan: ')$RelPath"; return }
    if (-not $e.Acl) { Write-Warning "$(T 'Keine ACL: ')$($e.Error)"; return }
    foreach ($a in $e.Acl.Aces) {
        [pscustomobject]@{
            Identitaet = $a.Who
            Verwaist   = if ($a.Unresolved) { (T 'ja') } else { '' }
            Art        = $a.KindText
            Rechte     = $a.RightsText
            GiltFuer   = $a.AppliesTo
            Herkunft   = $a.Origin
        }
    }
}

# ====================================================================== Stufe 2

function New-NPADirectory {
    <#
    .SYNOPSIS
        Liefert das Verzeichnis fuer die Gruppenaufloesung.
    .PARAMETER MockFile
        JSON-Datei mit Test-Konten (Beispiel im GitHub-Repository: tests\mock-directory.json). Dann wird kein AD gefragt.
    .PARAMETER Domain
        Optional Domaene oder DC fuer LDAP. Standard: Domaene dieses PCs (falls Mitglied), sonst nur lokale Konten.
    #>
    [CmdletBinding()]
    param([string] $MockFile, [string] $Domain)
    if ($MockFile) {
        $j = Get-Content -LiteralPath $MockFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $m = New-Object NTFSPermissionsAnalyzer.MockDirectory
        $m.Source = Split-Path $MockFile -Leaf
        foreach ($p in $j.principals) {
            $pg = if ($p.PSObject.Properties['primaryGroup']) { [string]$p.primaryGroup } else { $null }
            $mo = if ($p.PSObject.Properties['memberOf']) { [string[]]@($p.memberOf) } else { [string[]]@() }
            $m.AddPrincipal($p.sid, $p.name, $p.kind, $pg, $mo)
        }
        foreach ($g in $j.localGroups) { $m.AddLocalGroup($g.sid, [string[]]@($g.members)) }
        return $m
    }
    $inDomain = [bool](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain
    New-Object NTFSPermissionsAnalyzer.WindowsDirectory ($inDomain -or [bool]$Domain), $Domain
}

function Get-NPAShareAccess {
    <#
    .SYNOPSIS
        Liest die SMB-Freigaberechte (Get-SmbShareAccess) zu einem UNC-Pfad, nur lesend.
        Mit -MockFile kommen sie aus dem Abschnitt "shares.<Side>" der JSON-Datei.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [string] $MockFile, [string] $Side)
    $info = New-Object NTFSPermissionsAnalyzer.ShareAccessInfo
    if ($MockFile) {
        $j = Get-Content -LiteralPath $MockFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $j.PSObject.Properties['shares'] -or -not $j.shares.PSObject.Properties[$Side]) { return $null }
        $info.Share = "Mock $Side"
        foreach ($a in $j.shares.$Side) {
            $info.Aces.Add((New-Object NTFSPermissionsAnalyzer.ShareAce -Property @{ Sid = $a.sid; Name = $a.name; Deny = ($a.type -eq 'Deny'); Right = $a.right }))
        }
        return $info
    }
    $server = [NTFSPermissionsAnalyzer.LongPath]::ServerOf($Path)
    if (-not $server) { return $null }   # lokaler Pfad: keine Freigabe beteiligt
    $rest = ($Path -replace '^\\\\(\?\\UNC\\)?', '').Split('\')
    if ($rest.Count -lt 2) { return $null }
    $info.Share = "\\$server\$($rest[1])"
    try {
        $local = $server -in @('localhost', '127.0.0.1', '.', $env:COMPUTERNAME)
        $acc = if ($local) { Get-SmbShareAccess -Name $rest[1] -ErrorAction Stop }
               else { Get-SmbShareAccess -Name $rest[1] -CimSession $server -ErrorAction Stop }
        foreach ($a in $acc) {
            $sid = [NTFSPermissionsAnalyzer.Accounts]::NameToSid($server, $a.AccountName)
            $info.Aces.Add((New-Object NTFSPermissionsAnalyzer.ShareAce -Property @{ Sid = $sid; Name = $a.AccountName; Deny = ("$($a.AccessControlType)" -eq 'Deny'); Right = "$($a.AccessRight)" }))
        }
    }
    catch { $info.Error = "$(T 'Freigaberechte nicht lesbar: ')$($_.Exception.Message)" }
    $info
}

function Invoke-NPAEffective {
    <#
    .SYNOPSIS
        Loest einen Benutzer/eine Gruppe auf und berechnet die effektiven Rechte pro Ordner fuer A und B.
    .OUTPUTS
        PSCustomObject mit TokenA, TokenB (Gruppenpfade), ShareA, ShareB, Rows (EffectiveRow-Liste).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Result,
        [Parameter(Mandatory)] [string] $Principal,
        [Parameter(Mandatory)] $Directory,
        [string] $MockFile
    )
    $p = $Directory.Find($Principal)
    if (-not $p) { throw "$(T 'Konto nicht gefunden: ')$Principal ($($Directory.Description))" }
    Update-NPAAceNames -Scans @($Result.A, $Result.B) -Directory $Directory
    # Pro Seite eigenes Token: lokale Gruppen haengen vom jeweiligen Fileserver ab
    $tokA = [NTFSPermissionsAnalyzer.GroupResolver]::Build($Directory, $p, $Result.A.Server)
    $tokB = [NTFSPermissionsAnalyzer.GroupResolver]::Build($Directory, $p, $Result.B.Server)
    $shA = Get-NPAShareAccess -Path $Result.A.RootDisplay -MockFile $MockFile -Side A
    $shB = Get-NPAShareAccess -Path $Result.B.RootDisplay -MockFile $MockFile -Side B
    $effA = [NTFSPermissionsAnalyzer.EffectiveRights]::Analyze($Result.A, $tokA, $shA)
    $effB = [NTFSPermissionsAnalyzer.EffectiveRights]::Analyze($Result.B, $tokB, $shB)
    $rows = [NTFSPermissionsAnalyzer.EffectiveRights]::Compare($Result.Rows, $Result.A, $Result.B, $effA, $effB, $tokA, $tokB)
    [pscustomobject]@{ Principal = $p; TokenA = $tokA; TokenB = $tokB; ShareA = $shA; ShareB = $shB; Rows = $rows; Directory = $Directory }
}

function ConvertTo-NPAEffectiveReport {
    <#
    .SYNOPSIS
        Eine Zeile pro Pfad mit effektiven Rechten A/B, Verlusten und Grund (fuer Konsole/CSV).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)] $Effective, [switch] $ChangesOnly)
    process {
        foreach ($r in $Effective.Rows) {
            $lostA = if ($r.A) { $r.A.LostText } else { '' }
            $lostB = if ($r.B) { $r.B.LostText } else { '' }
            if ($ChangesOnly -and -not ($lostA -or $lostB -or $r.Difference -or -not $r.A -or -not $r.B)) { continue }
            [pscustomobject][ordered]@{
                Pfad          = $r.DisplayPath
                Typ           = if ($r.IsDirectory) { (T 'Ordner') } else { (T 'Datei') }
                RechteA       = if ($r.A) { $r.A.GrantedText } else { (T '(fehlt)') }
                NetzA         = if ($r.A) { $r.A.NetText } else { '' }
                VerlustA      = $lostA
                GrundA        = if ($r.A) { $r.A.LossReason } else { '' }
                RechteB       = if ($r.B) { $r.B.GrantedText } else { (T '(fehlt)') }
                NetzB         = if ($r.B) { $r.B.NetText } else { '' }
                VerlustB      = $lostB
                GrundB        = if ($r.B) { $r.B.LossReason } else { '' }
                UnterschiedAB = $r.Difference
            }
        }
    }
}

# ====================================================================== Stufe 3: Export

function Get-NPAGroupTable {
    <# .SYNOPSIS Gruppenpfade eines Tokens als Tabelle (fuer Export/Anzeige). #>
    param([Parameter(Mandatory)] $Token)
    foreach ($m in $Token.Ordered()) {
        [pscustomobject][ordered]@{
            Gruppe     = $m.Name
            SID        = $m.Sid
            Art        = T $m.Reason
            Tiefe      = $m.Depth
            Pfad       = $Token.PathTo($m.Sid)
            Aufloesbar = if ($m.Unresolved) { (T 'nein') } else { (T 'ja') }
        }
    }
    foreach ($c in $Token.Cycles) { [pscustomobject][ordered]@{ Gruppe = (T '(Zirkelbezug)'); SID = ''; Art = (T 'Zirkel'); Tiefe = ''; Pfad = $c; Aufloesbar = '' } }
}

function Write-NPAXlsx {
    <#
    .SYNOPSIS
        Schreibt eine XLSX-Datei ohne Excel und ohne Zusatzmodule (Office-Open-XML per ZipArchive).
    .PARAMETER Sheets
        Geordnete Hashtable: Blattname -> Objekte (Eigenschaften = Spalten).
    #>
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [System.Collections.Specialized.OrderedDictionary] $Sheets)
    Add-Type -AssemblyName System.IO.Compression
    $esc = { param($s) $clean = ([string]$s) -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', ''; [System.Security.SecurityElement]::Escape($clean) }
    $col = { param($i) $s = ''; $i++; while ($i -gt 0) { $m = ($i - 1) % 26; $s = [char](65 + $m) + $s; $i = [int][math]::Floor(($i - 1) / 26) }; $s }
    $ns = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
    $names = @($Sheets.Keys)
    $files = [ordered]@{}
    $ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
    $wb = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`"?><workbook xmlns=`"$ns`" xmlns:r=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships`"><sheets>"
    $rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    for ($i = 0; $i -lt $names.Count; $i++) {
        $n = $i + 1
        $ct += "<Override PartName=`"/xl/worksheets/sheet$n.xml`" ContentType=`"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml`"/>"
        $wb += "<sheet name=`"$(& $esc ($names[$i] -replace '[\\/?*\[\]:]', '_'))`" sheetId=`"$n`" r:id=`"rId$n`"/>"
        $rels += "<Relationship Id=`"rId$n`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet`" Target=`"worksheets/sheet$n.xml`"/>"
        $rows = @($Sheets[$names[$i]])
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append("<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`"?><worksheet xmlns=`"$ns`"><sheetViews><sheetView workbookViewId=`"0`"><pane ySplit=`"1`" topLeftCell=`"A2`" activePane=`"bottomLeft`" state=`"frozen`"/></sheetView></sheetViews><sheetData>")
        $props = if ($rows.Count) { @($rows[0].PSObject.Properties.Name) } else { @((T '(leer)')) }
        [void]$sb.Append('<row>')
        foreach ($p in $props) { [void]$sb.Append("<c t=`"inlineStr`" s=`"1`"><is><t>$(& $esc (T $p))</t></is></c>") }
        [void]$sb.Append('</row>')
        foreach ($r in $rows) {
            [void]$sb.Append('<row>')
            foreach ($p in $props) { [void]$sb.Append("<c t=`"inlineStr`"><is><t xml:space=`"preserve`">$(& $esc $r.$p)</t></is></c>") }
            [void]$sb.Append('</row>')
        }
        [void]$sb.Append('</sheetData>')
        if ($rows.Count) { [void]$sb.Append("<autoFilter ref=`"A1:$(& $col ($props.Count - 1))$($rows.Count + 1)`"/>") }
        [void]$sb.Append('</worksheet>')
        $files["xl/worksheets/sheet$n.xml"] = $sb.ToString()
    }
    $n = $names.Count + 1
    $rels += "<Relationship Id=`"rId$n`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles`" Target=`"styles.xml`"/></Relationships>"
    $files['[Content_Types].xml'] = $ct + '</Types>'
    $files['_rels/.rels'] = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
    $files['xl/workbook.xml'] = $wb + '</sheets></workbook>'
    $files['xl/_rels/workbook.xml.rels'] = $rels
    $files['xl/styles.xml'] = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`"?><styleSheet xmlns=`"$ns`"><fonts count=`"2`"><font><sz val=`"11`"/><name val=`"Calibri`"/></font><font><b/><sz val=`"11`"/><name val=`"Calibri`"/></font></fonts><fills count=`"2`"><fill><patternFill patternType=`"none`"/></fill><fill><patternFill patternType=`"gray125`"/></fill></fills><borders count=`"1`"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count=`"1`"><xf numFmtId=`"0`" fontId=`"0`" fillId=`"0`" borderId=`"0`"/></cellStyleXfs><cellXfs count=`"2`"><xf numFmtId=`"0`" fontId=`"0`" fillId=`"0`" borderId=`"0`" xfId=`"0`"/><xf numFmtId=`"0`" fontId=`"1`" fillId=`"0`" borderId=`"0`" xfId=`"0`" applyFont=`"1`"/></cellXfs></styleSheet>"

    $full = [IO.Path]::GetFullPath($Path)
    if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full }
    $fs = [IO.File]::Open($full, 'CreateNew')
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
        foreach ($k in $files.Keys) {
            $w = New-Object IO.StreamWriter($zip.CreateEntry($k).Open(), (New-Object Text.UTF8Encoding($false)))
            $w.Write($files[$k]); $w.Dispose()
        }
        $zip.Dispose()
    }
    finally { $fs.Dispose() }
}


# ====================================================================== Vergleich zweier Principals (X/Y)

function Update-NPAAceNames {
    <# .SYNOPSIS SIDs, die Windows nicht kennt, das Verzeichnis aber schon (Mock, anderer DC), nachtraeglich benennen. #>
    param([Parameter(Mandatory)] $Scans, [Parameter(Mandatory)] $Directory)
    $seen = @{}
    foreach ($scan in $Scans) {
        foreach ($e in $scan.Entries.Values) {
            if (-not $e.Acl -or $seen.ContainsKey($e.Acl)) { continue }
            $seen[$e.Acl] = 1
            foreach ($a in $e.Acl.Aces) {
                if (-not $a.Unresolved) { continue }
                $d = $Directory.Get($a.Sid)
                if (-not $d.Unresolved) { $a.Name = $d.Name; $a.Unresolved = $false }
            }
        }
    }
}

function Invoke-NPAScan {
    <#
    .SYNOPSIS
        Scannt einen einzelnen Pfad im Hintergrund mit Fortschritt; Strg+C bricht sauber ab.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [int] $MaxDepth = -1,
        [switch] $IncludeFiles,
        [string] $LogFile = (Join-Path $env:TEMP ("NTFSPermissionsAnalyzer-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date)))
    )
    $log = New-Object NTFSPermissionsAnalyzer.Logger $LogFile
    $job = New-Object NTFSPermissionsAnalyzer.ScanJob
    $done = $false
    try {
        $job.Start($Path, $MaxDepth, [bool]$IncludeFiles, $log)
        while (-not $job.Task.Wait(250)) {
            Write-Progress -Activity 'NTFS Permissions Analyzer' -Status ((T 'Scan: {0} Einträge, {1} Fehler') -f $job.Scanner.Count, $job.Scanner.Errors) -CurrentOperation ([NTFSPermissionsAnalyzer.LongPath]::Display($job.Scanner.CurrentPath))
        }
        $done = $true
    }
    finally {
        Write-Progress -Activity 'NTFS Permissions Analyzer' -Completed
        if (-not $done) { $job.Cancel(); $log.Warn((T 'Abbruch durch Benutzer')); try { [void]$job.Task.Wait(5000) } catch { } }
        $log.Dispose()
    }
    $scan = $job.Task.Result
    (New-Object NTFSPermissionsAnalyzer.SidResolver).ResolveAll($scan)   # Namen fuer ACEs/Owner
    $scan
}

function Invoke-NPAPrincipalCompare {
    <#
    .SYNOPSIS
        Vergleicht die effektiven Rechte zweier Principals X und Y im selben gescannten Baum.
    .OUTPUTS
        PSCustomObject mit Scan, PrincipalX/Y, TokenX/Y, Share, Rows (PrincipalRow-Liste).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Scan,
        [Parameter(Mandatory)] [string] $PrincipalX,
        [Parameter(Mandatory)] [string] $PrincipalY,
        [Parameter(Mandatory)] $Directory,
        [string] $MockFile
    )
    $px = $Directory.Find($PrincipalX); if (-not $px) { throw "$(T 'Konto nicht gefunden: ')$PrincipalX ($($Directory.Description))" }
    $py = $Directory.Find($PrincipalY); if (-not $py) { throw "$(T 'Konto nicht gefunden: ')$PrincipalY ($($Directory.Description))" }
    Update-NPAAceNames -Scans @($Scan) -Directory $Directory
    $tx = [NTFSPermissionsAnalyzer.GroupResolver]::Build($Directory, $px, $Scan.Server)
    $ty = [NTFSPermissionsAnalyzer.GroupResolver]::Build($Directory, $py, $Scan.Server)
    $sh = Get-NPAShareAccess -Path $Scan.RootDisplay -MockFile $MockFile -Side A
    $ex = [NTFSPermissionsAnalyzer.EffectiveRights]::Analyze($Scan, $tx, $sh)
    $ey = [NTFSPermissionsAnalyzer.EffectiveRights]::Analyze($Scan, $ty, $sh)
    $rows = [NTFSPermissionsAnalyzer.EffectiveRights]::ComparePrincipals($Scan, $ex, $ey, $tx, $ty)
    [pscustomobject]@{ Scan = $Scan; PrincipalX = $px; PrincipalY = $py; TokenX = $tx; TokenY = $ty; Share = $sh; Rows = $rows; Directory = $Directory }
}

function ConvertTo-NPAPrincipalReport {
    <# .SYNOPSIS Eine Zeile pro Pfad: effektive Rechte X und Y, Verluste, Unterschied mit Grund. #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)] $Compare, [switch] $ChangesOnly)
    process {
        foreach ($r in $Compare.Rows) {
            $lx = if ($r.X) { $r.X.LostText } else { '' }
            $ly = if ($r.Y) { $r.Y.LostText } else { '' }
            if ($ChangesOnly -and -not ($lx -or $ly -or $r.Difference -or $r.NtfsOnly)) { continue }
            [pscustomobject][ordered]@{
                Pfad          = $r.DisplayPath
                Typ           = if ($r.IsDirectory) { (T 'Ordner') } else { (T 'Datei') }
                Vererbung     = $r.Entry.ChangePoint
                RechteX       = if ($r.X) { $r.X.GrantedText } else { '' }
                NetzX         = if ($r.X) { $r.X.NetText } else { '' }
                VerlustX      = $lx
                GrundX        = if ($r.X) { $r.X.LossReason } else { '' }
                RechteY       = if ($r.Y) { $r.Y.GrantedText } else { '' }
                NetzY         = if ($r.Y) { $r.Y.NetText } else { '' }
                VerlustY      = $ly
                GrundY        = if ($r.Y) { $r.Y.LossReason } else { '' }
                UnterschiedXY = $r.Difference
                NurNtfs       = $r.NtfsOnly
            }
        }
    }
}

# ====================================================================== Export

function Get-NPALocalModeText($Result) {
    # Text fuer den Filter "Lokale Konten" (leer = aus)
    $m = if ($Result.PSObject.Properties['LocalMode']) { "$($Result.LocalMode)" } else { 'Off' }
    switch ($m) { 'Equate' { (T 'Lokale Konten gleichgesetzt (RID bzw. Name)') } 'Hide' { (T 'Lokale Konten ausgeblendet') } default { '' } }
}

function Export-NPAReport {
    <#
    .SYNOPSIS
        Exportiert nach CSV, XLSX oder HTML (Format aus der Endung).
        A/B-Vergleich: -Result (und optional -Effective). X/Y-Vergleich: -PrincipalCompare.
        CSV: je Abschnitt eine Datei (<name>.csv, <name>-effektiv.csv, <name>-gruppen.csv ...).
    #>
    [CmdletBinding()]
    param(
        $Result,
        $Effective,
        $PrincipalCompare,
        [Parameter(Mandatory)] [string] $Path,
        [switch] $ExplicitOnly
    )
    # Abschnitte: Titel, CSV-Suffix, Zeilen, Farbregel (CSS-Klasse je Zeile)
    $sections = New-Object System.Collections.Generic.List[object]
    $info = @()
    $legend = ''
    if ($PrincipalCompare) {
        $pc = $PrincipalCompare
        $info += "$(T 'Pfad: ')$($pc.Scan.RootDisplay) $((T '({0} Einträge, {1} Fehler)') -f $pc.Scan.Entries.Count, $pc.Scan.ErrorCount)"
        $info += "X: $($pc.PrincipalX.Name)  |  Y: $($pc.PrincipalY.Name)"
        $legend = "<span class=`"loss`">$(Get-NPALossLabel)</span><span class=`"diff`">$(T 'X/Y unterschiedlich')</span>"
        $sections.Add(@{ Title = (T 'X/Y-Vergleich'); Suffix = ''; Rows = @($pc | ConvertTo-NPAPrincipalReport); Class = { param($r) if ($r.VerlustX -or $r.VerlustY) { 'loss' } elseif ($r.UnterschiedXY) { 'diff' } else { '' } } })
        $sections.Add(@{ Title = (T 'Gruppenpfade X'); Suffix = '-gruppen-x'; Rows = @(Get-NPAGroupTable $pc.TokenX); Class = $null })
        $sections.Add(@{ Title = (T 'Gruppenpfade Y'); Suffix = '-gruppen-y'; Rows = @(Get-NPAGroupTable $pc.TokenY); Class = $null })
    }
    elseif ($Result) {
        $info += "A: $($Result.A.RootDisplay) $((T '({0} Einträge, {1} Fehler)') -f $Result.A.Entries.Count, $Result.A.ErrorCount)"
        $info += "B: $($Result.B.RootDisplay) $((T '({0} Einträge, {1} Fehler)') -f $Result.B.Entries.Count, $Result.B.ErrorCount)"
        $lm = Get-NPALocalModeText $Result
        if ($lm) { $info += "Filter: $lm" }
        $legend = "<span class=`"diff`">$(T 'abweichend')</span><span class=`"inh`">$(T 'nur geerbt abweichend')</span><span class=`"onlya`">$(T 'nur in A')</span><span class=`"onlyb`">$(T 'nur in B')</span><span class=`"loss`">$(Get-NPALossLabel)</span><span class=`"err`">$(T 'Fehler')</span>"
        $sections.Add(@{ Title = (T 'Vergleich'); Suffix = ''; Rows = @($Result | ConvertTo-NPAReport -IncludeIdentical -ExplicitOnly:$ExplicitOnly)
            Class = { param($r) switch ($r.Status) { (T 'abweichend') { if ($r.NurGeerbt -eq (T 'ja')) { 'inh' } else { 'diff' } } (T 'nur in A') { 'onlya' } (T 'nur in B') { 'onlyb' } (T 'Fehler') { 'err' } default { '' } } } })
        if ($Effective) {
            $info += "$(T 'Effektive Rechte für: ')$($Effective.Principal.Name)"
            $sections.Add(@{ Title = (T 'Effektive Rechte'); Suffix = '-effektiv'; Rows = @($Effective | ConvertTo-NPAEffectiveReport); Class = { param($r) if ($r.VerlustA -or $r.VerlustB) { 'loss' } elseif ($r.UnterschiedAB) { 'diff' } else { '' } } })
            $sections.Add(@{ Title = (T 'Gruppenpfade'); Suffix = '-gruppen'; Rows = @(Get-NPAGroupTable $Effective.TokenA); Class = $null })
        }
    }
    else { throw (T 'Nichts zu exportieren: -Result oder -PrincipalCompare angeben.') }

    $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant()
    switch ($ext) {
        '.csv' {
            $base = $Path.Substring(0, $Path.Length - 4)
            foreach ($s in $sections) { if ($s.Rows.Count) { $s.Rows | Export-NPACsv -Path "$base$($s.Suffix).csv" } }
        }
        '.xlsx' {
            $sheets = [ordered]@{}
            foreach ($s in $sections) { $sheets[$s.Title] = $s.Rows }
            Write-NPAXlsx -Path $Path -Sheets $sheets
        }
        { $_ -in '.html', '.htm' } {
            $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
            $title = 'NTFS Permissions Analyzer'
            $sb = New-Object System.Text.StringBuilder
            [void]$sb.Append(@"
<!DOCTYPE html><html lang="$(if ([NTFSPermissionsAnalyzer.Lang]::English) { 'en' } else { 'de' })"><head><meta charset="utf-8"><title>$title</title><style>
body{font:13px Segoe UI,Arial,sans-serif;margin:20px;color:#222}h1{font-size:20px}h2{font-size:16px;margin-top:28px}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:3px 6px;text-align:left;vertical-align:top}
th{background:#f0f0f0;position:sticky;top:0}.diff{background:#FFEFA8}.inh{background:#FFF8DC}.onlya{background:#CCE5FF}
.onlyb{background:#F6D5F7}.loss{background:#FFC9C9}.err{color:#B00020}.legend span{display:inline-block;padding:2px 8px;margin-right:6px;border:1px solid #ccc}
</style></head><body><h1>$title</h1>
"@)
            [void]$sb.Append('<p>' + (($info + "$(T 'Erstellt: ')$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | ForEach-Object { & $enc $_ }) -join '<br>') + '</p>')
            [void]$sb.Append("<p class=`"legend`">$legend</p>")
            foreach ($s in $sections) {
                [void]$sb.Append("<h2>$(& $enc $s.Title)</h2>")
                if (-not $s.Rows.Count) { [void]$sb.Append("<p>$(T 'keine Einträge')</p>"); continue }
                $props = @($s.Rows[0].PSObject.Properties.Name)
                [void]$sb.Append('<table><thead><tr>' + (($props | ForEach-Object { "<th>$(& $enc (T $_))</th>" }) -join '') + '</tr></thead><tbody>')
                foreach ($r in $s.Rows) {
                    $cls = if ($s.Class) { & $s.Class $r } else { '' }
                    [void]$sb.Append("<tr class=`"$cls`">")
                    foreach ($p in $props) { [void]$sb.Append('<td>').Append((& $enc (Protect-NPACell $r.$p))).Append('</td>') }
                    [void]$sb.Append('</tr>')
                }
                [void]$sb.Append('</tbody></table>')
            }
            [void]$sb.Append('</body></html>')
            [IO.File]::WriteAllText([IO.Path]::GetFullPath($Path), $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
        }
        default { throw "$(T 'Unbekanntes Exportformat: ')$ext$(T ' (erlaubt: .csv, .xlsx, .html)')" }
    }
}

Export-ModuleMember -Function T, Get-NPALossLabel, Set-NPALanguage, ConvertTo-NPALocalized, Export-NPACsv, Invoke-NPACompare, ConvertTo-NPAReport, Get-NPAAceTable, New-NPADirectory, Get-NPAShareAccess, Invoke-NPAEffective, ConvertTo-NPAEffectiveReport, Get-NPAGroupTable, Write-NPAXlsx, Update-NPAAceNames, Invoke-NPAScan, Invoke-NPAPrincipalCompare, ConvertTo-NPAPrincipalReport, Export-NPAReport, Get-NPALocalModeText