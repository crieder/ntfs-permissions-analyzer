# Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
#Requires -Version 5.1
<#
.SYNOPSIS
    NTFS Permissions Analyzer - grafische Oberfläche (WPF).

.DESCRIPTION
    Vergleicht die NTFS-Berechtigungen zweier Shares/Ordner in einer zweigeteilten Baumansicht,
    zeigt ACEs, Unterschiede, Gruppenpfade und effektive Rechte eines Benutzers/einer Gruppe.
    Der Scan läuft im Hintergrund (Tasks), die Rechteberechnung in einem eigenen Runspace,
    die Oberfläche bleibt bedienbar. Das Werkzeug liest nur und ändert keine Berechtigungen.

.PARAMETER PathA / PathB / MaxDepth / IncludeFiles / Principal / MockDirectory
    Optional vorbelegen; sind PathA und PathB gesetzt, startet der Scan sofort.
.PARAMETER Filter
    Vorbelegter Anzeigefilter (Alle, Auffaellig, Abweichend, NurA, NurB, Vererbungsbruch, Rechteverlust, Fehler).
.PARAMETER LocalAccounts
    Filter lokale Konten vorbelegen: Off, Equate (gleichsetzen) oder Hide (ausblenden).
.PARAMETER Snapshot
    Nur für Tests: nach Scan und Berechnung ein PNG des Fensters speichern und beenden.
.PARAMETER Language / Theme
    Sprache (Auto, de, en) und Darstellung (Auto, Light, Dark) nur für diesen Start, statt der gespeicherten Auswahl.

.EXAMPLE
    .\NTFSPermissionsAnalyzer.ps1
.EXAMPLE
    .\NTFSPermissionsAnalyzer.ps1 -PathA \\srv1\daten -PathB \\srv2\daten -MaxDepth 3 -Principal FIRMA\max
#>
[CmdletBinding()]
param(
    [string] $PathA,
    [string] $PathB,
    [int] $MaxDepth = -1,
    [switch] $IncludeFiles,
    [string] $Principal,
    [string] $PrincipalY,
    [ValidateSet('AB', 'XY')] [string] $Mode = 'AB',
    [string] $MockDirectory,
    [string] $Filter = 'Alle',
    [ValidateSet('Off', 'Equate', 'Hide')] [string] $LocalAccounts = 'Off',
    [string] $Snapshot,
    [ValidateSet('Auto', 'de', 'en')] [string] $Language,
    [ValidateSet('Auto', 'Light', 'Dark')] [string] $Theme
)

# WPF braucht einen STA-Thread; sonst mit -STA neu starten
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { if ($v) { $argList += "-$k" } } else { $argList += "-$k"; $argList += "$v" }
    }
    & (Get-Process -Id $PID).Path @argList
    exit $LASTEXITCODE
}

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms
# Software-Rendering: robust in RDP-Sitzungen, VMs und bei Bildschirmaufnahmen; fuer diese einfache Oberflaeche ohne Nachteil
[Windows.Media.RenderOptions]::ProcessRenderMode = [Windows.Interop.RenderMode]::SoftwareOnly
Import-Module (Join-Path $PSScriptRoot 'src\NTFSPermissionsAnalyzer.psm1') -Force
$modulePath = Join-Path $PSScriptRoot 'src\NTFSPermissionsAnalyzer.psm1'
$toolRoot = $PSScriptRoot   # in Ereignis-Handlern ist $PSScriptRoot leer

# Laufzeitzustand
# A/B: Job -> Res (+ Eff).  X/Y: ScanJob -> Scan (+ Pc = Vergleich der Principals)
$S = @{ Job = $null; ScanJob = $null; Log = $null; Res = $null; Eff = $null; Scan = $null; Pc = $null; Ps = $null; Handle = $null; FilterAt = $null; Snapshot = $Snapshot
    Quiet = $false; Seen = @{}; InfoWin = $null; InfoUi = $null; InfoSeen = $null; Keep = $null; ScrollTo = 0; Language = 'Auto'; Theme = 'Auto'; ThemeName = $null; ThemeCheck = 0; Stats = $false; StatsTimer = $null }
$win = $null

. (Join-Path $PSScriptRoot 'src\Ui.ps1')
$saved = if ($Language) { $Language } else { Get-Setting Language }
if ($saved -in 'de', 'en') { $S.Language = $saved }
$saved = if ($Theme) { $Theme } else { Get-Setting Theme }
if ($saved -in 'Light', 'Dark') { $S.Theme = $saved }
Set-NPALanguage $S.Language

# ---------------------------------------------------------------- Fenster laden
$x = Import-Xaml 'MainWindow.xaml'
$win = $x.Root; $ui = $x.Named
$win.Title = "NTFS Permissions Analyzer $appVersionText"
$win.Resources.MergedDictionaries.Add($themeRes)
$icon = Join-Path $PSScriptRoot 'assets\AppIcon.ico'
if (Test-Path -LiteralPath $icon) { $win.Icon = [Windows.Media.Imaging.BitmapFrame]::Create([Uri]$icon) }

Restore-WindowPlace $(if (-not $Snapshot) { Get-Setting Window })

# Exportordner: Standard Dokumente\NTFS-PA, danach der zuletzt gewaehlte Ordner (HKCU, je Benutzer)
function Get-ExportDir {
    $d = Get-Setting ExportDir
    if ($d -and (Test-Path -LiteralPath $d)) { return $d }
    Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'NTFS-PA'
}

# Taskleiste: eigene AppUserModelID, damit Windows das Fenster nicht unter powershell.exe gruppiert
# und das Fenstersymbol zeigt. Eigenes Konsolenfenster (Start per Doppelklick/Verknuepfung) ausblenden,
# eine Konsole, aus der der Benutzer gestartet hat, bleibt sichtbar.
if (-not ('NPA.Shell' -as [type])) {
    Add-Type -Namespace NPA -Name Shell -MemberDefinition @'
[DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern int SetCurrentProcessExplicitAppUserModelID(string id);
[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow();
[DllImport("kernel32.dll")] public static extern uint GetConsoleProcessList(uint[] list, uint count);
[DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr hWnd, int cmd);
[DllImport("user32.dll")] public static extern int GetWindowLong(System.IntPtr hWnd, int index);
[DllImport("user32.dll")] public static extern int SetWindowLong(System.IntPtr hWnd, int index, int value);
[DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(System.IntPtr hWnd, int attr, ref int value, int size);
'@
}
[void][NPA.Shell]::SetCurrentProcessExplicitAppUserModelID('SoftwareSolutionsForYou.NTFSPermissionsAnalyzer')
if (-not $Snapshot -and [NPA.Shell]::GetConsoleProcessList([uint32[]]::new(4), 4) -le 1) {
    [void][NPA.Shell]::ShowWindow([NPA.Shell]::GetConsoleWindow(), 0)
}

Update-Theme -Force
$win.Add_SourceInitialized({ Set-TitleBar $win })
Update-Texts $win $S.Seen

function Get-Mode { $ui.cmbMode.SelectedItem.Tag }

# Filter "Lokale Konten": aus, gleichsetzen oder ausblenden (die beiden Kaestchen schliessen sich aus)
function Get-LocalMode {
    if ($ui.chkLocalEq.IsChecked) { 'Equate' } elseif ($ui.chkLocalHide.IsChecked) { 'Hide' } else { 'Off' }
}

function Get-DiffCount($Rows) { $n = 0; foreach ($r in $Rows) { if ($r.Status -eq 'Different') { $n++ } }; $n }

# Vergleich mit dem gewaehlten Filter neu rechnen, ohne neu zu scannen
function Update-LocalFilter {
    if (-not $S.Res) { return }
    $m = Get-LocalMode
    $S.Res.Rows = [NTFSPermissionsAnalyzer.TreeComparer]::Compare($S.Res.A, $S.Res.B, $m)
    $S.Res.LocalMode = $m
    $S.Res.NDiff = Get-DiffCount $S.Res.Rows
    Add-UiLog ((T 'Filter lokale Konten: {0}, abweichend: {1}') -f $(switch ($m) { 'Equate' { (T 'gleichsetzen') } 'Hide' { (T 'ausblenden') } default { (T 'aus') } }), $S.Res.NDiff)
    Update-Tree
}

# Texte je nach Modus umstellen (A/B: zwei Pfade, X/Y: zwei Principals im selben Pfad)
function Set-ModeLabels {
    $xy = (Get-Mode) -eq 'XY'
    $ui.txtB.IsEnabled = -not $xy; $ui.btnBrowseB.IsEnabled = -not $xy
    $ui.lblB.Content = if ($xy) { (T 'Pfad B (nicht benutzt)') } else { (T 'Pfad B') }
    $ui.lblPrincipal.Content = if ($xy) { (T 'Benutzer/Gruppe X') } else { (T 'Benutzer/Gruppe') }
    $vis = if ($xy) { 'Visible' } else { 'Collapsed' }
    $ui.lblPrincipalY.Visibility = $vis; $ui.txtPrincipalY.Visibility = $vis
    $ui.tabAcesA.Header = if ($xy) { 'ACEs' } else { 'ACEs A' }
    $ui.tabAcesB.Visibility = if ($xy) { 'Collapsed' } else { 'Visible' }
    $ui.lgDiff.Text = if ($xy) { (T 'hat mehr') } else { (T 'abweichend') }
    $ui.lgLoss.Text = if ($xy) { (T 'weniger / Verlust') } else { Get-NPALossLabel }
    foreach ($lg in $ui.lgInh, $ui.lgOnlyA, $ui.lgOnlyB, $ui.chkLocalEq, $ui.chkLocalHide) { $lg.Visibility = if ($xy) { 'Collapsed' } else { 'Visible' } }   # gibt es im X/Y-Vergleich nicht
    $labels = if ($xy) { @{ NurA = (T 'X hat mehr'); NurB = (T 'Y hat mehr'); Abweichend = (T 'X/Y unterschiedlich') } } else { @{ NurA = (T 'Nur in A'); NurB = (T 'Nur in B'); Abweichend = (T 'Abweichend') } }
    foreach ($item in $ui.cmbFilter.Items) { if ($labels.ContainsKey($item.Tag)) { $item.Content = $labels[$item.Tag] } }
    foreach ($c in $ui.cmbMode, $ui.cmbFilter) { Update-ComboText $c }
}

function Set-Mode {
    Set-ModeLabels
    $xy = (Get-Mode) -eq 'XY'
    $ui.grpA.Header = if ($xy) { 'X' } else { 'A' }; $ui.grpB.Header = if ($xy) { 'Y' } else { 'B' }
    $S.Res = $null; $S.Eff = $null; $S.Scan = $null; $S.Pc = $null
    $ui.treeA.ItemsSource = $null; $ui.treeB.ItemsSource = $null; $ui.dgGroups.ItemsSource = $null
    if ($ui.btnExport) { Set-Busy $false }
}

# Test-Verzeichnis: relative Angaben gelten relativ zum Werkzeugordner
function Get-MockPath {
    $m = $ui.txtMock.Text.Trim()
    if ($m -and -not [IO.Path]::IsPathRooted($m)) { $m = Join-Path $toolRoot $m }
    $m
}

# ---------------------------------------------------------------- Hilfen
function Add-UiLog([string] $Text) {
    $ui.txtLog.AppendText(("{0:HH:mm:ss} {1}`r`n" -f (Get-Date), $Text))
    $ui.txtLog.ScrollToEnd()
}

function Set-Status([string] $Text) { $ui.txtStatus.Text = $Text }

function Show-Error([string] $Text) {
    Add-UiLog "$(T 'FEHLER: ')$Text"
    if (-not $S.Snapshot) { [void][Windows.MessageBox]::Show($win, $Text, 'NTFS Permissions Analyzer', 'OK', 'Error') }
}

function Set-Busy([bool] $Busy) {
    $ui.progress.IsIndeterminate = $Busy
    $ui.progress.Visibility = if ($Busy) { 'Visible' } else { 'Collapsed' }
    $ui.btnScan.IsEnabled = -not $Busy
    $ui.btnCancel.IsEnabled = $Busy
    $ui.btnEffective.IsEnabled = (-not $Busy) -and (($null -ne $S.Res) -or ($null -ne $S.Scan))
    $ui.btnExport.IsEnabled = (-not $Busy) -and (($null -ne $S.Res) -or ($null -ne $S.Pc))
    $ui.cmbMode.IsEnabled = -not $Busy
    $ui.mnuLang.IsEnabled = -not $Busy   # sonst entstuende ein Ergebnis in zwei Sprachen
    $ui.mnuLang.ToolTip = if ($Busy) { T 'Während der Analyse gesperrt' } else { $null }
}

function Get-FilterTag { $ui.cmbFilter.SelectedItem.Tag }

# ---------------------------------------------------------------- Baum
function Update-Tree {
    if ((Get-Mode) -eq 'XY') {
        if (-not $S.Pc) { return }
        $search = $ui.txtSearch.Text.Trim(); $tag = Get-FilterTag
        $expand = if ($search -or $tag -ne 'Alle') { 999 } else { 2 }
        $tr = [NTFSPermissionsAnalyzer.TreeBuilder]::BuildPrincipals($S.Pc.Rows, $S.Scan.RootDisplay, $search, $tag, $expand)
        $ui.treeA.ItemsSource = $tr.RootsA; $ui.treeB.ItemsSource = $tr.RootsB
        if ($S.Keep) { Restore-TreeState $S.Keep }
        $nDiff = @($S.Pc.Rows | Where-Object { $_.Difference }).Count
        $nNtfs = @($S.Pc.Rows | Where-Object { $_.NtfsOnly }).Count
        if ($nNtfs) { $nDiff = "$nDiff ($(T 'dazu nur NTFS verschieden:') $nNtfs)" }
        Set-Status ((T '{0} von {1} Pfaden angezeigt. X/Y unterschiedlich: {2}. {3} Einträge, {4} Fehler{5}') -f $tr.Shown, $tr.Total, $nDiff,
            $S.Scan.Entries.Count, $S.Scan.ErrorCount, $(if ($S.Scan.Cancelled) { (T ' - ABGEBROCHEN, unvollständig') } else { '' }))
        return
    }
    if (-not $S.Res) { return }
    $effRows = if ($S.Eff) { $S.Eff.Rows } else { $null }
    $search = $ui.txtSearch.Text.Trim()
    $tag = Get-FilterTag
    # Bei Filter/Suche alles aufklappen, damit die Treffer sichtbar sind
    $expand = if ($search -or $tag -ne 'Alle') { 999 } else { 2 }
    $tr = [NTFSPermissionsAnalyzer.TreeBuilder]::Build($S.Res.Rows, $effRows, $S.Res.A.RootDisplay, $S.Res.B.RootDisplay, $search, $tag, [bool]$ui.chkExplicit.IsChecked, $expand)
    $ui.treeA.ItemsSource = $tr.RootsA
    $ui.treeB.ItemsSource = $tr.RootsB
    if ($S.Keep) { Restore-TreeState $S.Keep }
    Set-Status ((T '{0} von {1} Pfaden angezeigt, abweichend: {7}. A: {2} Einträge, {3} Fehler | B: {4} Einträge, {5} Fehler{6}') -f $tr.Shown, $tr.Total,
        $S.Res.A.Entries.Count, $S.Res.A.ErrorCount, $S.Res.B.Entries.Count, $S.Res.B.ErrorCount,
        $(if ($S.Res.Cancelled) { (T ' - ABGEBROCHEN, unvollständig') } else { '' }), $S.Res.NDiff)
}

function Show-DetailsXY($node) {
    $r = $node.PRow
    $acl = $r.Entry.Acl
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("$($r.DisplayPath)")
    if ($acl) { [void]$sb.AppendLine("Owner: $($acl.OwnerDisplay)$(T ' | Vererbung: ')$(if ($acl.Protected) { (T 'DEAKTIVIERT') } else { (T 'aktiv') })$(T ' | explizit: ')$($acl.ExplicitCount)$(T ', geerbt: ')$($acl.InheritedCount)") }
    if ($r.Entry.Error) { [void]$sb.AppendLine($r.Entry.Error) }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine($(if ($r.Difference) { "X/Y: $($r.Difference)" } elseif ($r.NtfsOnly) { "X/Y: $($r.NtfsOnly)" } else { (T 'X und Y haben hier dieselben effektiven Rechte.') }))
    $ui.txtDiff.Text = $sb.ToString()
    $ui.dgA.ItemsSource = [Collections.ArrayList]@(Get-NPAAceTable -Scan $S.Scan -RelPath $node.RelPath -WarningAction SilentlyContinue)
    $ef = New-Object System.Text.StringBuilder
    foreach ($side in 'X', 'Y') {
        $x = $r.$side
        [void]$ef.AppendLine("${side} = $($S.Pc."Principal$side".Name): $(if ($x) { $x.GrantedText })$(if ($x -and $x.NetGranted -ge 0) { "$(T '   | über Netzwerk (NTFS ∩ Freigabe): ')$($x.NetText)" })")
        if ($x -and $x.Lost) { [void]$ef.AppendLine("$(T '   RECHTEVERLUST: ')$($x.LostText)$(T ' - Grund: ')$($x.LossReason)") }
        if ($x) { foreach ($src in $x.Sources) { [void]$ef.AppendLine("   $src") } }
        [void]$ef.AppendLine('')
    }
    if ($r.Difference) { [void]$ef.AppendLine("X/Y: $($r.Difference)") }
    $ui.txtEff.Text = $ef.ToString()
}

function Show-Details($node) {
    if ($node -and $node.PRow) { Show-DetailsXY $node; return }
    if (-not $node -or -not $S.Res) { return }
    $r = $node.Row
    $rel = $node.RelPath
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("$($r.DisplayPath)   [$($r.StatusText)]")
    foreach ($side in 'A', 'B') {
        $e = $r.$side
        if (-not $e) { [void]$sb.AppendLine("${side}$(T ': nicht vorhanden')"); continue }
        $acl = $e.Acl
        $info = if ($acl) { "Owner: $($acl.OwnerDisplay)$(T ' | Vererbung: ')$(if ($acl.Protected) { (T 'DEAKTIVIERT') } else { (T 'aktiv') })$(T ' | explizit: ')$($acl.ExplicitCount)$(T ', geerbt: ')$($acl.InheritedCount)" } else { '' }
        [void]$sb.AppendLine("${side}: $info$(if ($e.Error) { " | $($e.Error)" })")
    }
    [void]$sb.AppendLine('')
    if ($r.Diffs.Count -eq 0) { [void]$sb.AppendLine((T 'Keine Unterschiede.')) }
    foreach ($d in $r.Diffs) { [void]$sb.AppendLine(("{0,-10} {1,-4} {2}{3}" -f $d.Category, $d.Side, $d.Detail, $(if ($d.InheritedOnly -and $d.Category -eq 'ACE') { (T '  [nur geerbt]') } else { '' }))) }
    $ui.txtDiff.Text = $sb.ToString()

    $ui.dgA.ItemsSource = if ($r.A) { [Collections.ArrayList]@(Get-NPAAceTable -Scan $S.Res.A -RelPath $rel -WarningAction SilentlyContinue) } else { $null }
    $ui.dgB.ItemsSource = if ($r.B) { [Collections.ArrayList]@(Get-NPAAceTable -Scan $S.Res.B -RelPath $rel -WarningAction SilentlyContinue) } else { $null }

    $ef = New-Object System.Text.StringBuilder
    if (-not $S.Eff) { [void]$ef.AppendLine((T 'Keine Berechnung. Benutzer/Gruppe eintragen und "Rechte berechnen" klicken.')) }
    else {
        [void]$ef.AppendLine("$(T 'Effektive Rechte für ')$($S.Eff.Principal.Name)$(T ' auf ')$($r.DisplayPath)")
        $er = $node.Eff
        foreach ($side in 'A', 'B') {
            $x = if ($er) { $er.$side } else { $null }
            if (-not $x) { [void]$ef.AppendLine("${side}$(T ': nicht vorhanden')"); continue }
            [void]$ef.AppendLine('')
            [void]$ef.AppendLine("${side}: $($x.GrantedText)$(if ($x.NetGranted -ge 0) { "$(T '   | über Netzwerk (NTFS ∩ Freigabe): ')$($x.NetText)" })")
            if ($x.Lost) { [void]$ef.AppendLine("$(T '   RECHTEVERLUST: ')$($x.LostText)$(T ' - Grund: ')$($x.LossReason)") }
            foreach ($src in $x.Sources) { [void]$ef.AppendLine("   $src") }
        }
        if ($er -and $er.Difference) { [void]$ef.AppendLine(''); [void]$ef.AppendLine("A/B: $($er.Difference)") }
        foreach ($side in 'A', 'B') {
            $sh = $S.Eff."Share$side"
            if ($sh -and $sh.Error) { [void]$ef.AppendLine("$(T 'Freigabe ')${side}: $($sh.Error)") }
            elseif ($sh) { [void]$ef.AppendLine("$(T 'Freigabe ')${side} ($($sh.Share)): " + (($sh.Aces | ForEach-Object { "$($_.Name) $(if ($_.Deny) {(T 'Verweigern')} else {(T 'Zulassen')}) $($_.Right)" }) -join ', ')) }
        }
    }
    $ui.txtEff.Text = $ef.ToString()
}

# ---------------------------------------------------------------- Scan
function Start-ScanXY {
    $a = $ui.txtA.Text.Trim()
    if (-not $a) { Show-Error (T 'Bitte Pfad A angeben.'); return }
    if (-not $ui.txtPrincipal.Text.Trim() -or -not $ui.txtPrincipalY.Text.Trim()) { Show-Error (T 'Bitte Benutzer/Gruppe X und Y angeben.'); return }
    $depth = 0
    if (-not [int]::TryParse($ui.txtDepth.Text, [ref]$depth)) { Show-Error (T 'Tiefe muss eine Zahl sein (-1 = unbegrenzt).'); return }
    $S.Scan = $null; $S.Pc = $null
    $ui.treeA.ItemsSource = $null; $ui.treeB.ItemsSource = $null; $ui.dgGroups.ItemsSource = $null
    $logFile = Join-Path $env:TEMP ("NTFSPermissionsAnalyzer-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
    $S.Log = New-Object NTFSPermissionsAnalyzer.Logger $logFile
    $S.Log.Info("$(T 'GUI-X/Y-Vergleich Pfad=')$a$(T ' Tiefe=')$depth")
    $S.ScanJob = New-Object NTFSPermissionsAnalyzer.ScanJob
    $S.ScanJob.Start($a, $depth, [bool]$ui.chkFiles.IsChecked, $S.Log)
    Add-UiLog "$(T 'Scan gestartet (X/Y). Log: ')$logFile"
    Set-Busy $true
}

function Complete-ScanXY {
    $job = $S.ScanJob; $S.ScanJob = $null
    if ($job.Task.IsFaulted) {
        $S.Log.Error($job.Task.Exception.ToString()); $S.Log.Dispose(); Set-Busy $false
        Show-Error "$(T 'Scan fehlgeschlagen: ')$($job.Task.Exception.InnerException.Message)"; return
    }
    $S.Scan = $job.Task.Result
    (New-Object NTFSPermissionsAnalyzer.SidResolver).ResolveAll($S.Scan)
    $S.Log.Info("$(T 'Scan fertig: ')$($S.Scan.Entries.Count)$(T ' Einträge')"); $S.Log.Dispose()
    Add-UiLog ((T 'Scan fertig: {0} Einträge, {1} Fehler, {2:0.0} s') -f $S.Scan.Entries.Count, $S.Scan.ErrorCount, $S.Scan.Duration.TotalSeconds)
    Set-Busy $false
    Start-Effective
}

function Start-Scan {
    $S.Keep = $null
    if ((Get-Mode) -eq 'XY') { Start-ScanXY; return }
    $a = $ui.txtA.Text.Trim(); $b = $ui.txtB.Text.Trim()
    if (-not $a -or -not $b) { Show-Error (T 'Bitte Pfad A und Pfad B angeben.'); return }
    $depth = 0
    if (-not [int]::TryParse($ui.txtDepth.Text, [ref]$depth)) { Show-Error (T 'Tiefe muss eine Zahl sein (-1 = unbegrenzt).'); return }
    $S.Res = $null; $S.Eff = $null
    $ui.treeA.ItemsSource = $null; $ui.treeB.ItemsSource = $null
    $ui.dgGroups.ItemsSource = $null
    $ui.grpA.Header = "A: $a"; $ui.grpB.Header = "B: $b"
    $logFile = Join-Path $env:TEMP ("NTFSPermissionsAnalyzer-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
    $S.Log = New-Object NTFSPermissionsAnalyzer.Logger $logFile
    $S.Log.Info("$(T 'GUI-Vergleich A=')$a B=$b$(T ' Tiefe=')$depth$(T ' Dateien=')$([bool]$ui.chkFiles.IsChecked)$(T ' Lokale Konten=')$(Get-LocalMode)")
    $S.Job = New-Object NTFSPermissionsAnalyzer.CompareJob
    $S.Job.LocalMode = Get-LocalMode
    $S.Job.Start($a, $b, $depth, [bool]$ui.chkFiles.IsChecked, $S.Log)
    Add-UiLog "$(T 'Scan gestartet. Log: ')$logFile"
    Set-Busy $true
}

function Complete-Scan {
    $job = $S.Job; $S.Job = $null
    if ($job.Task.IsFaulted) {
        $S.Log.Error($job.Task.Exception.ToString()); $S.Log.Dispose()
        Set-Busy $false
        Show-Error "$(T 'Scan fehlgeschlagen: ')$($job.Task.Exception.InnerException.Message)"
        return
    }
    $S.Res = [pscustomobject]@{
        A = $job.ResultA; B = $job.ResultB; Rows = $job.Task.Result; LocalMode = $job.LocalMode; NDiff = (Get-DiffCount $job.Task.Result)
        Cancelled = ($job.ResultA.Cancelled -or $job.ResultB.Cancelled); LogFile = $S.Log.FilePath
    }
    $S.Log.Info("$(T 'Vergleich fertig: ')$($S.Res.Rows.Count)$(T ' Pfade')"); $S.Log.Dispose()
    $errs = @(Get-Content -LiteralPath $S.Res.LogFile -Encoding UTF8 | Where-Object { $_ -match '\[(FEHLER|ERROR|WARN)\]' })
    Add-UiLog ((T 'Scan fertig: A {0:0.0} s, B {1:0.0} s, {2} Fehler/Warnungen im Log') -f $S.Res.A.Duration.TotalSeconds, $S.Res.B.Duration.TotalSeconds, $errs.Count)
    foreach ($l in ($errs | Select-Object -First 200)) { Add-UiLog "  $l" }
    Set-Busy $false
    Update-Tree
    if ($ui.txtPrincipal.Text.Trim()) { Start-Effective }
    elseif ($S.Snapshot) { Save-Snapshot }
}

# ---------------------------------------------------------------- Effektive Rechte (eigener Runspace)
function Start-Effective {
    $xy = (Get-Mode) -eq 'XY'
    if ((-not $xy -and -not $S.Res) -or ($xy -and -not $S.Scan)) { return }
    $p = $ui.txtPrincipal.Text.Trim()
    $py = $ui.txtPrincipalY.Text.Trim()
    if (-not $p -or ($xy -and -not $py)) { Show-Error $(if ($xy) { (T 'Bitte Benutzer/Gruppe X und Y angeben.') } else { (T 'Bitte Benutzer oder Gruppe angeben.') }); return }
    $mock = Get-MockPath
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    if ($xy) {
        [void]$ps.AddScript({
            param($ModulePath, $Scan, $X, $Y, $Mock)
            $ErrorActionPreference = 'Stop'
            Import-Module $ModulePath
            $dir = New-NPADirectory -MockFile $Mock
            Invoke-NPAPrincipalCompare -Scan $Scan -PrincipalX $X -PrincipalY $Y -Directory $dir -MockFile $Mock
        }).AddArgument($modulePath).AddArgument($S.Scan).AddArgument($p).AddArgument($py).AddArgument($mock)
    }
    else {
        [void]$ps.AddScript({
            param($ModulePath, $Result, $Principal, $Mock)
            $ErrorActionPreference = 'Stop'
            Import-Module $ModulePath
            $dir = New-NPADirectory -MockFile $Mock
            Invoke-NPAEffective -Result $Result -Principal $Principal -Directory $dir -MockFile $Mock
        }).AddArgument($modulePath).AddArgument($S.Res).AddArgument($p).AddArgument($mock)
    }
    $S.Ps = $ps
    $S.Handle = $ps.BeginInvoke()
    Add-UiLog "$(T 'Gruppenauflösung und effektive Rechte für') '$p'$(if ($xy) { " $(T 'und') '$py'" })$(T ' gestartet')$(if ($mock) { " ($(T 'Test-Verzeichnis') $mock)" })."
    Set-Busy $true
}

function Complete-Effective {
    $ps = $S.Ps; $S.Ps = $null
    try {
        $out = $ps.EndInvoke($S.Handle)
        if ($ps.Streams.Error.Count) { throw $ps.Streams.Error[0].Exception }
        if ((Get-Mode) -eq 'XY') {
            $S.Pc = $out[0]
            $ui.grpA.Header = "X: $($S.Pc.PrincipalX.Name)  -  $($S.Scan.RootDisplay)"
            $ui.grpB.Header = "Y: $($S.Pc.PrincipalY.Name)  -  $($S.Scan.RootDisplay)"
            $ui.dgGroups.ItemsSource = [Collections.ArrayList]@(
                @(Get-NPAGroupTable $S.Pc.TokenX | Select-Object @{ n = 'Principal'; e = { 'X' } }, *) +
                @(Get-NPAGroupTable $S.Pc.TokenY | Select-Object @{ n = 'Principal'; e = { 'Y' } }, *))
            Add-UiLog ((T 'X/Y berechnet: X {0} ({1} SIDs), Y {2} ({3} SIDs). Quelle: {4}') -f $S.Pc.PrincipalX.Name, $S.Pc.TokenX.Sids.Count, $S.Pc.PrincipalY.Name, $S.Pc.TokenY.Sids.Count, $S.Pc.Directory.Description)
            foreach ($c in @($S.Pc.TokenX.Cycles) + @($S.Pc.TokenY.Cycles)) { Add-UiLog "$(T '  Zirkelbezug: ')$c" }
        }
        else {
        $S.Eff = $out[0]
        $ui.dgGroups.ItemsSource = [Collections.ArrayList]@(Get-NPAGroupTable $S.Eff.TokenA)
        Add-UiLog "$(T 'Effektive Rechte berechnet: ')$($S.Eff.Principal.Name), $($S.Eff.TokenA.Sids.Count)$(T ' SIDs im Token, ')$($S.Eff.TokenA.Cycles.Count)$(T ' Zirkel. Quelle: ')$($S.Eff.Directory.Description)"
        foreach ($c in $S.Eff.TokenA.Cycles) { Add-UiLog "$(T '  Zirkelbezug: ')$c" }
        foreach ($w in $S.Eff.TokenA.Warnings) { Add-UiLog "$(T '  Hinweis: ')$w" }
        }
    }
    catch { Show-Error "$(T 'Rechteberechnung fehlgeschlagen: ')$($_.Exception.Message)" }
    finally { $ps.Runspace.Dispose(); $ps.Dispose() }
    Set-Busy $false
    Update-Tree
    $S.Keep = $null
    if ($S.Snapshot) { Save-Snapshot }
}

# ---------------------------------------------------------------- Test-Schnappschuss
function Find-Node($nodes, [string] $color) {
    foreach ($n in $nodes) {
        if ($n.Background -eq $color) { return $n }
        $c = Find-Node $n.Children $color
        if ($c) { return $c }
    }
}

function Save-Snapshot {
    # Ersten Knoten mit Rechteverlust (sonst abweichend) auswaehlen, damit der Detailbereich gefuellt ist
    $n = Find-Node $ui.treeA.ItemsSource ([NTFSPermissionsAnalyzer.Marks]::Loss)
    if (-not $n) { $n = Find-Node $ui.treeA.ItemsSource ([NTFSPermissionsAnalyzer.Marks]::Diff) }
    if ($n) { $n.IsSelected = $true; Show-Details $n; $ui.tabs.SelectedIndex = $(if ($S.Eff -or $S.Pc) { 3 } else { 0 }) }
    $win.Dispatcher.BeginInvoke([Action]{
        $win.UpdateLayout()
        $el = $win.Content
        $bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap ([int]$el.ActualWidth + 20), ([int]$el.ActualHeight + 20), 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
        $dv = New-Object Windows.Media.DrawingVisual
        $dc = $dv.RenderOpen()
        $dc.DrawRectangle($themeRes['Bg'], $null, (New-Object Windows.Rect 0, 0, ($el.ActualWidth + 20), ($el.ActualHeight + 20)))
        $dc.DrawRectangle((New-Object Windows.Media.VisualBrush $el), $null, (New-Object Windows.Rect 10, 10, $el.ActualWidth, $el.ActualHeight))
        $dc.Close()
        $bmp.Render($dv)
        $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
        $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
        $fs = [IO.File]::Create($S.Snapshot); $enc.Save($fs); $fs.Dispose()
        $win.Close()
    }, [Windows.Threading.DispatcherPriority]::ApplicationIdle) | Out-Null
}

# ---------------------------------------------------------------- Ereignisse
$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(200)
$timer.Add_Tick({
    try {
        if ($S.Job) {
            $j = $S.Job
            Set-Status ((T '{0}: A {1} / B {2} Einträge, {3} Fehler - {4}') -f $j.Phase, $j.ScannerA.Count, $j.ScannerB.Count, ($j.ScannerA.Errors + $j.ScannerB.Errors), [NTFSPermissionsAnalyzer.LongPath]::Display($j.ScannerA.CurrentPath))
            if ($j.Task.IsCompleted) { Complete-Scan }
        }
        if ($S.ScanJob) {
            $sj = $S.ScanJob
            Set-Status ((T 'Scan: {0} Einträge, {1} Fehler - {2}') -f $sj.Scanner.Count, $sj.Scanner.Errors, [NTFSPermissionsAnalyzer.LongPath]::Display($sj.Scanner.CurrentPath))
            if ($sj.Task.IsCompleted) { Complete-ScanXY }
        }
        if ($S.Ps -and $S.Handle.IsCompleted) { Complete-Effective }
        if (++$S.ThemeCheck -ge 10) { $S.ThemeCheck = 0; Update-Theme }   # Wechsel Hell/Dunkel in Windows, alle 2 s
        if ($S.FilterAt -and (Get-Date) -ge $S.FilterAt) { $S.FilterAt = $null; Update-Tree }
    }
    catch { Show-Error $_.Exception.Message }
})
$timer.Start()

$ui.btnScan.Add_Click({ try { Start-Scan } catch { Show-Error $_.Exception.Message } })
$ui.btnCancel.Add_Click({
    if ($S.Job) { $S.Job.Cancel(); Set-Status (T 'Abbruch angefordert …'); Add-UiLog (T 'Abbruch durch Benutzer.') }
    if ($S.ScanJob) { $S.ScanJob.Cancel(); Set-Status (T 'Abbruch angefordert …'); Add-UiLog (T 'Abbruch durch Benutzer.') }
    if ($S.Ps) { $S.Ps.Stop(); $S.Ps.Runspace.Dispose(); $S.Ps.Dispose(); $S.Ps = $null; $S.Keep = $null; Set-Busy $false; Add-UiLog (T 'Rechteberechnung abgebrochen.') }
})
$ui.btnEffective.Add_Click({ try { Start-Effective } catch { Show-Error $_.Exception.Message } })
$ui.btnExport.Add_Click({
    try {
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = (T 'Excel-Arbeitsmappe (*.xlsx)|*.xlsx|HTML-Bericht (*.html)|*.html|CSV, Semikolon (*.csv)|*.csv')
        $dlg.FileName = 'NTFSPermissionsAnalyzer-{0:yyyyMMdd-HHmm}' -f (Get-Date)
        # Startordner: zuletzt gewaehlter Exportordner, sonst Dokumente\NTFS-PA (nie der Programmordner)
        $exportDir = Get-ExportDir
        if (-not (Test-Path -LiteralPath $exportDir)) { [void](New-Item -ItemType Directory -Path $exportDir) }
        $dlg.InitialDirectory = $exportDir
        if ($dlg.ShowDialog($win)) {
            Set-Setting ExportDir ([IO.Path]::GetDirectoryName($dlg.FileName))
            if ((Get-Mode) -eq 'XY') { Export-NPAReport -PrincipalCompare $S.Pc -Path $dlg.FileName }
            else { Export-NPAReport -Result $S.Res -Effective $S.Eff -Path $dlg.FileName -ExplicitOnly:([bool]$ui.chkExplicit.IsChecked) }
            Add-UiLog "$(T 'Exportiert: ')$($dlg.FileName)"; Set-Status "$(T 'Exportiert: ')$($dlg.FileName)"
        }
    }
    catch { Show-Error "$(T 'Export fehlgeschlagen: ')$($_.Exception.Message)" }
})
foreach ($pair in @(@('btnBrowseA', 'txtA'), @('btnBrowseB', 'txtB'))) {
    $ui[$pair[0]].Tag = $ui[$pair[1]]   # statt GetNewClosure: das scheitert an leeren Parametern mit ValidateSet
    $ui[$pair[0]].Add_Click({
        param($source)
        $d = New-Object System.Windows.Forms.FolderBrowserDialog
        $d.Description = (T 'Ordner oder Share wählen')
        if ($d.ShowDialog() -eq 'OK') { $source.Tag.Text = $d.SelectedPath }
    })
}
$ui.btnBrowseMock.Add_Click({
    $d = New-Object Microsoft.Win32.OpenFileDialog
    $d.Filter = 'JSON (*.json)|*.json'
    if ($d.ShowDialog($win)) { $ui.txtMock.Text = $d.FileName }
})
$ui.txtSearch.Add_TextChanged({ $S.FilterAt = (Get-Date).AddMilliseconds(400) })   # entprellt
$ui.cmbFilter.Add_SelectionChanged({ if (-not $S.Quiet) { Update-Tree } })
$ui.cmbMode.Add_SelectionChanged({ if ($S.Quiet) { return }; try { Set-Mode } catch { Show-Error $_.Exception.Message } })
$ui.chkExplicit.Add_Click({ Update-Tree })
# Mindesthöhe des Inhalts: Eingaben und Filter (je nach Umbruch) plus Baum, Details und Statuszeile
foreach ($p in $ui.pnlInput, $ui.pnlFilter) { $p.Add_SizeChanged({ $ui.page.MinHeight = $ui.pnlInput.ActualHeight + $ui.pnlFilter.ActualHeight + 320 }) }
Initialize-ViewMenu
# Spaltennamen bleiben in Exporten ohne Umlaut, angezeigt werden sie ausgeschrieben
$headers = @{ GiltFuer = 'Gilt für'; Identitaet = 'Identität'; Aufloesbar = 'Auflösbar' }
foreach ($dg in $ui.dgA, $ui.dgB, $ui.dgGroups) {
    $dg.Add_AutoGeneratingColumn({ param($grid, $col) $n = "$($col.PropertyName)"; $h = T $n; $col.Column.Header = if ($h -ceq $n -and $headers[$n]) { $headers[$n] } else { $h } })
}
$ui.chkLocalEq.Add_Click({ try { if ($ui.chkLocalEq.IsChecked) { $ui.chkLocalHide.IsChecked = $false }; Update-LocalFilter } catch { Show-Error $_.Exception.Message } })
$ui.chkLocalHide.Add_Click({ try { if ($ui.chkLocalHide.IsChecked) { $ui.chkLocalEq.IsChecked = $false }; Update-LocalFilter } catch { Show-Error $_.Exception.Message } })
$ui.treeA.Add_SelectedItemChanged({ param($treeSource, $selArgs) try { Show-Details $selArgs.NewValue } catch { Show-Error $_.Exception.Message } })
$ui.treeB.Add_SelectedItemChanged({ param($treeSource, $selArgs) try { Show-Details $selArgs.NewValue } catch { Show-Error $_.Exception.Message } })
$win.Add_Closing({
    $timer.Stop()
    if (-not $S.Snapshot) { try { Save-WindowPlace } catch { } }   # darf das Schliessen nie verhindern
    if ($S.StatsTimer) { $S.StatsTimer.Stop(); [NTFSPermissionsAnalyzer.Stats]::Stop() }
    if ($S.Job) { $S.Job.Cancel() }
    if ($S.ScanJob) { $S.ScanJob.Cancel() }
    if ($S.Ps) { $S.Ps.Stop() }
})

# ---------------------------------------------------------------- Start
$ui.txtA.Text = $PathA; $ui.txtB.Text = $PathB; $ui.txtDepth.Text = "$MaxDepth"
$ui.chkFiles.IsChecked = [bool]$IncludeFiles; $ui.txtPrincipal.Text = $Principal; $ui.txtPrincipalY.Text = $PrincipalY; $ui.txtMock.Text = $MockDirectory
foreach ($item in $ui.cmbMode.Items) { if ($item.Tag -eq $Mode) { $ui.cmbMode.SelectedItem = $item } }
Set-Mode
foreach ($item in $ui.cmbFilter.Items) { if ($item.Tag -eq $Filter) { $ui.cmbFilter.SelectedItem = $item } }
$ui.chkLocalEq.IsChecked = $LocalAccounts -eq 'Equate'; $ui.chkLocalHide.IsChecked = $LocalAccounts -eq 'Hide'
if ($Snapshot) { $win.WindowStartupLocation = 'Manual'; $win.Left = -20000; $win.Top = 0; $win.ShowInTaskbar = $false }
if ($PathA -and ($PathB -or $Mode -eq 'XY')) { $win.Add_ContentRendered({ Start-Scan }) }
# Testlaeufe (Bildmodus, Test-Verzeichnis) senden nichts
$S.Stats = -not $Snapshot -and -not $MockDirectory -and -not $testBuild -and (Import-Stats)
if ($S.Stats) { $win.Add_ContentRendered({ Start-Stats }) }
[void]$win.ShowDialog()
