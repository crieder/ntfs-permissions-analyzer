# Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
# Ui.ps1 - Einstellungen, Version, Sprache, Darstellung und Info-Fenster der grafischen Oberflaeche.
# Wird von NTFSPermissionsAnalyzer.ps1 eingebunden (Punkt-Aufruf) und nutzt dessen $win, $ui und $S.

# ---------------------------------------------------------------- Einstellungen (HKCU, je Benutzer)
$regKey = 'HKCU:\Software\SoSo4u\NTFS-PA'
function Get-Setting([string] $Name) { (Get-ItemProperty -LiteralPath $regKey -Name $Name -ErrorAction SilentlyContinue).$Name }
function Set-Setting([string] $Name, [string] $Value) {
    if (-not (Test-Path -LiteralPath $regKey)) { [void](New-Item -Path $regKey -Force) }
    Set-ItemProperty -LiteralPath $regKey -Name $Name -Value $Value
}

# ---------------------------------------------------------------- Version: einzige Quelle ist src\VERSION
$appVersion = [IO.File]::ReadAllText((Join-Path $toolRoot 'src\VERSION')).Trim()
$testBuild = $appVersion.EndsWith('-testbau')   # setzt nur build.ps1 -Testbau
$appVersionText = $appVersion -replace '-beta\.(\d+)', ' Beta $1' -replace '-rc\.(\d+)', ' RC $1' -replace '-testbau$', ' Testbau'

function Import-Xaml([string] $File) {
    [xml]$x = Get-Content -LiteralPath (Join-Path $toolRoot "src\$File") -Raw -Encoding UTF8
    $root = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $x))
    $named = @{}
    foreach ($n in $x.SelectNodes("//*[@*[local-name()='Name']]")) {
        $name = $n.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml')
        if ($name -and $root -is [Windows.FrameworkElement]) { $named[$name] = $root.FindName($name) }
    }
    @{ Root = $root; Named = $named }
}

# ---------------------------------------------------------------- Fenstergröße und -lage
# Gespeichert als "Links;Oben;Breite;Höhe;Maximiert" in WPF-Einheiten
function Save-WindowPlace {
    $b = $win.RestoreBounds
    if ($b.IsEmpty) { return }
    $v = @($b.Left, $b.Top, $b.Width, $b.Height | ForEach-Object { [Math]::Round($_) }) + [int]($win.WindowState -eq 'Maximized')
    Set-Setting Window ($v -join ';')
}

# Fenster an den Bildschirm anpassen (kleine Bildschirme, z. B. 1280x800 in RDP) und die letzte Lage übernehmen,
# aber nur, wenn die Titelleiste dort auf einem angeschlossenen Bildschirm liegt; sonst mittig
function Restore-WindowPlace([string] $Saved) {
    $area = [Windows.SystemParameters]::WorkArea
    if ($Saved -match '^-?\d{1,6};-?\d{1,6};\d{1,6};\d{1,6};[01]$') {
        $l, $t, $w, $h, $max = [double[]]$Saved.Split(';')
        $f = [Windows.Forms.Screen]::PrimaryScreen.Bounds.Width / [Windows.SystemParameters]::PrimaryScreenWidth
        foreach ($s in [Windows.Forms.Screen]::AllScreens) {
            $a = New-Object Windows.Rect ($s.WorkingArea.X / $f), ($s.WorkingArea.Y / $f), ($s.WorkingArea.Width / $f), ($s.WorkingArea.Height / $f)
            if (-not $a.Contains($l + $w / 2, $t + 15)) { continue }
            $area = $a
            $win.WindowStartupLocation = 'Manual'; $win.Left = $l; $win.Top = $t; $win.Width = $w; $win.Height = $h
            if ($max) { $win.WindowState = 'Maximized' }
            break
        }
    }
    foreach ($d in 'Width', 'Height') { $win."Min$d" = [Math]::Min($win."Min$d", $area.$d); $win.$d = [Math]::Min($win.$d, $area.$d) }
}

# ---------------------------------------------------------------- Darstellung
# Windows-Farben: neutrale Flaechen, blauer Akzent. Kontrast: Text mindestens 4,5:1, Raender von Feldern 3:1.
$palettes = @{
    Light = @{ Bg = '#FAFAFA'; Surface = '#FFFFFF'; Surface2 = '#F0F0F0'; Hover = '#E5F1FB'; Press = '#D0D0D0'; Line = '#D9D9D9'; Edge = '#767676'
        Text = '#1A1A1A'; Muted = '#5C5C5C'; Disabled = '#8A8A8A'; Badge = '#7A4E00'; Accent = '#0063B1'; AccentPress = '#004578'; OnAccent = '#FFFFFF' }
    Dark  = @{ Bg = '#202020'; Surface = '#2B2B2B'; Surface2 = '#363636'; Hover = '#3A4652'; Press = '#505050'; Line = '#4A4A4A'; Edge = '#8A8A8A'
        Text = '#F3F3F3'; Muted = '#C5C5C5'; Disabled = '#7A7A7A'; Badge = '#F0C070'; Accent = '#60CDFF'; AccentPress = '#3E9CC7'; OnAccent = '#101010' }
}
$themeRes = (Import-Xaml 'Theme.xaml').Root

# Hell oder Dunkel laut Einstellung bzw. System (Hoher Kontrast hat immer Vorrang)
function Get-ThemeName {
    if ([Windows.SystemParameters]::HighContrast) { return 'Contrast' }
    if ($S.Theme -in 'Light', 'Dark') { return $S.Theme }
    $v = [Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize', 'AppsUseLightTheme', 1)
    if ($v -eq 0) { 'Dark' } else { 'Light' }
}

function Set-TitleBar($Window) {
    $h = (New-Object Windows.Interop.WindowInteropHelper $Window).Handle
    if ($h -eq [IntPtr]::Zero) { return }
    $dark = [int][NTFSPermissionsAnalyzer.Marks]::Dark
    [void][NPA.Shell]::DwmSetWindowAttribute($h, 20, [ref]$dark, 4)   # DWMWA_USE_IMMERSIVE_DARK_MODE; aeltere Windows ignorieren es
}

# Farben setzen; ohne -Force nur, wenn sich etwas geaendert hat (Wechsel in Windows)
function Update-Theme([switch] $Force) {
    $name = Get-ThemeName
    if (-not $Force -and $name -eq $S.ThemeName) { return }
    $S.ThemeName = $name
    $marks = [NTFSPermissionsAnalyzer.Marks]
    $sc = [Windows.SystemColors]
    $wasDark = $marks::Dark
    if ($name -eq 'Contrast') {
        $w = $sc::WindowColor; $f = $sc::WindowTextColor
        $marks::Dark = ($w.R + $w.G + $w.B) -lt 384
        $colors = @{ Bg = $w; Surface = $w; Surface2 = $w; Hover = $w; Press = $sc::HighlightColor; Line = $f; Edge = $f; Text = $f; Muted = $f
            Disabled = $sc::GrayTextColor; Badge = $f; Accent = $sc::HighlightColor; AccentPress = $w; OnAccent = $sc::HighlightTextColor }
    }
    else { $marks::Dark = $name -eq 'Dark'; $colors = $palettes[$name].Clone() }
    foreach ($m in 'Loss', 'Break', 'OnlyA', 'OnlyB', 'Diff', 'DiffInh', 'Missing') { $colors["Mark$m"] = $marks::$m }
    foreach ($k in $colors.Keys) {
        $b = [Windows.Media.SolidColorBrush]::new([Windows.Media.Color]$(if ($colors[$k] -is [string]) { [Windows.Media.ColorConverter]::ConvertFromString($colors[$k]) } else { $colors[$k] }))
        $b.Freeze(); $themeRes[$k] = $b
    }
    # Standardvorlagen von WPF (Baum, Tabelle) lesen ihre Farben aus den Systemfarben
    foreach ($p in @(@('HighlightBrushKey', 'Hover'), @('HighlightTextBrushKey', 'Text'), @('InactiveSelectionHighlightBrushKey', 'Hover'),
            @('InactiveSelectionHighlightTextBrushKey', 'Text'), @('ControlBrushKey', 'Surface'), @('ControlTextBrushKey', 'Text'), @('WindowBrushKey', 'Surface'), @('WindowTextBrushKey', 'Text'))) {
        $themeRes[$sc::($p[0])] = $themeRes[$p[1]]
    }
    foreach ($w in $win, $S.InfoWin) { if ($w) { Set-TitleBar $w } }
    foreach ($t in $ui.treeA, $ui.treeB) { if ($t -and $t.ItemsSource) { $marks::Recolor($t.ItemsSource, $wasDark) } }
}

# ---------------------------------------------------------------- Sprache
# Uebersetzt feste Texte eines Fensters. $Seen merkt sich je Element den deutschen Text, damit der Wechsel in beide
# Richtungen geht; Texte, die das Programm inzwischen selbst gesetzt hat, bleiben unberuehrt.
function Update-Texts($Element, [hashtable] $Seen) {
    if (-not $Seen.ContainsKey($Element)) { $Seen[$Element] = @{} }
    $mem = $Seen[$Element]
    foreach ($p in 'Text', 'Content', 'Header', 'ToolTip') {
        if (($p -eq 'Text' -and $Element -isnot [Windows.Controls.TextBlock]) -or -not $Element.PSObject.Properties[$p]) { continue }
        $v = $Element.$p
        if ($v -isnot [string]) { continue }
        $key = if ($mem[$p] -and $mem[$p][1] -ceq $v) { $mem[$p][0] } elseif ([NTFSPermissionsAnalyzer.Lang]::Has($v)) { $v } else { continue }
        $new = T $key
        if ($new -cne $v) { $Element.$p = $new }
        $mem[$p] = @($key, $new)
    }
    if ($Element -is [Windows.Controls.TextBlock]) { return }
    foreach ($c in @([Windows.LogicalTreeHelper]::GetChildren($Element))) { if ($c -is [Windows.DependencyObject]) { Update-Texts $c $Seen } }
}

# Auswahlfelder zeigen einen geaenderten Eintrag erst nach neuer Auswahl; $S.Quiet unterdrueckt dabei die Ereignisse
function Update-ComboText($Combo) {
    $quiet = $S.Quiet; $S.Quiet = $true
    try { $i = $Combo.SelectedIndex; $Combo.SelectedIndex = -1; $Combo.SelectedIndex = $i } finally { $S.Quiet = $quiet }
}

function Set-UiLanguage([string] $Language) {
    Set-NPALanguage $Language
    Update-Texts $win $S.Seen
    Set-ModeLabels
    if ($S.InfoWin) { Update-InfoTexts }
    # Ergebnisse enthalten fertige Saetze: Vergleich und Rechte neu rechnen, ohne neu zu scannen
    if ($S.Res -or $S.Pc) {
        $S.Keep = Get-TreeState
        $ui.txtDiff.Clear(); $ui.txtEff.Clear(); $ui.dgA.ItemsSource = $null; $ui.dgB.ItemsSource = $null
        if ($S.Res) { $again = [bool]$S.Eff; $S.Eff = $null; Update-LocalFilter } else { $again = $true }
        if ($again -and $ui.txtPrincipal.Text.Trim()) { Start-Effective } else { $S.Keep = $null }
    }
}

# Aufgeklappte Ordner, Auswahl und Bildlauf merken und nach einem Neuaufbau des Baums wiederherstellen
function Get-TreeScroll($Tree) { if ($Tree.Template) { $Tree.Template.FindName('_tv_scrollviewer_', $Tree) } }
function Get-TreeState {
    $st = @{ Open = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); Selected = $null; Offset = 0 }
    $todo = New-Object Collections.Stack; foreach ($n in $ui.treeA.ItemsSource) { $todo.Push($n) }
    while ($todo.Count) {
        $n = $todo.Pop()
        if ($n.IsExpanded) { [void]$st.Open.Add($n.RelPath) }
        if ($n.IsSelected) { $st.Selected = $n.RelPath }
        foreach ($c in $n.Children) { $todo.Push($c) }
    }
    $sv = Get-TreeScroll $ui.treeA; if ($sv) { $st.Offset = $sv.VerticalOffset }
    $st
}
function Restore-TreeState($State) {
    $todo = New-Object Collections.Stack; foreach ($n in $ui.treeA.ItemsSource) { $todo.Push($n) }
    while ($todo.Count) {
        $n = $todo.Pop()
        $n.IsExpanded = $State.Open.Contains($n.RelPath)   # der Zwilling in Baum B zieht mit
        if ($null -ne $State.Selected -and $n.RelPath -eq $State.Selected) { $n.IsSelected = $true; Show-Details $n }
        foreach ($c in $n.Children) { $todo.Push($c) }
    }
    $S.ScrollTo = $State.Offset   # ueber $S statt Closure: dort waeren die Funktionen des Skripts nicht sichtbar
    [void]$win.Dispatcher.BeginInvoke([Action]{ foreach ($t in $ui.treeA, $ui.treeB) { $sv = Get-TreeScroll $t; if ($sv) { $sv.ScrollToVerticalOffset($S.ScrollTo) } } }, [Windows.Threading.DispatcherPriority]::Loaded)
}

# ---------------------------------------------------------------- Menue "Ansicht"
function Update-ViewMenu {
    foreach ($p in @(@('mnuLang', $S.Language), @('mnuTheme', $S.Theme))) { foreach ($item in $ui[$p[0]].Items) { $item.IsChecked = $item.Tag -eq $p[1] } }
}
function Initialize-ViewMenu {
    foreach ($item in $ui.mnuLang.Items) {
        $item.Add_Click({ param($source) try { $S.Language = $source.Tag; Set-Setting Language $S.Language; Set-UiLanguage $S.Language } catch { Show-Error $_.Exception.Message } finally { Update-ViewMenu } })
    }
    foreach ($item in $ui.mnuTheme.Items) {
        $item.Add_Click({ param($source) try { $S.Theme = $source.Tag; Set-Setting Theme $S.Theme; Update-Theme } catch { Show-Error $_.Exception.Message } finally { Update-ViewMenu } })
    }
    $ui.mnuInfo.Add_Click({ try { Show-Info } catch { Show-Error $_.Exception.Message } })
    Update-ViewMenu
}

# ---------------------------------------------------------------- Info-Fenster
$legalText = @(
    'Der NTFS Permissions Analyzer liest Berechtigungen nur aus und ändert nichts an Dateien, Ordnern, Freigaben oder Gruppen. Er wird kostenlos und ohne Gewähr bereitgestellt. Wir übernehmen keine Garantie dafür, dass die Ergebnisse vollständig, richtig oder für einen bestimmten Zweck geeignet sind. Effektive Rechte können zum Beispiel durch Gruppenverschachtelung, explizite Verweigerungen, Vererbung, lokale Richtlinien oder fehlende Leserechte anders ausfallen als angezeigt. Prüfe wichtige Ergebnisse deshalb selbst, bevor Du Rechte änderst oder Entscheidungen darauf stützt.',
    'Berichte und Exporte können personenbezogene Daten enthalten, etwa Benutzer- und Gruppennamen. Für deren Verarbeitung, Speicherung und Weitergabe bist Du selbst verantwortlich.',
    'Die Nutzung erfolgt auf eigene Verantwortung. Wir haften nur, soweit das Gesetz eine Haftung zwingend vorsieht, insbesondere bei Vorsatz, grober Fahrlässigkeit oder Personenschäden. Im Übrigen gilt die MIT-Lizenz.',
    'Windows und NTFS sind Marken der Microsoft Corporation. Dieses Tool ist kein Produkt von Microsoft und steht in keiner Verbindung zu Microsoft.'
)

function Update-InfoTexts {
    $w = $S.InfoWin; $i = $S.InfoUi
    Update-Texts $w $S.InfoSeen
    $i.txtLegal.Text = ($legalText | ForEach-Object { T $_ }) -join "`n`n"
}

function Show-Info {
    $x = Import-Xaml 'InfoWindow.xaml'
    $w = $x.Root; $i = $x.Named
    $S.InfoWin = $w; $S.InfoUi = $i; $S.InfoSeen = @{}
    try {
        $w.Owner = $win; $w.Icon = $win.Icon
        $w.Resources.MergedDictionaries.Add($themeRes)
        $h = [Windows.SystemParameters]::WorkArea.Height
        $w.MinHeight = [Math]::Min($w.MinHeight, $h); $w.Height = [Math]::Min($w.Height, $h)
        $w.Add_SourceInitialized({
            Set-TitleBar $S.InfoWin
            $h = (New-Object Windows.Interop.WindowInteropHelper $S.InfoWin).Handle
            [void][NPA.Shell]::SetWindowLong($h, -16, ([NPA.Shell]::GetWindowLong($h, -16) -band -bnot 0x30000))   # nur Schließen, Größe bleibt änderbar
        })
        $i.imgLogo.Source = [Windows.Media.Imaging.BitmapFrame]::Create([Uri](Join-Path $toolRoot 'assets\AppIcon.png'))
        $i.txtVersion.Text = "Version $appVersionText"
        Update-InfoTexts
        $i.btnSite.Add_Click({ Open-Site $(if ([NTFSPermissionsAnalyzer.Lang]::English) { 'en/ntfs-pa/' } else { 'ntfs-pa/' }) })
        $i.btnImprint.Add_Click({ Open-Site $(if ([NTFSPermissionsAnalyzer.Lang]::English) { 'en/imprint/' } else { 'impressum/' }) })
        $i.btnNotice.Add_Click({ try { Start-Process notepad.exe ('"{0}"' -f (Join-Path $toolRoot 'NOTICE')) } catch { Show-Error $_.Exception.Message } })
        [void]$w.ShowDialog()
    }
    finally { $S.InfoWin = $null; $S.InfoUi = $null; $S.InfoSeen = $null }
}

function Open-Site([string] $Page) {
    try { Start-Process "https://software.solutions.foryou.at/$Page" } catch { Show-Error $_.Exception.Message }
}

# ---------------------------------------------------------------- Nutzungsstatistik
# Quelltext nur laden, wenn gebraucht; ein Fehler hier darf das Programm nie stoeren
function Import-Stats {
    try {
        if (-not ('NTFSPermissionsAnalyzer.Stats' -as [type])) {
            $opt = @{ Path = (Join-Path $toolRoot 'src\NTFSPermissionsAnalyzer.Stats.cs'); WarningAction = 'SilentlyContinue' }
            if ($PSVersionTable.PSEdition -eq 'Core') {
                $opt.ReferencedAssemblies = 'System.Runtime', 'System.Threading', 'System.Threading.Thread', 'Microsoft.Win32.Registry', 'System.Net.Requests', 'System.Net.Primitives', 'System.Net.ServicePoint'
            }
            Add-Type @opt
        }
        $true
    }
    catch { $false }
}

# Meldung beim Start; danach prueft ein Zeitgeber alle 10 Minuten, ob 3 Stunden um sind
function Start-Stats {
    try {
        [NTFSPermissionsAnalyzer.Stats]::Tick($appVersion)
        $S.StatsTimer = New-Object Windows.Threading.DispatcherTimer
        $S.StatsTimer.Interval = [TimeSpan]::FromMinutes(10)
        $S.StatsTimer.Add_Tick({ [NTFSPermissionsAnalyzer.Stats]::Tick($appVersion) })
        $S.StatsTimer.Start()
    }
    catch { }
}
