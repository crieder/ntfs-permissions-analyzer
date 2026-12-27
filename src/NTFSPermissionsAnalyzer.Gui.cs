// Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
// NTFSPermissionsAnalyzer.Gui.cs
// Stufe 3: Anzeigemodell fuer die zweigeteilte Baumansicht A/B (ohne WPF-Abhaengigkeit:
// Farben/Schrift als Zeichenketten, WPF wandelt sie beim Binden selbst um).

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;

namespace NTFSPermissionsAnalyzer
{
    /// <summary>Ein Knoten im Baum A oder B. Der "Zwilling" auf der anderen Seite klappt/waehlt synchron mit.</summary>
    public sealed class TreeNode : INotifyPropertyChanged
    {
        public string Name { get; set; }
        public string RelPath { get; set; }
        public string Side { get; set; }
        string _background, _foreground;
        public string Background { get { return _background; } set { _background = value; On("Background"); } }
        public string Foreground { get { return _foreground; } set { _foreground = value; On("Foreground"); } }
        public string FontWeight { get; set; }
        public string Badge { get; set; }
        public string Icon { get; set; }
        public string IconFill { get; set; }
        public string ToolTip { get; set; }
        public ObservableCollection<TreeNode> Children { get; private set; }
        public TreeNode Twin;
        public CompareRow Row;           // A/B-Vergleich
        public EffectiveRow Eff;
        public PrincipalRow PRow;        // X/Y-Vergleich

        public TreeNode() { Children = new ObservableCollection<TreeNode>(); Background = "Transparent"; Foreground = Marks.Text; FontWeight = "Normal"; Badge = ""; }

        bool _expanded, _selected, _syncing;
        public bool IsExpanded
        {
            get { return _expanded; }
            set
            {
                if (_expanded == value) return;
                _expanded = value; On("IsExpanded");
                if (Twin != null && !_syncing) { _syncing = true; Twin.IsExpanded = value; _syncing = false; }
            }
        }
        public bool IsSelected
        {
            get { return _selected; }
            set
            {
                if (_selected == value) return;
                _selected = value; On("IsSelected");
                if (Twin != null && !_syncing) { _syncing = true; Twin.IsSelected = value; _syncing = false; }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        void On(string p) { var h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(p)); }
    }

    /// <summary>Kategorien fuer Farbe und Filter.</summary>
    public static class Marks
    {
        /// <summary>Dunkle Darstellung. Gilt fuer Baeume, die danach gebaut werden.</summary>
        public static volatile bool Dark;
        public static string Loss { get { return Dark ? "#6B2630" : "#FFC9C9"; } }       // Rechteverlust
        public static string Break { get { return Dark ? "#4A3A78" : "#E6D9FF"; } }      // Vererbungsbruch
        public static string OnlyA { get { return Dark ? "#1F4A73" : "#CCE5FF"; } }
        public static string OnlyB { get { return Dark ? "#66376A" : "#F6D5F7"; } }
        public static string Diff { get { return Dark ? "#5E4E12" : "#FFEFA8"; } }       // abweichend (eigene ACEs)
        public static string DiffInh { get { return Dark ? "#3F3A22" : "#FFF8DC"; } }    // abweichend, nur geerbte ACEs
        public static string Missing { get { return Dark ? "#3A3A3A" : "#EEEEEE"; } }    // Gegenstueck fehlt
        public static string Text { get { return Dark ? "#F3F3F3" : "#1A1A1A"; } }
        public static string Muted { get { return Dark ? "#C5C5C5" : "#5C5C5C"; } }
        public static string Error { get { return Dark ? "#FFB3BC" : "#B00020"; } }

        static string[] All { get { return new[] { Loss, Break, OnlyA, OnlyB, Diff, DiffInh, Missing, Text, Muted, Error }; } }

        /// <summary>Vorhandene Knoten auf die aktuelle Darstellung umfaerben; Aufklappen, Auswahl und Bildlauf bleiben.</summary>
        public static void Recolor(IEnumerable<TreeNode> nodes, bool wasDark)
        {
            bool now = Dark;
            if (now == wasDark) return;
            Dark = wasDark; string[] from = All;
            Dark = now; string[] to = All;
            Recolor(nodes, from, to);
        }
        static void Recolor(IEnumerable<TreeNode> nodes, string[] from, string[] to)
        {
            foreach (var n in nodes)
            {
                int i = Array.IndexOf(from, n.Background); if (i >= 0) n.Background = to[i];
                i = Array.IndexOf(from, n.Foreground); if (i >= 0) n.Foreground = to[i];
                Recolor(n.Children, from, to);
            }
        }
    }

    public sealed class TreeResult
    {
        public ObservableCollection<TreeNode> RootsA = new ObservableCollection<TreeNode>();
        public ObservableCollection<TreeNode> RootsB = new ObservableCollection<TreeNode>();
        public int Shown;
        public int Total;
    }

    public static class TreeBuilder
    {
        /// <summary>
        /// Baut beide Baeume aus dem Vergleich. Gefilterte Pfade werden mit allen Elternordnern gezeigt,
        /// damit die Struktur erhalten bleibt. filter: Alle, Auffaellig, Abweichend, NurA, NurB, Vererbungsbruch, Rechteverlust, Fehler.
        /// </summary>
        public static TreeResult Build(List<CompareRow> rows, List<EffectiveRow> eff, string rootA, string rootB,
                                       string search, string filter, bool explicitOnly, int expandDepth)
        {
            var res = new TreeResult { Total = rows.Count };
            var effByPath = new Dictionary<string, EffectiveRow>(StringComparer.OrdinalIgnoreCase);
            if (eff != null) foreach (var e in eff) effByPath[e.RelPath] = e;

            // 1. Treffer bestimmen und Elternpfade dazunehmen
            var include = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rows)
            {
                EffectiveRow er; effByPath.TryGetValue(r.RelPath, out er);
                if (Matches(r, er, search, filter, explicitOnly)) IncludePath(include, r.RelPath);
            }

            // 2. Knoten in Baumreihenfolge erzeugen (rows sind Pre-Order sortiert)
            var nodesA = new Dictionary<string, TreeNode>(StringComparer.OrdinalIgnoreCase);
            var nodesB = new Dictionary<string, TreeNode>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rows)
            {
                if (!include.Contains(r.RelPath)) continue;
                EffectiveRow er; effByPath.TryGetValue(r.RelPath, out er);
                var a = Make(r, er, "A", rootA);
                var b = Make(r, er, "B", rootB);
                a.Twin = b; b.Twin = a;
                a.IsExpanded = b.IsExpanded = r.Depth < expandDepth;
                Attach(r.RelPath, a, nodesA, res.RootsA);
                Attach(r.RelPath, b, nodesB, res.RootsB);
                res.Shown++;
            }
            return res;
        }

        /// <summary>
        /// Baeume fuer den X/Y-Vergleich (links X, rechts Y, gleicher Pfad).
        /// Filter wie oben; NurA/NurB bedeuten hier "X hat mehr" / "Y hat mehr".
        /// </summary>
        public static TreeResult BuildPrincipals(List<PrincipalRow> rows, string rootDisplay, string search, string filter, int expandDepth)
        {
            var res = new TreeResult { Total = rows.Count };
            var include = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rows)
            {
                if (!string.IsNullOrEmpty(search) && r.RelPath.IndexOf(search, StringComparison.OrdinalIgnoreCase) < 0) continue;
                bool loss = (r.X != null && r.X.Lost != 0) || (r.Y != null && r.Y.Lost != 0);
                bool diff = r.Difference.Length > 0;
                bool ok;
                switch (filter ?? "Alle")
                {
                    case "Auffaellig": ok = diff || loss; break;
                    case "Abweichend": ok = diff; break;
                    case "NurA": ok = r.OnlyX != 0; break;
                    case "NurB": ok = r.OnlyY != 0; break;
                    case "Vererbungsbruch": ok = IsBreak(r.Entry); break;
                    case "Rechteverlust": ok = loss; break;
                    case "Fehler": ok = r.Entry.Error != null; break;
                    default: ok = true; break;
                }
                if (ok) IncludePath(include, r.RelPath);
            }
            var nx = new Dictionary<string, TreeNode>(StringComparer.OrdinalIgnoreCase);
            var ny = new Dictionary<string, TreeNode>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rows)
            {
                if (!include.Contains(r.RelPath)) continue;
                var x = MakeP(r, "X", rootDisplay);
                var y = MakeP(r, "Y", rootDisplay);
                x.Twin = y; y.Twin = x;
                x.IsExpanded = y.IsExpanded = r.Depth < expandDepth;
                Attach(r.RelPath, x, nx, res.RootsA);
                Attach(r.RelPath, y, ny, res.RootsB);
                res.Shown++;
            }
            return res;
        }

        static TreeNode MakeP(PrincipalRow r, string side, string rootDisplay)
        {
            var ee = side == "X" ? r.X : r.Y;
            int more = side == "X" ? r.OnlyX : r.OnlyY;
            int less = side == "X" ? r.OnlyY : r.OnlyX;
            var n = NewNode(r.RelPath, r.IsDirectory, side, rootDisplay);
            n.PRow = r;
            var badges = new List<string>();
            var tip = new List<string> { r.DisplayPath + " - " + side };
            if (less != 0) { n.Background = Marks.Loss; badges.Add(Lang.T("weniger")); }
            else if (more != 0) { n.Background = Marks.Diff; badges.Add(Lang.T("mehr")); }
            if (IsBreak(r.Entry)) { n.FontWeight = "Bold"; badges.Add(Lang.T("Vererbung aus")); if (less == 0 && more == 0) n.Background = Marks.Break; }
            if (r.Entry.Error != null) { n.Foreground = Marks.Error; badges.Add(Lang.T("Fehler")); tip.Add(r.Entry.Error); }
            if (ee != null)
            {
                tip.Add(Lang.T("Effektiv: ") + ee.GrantedText + (ee.NetGranted >= 0 ? Lang.T(" | Netz: ") + ee.NetText : ""));
                if (ee.Lost != 0) { badges.Add(Lang.T("Verlust")); n.Background = Marks.Loss; tip.Add(Lang.T("Rechteverlust: ") + ee.LostText + " - " + ee.LossReason); }
            }
            if (r.Difference.Length > 0) tip.Add("X/Y: " + r.Difference);
            else if (r.NtfsOnly.Length > 0) tip.Add(r.NtfsOnly);
            n.Badge = string.Join(" · ", badges.ToArray());
            n.ToolTip = string.Join("\n", tip.ToArray());
            return n;
        }

        // Pfad mit allen Elternordnern aufnehmen
        static void IncludePath(HashSet<string> include, string p)
        {
            while (include.Add(p) && p.Length > 0) { int i = p.LastIndexOf('\\'); p = i < 0 ? "" : p.Substring(0, i); }
        }

        // Knoten mit Name und Vektorsymbol (Path-Geometrie): Ordner gelb, Datei weiss
        static TreeNode NewNode(string rel, bool isDirectory, string side, string rootDisplay)
        {
            return new TreeNode
            {
                Name = rel.Length == 0 ? rootDisplay : rel.Substring(rel.LastIndexOf('\\') + 1), RelPath = rel, Side = side,
                Icon = isDirectory ? "M0,1.5 L4.5,1.5 6,3 13,3 13,11 0,11 Z" : "M1,0 L7,0 10,3 10,12 1,12 Z",
                IconFill = isDirectory ? "#F2C94C" : "#FFFFFF"
            };
        }

        static void Attach(string rel, TreeNode n, Dictionary<string, TreeNode> map, ObservableCollection<TreeNode> roots)
        {
            map[rel] = n;
            if (rel.Length == 0) { roots.Add(n); return; }
            int i = rel.LastIndexOf('\\');
            TreeNode parent;
            if (map.TryGetValue(i < 0 ? "" : rel.Substring(0, i), out parent)) parent.Children.Add(n); else roots.Add(n);
        }

        public static bool HasLoss(EffectiveRow er, string side)
        {
            if (er == null) return false;
            var e = side == "A" ? er.A : er.B;
            return e != null && e.Lost != 0;
        }

        static bool IsBreak(ScanEntry e) { return e != null && e.Acl != null && e.Acl.Protected; }

        static bool Matches(CompareRow r, EffectiveRow er, string search, string filter, bool explicitOnly)
        {
            if (!string.IsNullOrEmpty(search) && r.RelPath.IndexOf(search, StringComparison.OrdinalIgnoreCase) < 0) return false;
            if (explicitOnly && r.OnlyInheritedDiffs && !HasLoss(er, "A") && !HasLoss(er, "B")) return false;
            bool loss = HasLoss(er, "A") || HasLoss(er, "B") || (er != null && er.Difference.Length > 0);
            switch (filter ?? "Alle")
            {
                case "Auffaellig": return r.Status != DiffStatus.Identical || loss;
                case "Abweichend": return r.Status == DiffStatus.Different && !(explicitOnly && r.OnlyInheritedDiffs);
                case "NurA": return r.Status == DiffStatus.OnlyA;
                case "NurB": return r.Status == DiffStatus.OnlyB;
                case "Vererbungsbruch": return IsBreak(r.A) || IsBreak(r.B);
                case "Rechteverlust": return loss;
                case "Fehler": return r.Status == DiffStatus.Error || (r.A != null && r.A.Error != null) || (r.B != null && r.B.Error != null);
                default: return true;
            }
        }

        static TreeNode Make(CompareRow r, EffectiveRow er, string side, string rootDisplay)
        {
            var e = side == "A" ? r.A : r.B;
            var ee = er == null ? null : (side == "A" ? er.A : er.B);
            var n = NewNode(r.RelPath, r.IsDirectory, side, rootDisplay);
            n.Row = r; n.Eff = er;
            var tip = new List<string>();
            tip.Add(r.DisplayPath + " - " + r.StatusText);

            if (e == null)
            {
                n.Background = Marks.Missing; n.Foreground = Marks.Muted; n.Badge = Lang.T("fehlt");
                n.ToolTip = string.Join("\n", tip.ToArray());
                return n;
            }

            // Grundfarbe nach Vergleichsstatus
            switch (r.Status)
            {
                case DiffStatus.OnlyA: n.Background = Marks.OnlyA; break;
                case DiffStatus.OnlyB: n.Background = Marks.OnlyB; break;
                case DiffStatus.Different: n.Background = r.OnlyInheritedDiffs ? Marks.DiffInh : Marks.Diff; break;
                case DiffStatus.Error: n.Foreground = Marks.Error; break;
            }
            var badges = new List<string>();
            if (IsBreak(e)) { badges.Add(Lang.T("Vererbung aus")); n.FontWeight = "Bold"; if (r.Status == DiffStatus.Identical) n.Background = Marks.Break; tip.Add(Lang.T("Vererbung deaktiviert")); }
            else if (e.Acl != null && e.Acl.ExplicitCount > 0) tip.Add(e.Acl.ExplicitCount + Lang.T(" explizite ACEs"));
            if (e.Error != null) { badges.Add(Lang.T("Fehler")); n.Foreground = Marks.Error; tip.Add(e.Error); }
            if (ee != null && ee.Lost != 0)
            {
                n.Background = Marks.Loss;
                badges.Add(Lang.T("Verlust"));
                tip.Add(Lang.T("Rechteverlust: ") + ee.LostText + " - " + ee.LossReason);
            }
            if (ee != null) tip.Add(Lang.T("Effektiv: ") + ee.GrantedText + (ee.NetGranted >= 0 ? Lang.T(" | Netz: ") + ee.NetText : ""));
            if (er != null && er.Difference.Length > 0) tip.Add("A/B: " + er.Difference);
            n.Badge = string.Join(" · ", badges.ToArray());
            n.ToolTip = string.Join("\n", tip.ToArray());
            return n;
        }
    }
}
