// Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
// NTFSPermissionsAnalyzer.Groups.cs
// Stufe 2: Gruppenaufloesung (verschachtelt, Primary Group, Zirkel, Well-known SIDs),
// effektive Rechte pro Ordner, Verlustgruende und Schnittmenge mit den SMB-Freigaberechten.
//
// Das Verzeichnis ist austauschbar (IDirectory):
//  * WindowsDirectory: AD per System.DirectoryServices (LDAP, nur lesend) + lokale Gruppen des Fileservers (NetAPI)
//  * MockDirectory:    wird aus einer JSON-Datei befuellt (Tests ohne Domaene)
// C# 5, damit der csc aus .NET Framework 4.x reicht.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace NTFSPermissionsAnalyzer
{
    // ------------------------------------------------------------------ Verzeichnis
    public enum PrincipalKind { User, Group, Computer, WellKnown, LocalGroup, Unknown }

    /// <summary>Ein Konto bzw. eine Gruppe mit ihren direkten Mitgliedschaften (nach oben).</summary>
    public sealed class DirPrincipal
    {
        public string Sid;
        public string Name;
        public PrincipalKind Kind;
        public string PrimaryGroupSid;                       // nur Benutzer/Computer im AD
        public List<string> MemberOf = new List<string>();  // direkte Gruppen-SIDs
        public bool Unresolved;
        public string Note;
        public override string ToString() { return Name + " (" + Kind + ", " + Sid + ")"; }
    }

    public interface IDirectory
    {
        string Description { get; }
        /// <summary>Sucht ein Konto per Name (DOMAENE\name, name, UPN) oder SID. null = unbekannt.</summary>
        DirPrincipal Find(string nameOrSid);
        /// <summary>Liefert ein Konto per SID (nie null; unbekannte SIDs mit Unresolved=true).</summary>
        DirPrincipal Get(string sid);
        /// <summary>Lokale Gruppen des Servers: Gruppen-SID -> direkte Mitglieder-SIDs. server null = dieser PC.</summary>
        Dictionary<string, List<string>> LocalGroups(string server);
    }

    internal static class NativeNet
    {
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int NetLocalGroupEnum(string server, int level, out IntPtr buf, int prefmaxlen, out int entriesread, out int totalentries, ref IntPtr resume);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buf, int prefmaxlen, out int entriesread, out int totalentries, ref IntPtr resume);
        [DllImport("netapi32.dll")]
        public static extern int NetApiBufferFree(IntPtr buf);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool LookupAccountNameW(string system, string name, byte[] sid, ref int cbSid, StringBuilder domain, ref int cchDomain, out int use);
    }

    /// <summary>Hilfen fuer Name/SID-Umwandlung ueber die Windows-APIs (gegen einen bestimmten Server).</summary>
    public static class Accounts
    {
        public static string NameToSid(string server, string name)
        {
            var sid = new byte[68]; int cb = sid.Length; var dom = new StringBuilder(256); int cd = 256, use;
            if (!NativeNet.LookupAccountNameW(server, name, sid, ref cb, dom, ref cd, out use)) return null;
            return new SecurityIdentifier(sid, 0).Value;
        }

        /// <summary>Name und Typ (SID_NAME_USE) zu einer SID; null, wenn nicht aufloesbar.</summary>
        public static string SidToName(string server, string sid, out int use)
        {
            use = 0;
            SecurityIdentifier si;
            try { si = new SecurityIdentifier(sid); } catch { return null; }
            var bin = new byte[si.BinaryLength]; si.GetBinaryForm(bin, 0);
            var name = new StringBuilder(256); var dom = new StringBuilder(256); int cn = 256, cd = 256;
            if (!Native.LookupAccountSidW(server, bin, name, ref cn, dom, ref cd, out use)) return null;
            if (use == 6 || use == 8) return null;   // geloescht / unbekannt
            return dom.Length > 0 ? dom + @"\" + name : name.ToString();
        }

        public static PrincipalKind KindFromUse(int use)
        {
            switch (use)
            {
                case 1: return PrincipalKind.User;
                case 2: return PrincipalKind.Group;
                case 4: return PrincipalKind.LocalGroup;
                case 5: return PrincipalKind.WellKnown;
                case 9: return PrincipalKind.Computer;
                default: return PrincipalKind.Unknown;
            }
        }

        /// <summary>Lokale Gruppen eines Servers samt direkten Mitgliedern (NetLocalGroupEnum/GetMembers, nur lesend).</summary>
        public static Dictionary<string, List<string>> ReadLocalGroups(string server, List<string> errors)
        {
            var res = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            IntPtr buf, resume = IntPtr.Zero; int read, total;
            int rc = NativeNet.NetLocalGroupEnum(server, 0, out buf, -1, out read, out total, ref resume);
            if (rc != 0) { errors.Add(Lang.T("Lokale Gruppen von ") + (server ?? Lang.T("diesem PC")) + Lang.T(" nicht lesbar: ") + new System.ComponentModel.Win32Exception(rc).Message + " (" + rc + ")"); return res; }
            var names = new List<string>();
            try { for (int i = 0; i < read; i++) names.Add(Marshal.PtrToStringUni(Marshal.ReadIntPtr(buf, i * IntPtr.Size))); }
            finally { NativeNet.NetApiBufferFree(buf); }

            foreach (var g in names)
            {
                string gsid = NameToSid(server, g);
                if (gsid == null) continue;
                var members = new List<string>();
                IntPtr mb, mres = IntPtr.Zero; int mr, mt;
                int mrc = NativeNet.NetLocalGroupGetMembers(server, g, 0, out mb, -1, out mr, out mt, ref mres);
                if (mrc != 0) { errors.Add(Lang.T("Mitglieder von ") + g + Lang.T(" nicht lesbar (") + mrc + ")"); continue; }
                try
                {
                    for (int i = 0; i < mr; i++)
                    {
                        IntPtr psid = Marshal.ReadIntPtr(mb, i * IntPtr.Size);   // LOCALGROUP_MEMBERS_INFO_0.lgrmi0_sid
                        members.Add(new SecurityIdentifier(psid).Value);
                    }
                }
                finally { NativeNet.NetApiBufferFree(mb); }
                res[gsid] = members;
            }
            return res;
        }
    }

    /// <summary>Echtes Verzeichnis: AD (optional, per LDAP) und lokale Gruppen der Fileserver.</summary>
    public sealed class WindowsDirectory : IDirectory
    {
        readonly bool _useAd;
        readonly string _ldapPrefix;        // "LDAP://" oder "LDAP://dc.corp.local/"
        readonly Dictionary<string, DirPrincipal> _cache = new Dictionary<string, DirPrincipal>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> _dnToSid = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, Dictionary<string, List<string>>> _localGroups = new Dictionary<string, Dictionary<string, List<string>>>(StringComparer.OrdinalIgnoreCase);
        public List<string> Errors = new List<string>();

        /// <param name="useAd">AD per LDAP abfragen (nur auf Domaenen-PCs sinnvoll).</param>
        /// <param name="domainOrDc">Optional Domaene oder DC, sonst die Domaene dieses PCs.</param>
        public WindowsDirectory(bool useAd, string domainOrDc)
        {
            _useAd = useAd;
            _ldapPrefix = string.IsNullOrEmpty(domainOrDc) ? "LDAP://" : "LDAP://" + domainOrDc + "/";
        }

        public string Description { get { return _useAd ? Lang.T("Active Directory (") + _ldapPrefix + Lang.T(") + lokale Gruppen") : Lang.T("lokale Konten und Gruppen"); } }

        public DirPrincipal Find(string nameOrSid)
        {
            string sid = nameOrSid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) ? nameOrSid : Accounts.NameToSid(null, nameOrSid);
            return sid == null ? null : Get(sid);
        }

        public DirPrincipal Get(string sid)
        {
            DirPrincipal p;
            if (_cache.TryGetValue(sid, out p)) return p;
            p = _useAd ? FromAd(sid) : null;
            if (p == null)
            {
                int use;
                string name = Accounts.SidToName(null, sid, out use);
                p = new DirPrincipal { Sid = sid, Name = name ?? sid, Kind = Accounts.KindFromUse(use), Unresolved = name == null };
                if (name == null) p.Note = Lang.T("verwaiste/unauflösbare SID");
            }
            _cache[sid] = p;
            return p;
        }

        /// <summary>Liest ein Objekt ueber die SID-Bindung (LDAP://&lt;SID=...&gt;) inkl. memberOf und primaryGroupID.</summary>
        DirPrincipal FromAd(string sid)
        {
            try
            {
                using (var de = new System.DirectoryServices.DirectoryEntry(_ldapPrefix + "<SID=" + sid + ">"))
                {
                    de.RefreshCache(new[] { "objectClass", "sAMAccountName", "primaryGroupID", "memberOf" });
                    var p = new DirPrincipal { Sid = sid };
                    int use;
                    string name = Accounts.SidToName(null, sid, out use);
                    var sam = de.Properties["sAMAccountName"].Value as string;
                    p.Name = name ?? sam ?? sid;
                    var classes = new List<string>();
                    foreach (object o in de.Properties["objectClass"]) classes.Add(o.ToString());
                    if (classes.Contains("computer")) p.Kind = PrincipalKind.Computer;
                    else if (classes.Contains("user")) p.Kind = PrincipalKind.User;
                    else if (classes.Contains("group")) p.Kind = PrincipalKind.Group;
                    else if (classes.Contains("foreignSecurityPrincipal")) p.Kind = PrincipalKind.WellKnown;
                    else p.Kind = Accounts.KindFromUse(use);
                    object pg = de.Properties["primaryGroupID"].Value;
                    if (pg != null) p.PrimaryGroupSid = sid.Substring(0, sid.LastIndexOf('-')) + "-" + pg;
                    foreach (object dn in de.Properties["memberOf"])
                    {
                        string gs = DnToSid(dn.ToString());
                        if (gs != null) p.MemberOf.Add(gs);
                        else Errors.Add(Lang.T("Gruppe nicht lesbar: ") + dn);
                    }
                    return p;
                }
            }
            catch (Exception ex)
            {
                // Nicht im AD (z. B. lokale Konten oder Well-known ohne FSP-Objekt) -> Fallback ueber LookupAccountSid
                if (!(ex is COMException)) Errors.Add(Lang.T("AD-Abfrage ") + sid + ": " + ex.Message);
                return null;
            }
        }

        string DnToSid(string dn)
        {
            string sid;
            if (_dnToSid.TryGetValue(dn, out sid)) return sid;
            try
            {
                using (var de = new System.DirectoryServices.DirectoryEntry(_ldapPrefix + dn.Replace("/", "\\/")))
                {
                    de.RefreshCache(new[] { "objectSid" });
                    var bytes = de.Properties["objectSid"].Value as byte[];
                    sid = bytes == null ? null : new SecurityIdentifier(bytes, 0).Value;
                }
            }
            catch { sid = null; }
            _dnToSid[dn] = sid;
            return sid;
        }

        public Dictionary<string, List<string>> LocalGroups(string server)
        {
            string key = server ?? "";
            Dictionary<string, List<string>> g;
            if (!_localGroups.TryGetValue(key, out g)) { g = Accounts.ReadLocalGroups(server, Errors); _localGroups[key] = g; }
            return g;
        }
    }

    /// <summary>Test-Verzeichnis ohne Domaene. Wird aus JSON befuellt (New-NPAMockDirectory).</summary>
    public sealed class MockDirectory : IDirectory
    {
        readonly Dictionary<string, DirPrincipal> _bySid = new Dictionary<string, DirPrincipal>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, List<string>> _local = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        public string Source = "";
        public string Description { get { return "Mock (" + Source + ")"; } }

        public void AddPrincipal(string sid, string name, string kind, string primaryGroupSid, string[] memberOf)
        {
            var p = new DirPrincipal { Sid = sid, Name = name, PrimaryGroupSid = string.IsNullOrEmpty(primaryGroupSid) ? null : primaryGroupSid };
            PrincipalKind k;
            p.Kind = Enum.TryParse(kind, true, out k) ? k : PrincipalKind.Unknown;
            if (memberOf != null) p.MemberOf.AddRange(memberOf);
            _bySid[sid] = p;
        }

        /// <summary>Lokale Gruppe (gilt fuer jeden Server im Mock).</summary>
        public void AddLocalGroup(string groupSid, string[] members) { _local[groupSid] = new List<string>(members ?? new string[0]); }

        public DirPrincipal Find(string nameOrSid)
        {
            DirPrincipal p;
            if (_bySid.TryGetValue(nameOrSid, out p)) return p;
            foreach (var x in _bySid.Values)
            {
                string shortName = x.Name.Contains(@"\") ? x.Name.Substring(x.Name.IndexOf('\\') + 1) : x.Name;
                if (string.Equals(x.Name, nameOrSid, StringComparison.OrdinalIgnoreCase) || string.Equals(shortName, nameOrSid, StringComparison.OrdinalIgnoreCase)) return x;
            }
            return null;
        }

        public DirPrincipal Get(string sid)
        {
            DirPrincipal p;
            if (_bySid.TryGetValue(sid, out p)) return p;
            // Nicht im Mock: Well-known/lokale SIDs ueber Windows benennen
            int use;
            string name = Accounts.SidToName(null, sid, out use);
            p = new DirPrincipal { Sid = sid, Name = name ?? sid, Kind = Accounts.KindFromUse(use), Unresolved = name == null };
            _bySid[sid] = p;
            return p;
        }

        public Dictionary<string, List<string>> LocalGroups(string server) { return _local; }
    }

    // ------------------------------------------------------------------ Gruppenaufloesung
    /// <summary>Eine SID im "Token" des Principals mit Herkunft (Via = SID, ueber die sie erreicht wurde).</summary>
    public sealed class Membership
    {
        public string Sid;
        public string Name;
        public string Via;               // null = der gewaehlte Principal selbst
        public string Reason;            // gewaehlt, Mitglied, primaere Gruppe, implizit, lokale Gruppe
        public int Depth;
        public bool Unresolved;
    }

    public sealed class TokenInfo
    {
        public DirPrincipal Principal;
        public string Server;
        public Dictionary<string, Membership> Sids = new Dictionary<string, Membership>(StringComparer.OrdinalIgnoreCase);
        public List<string> Cycles = new List<string>();
        public List<string> Warnings = new List<string>();

        public bool Contains(string sid) { return Sids.ContainsKey(sid); }

        /// <summary>Gruppenpfad, z. B. "max -> GrpA -> GrpB".</summary>
        public string PathTo(string sid)
        {
            var parts = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Membership m;
            string cur = sid;
            while (cur != null && seen.Add(cur) && Sids.TryGetValue(cur, out m))
            {
                parts.Insert(0, m.Name + (m.Reason == "primäre Gruppe" ? Lang.T(" (primär)") : m.Reason == "implizit" ? Lang.T(" (implizit)") : m.Reason == "lokale Gruppe" ? Lang.T(" (lokal)") : ""));
                cur = m.Via;
            }
            return string.Join(" -> ", parts.ToArray());
        }

        public List<Membership> Ordered()
        {
            var l = new List<Membership>(Sids.Values);
            l.Sort(delegate (Membership a, Membership b) { int c = a.Depth.CompareTo(b.Depth); return c != 0 ? c : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase); });
            return l;
        }
    }

    public static class GroupResolver
    {
        // Well-known SIDs, die jeder angemeldete Benutzer beim Netzwerkzugriff im Token hat
        public static readonly string[] ImplicitUserSids = { "S-1-1-0", "S-1-5-11", "S-1-5-2" };   // Jeder, Authentifizierte Benutzer, NETZWERK

        /// <summary>
        /// Baut die Gruppenmitgliedschaften (transitiv) auf:
        /// 1. AD/Domaene: memberOf + Primary Group, Breitensuche, Zirkel werden erkannt und gemeldet.
        /// 2. Implizite Well-known SIDs (nur fuer Benutzer/Computer).
        /// 3. Lokale Gruppen des Fileservers, bis sich nichts mehr aendert (sie koennen Domaenengruppen enthalten).
        /// </summary>
        public static TokenInfo Build(IDirectory dir, DirPrincipal p, string server)
        {
            var t = new TokenInfo { Principal = p, Server = server };
            var queue = new Queue<string>();
            Add(t, p, null, "gewählt", 0);
            queue.Enqueue(p.Sid);

            bool isAccount = p.Kind == PrincipalKind.User || p.Kind == PrincipalKind.Computer;
            if (isAccount)
                foreach (var w in ImplicitUserSids)
                    if (!t.Contains(w)) { Add(t, dir.Get(w), p.Sid, "implizit", 1); queue.Enqueue(w); }

            Expand(dir, t, queue);

            // Lokale Gruppen des Fileservers (Fixpunkt)
            var local = dir.LocalGroups(server);
            bool changed = true;
            while (changed)
            {
                changed = false;
                foreach (var kv in local)
                {
                    if (t.Contains(kv.Key)) continue;
                    foreach (var member in kv.Value)
                    {
                        Membership via;
                        if (!t.Sids.TryGetValue(member, out via)) continue;
                        Add(t, dir.Get(kv.Key), member, "lokale Gruppe", via.Depth + 1);
                        queue.Enqueue(kv.Key);
                        changed = true;
                        break;
                    }
                }
                if (changed) Expand(dir, t, queue);
            }
            return t;
        }

        static void Expand(IDirectory dir, TokenInfo t, Queue<string> queue)
        {
            while (queue.Count > 0)
            {
                string cur = queue.Dequeue();
                var cp = dir.Get(cur);
                var curM = t.Sids[cur];
                var parents = new List<KeyValuePair<string, string>>();
                if (!string.IsNullOrEmpty(cp.PrimaryGroupSid)) parents.Add(new KeyValuePair<string, string>(cp.PrimaryGroupSid, "primäre Gruppe"));
                foreach (var g in cp.MemberOf) parents.Add(new KeyValuePair<string, string>(g, "Mitglied"));

                foreach (var kv in parents)
                {
                    if (t.Contains(kv.Key))
                    {
                        // Schon bekannt: Zirkel, wenn die Gruppe auf dem eigenen Pfad liegt
                        if (IsAncestor(t, kv.Key, cur))
                        {
                            string c = t.PathTo(cur) + " -> " + t.Sids[kv.Key].Name;
                            if (!t.Cycles.Contains(c)) t.Cycles.Add(c);
                        }
                        continue;
                    }
                    var gp = dir.Get(kv.Key);
                    Add(t, gp, cur, kv.Value, curM.Depth + 1);
                    if (gp.Unresolved) t.Warnings.Add(Lang.T("Gruppe nicht auflösbar: ") + kv.Key + Lang.T(" (Mitgliedschaft von ") + curM.Name + ")");
                    queue.Enqueue(kv.Key);
                }
            }
        }

        static bool IsAncestor(TokenInfo t, string candidate, string start)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string cur = start;
            Membership m;
            while (cur != null && seen.Add(cur) && t.Sids.TryGetValue(cur, out m))
            {
                if (string.Equals(cur, candidate, StringComparison.OrdinalIgnoreCase)) return true;
                cur = m.Via;
            }
            return false;
        }

        static void Add(TokenInfo t, DirPrincipal p, string via, string reason, int depth)
        {
            t.Sids[p.Sid] = new Membership { Sid = p.Sid, Name = p.Name, Via = via, Reason = reason, Depth = depth, Unresolved = p.Unresolved };
        }
    }

    // ------------------------------------------------------------------ Freigaberechte
    /// <summary>Ein Eintrag der SMB-Freigabeberechtigung (Get-SmbShareAccess).</summary>
    public sealed class ShareAce
    {
        public string Sid;
        public string Name;
        public bool Deny;
        public string Right;             // Full, Change, Read, Custom
        public int Mask
        {
            get
            {
                switch ((Right ?? "").ToLowerInvariant())
                {
                    case "full": return 0x1F01FF;
                    case "change": return 0x1301BF;
                    case "read": return 0x1200A9;
                    default: return 0;
                }
            }
        }
    }

    public sealed class ShareAccessInfo
    {
        public string Share;             // \\server\share
        public List<ShareAce> Aces = new List<ShareAce>();
        public string Error;             // nicht lesbar -> keine Schnittmenge
    }

    // ------------------------------------------------------------------ Effektive Rechte
    public sealed class EffectiveEntry
    {
        public string RelPath;
        public bool Readable;            // ACL vorhanden
        public int Granted;              // effektive NTFS-Rechte
        public int Denied;
        public List<string> Sources = new List<string>();   // "Modify via max -> GrpA (geerbt)"
        public int Lost;                 // Rechte, die gegenueber dem Elternordner fehlen
        public string LossReason = "";
        public int ShareGranted = -1;    // -1 = keine Freigabeinfo
        public int NetGranted = -1;      // NTFS ∩ Freigabe

        public string GrantedText { get { return Readable ? (Granted == 0 ? Lang.T("kein Zugriff") : Rights.ToText(Granted)) : Lang.T("nicht lesbar"); } }
        public string NetText { get { return NetGranted < 0 ? "" : NetGranted == 0 ? Lang.T("kein Zugriff") : Rights.ToText(NetGranted); } }
        public string LostText { get { return Lost == 0 ? "" : Rights.ToText(Lost); } }
    }

    public sealed class EffectiveRow
    {
        public string RelPath;
        public bool IsDirectory;
        public int Depth;
        public EffectiveEntry A;
        public EffectiveEntry B;
        public string Difference = "";   // Unterschied A/B mit Grund
        public string DisplayPath { get { return RelPath.Length == 0 ? @"\" : @"\" + RelPath; } }
    }

    /// <summary>Eine Zeile des X/Y-Vergleichs: effektive Rechte zweier Principals auf demselben Ordner.</summary>
    public sealed class PrincipalRow
    {
        public string RelPath;
        public bool IsDirectory;
        public int Depth;
        public ScanEntry Entry;
        public EffectiveEntry X;
        public EffectiveEntry Y;
        public int OnlyX;                // Rechte, die nur X hat
        public int OnlyY;
        public string Difference = "";
        public string NtfsOnly = "";     // NTFS verschieden, ueber die Freigabe aber gleich
        public string DisplayPath { get { return RelPath.Length == 0 ? @"\" : @"\" + RelPath; } }
    }

    public static class EffectiveRights
    {
        const int Synchronize = 0x100000;
        const int ReadControl = 0x20000, WriteDac = 0x40000;
        const string OwnerRightsSid = "S-1-3-4";

        static int MapGeneric(int mask) { return Rights.MapGeneric(mask); }

        /// <summary>
        /// Wertet die DACL fuer das Token aus, in DACL-Reihenfolge wie AccessCheck:
        /// ein Bit, das ein frueheres ACE erlaubt oder verweigert hat, aendert sich nicht mehr.
        /// ACEs mit "nur vererben" (InheritOnly) gelten nicht fuer das Objekt selbst.
        /// </summary>
        public static EffectiveEntry Evaluate(ScanEntry e, TokenInfo tok)
        {
            var r = new EffectiveEntry { RelPath = e.RelPath };
            if (e.Acl == null) return r;
            r.Readable = true;
            if (e.Acl.NullDacl) { r.Granted = 0x1F01FF; r.Sources.Add(Lang.T("keine DACL: Vollzugriff für jeden")); return r; }

            bool ownerRightsAce = false;
            foreach (var a in e.Acl.Aces)
            {
                if (a.Sid == OwnerRightsSid) ownerRightsAce = true;
                if ((a.Propagation & PropagationFlags.InheritOnly) != 0) continue;
                if (a.Kind == AceKind.Other || !tok.Contains(a.Sid)) continue;
                int mask = MapGeneric(a.Mask);
                if (a.Kind == AceKind.Allow)
                {
                    int add = mask & ~r.Granted & ~r.Denied;
                    if (add != 0) { r.Granted |= add; r.Sources.Add(Lang.T("Zulassen ") + Rights.ToText(add) + Lang.T(" über ") + tok.PathTo(a.Sid) + " (" + a.Origin + ")"); }
                }
                else
                {
                    int deny = mask & ~r.Granted & ~r.Denied;
                    if (deny != 0) { r.Denied |= deny; r.Sources.Add(Lang.T("Verweigern ") + Rights.ToText(deny) + Lang.T(" über ") + tok.PathTo(a.Sid) + " (" + a.Origin + ")"); }
                }
            }
            // Besitzer duerfen implizit Rechte lesen und aendern (ausser ein OWNER RIGHTS-ACE regelt das)
            if (!ownerRightsAce && e.Acl.OwnerSid != null && tok.Contains(e.Acl.OwnerSid))
            {
                int add = (ReadControl | WriteDac) & ~r.Granted;
                if (add != 0) { r.Granted |= add; r.Sources.Add(Lang.T("Besitzer: Berechtigungen lesen/ändern (implizit)")); }
            }
            return r;
        }

        /// <summary>Effektive Freigaberechte (Verweigern hat Vorrang).</summary>
        public static int EvaluateShare(ShareAccessInfo share, TokenInfo tok)
        {
            int allow = 0, deny = 0;
            foreach (var a in share.Aces)
            {
                if (a.Sid == null || !tok.Contains(a.Sid)) continue;
                if (a.Deny) deny |= a.Mask; else allow |= a.Mask;
            }
            return allow & ~deny;
        }

        /// <summary>Wertet alle Eintraege eines Scans aus und ermittelt Rechteverluste gegenueber dem Elternordner.</summary>
        public static Dictionary<string, EffectiveEntry> Analyze(ScanResult scan, TokenInfo tok, ShareAccessInfo share)
        {
            var res = new Dictionary<string, EffectiveEntry>(StringComparer.OrdinalIgnoreCase);
            int shareMask = -1;
            if (share != null && share.Error == null) shareMask = EvaluateShare(share, tok);
            foreach (var e in scan.Entries.Values)
            {
                var ee = Evaluate(e, tok);
                if (shareMask >= 0) { ee.ShareGranted = shareMask; ee.NetGranted = ee.Granted & shareMask; }
                res[e.RelPath] = ee;
            }
            foreach (var e in scan.Entries.Values)
            {
                if (e.RelPath.Length == 0) continue;
                int i = e.RelPath.LastIndexOf('\\');
                string parent = i < 0 ? "" : e.RelPath.Substring(0, i);
                EffectiveEntry pe, ce = res[e.RelPath];
                if (!res.TryGetValue(parent, out pe) || !pe.Readable) continue;
                if (!ce.Readable) { ce.LossReason = Lang.T("ACL nicht lesbar"); continue; }
                int lost = pe.Granted & ~ce.Granted & ~Synchronize;
                if (lost == 0) continue;
                ce.Lost = lost;
                ce.LossReason = Reason(e, ce, lost, tok);
            }
            return res;
        }

        /// <summary>Grund, warum Rechte (lost) hier fehlen: Deny-ACE vor Vererbungsbruch vor fehlendem ACE.</summary>
        public static string Reason(ScanEntry e, EffectiveEntry ee, int lost, TokenInfo tok)
        {
            if (e.Acl == null) return Lang.T("ACL nicht lesbar");
            if ((ee.Denied & lost) != 0)
            {
                foreach (var a in e.Acl.Aces)
                    if (a.Kind == AceKind.Deny && (a.Propagation & PropagationFlags.InheritOnly) == 0 && tok.Contains(a.Sid) && (MapGeneric(a.Mask) & lost) != 0)
                        return "Deny-ACE: " + a.Who + " " + a.RightsText + " (" + a.Origin + Lang.T("), wirkt über ") + tok.PathTo(a.Sid);
                return "Deny-ACE";
            }
            if (e.Acl.Protected) return Lang.T("Vererbungsbruch (Vererbung deaktiviert)");
            return Lang.T("fehlendes ACE (Recht wird nicht bis hierher vererbt)");
        }

        /// <summary>Stellt die effektiven Rechte von A und B gegenueber und begruendet Abweichungen.</summary>
        public static List<EffectiveRow> Compare(List<CompareRow> rows, ScanResult a, ScanResult b,
            Dictionary<string, EffectiveEntry> ea, Dictionary<string, EffectiveEntry> eb, TokenInfo ta, TokenInfo tb)
        {
            var list = new List<EffectiveRow>(rows.Count);
            foreach (var r in rows)
            {
                var er = new EffectiveRow { RelPath = r.RelPath, IsDirectory = r.IsDirectory, Depth = r.Depth };
                ea.TryGetValue(r.RelPath, out er.A);
                eb.TryGetValue(r.RelPath, out er.B);
                if (er.A != null && er.B != null && er.A.Readable && er.B.Readable)
                {
                    int ga = er.A.NetGranted >= 0 ? er.A.NetGranted : er.A.Granted;
                    int gb = er.B.NetGranted >= 0 ? er.B.NetGranted : er.B.Granted;
                    int onlyA = ga & ~gb & ~Synchronize, onlyB = gb & ~ga & ~Synchronize;
                    var parts = new List<string>();
                    if (onlyA != 0) parts.Add(Lang.T("B fehlt ") + Rights.ToText(onlyA) + ": " + WhyMissing(b, eb, r.RelPath, onlyA, tb));
                    if (onlyB != 0) parts.Add(Lang.T("A fehlt ") + Rights.ToText(onlyB) + ": " + WhyMissing(a, ea, r.RelPath, onlyB, ta));
                    er.Difference = string.Join(" | ", parts.ToArray());
                }
                list.Add(er);
            }
            return list;
        }

        /// <summary>
        /// Vergleicht die effektiven Rechte zweier Principals X und Y im selben Baum.
        /// Unterschiede werden wie beim A/B-Vergleich begruendet (Deny, Vererbungsbruch, Folgeverlust, ACE, Freigabe).
        /// </summary>
        public static List<PrincipalRow> ComparePrincipals(ScanResult scan, Dictionary<string, EffectiveEntry> ex, Dictionary<string, EffectiveEntry> ey,
                                                           TokenInfo tx, TokenInfo ty)
        {
            var keys = new List<string>(scan.Entries.Keys);
            keys.Sort(TreeComparer.ComparePaths);
            var list = new List<PrincipalRow>(keys.Count);
            foreach (var k in keys)
            {
                var e = scan.Entries[k];
                var r = new PrincipalRow { RelPath = k, IsDirectory = e.IsDirectory, Depth = e.Depth, Entry = e };
                ex.TryGetValue(k, out r.X);
                ey.TryGetValue(k, out r.Y);
                if (r.X != null && r.Y != null && r.X.Readable && r.Y.Readable)
                {
                    int gx = r.X.NetGranted >= 0 ? r.X.NetGranted : r.X.Granted;
                    int gy = r.Y.NetGranted >= 0 ? r.Y.NetGranted : r.Y.Granted;
                    r.OnlyX = gx & ~gy & ~Synchronize;
                    r.OnlyY = gy & ~gx & ~Synchronize;
                    var parts = new List<string>();
                    if (r.OnlyX != 0) parts.Add(Lang.T("Y fehlt ") + Rights.ToText(r.OnlyX) + ": " + WhyMissing(scan, ey, k, r.OnlyX, ty));
                    if (r.OnlyY != 0) parts.Add(Lang.T("X fehlt ") + Rights.ToText(r.OnlyY) + ": " + WhyMissing(scan, ex, k, r.OnlyY, tx));
                    r.Difference = string.Join(" | ", parts.ToArray());
                    if (parts.Count == 0 && ((r.X.Granted ^ r.Y.Granted) & ~Synchronize) != 0)
                        r.NtfsOnly = Lang.T("nur NTFS verschieden (X ") + r.X.GrantedText + ", Y " + r.Y.GrantedText + Lang.T("), über die Freigabe gleich");
                }
                list.Add(r);
            }
            return list;
        }

        /// <summary>
        /// Begruendet, warum eine Seite Rechte nicht hat, die die andere hat:
        /// Freigabe begrenzt / Deny-ACE / Folge eines Verlusts weiter oben / Vererbungsbruch / ACE gewaehrt weniger / kein ACE.
        /// </summary>
        static string WhyMissing(ScanResult scan, Dictionary<string, EffectiveEntry> eff, string rel, int missing, TokenInfo tok)
        {
            ScanEntry e;
            EffectiveEntry ee;
            if (!scan.Entries.TryGetValue(rel, out e) || !eff.TryGetValue(rel, out ee)) return Lang.T("nicht vorhanden");
            if (ee.NetGranted >= 0 && (ee.Granted & missing) == missing) return Lang.T("Freigaberechte begrenzen");
            if (e.Acl == null) return Lang.T("ACL nicht lesbar");
            if ((ee.Denied & missing) != 0 || ((ee.Lost & missing) != 0)) return Reason(e, ee, missing, tok);

            // Ging das Recht schon weiter oben verloren? Dann dorthin verweisen.
            string cur = rel;
            while (cur.Length > 0)
            {
                int i = cur.LastIndexOf('\\');
                cur = i < 0 ? "" : cur.Substring(0, i);
                EffectiveEntry pe;
                if (!eff.TryGetValue(cur, out pe) || !pe.Readable) break;
                if ((pe.Lost & missing) != 0) return Lang.T("Folge von ") + (cur.Length == 0 ? @"\" : @"\" + cur) + ": " + pe.LossReason;
            }
            if (e.Acl.Protected && rel.Length > 0) return Lang.T("Vererbungsbruch (Vererbung deaktiviert)");   // an der Scanwurzel kein Bruch "innerhalb"
            foreach (var a in e.Acl.Aces)
                if (a.Kind == AceKind.Allow && (a.Propagation & PropagationFlags.InheritOnly) == 0 && tok.Contains(a.Sid))
                    return Lang.T("ACEs gewähren hier nur ") + (ee.Granted == 0 ? Lang.T("nichts") : Rights.ToText(ee.Granted));
            return Lang.T("kein ACE für diesen Principal");
        }
    }
}
