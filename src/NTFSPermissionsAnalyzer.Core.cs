// Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
// NTFSPermissionsAnalyzer.Core.cs
// Scan- und Vergleichskern fuer NTFS-Berechtigungen zweier Verzeichnisbaeume (UNC oder lokal).
// Wird von NTFSPermissionsAnalyzer.psm1 per Add-Type kompiliert. Bewusst C# 5 (csc aus .NET Framework 4.x),
// damit kein SDK noetig ist und der Code unter Windows PowerShell 5.1 laeuft.
//
// Grundsaetze:
//  * Nur lesend: es werden ausschliesslich Find*-, GetNamedSecurityInfo- und Lookup-APIs genutzt.
//  * Lange Pfade: alle Zugriffe laufen ueber \\?\ bzw. \\?\UNC\ und die Wide-APIs von Win32.
//  * Fehler (Zugriff verweigert usw.) werden pro Eintrag festgehalten und geloggt, der Scan laeuft weiter.
//  * Cache: gleiche Sicherheitsbeschreibungen (SDDL) werden nur einmal geparst, SIDs nur einmal aufgeloest.

using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NTFSPermissionsAnalyzer
{
    // ------------------------------------------------------------------ Win32
    internal static class Native
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WIN32_FIND_DATA
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
        }

        public const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
        public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
        public const int FindExInfoBasic = 1;
        public const int FIND_FIRST_EX_LARGE_FETCH = 2;
        public const int SE_FILE_OBJECT = 1;
        public const int OWNER_SECURITY_INFORMATION = 1;
        public const int DACL_SECURITY_INFORMATION = 4;
        public static readonly IntPtr INVALID_HANDLE = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr FindFirstFileExW(string lpFileName, int fInfoLevelId, out WIN32_FIND_DATA lpFindFileData,
            int fSearchOp, IntPtr lpSearchFilter, int dwAdditionalFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATA lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool FindClose(IntPtr hFindFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern uint GetNamedSecurityInfoW(string pObjectName, int ObjectType, int SecurityInfo,
            out IntPtr ppsidOwner, out IntPtr ppsidGroup, out IntPtr ppDacl, out IntPtr ppSacl, out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr SecurityDescriptor,
            int RequestedStringSDRevision, int SecurityInformation, out IntPtr StringSecurityDescriptor, out int StringSecurityDescriptorLen);

        [DllImport("kernel32.dll")]
        public static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool LookupAccountSidW(string lpSystemName, byte[] Sid, StringBuilder lpName, ref int cchName,
            StringBuilder lpReferencedDomainName, ref int cchReferencedDomainName, out int peUse);

        [StructLayout(LayoutKind.Sequential)]
        public struct WKSTA_INFO_100 { public int platform_id; public IntPtr computername; public IntPtr langroup; public int ver_major; public int ver_minor; }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int NetWkstaGetInfo(string servername, int level, out IntPtr bufptr);
    }

    // ------------------------------------------------------------------ Pfade
    public static class LongPath
    {
        /// <summary>Wandelt einen UNC- oder lokalen Pfad in die \\?\-Form fuer lange Pfade um.</summary>
        public static string ToLong(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException(Lang.T("Pfad ist leer."));
            path = path.Trim();
            if (path.StartsWith(@"\\?\")) return TrimEnd(path);
            if (path.StartsWith(@"\\")) return TrimEnd(@"\\?\UNC\" + path.Substring(2));
            return TrimEnd(@"\\?\" + Path.GetFullPath(path));
        }

        /// <summary>Entfernt den abschliessenden Backslash, ausser bei Laufwerkswurzeln (C:\).</summary>
        static string TrimEnd(string p)
        {
            while (p.EndsWith(@"\") && !p.EndsWith(@":\")) p = p.Substring(0, p.Length - 1);
            return p;
        }

        public static string Join(string parent, string name)
        {
            return parent.EndsWith(@"\") ? parent + name : parent + @"\" + name;
        }

        /// <summary>Servername eines UNC-Pfades (fuer SID-Aufloesung gegen lokale Konten des Fileservers), sonst null.</summary>
        public static string ServerOf(string path)
        {
            string p = path.Trim();
            if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) p = p.Substring(8);
            else if (p.StartsWith(@"\\?\")) return null;
            else if (p.StartsWith(@"\\")) p = p.Substring(2);
            else return null;
            int i = p.IndexOf('\\');
            return i < 0 ? p : p.Substring(0, i);
        }

        /// <summary>Zeigt den Pfad ohne \\?\-Praefix an.</summary>
        public static string Display(string longPath)
        {
            if (longPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + longPath.Substring(8);
            if (longPath.StartsWith(@"\\?\")) return longPath.Substring(4);
            return longPath;
        }
    }

    // ------------------------------------------------------------------ Logging
    /// <summary>Einfacher, threadsicherer Datei-Logger (UTF-8, ein Eintrag pro Zeile).</summary>
    public sealed class Logger : IDisposable
    {
        readonly object _lock = new object();
        readonly StreamWriter _w;
        public string FilePath { get; private set; }

        public Logger(string filePath)
        {
            FilePath = filePath;
            string dir = Path.GetDirectoryName(Path.GetFullPath(filePath));
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            _w = new StreamWriter(filePath, true, new UTF8Encoding(false));
            _w.AutoFlush = true;
        }

        public void Write(string level, string message)
        {
            lock (_lock) { _w.WriteLine(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + " [" + level + "] " + message); }
        }
        public void Info(string m) { Write("INFO", m); }
        public void Warn(string m) { Write("WARN", m); }
        public void Error(string m) { Write(Lang.T("FEHLER"), m); }
        public void Dispose() { lock (_lock) { _w.Dispose(); } }
    }

    // ------------------------------------------------------------------ Datenmodell
    public enum AceKind { Allow, Deny, Other }

    /// <summary>Ein Zugriffssteuerungseintrag (ACE) in lesbarer Form.</summary>
    public sealed class AceInfo
    {
        public string Sid;
        public string Name;              // aufgeloester Name (nach SidResolver.ResolveAll)
        public bool Unresolved;          // verwaiste/unaufloesbare SID
        public AceKind Kind;
        public int Mask;
        public InheritanceFlags Inheritance;
        public PropagationFlags Propagation;
        public bool IsInherited;
        public string CmpSid;            // Vergleichsidentitaet (Filter "Lokale Konten gleichsetzen"), null = Sid
        public bool Ignored;             // vom Filter "Lokale Konten ausblenden" aus dem Vergleich genommen

        public string KindText { get { return Kind == AceKind.Allow ? Lang.T("Zulassen") : Kind == AceKind.Deny ? Lang.T("Verweigern") : Lang.T("Sonstig"); } }
        public string RightsText { get { return Rights.ToText(Mask); } }
        public string AppliesTo { get { return Rights.AppliesTo(Inheritance, Propagation); } }
        public string Origin { get { return IsInherited ? Lang.T("geerbt") : Lang.T("explizit"); } }
        public string Who { get { return string.IsNullOrEmpty(Name) ? Sid : Name; } }

        /// <summary>Vergleichsschluessel: alle relevanten Eigenschaften.</summary>
        public string Key { get { return (CmpSid ?? Sid) + "|" + (int)Kind + "|" + Mask + "|" + (int)Inheritance + "|" + (int)Propagation + "|" + (IsInherited ? 1 : 0); } }

        public override string ToString()
        {
            return KindText + " " + Who + ": " + RightsText + " [" + AppliesTo + "] (" + Origin + ")";
        }
    }

    /// <summary>Geparste Sicherheitsbeschreibung (Owner + DACL). Wird ueber SDDL gecacht und geteilt.</summary>
    public sealed class AclInfo
    {
        public string Sddl;
        public string OwnerSid;
        public string OwnerName;
        public bool OwnerUnresolved;
        public string OwnerCmp;          // Vergleichsidentitaet des Owners (Filter lokale Konten), null = OwnerSid
        public bool OwnerIgnored;
        public bool Protected;           // "Vererbung deaktiviert" (SE_DACL_PROTECTED)
        public bool NullDacl;            // keine DACL = jeder hat Vollzugriff
        public List<AceInfo> Aces = new List<AceInfo>();
        public int ExplicitCount;
        public int InheritedCount;

        public string OwnerDisplay { get { return string.IsNullOrEmpty(OwnerName) ? OwnerSid : OwnerName; } }

        public static AclInfo Parse(string sddl)
        {
            var sd = new RawSecurityDescriptor(sddl);
            var ai = new AclInfo();
            ai.Sddl = sddl;
            ai.OwnerSid = sd.Owner == null ? null : sd.Owner.Value;
            ai.Protected = (sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;
            ai.NullDacl = (sd.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0 && sd.DiscretionaryAcl == null;
            if (sd.DiscretionaryAcl != null)
            {
                foreach (GenericAce ga in sd.DiscretionaryAcl)
                {
                    var ace = new AceInfo();
                    ace.IsInherited = (ga.AceFlags & AceFlags.Inherited) != 0;
                    ace.Inheritance = ga.InheritanceFlags;
                    ace.Propagation = ga.PropagationFlags;
                    var ka = ga as KnownAce;
                    if (ka != null)
                    {
                        ace.Sid = ka.SecurityIdentifier.Value;
                        ace.Mask = ka.AccessMask;
                        var qa = ka as QualifiedAce;
                        AceQualifier q = qa != null ? qa.AceQualifier : AceQualifier.AccessAllowed;
                        ace.Kind = q == AceQualifier.AccessAllowed ? AceKind.Allow : q == AceQualifier.AccessDenied ? AceKind.Deny : AceKind.Other;
                    }
                    else
                    {
                        ace.Sid = "?";
                        ace.Kind = AceKind.Other;
                    }
                    if (ace.IsInherited) ai.InheritedCount++; else ai.ExplicitCount++;
                    ai.Aces.Add(ace);
                }
            }
            return ai;
        }
    }

    /// <summary>Ein gescannter Ordner bzw. eine Datei.</summary>
    public sealed class ScanEntry
    {
        public string RelPath;           // relativ zur Wurzel, "" = Wurzel
        public string FullPath;          // \\?\-Form
        public bool IsDirectory;
        public bool IsReparsePoint;      // Junction/Symlink: wird nicht weiter verfolgt
        public int Depth;
        public AclInfo Acl;              // null bei Fehler
        public string Error;             // Fehlertext (Zugriff verweigert ...)

        public string DisplayPath { get { return RelPath.Length == 0 ? @"\" : @"\" + RelPath; } }

        /// <summary>Kennzeichnet Stellen, an denen sich Rechte in der Tiefe aendern koennen.</summary>
        public string ChangePoint
        {
            get
            {
                if (Acl == null) return "";
                if (Acl.Protected) return Lang.T("Vererbung deaktiviert");
                if (Acl.ExplicitCount > 0) return Lang.T("explizite ACEs");
                return "";
            }
        }
    }

    public sealed class ScanResult
    {
        public string Root;              // \\?\-Form
        public string RootDisplay;
        public string Server;
        public string ComputerName;      // NetBIOS-Name des Fileservers (fuer lokale Konten), nach ResolveAll gesetzt
        public Dictionary<string, ScanEntry> Entries = new Dictionary<string, ScanEntry>(StringComparer.OrdinalIgnoreCase);
        public int ErrorCount;
        public bool Cancelled;
        public TimeSpan Duration;
        public int UniqueAcls;
    }

    // ------------------------------------------------------------------ Rechte-Texte
    public static class Rights
    {
        /// <summary>Wandelt eine Zugriffsmaske in Text um (generische Bits werden auf Dateirechte abgebildet).</summary>
        public static string ToText(int mask)
        {
            bool generic = (unchecked((uint)mask) & 0xF0000000u) != 0;
            string s = ((FileSystemRights)MapGeneric(mask)).ToString();
            if (s != "Synchronize") s = s.Replace(", Synchronize", "");
            return generic ? s + Lang.T(" (generisch)") : s;
        }

        /// <summary>Generische Bits auf Dateirechte abbilden (GENERIC_MAPPING fuer Dateien).</summary>
        public static int MapGeneric(int mask)
        {
            uint u = unchecked((uint)mask);
            uint m = u & 0x0FFFFFFFu;
            if ((u & 0x10000000u) != 0) m |= 0x1F01FFu;   // GENERIC_ALL     -> FullControl
            if ((u & 0x80000000u) != 0) m |= 0x120089u;   // GENERIC_READ    -> Read
            if ((u & 0x40000000u) != 0) m |= 0x120116u;   // GENERIC_WRITE   -> Write
            if ((u & 0x20000000u) != 0) m |= 0x1200A0u;   // GENERIC_EXECUTE -> Execute
            return unchecked((int)m);
        }

        /// <summary>"Gilt fuer" wie im Explorer-Dialog.</summary>
        public static string AppliesTo(InheritanceFlags inh, PropagationFlags prop)
        {
            bool ci = (inh & InheritanceFlags.ContainerInherit) != 0;
            bool oi = (inh & InheritanceFlags.ObjectInherit) != 0;
            bool io = (prop & PropagationFlags.InheritOnly) != 0;
            bool np = (prop & PropagationFlags.NoPropagateInherit) != 0;
            string s;
            if (!ci && !oi) s = Lang.T("nur dieses Objekt");
            else if (io) s = ci && oi ? Lang.T("nur Unterordner und Dateien") : ci ? Lang.T("nur Unterordner") : Lang.T("nur Dateien");
            else s = ci && oi ? Lang.T("Ordner, Unterordner und Dateien") : ci ? Lang.T("Ordner und Unterordner") : Lang.T("Ordner und Dateien");
            return np ? s + Lang.T(" (nur eine Ebene)") : s;
        }
    }

    // ------------------------------------------------------------------ SID-Aufloesung
    public sealed class ResolvedSid
    {
        public string Sid;
        public string Name;
        public string Type;              // User, Group, Alias, WellKnownGroup ...
        public bool Unresolved;          // verwaist oder nicht aufloesbar
        public string Note;
    }

    /// <summary>Loest SIDs gegen den Fileserver (lpSystemName) auf, mit Cache pro Server+SID.</summary>
    public sealed class SidResolver
    {
        readonly ConcurrentDictionary<string, ResolvedSid> _cache = new ConcurrentDictionary<string, ResolvedSid>(StringComparer.OrdinalIgnoreCase);
        static readonly string[] UseNames = { "", "User", "Group", "Domain", "Alias", "WellKnownGroup", "DeletedAccount", "Invalid", "Unknown", "Computer", "Label", "LogonSession" };

        public int CacheCount { get { return _cache.Count; } }

        public ResolvedSid Resolve(string server, string sid)
        {
            string key = (server ?? "") + "|" + sid;
            ResolvedSid r;
            if (_cache.TryGetValue(key, out r)) return r;
            r = Lookup(server, sid);
            _cache[key] = r;
            return r;
        }

        static ResolvedSid Lookup(string server, string sid)
        {
            var r = new ResolvedSid { Sid = sid };
            SecurityIdentifier si;
            try { si = new SecurityIdentifier(sid); }
            catch { r.Name = sid; r.Unresolved = true; r.Note = Lang.T("ungültige SID"); return r; }
            var bin = new byte[si.BinaryLength];
            si.GetBinaryForm(bin, 0);
            var name = new StringBuilder(256); var dom = new StringBuilder(256);
            int cn = 256, cd = 256, use;
            if (Native.LookupAccountSidW(server, bin, name, ref cn, dom, ref cd, out use))
            {
                r.Type = use >= 0 && use < UseNames.Length ? UseNames[use] : use.ToString();
                r.Name = dom.Length > 0 ? dom + @"\" + name : name.ToString();
                if (use == 6 || use == 8) { r.Unresolved = true; r.Note = Lang.T("gelöschtes/unbekanntes Konto"); r.Name = sid; }
                return r;
            }
            int err = Marshal.GetLastWin32Error();
            r.Name = sid;
            r.Unresolved = true;
            r.Note = err == 1332 ? Lang.T("verwaiste SID (nicht zuordenbar)") : Lang.T("nicht auflösbar: ") + new System.ComponentModel.Win32Exception(err).Message;
            return r;
        }

        /// <summary>Setzt Namen fuer alle ACEs/Owner eines Scans (jede SID nur einmal nachgeschlagen).</summary>
        public void ResolveAll(ScanResult scan)
        {
            scan.ComputerName = LocalAccounts.ComputerName(scan.Server);
            var seen = new HashSet<AclInfo>();
            foreach (var e in scan.Entries.Values)
            {
                if (e.Acl == null || !seen.Add(e.Acl)) continue;
                if (e.Acl.OwnerSid != null)
                {
                    var o = Resolve(scan.Server, e.Acl.OwnerSid);
                    e.Acl.OwnerName = o.Name; e.Acl.OwnerUnresolved = o.Unresolved;
                }
                foreach (var a in e.Acl.Aces)
                {
                    if (a.Sid == "?") continue;
                    var r = Resolve(scan.Server, a.Sid);
                    a.Name = r.Name; a.Unresolved = r.Unresolved;
                }
            }
        }
    }

    // ------------------------------------------------------------------ Lokale Konten
    /// <summary>Filter fuer lokale Konten beim Vergleich zweier Fileserver.</summary>
    public enum LocalAccountMode { Off, Equate, Hide }

    /// <summary>
    /// Lokale Konten zweier Server haben verschiedene SIDs (S-1-5-21-&lt;Maschine&gt;-RID), obwohl sie dasselbe meinen.
    /// Equate: maschinenlokale SIDs werden ueber die RID (bis 999, z. B. 500 Administrator) bzw. den Kontonamen
    /// (ab 1000, RIDs sind je Server zufaellig) gleichgesetzt. BUILTIN-SIDs (S-1-5-32-...) sind ohnehin gleich.
    /// Hide: BUILTIN- und maschinenlokale Konten fallen ganz aus dem Vergleich.
    /// </summary>
    public static class LocalAccounts
    {
        static readonly ConcurrentDictionary<string, string> _names = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>NetBIOS-Name des Servers (NetWkstaGetInfo, sonst aus dem Hostnamen); null/leer = dieser PC.</summary>
        public static string ComputerName(string server)
        {
            if (string.IsNullOrEmpty(server)) return Environment.MachineName;
            return _names.GetOrAdd(server, delegate (string s)
            {
                IntPtr buf;
                if (Native.NetWkstaGetInfo(s, 100, out buf) == 0)
                {
                    try { return Marshal.PtrToStringUni(((Native.WKSTA_INFO_100)Marshal.PtrToStructure(buf, typeof(Native.WKSTA_INFO_100))).computername); }
                    finally { NativeNet.NetApiBufferFree(buf); }
                }
                System.Net.IPAddress ip;
                if (System.Net.IPAddress.TryParse(s, out ip))
                {
                    // IP-Adresse ohne Antwort von NetWkstaGetInfo: Rueckwaertsaufloesung im DNS
                    try { s = System.Net.Dns.GetHostEntry(ip).HostName; }
                    catch { return null; }
                    if (System.Net.IPAddress.TryParse(s, out ip)) return null;
                }
                int dot = s.IndexOf('.');
                return (dot < 0 ? s : s.Substring(0, dot)).ToUpperInvariant();
            });
        }

        /// <summary>Vergleichsidentitaet: null = kein lokales Konto, sonst "LOKAL:..." bzw. die BUILTIN-SID.</summary>
        public static string Classify(string sid, string name, string computer)
        {
            if (string.IsNullOrEmpty(sid)) return null;
            if (sid.StartsWith("S-1-5-32-", StringComparison.OrdinalIgnoreCase)) return sid;
            if (string.IsNullOrEmpty(computer) || string.IsNullOrEmpty(name) || !sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)) return null;
            if (!name.StartsWith(computer + @"\", StringComparison.OrdinalIgnoreCase)) return null;
            string rid = sid.Substring(sid.LastIndexOf('-') + 1);
            int r;
            return int.TryParse(rid, out r) && r < 1000 ? "LOKAL:" + rid : "LOKAL:" + name.Substring(computer.Length + 1).ToUpperInvariant();
        }

        /// <summary>Setzt Vergleichsidentitaet und Ausblendung fuer alle ACEs und Owner eines Scans (nach ResolveAll).</summary>
        public static void Apply(ScanResult scan, LocalAccountMode mode)
        {
            var seen = new HashSet<AclInfo>();
            foreach (var e in scan.Entries.Values)
            {
                if (e.Acl == null || !seen.Add(e.Acl)) continue;
                string c = mode == LocalAccountMode.Off ? null : Classify(e.Acl.OwnerSid, e.Acl.OwnerName, scan.ComputerName);
                e.Acl.OwnerCmp = mode == LocalAccountMode.Equate ? c : null;
                e.Acl.OwnerIgnored = mode == LocalAccountMode.Hide && c != null;
                foreach (var a in e.Acl.Aces)
                {
                    c = mode == LocalAccountMode.Off ? null : Classify(a.Sid, a.Name, scan.ComputerName);
                    a.CmpSid = mode == LocalAccountMode.Equate ? c : null;
                    a.Ignored = mode == LocalAccountMode.Hide && c != null;
                }
            }
        }
    }

    // ------------------------------------------------------------------ Scanner
    /// <summary>Rekursiver, rein lesender Scan eines Baumes. Fortschritt ueber Count/CurrentPath abfragbar.</summary>
    public sealed class Scanner
    {
        public int MaxDepth = -1;        // -1 = unbegrenzt, 0 = nur Wurzel
        public bool IncludeFiles;
        public Logger Log;
        public string Label = "";        // "A" oder "B" fuer Log-Eintraege

        int _count, _errors;
        public int Count { get { return _count; } }
        public int Errors { get { return _errors; } }
        public volatile string CurrentPath = "";

        readonly Dictionary<string, AclInfo> _aclCache = new Dictionary<string, AclInfo>(StringComparer.Ordinal);

        struct Pending { public string Full; public string Rel; public int Depth; }

        public ScanResult Scan(string root, CancellationToken ct)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var res = new ScanResult();
            res.Root = LongPath.ToLong(root);
            res.RootDisplay = LongPath.Display(res.Root);
            res.Server = LongPath.ServerOf(root);
            if (Log != null) Log.Info(Lang.T("Scan ") + Label + Lang.T(" startet: ") + res.RootDisplay + Lang.T(" (Tiefe ") + (MaxDepth < 0 ? Lang.T("unbegrenzt") : MaxDepth.ToString()) + Lang.T(", Dateien ") + (IncludeFiles ? Lang.T("ja") : Lang.T("nein")) + ")");

            uint attr = Native.GetFileAttributesW(res.Root);
            if (attr == 0xFFFFFFFF || (attr & Native.FILE_ATTRIBUTE_DIRECTORY) == 0)
            {
                int err = Marshal.GetLastWin32Error();
                var e0 = new ScanEntry { RelPath = "", FullPath = res.Root, IsDirectory = true, Error = attr == 0xFFFFFFFF ? Win32Text(err) : Lang.T("kein Ordner") };
                res.Entries[""] = e0; res.ErrorCount = 1; _errors = 1;
                if (Log != null) Log.Error(Label + Lang.T(" Wurzel nicht lesbar: ") + res.RootDisplay + " - " + e0.Error);
                return res;
            }

            var stack = new Stack<Pending>();
            stack.Push(new Pending { Full = res.Root, Rel = "", Depth = 0 });
            var root0 = new ScanEntry { RelPath = "", FullPath = res.Root, IsDirectory = true, Depth = 0 };
            ReadAcl(root0);
            res.Entries[""] = root0;
            _count = 1;

            while (stack.Count > 0)
            {
                if (ct.IsCancellationRequested) { res.Cancelled = true; break; }
                var p = stack.Pop();
                CurrentPath = p.Full;
                if (MaxDepth >= 0 && p.Depth >= MaxDepth) continue;

                var children = new List<Native.WIN32_FIND_DATA>();
                string enumErr = Enumerate(p.Full, children);
                if (enumErr != null)
                {
                    ScanEntry pe;
                    if (res.Entries.TryGetValue(p.Rel, out pe) && pe.Error == null) pe.Error = Lang.T("Inhalt nicht lesbar: ") + enumErr;
                    Interlocked.Increment(ref _errors);
                    if (Log != null) Log.Error(Label + Lang.T(" Auflisten fehlgeschlagen: ") + LongPath.Display(p.Full) + " - " + enumErr);
                    continue;
                }
                // Sortiert, damit Ausgabe und Vergleich stabil sind; rueckwaerts auf den Stapel = Vorwaertsreihenfolge
                children.Sort(delegate (Native.WIN32_FIND_DATA x, Native.WIN32_FIND_DATA y) { return StringComparer.OrdinalIgnoreCase.Compare(x.cFileName, y.cFileName); });
                for (int i = children.Count - 1; i >= 0; i--)
                {
                    var fd = children[i];
                    bool isDir = (fd.dwFileAttributes & Native.FILE_ATTRIBUTE_DIRECTORY) != 0;
                    if (!isDir && !IncludeFiles) continue;
                    var e = new ScanEntry();
                    e.FullPath = LongPath.Join(p.Full, fd.cFileName);
                    e.RelPath = p.Rel.Length == 0 ? fd.cFileName : p.Rel + @"\" + fd.cFileName;
                    e.IsDirectory = isDir;
                    e.IsReparsePoint = (fd.dwFileAttributes & Native.FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    e.Depth = p.Depth + 1;
                    ReadAcl(e);
                    res.Entries[e.RelPath] = e;
                    Interlocked.Increment(ref _count);
                    if (isDir && !e.IsReparsePoint) stack.Push(new Pending { Full = e.FullPath, Rel = e.RelPath, Depth = e.Depth });
                    else if (e.IsReparsePoint && Log != null) Log.Info(Label + Lang.T(" Verknüpfung nicht verfolgt: ") + LongPath.Display(e.FullPath));
                }
            }
            sw.Stop();
            res.Duration = sw.Elapsed;
            res.ErrorCount = _errors;
            res.UniqueAcls = _aclCache.Count;
            if (Log != null) Log.Info(Lang.T("Scan ") + Label + (res.Cancelled ? Lang.T(" abgebrochen") : Lang.T(" fertig")) + ": " + res.Entries.Count + Lang.T(" Einträge, ") + _errors + Lang.T(" Fehler, ") + _aclCache.Count + Lang.T(" verschiedene ACLs, ") + sw.Elapsed.TotalSeconds.ToString("0.0") + " s");
            return res;
        }

        /// <summary>Listet die Kinder eines Ordners. Rueckgabe: Fehlertext oder null.</summary>
        static string Enumerate(string dir, List<Native.WIN32_FIND_DATA> list)
        {
            Native.WIN32_FIND_DATA fd;
            IntPtr h = Native.FindFirstFileExW(LongPath.Join(dir, "*"), Native.FindExInfoBasic, out fd, 0, IntPtr.Zero, Native.FIND_FIRST_EX_LARGE_FETCH);
            if (h == Native.INVALID_HANDLE)
            {
                int err = Marshal.GetLastWin32Error();
                return err == 2 || err == 18 ? null : Win32Text(err);   // leer ist kein Fehler
            }
            try
            {
                do
                {
                    if (fd.cFileName == "." || fd.cFileName == "..") continue;
                    list.Add(fd);
                } while (Native.FindNextFileW(h, out fd));
                int err = Marshal.GetLastWin32Error();
                return err == 18 || err == 0 ? null : Win32Text(err);
            }
            finally { Native.FindClose(h); }
        }

        /// <summary>Liest Owner + DACL als SDDL (nur lesend) und parst sie ueber den Cache.</summary>
        void ReadAcl(ScanEntry e)
        {
            IntPtr owner, group, dacl, sacl, sd = IntPtr.Zero;
            uint rc = Native.GetNamedSecurityInfoW(e.FullPath, Native.SE_FILE_OBJECT,
                Native.OWNER_SECURITY_INFORMATION | Native.DACL_SECURITY_INFORMATION, out owner, out group, out dacl, out sacl, out sd);
            if (rc != 0)
            {
                e.Error = Lang.T("ACL nicht lesbar: ") + Win32Text((int)rc);
                Interlocked.Increment(ref _errors);
                if (Log != null) Log.Error(Label + " " + e.Error + " - " + LongPath.Display(e.FullPath));
                return;
            }
            try
            {
                IntPtr str; int len;
                if (!Native.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1,
                    Native.OWNER_SECURITY_INFORMATION | Native.DACL_SECURITY_INFORMATION, out str, out len))
                {
                    e.Error = Lang.T("SDDL-Umwandlung fehlgeschlagen: ") + Win32Text(Marshal.GetLastWin32Error());
                    Interlocked.Increment(ref _errors);
                    return;
                }
                string sddl = Marshal.PtrToStringUni(str);
                Native.LocalFree(str);
                AclInfo ai;
                if (!_aclCache.TryGetValue(sddl, out ai)) { ai = AclInfo.Parse(sddl); _aclCache[sddl] = ai; }
                e.Acl = ai;
            }
            finally { Native.LocalFree(sd); }
        }

        internal static string Win32Text(int code)
        {
            return new System.ComponentModel.Win32Exception(code).Message + " (" + code + ")";
        }
    }

    // ------------------------------------------------------------------ Vergleich
    public enum DiffStatus { Identical, Different, OnlyA, OnlyB, Error }

    public sealed class DiffItem
    {
        public string Category;          // Existenz, Owner, Vererbung, ACE, Fehler
        public string Side;              // A, B oder A/B
        public string Detail;
        public bool InheritedOnly;       // Unterschied betrifft nur geerbte ACEs (Folge eines Elternordners)
        public override string ToString() { return "[" + Category + "/" + Side + "] " + Detail; }
    }

    public sealed class CompareRow
    {
        public string RelPath;
        public bool IsDirectory;
        public int Depth;
        public DiffStatus Status;
        public ScanEntry A;
        public ScanEntry B;
        public List<DiffItem> Diffs = new List<DiffItem>();

        public string DisplayPath { get { return RelPath.Length == 0 ? @"\" : @"\" + RelPath; } }
        public string StatusText
        {
            get
            {
                switch (Status)
                {
                    case DiffStatus.Identical: return Lang.T("identisch");
                    case DiffStatus.Different: return Lang.T("abweichend");
                    case DiffStatus.OnlyA: return Lang.T("nur in A");
                    case DiffStatus.OnlyB: return Lang.T("nur in B");
                    default: return Lang.T("Fehler");
                }
            }
        }

        /// <summary>True, wenn alle Abweichungen nur geerbte ACEs betreffen (Ursache liegt weiter oben).</summary>
        public bool OnlyInheritedDiffs
        {
            get
            {
                if (Status != DiffStatus.Different || Diffs.Count == 0) return false;
                foreach (var d in Diffs) if (!d.InheritedOnly) return false;
                return true;
            }
        }
    }

    public static class TreeComparer
    {
        /// <summary>Vergleicht zwei Scans mit Filter fuer lokale Konten (Scans muessen aufgeloest sein).</summary>
        public static List<CompareRow> Compare(ScanResult a, ScanResult b, LocalAccountMode mode)
        {
            LocalAccounts.Apply(a, mode);
            LocalAccounts.Apply(b, mode);
            return Compare(a, b);
        }

        /// <summary>Vergleicht zwei Scans pro relativem Pfad. Ergebnis in Baumreihenfolge (Pre-Order).</summary>
        public static List<CompareRow> Compare(ScanResult a, ScanResult b)
        {
            var keys = new HashSet<string>(a.Entries.Keys, StringComparer.OrdinalIgnoreCase);
            foreach (var k in b.Entries.Keys) keys.Add(k);
            var list = new List<string>(keys);
            list.Sort(ComparePaths);

            var rows = new List<CompareRow>(list.Count);
            foreach (var k in list)
            {
                ScanEntry ea, eb;
                a.Entries.TryGetValue(k, out ea);
                b.Entries.TryGetValue(k, out eb);
                var r = new CompareRow { RelPath = k, A = ea, B = eb };
                var any = ea ?? eb;
                r.IsDirectory = any.IsDirectory;
                r.Depth = any.Depth;
                if (ea == null) { r.Status = DiffStatus.OnlyB; r.Diffs.Add(new DiffItem { Category = Lang.T("Existenz"), Side = "B", Detail = Lang.T("nur in B vorhanden") }); }
                else if (eb == null) { r.Status = DiffStatus.OnlyA; r.Diffs.Add(new DiffItem { Category = Lang.T("Existenz"), Side = "A", Detail = Lang.T("nur in A vorhanden") }); }
                else if (ea.Acl == null || eb.Acl == null)
                {
                    r.Status = DiffStatus.Error;
                    if (ea.Error != null) r.Diffs.Add(new DiffItem { Category = Lang.T("Fehler"), Side = "A", Detail = ea.Error });
                    if (eb.Error != null) r.Diffs.Add(new DiffItem { Category = Lang.T("Fehler"), Side = "B", Detail = eb.Error });
                }
                else
                {
                    CompareAcl(ea.Acl, eb.Acl, r.Diffs);
                    if (ea.IsDirectory != eb.IsDirectory) r.Diffs.Add(new DiffItem { Category = Lang.T("Existenz"), Side = "A/B", Detail = Lang.T("A ist ") + (ea.IsDirectory ? Lang.T("Ordner") : Lang.T("Datei")) + Lang.T(", B ist ") + (eb.IsDirectory ? Lang.T("Ordner") : Lang.T("Datei")) });
                    // Teilfehler (z. B. Inhalt nicht lesbar) zusaetzlich zeigen
                    if (ea.Error != null) r.Diffs.Add(new DiffItem { Category = Lang.T("Fehler"), Side = "A", Detail = ea.Error });
                    if (eb.Error != null) r.Diffs.Add(new DiffItem { Category = Lang.T("Fehler"), Side = "B", Detail = eb.Error });
                    r.Status = r.Diffs.Count == 0 ? DiffStatus.Identical : DiffStatus.Different;
                }
                rows.Add(r);
            }
            return rows;
        }

        /// <summary>Segmentweiser Pfadvergleich: ergibt die Baum-Vorordnung (Eltern vor Kindern).</summary>
        public static int ComparePaths(string x, string y)
        {
            if (x.Length == 0) return y.Length == 0 ? 0 : -1;
            if (y.Length == 0) return 1;
            var sx = x.Split('\\'); var sy = y.Split('\\');
            int n = Math.Min(sx.Length, sy.Length);
            for (int i = 0; i < n; i++)
            {
                int c = StringComparer.OrdinalIgnoreCase.Compare(sx[i], sy[i]);
                if (c != 0) return c;
            }
            return sx.Length.CompareTo(sy.Length);
        }

        static void CompareAcl(AclInfo a, AclInfo b, List<DiffItem> diffs)
        {
            if (ReferenceEquals(a, b) || a.Sddl == b.Sddl) return;   // gleiche SDDL = identisch

            if (!(a.OwnerIgnored && b.OwnerIgnored) && !string.Equals(a.OwnerCmp ?? a.OwnerSid, b.OwnerCmp ?? b.OwnerSid, StringComparison.OrdinalIgnoreCase))
                diffs.Add(new DiffItem { Category = "Owner", Side = "A/B", Detail = "Owner A: " + a.OwnerDisplay + " | B: " + b.OwnerDisplay });
            if (a.Protected != b.Protected)
                diffs.Add(new DiffItem { Category = Lang.T("Vererbung"), Side = a.Protected ? "A" : "B", Detail = Lang.T("Vererbung deaktiviert nur in ") + (a.Protected ? "A" : "B") });
            if (a.NullDacl != b.NullDacl)
                diffs.Add(new DiffItem { Category = "ACE", Side = a.NullDacl ? "A" : "B", Detail = Lang.T("keine DACL (Vollzugriff für jeden) nur in ") + (a.NullDacl ? "A" : "B") });

            // ACEs als Multimenge vergleichen (Reihenfolge wird ignoriert)
            var onlyA = Subtract(a.Aces, b.Aces);
            var onlyB = Subtract(b.Aces, a.Aces);

            // Paare mit gleicher Identitaet zu einer verstaendlichen Meldung zusammenfassen
            for (int i = onlyA.Count - 1; i >= 0; i--)
            {
                var x = onlyA[i];
                int j = FindPair(onlyB, x);
                if (j < 0) continue;
                var y = onlyB[j];
                var parts = new List<string>();
                if (x.Mask != y.Mask) parts.Add(Lang.T("Rechte A: ") + x.RightsText + " | B: " + y.RightsText);
                if (x.Inheritance != y.Inheritance || x.Propagation != y.Propagation) parts.Add(Lang.T("Gilt für A: ") + x.AppliesTo + " | B: " + y.AppliesTo);
                if (x.IsInherited != y.IsInherited) parts.Add(Lang.T("Herkunft A: ") + x.Origin + " | B: " + y.Origin);
                diffs.Add(new DiffItem
                {
                    Category = "ACE", Side = "A/B",
                    Detail = x.KindText + " " + x.Who + ": " + string.Join("; ", parts.ToArray())
                             + (x.IsInherited && y.IsInherited ? Lang.T(" (geerbt)") : ""),
                    InheritedOnly = x.IsInherited && y.IsInherited
                });
                onlyA.RemoveAt(i); onlyB.RemoveAt(j);
            }
            foreach (var x in onlyA) diffs.Add(new DiffItem { Category = "ACE", Side = "A", Detail = Lang.T("nur in A: ") + x, InheritedOnly = x.IsInherited });
            foreach (var y in onlyB) diffs.Add(new DiffItem { Category = "ACE", Side = "B", Detail = Lang.T("nur in B: ") + y, InheritedOnly = y.IsInherited });
        }

        static List<AceInfo> Subtract(List<AceInfo> from, List<AceInfo> other)
        {
            var counts = new Dictionary<string, int>();
            foreach (var o in other) { if (o.Ignored) continue; int c; counts.TryGetValue(o.Key, out c); counts[o.Key] = c + 1; }
            var res = new List<AceInfo>();
            foreach (var f in from)
            {
                if (f.Ignored) continue;
                int c;
                if (counts.TryGetValue(f.Key, out c) && c > 0) counts[f.Key] = c - 1;
                else res.Add(f);
            }
            return res;
        }

        /// <summary>
        /// Sucht in der Gegenliste das aehnlichste ACE derselben Identitaet und Art (Allow/Deny).
        /// Gewichtung: gleiche Rechte (4) vor gleichen Vererbungsflags (2) vor gleicher Herkunft (1).
        /// </summary>
        static int FindPair(List<AceInfo> list, AceInfo x)
        {
            int best = -1, bestScore = -1;
            for (int i = 0; i < list.Count; i++)
            {
                var y = list[i];
                if ((y.CmpSid ?? y.Sid) != (x.CmpSid ?? x.Sid) || y.Kind != x.Kind) continue;
                int score = (y.Mask == x.Mask ? 4 : 0)
                          + (y.Inheritance == x.Inheritance && y.Propagation == x.Propagation ? 2 : 0)
                          + (y.IsInherited == x.IsInherited ? 1 : 0);
                if (score > bestScore) { best = i; bestScore = score; }
            }
            return best;
        }
    }

    // ------------------------------------------------------------------ Ablauf
    /// <summary>Startet beide Scans parallel im Hintergrund (fuer CLI und spaeter GUI).</summary>
    public sealed class CompareJob
    {
        public Scanner ScannerA = new Scanner { Label = "A" };
        public Scanner ScannerB = new Scanner { Label = "B" };
        public SidResolver Resolver = new SidResolver();
        readonly CancellationTokenSource _cts = new CancellationTokenSource();
        public Task<List<CompareRow>> Task;
        public ScanResult ResultA, ResultB;
        public volatile string Phase = Lang.T("bereit");
        public LocalAccountMode LocalMode;

        public void Start(string pathA, string pathB, int maxDepth, bool includeFiles, Logger log)
        {
            foreach (var s in new[] { ScannerA, ScannerB }) { s.MaxDepth = maxDepth; s.IncludeFiles = includeFiles; s.Log = log; }
            var ct = _cts.Token;
            Task = System.Threading.Tasks.Task.Factory.StartNew(delegate
            {
                Phase = Lang.T("Scan");
                var ta = System.Threading.Tasks.Task.Factory.StartNew(delegate { return ScannerA.Scan(pathA, ct); }, TaskCreationOptions.LongRunning);
                var tb = System.Threading.Tasks.Task.Factory.StartNew(delegate { return ScannerB.Scan(pathB, ct); }, TaskCreationOptions.LongRunning);
                ResultA = ta.Result; ResultB = tb.Result;
                Phase = Lang.T("Namen auflösen");
                Resolver.ResolveAll(ResultA);
                Resolver.ResolveAll(ResultB);
                Phase = Lang.T("Vergleich");
                var rows = TreeComparer.Compare(ResultA, ResultB, LocalMode);
                Phase = Lang.T("fertig");
                return rows;
            }, TaskCreationOptions.LongRunning);
        }

        public void Cancel() { _cts.Cancel(); }
        public bool IsCancelled { get { return _cts.IsCancellationRequested; } }
    }

    /// <summary>Scannt einen einzelnen Pfad im Hintergrund (fuer den Vergleich zweier Principals X/Y).</summary>
    public sealed class ScanJob
    {
        public Scanner Scanner = new Scanner { Label = "P" };
        readonly CancellationTokenSource _cts = new CancellationTokenSource();
        public Task<ScanResult> Task;

        public void Start(string path, int maxDepth, bool includeFiles, Logger log)
        {
            Scanner.MaxDepth = maxDepth; Scanner.IncludeFiles = includeFiles; Scanner.Log = log;
            var ct = _cts.Token;
            Task = System.Threading.Tasks.Task.Factory.StartNew(delegate { return Scanner.Scan(path, ct); }, TaskCreationOptions.LongRunning);
        }

        public void Cancel() { _cts.Cancel(); }
    }
}
