// Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
// NTFSPermissionsAnalyzer.Stats.cs
// Nutzungsstatistik der grafischen Oberflaeche (die Kommandozeile laedt diese Datei nicht).
//   Gesendet werden nur Produkt, zufaellige Kennung, Version und volle Minuten Laufzeit seit der letzten angenommenen
//   Meldung. Nie Server-, Pfad-, Konto- oder Gruppennamen, SIDs, Ergebnisse oder Logtexte.
//   Beim Start und danach hoechstens alle 3 Stunden. Hintergrund-Thread, kurze Zeitgrenze, Fehler still.
//   Antwort 410 mit {"status":"widersprochen"}: Kennung ist auf dem Server gesperrt, diese Installation sendet nichts mehr.

using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace NTFSPermissionsAnalyzer
{
    public static class Stats
    {
        const string Url = "https://software.solutions.foryou.at/ntfs-pa/ping/v1/melden";
        const string RegPath = @"Software\SoSo4u\NTFS-PA";
        const int MaxMin = 20160;               // 14 Tage je Meldung, Grenze des Servers
        const long IntervalSecs = 3 * 3600;
        const int TimeoutMs = 2000;

        static readonly object Gate = new object();
        static DateTime _since = DateTime.UtcNow;
        static Thread _job;

        // ---------- Speicher: HKCU, ein Wert je Angabe ----------
        static string Get(string name)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(RegPath)) return k == null ? null : k.GetValue(name) as string;
        }
        static void Set(string name, string value)
        {
            using (var k = Registry.CurrentUser.CreateSubKey(RegPath))
            {
                if (value == null) k.DeleteValue(name, false); else k.SetValue(name, value, RegistryValueKind.String);
            }
        }
        static long Num(string name) { long n; return long.TryParse(Get(name), NumberStyles.None, CultureInfo.InvariantCulture, out n) ? n : 0; }
        static void SetNum(string name, long value) { Set(name, value.ToString(CultureInfo.InvariantCulture)); }

        // ---------- Zustand ----------
        public static bool ValidId(string s)
        {
            if (s == null || s.Length != 32) return false;
            foreach (char c in s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            return true;
        }
        /// <summary>Kennung dieser Installation, null = noch keine oder gesperrt.</summary>
        public static string Id { get { string s = Get("StatKennung"); return ValidId(s) ? s : null; } }
        static bool Blocked { get { return Get("StatAus") != null; } }

        /// <summary>Eine zurueckgestellte Uhr (letzter Versuch in der Zukunft) blockiert nicht.</summary>
        public static bool IsDue(long last, long now) { return last <= 0 || last > now || now - last >= IntervalSecs; }

        static long Now() { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds; }

        // Laufzeit seit Start bzw. letztem Verbuchen uebernehmen
        static void Bank()
        {
            DateTime now = DateTime.UtcNow;
            double secs = Math.Max(0, (now - _since).TotalSeconds);
            _since = now;
            if (!Blocked) SetNum("StatSek", (long)Math.Min(MaxMin * 60.0, Num("StatSek") + secs));
        }

        // Kennung und Zaehler entfernen, nichts mehr senden
        static void Forget()
        {
            Set("StatAus", "1");
            Set("StatKennung", null); Set("StatSek", null); Set("StatZuletzt", null);
        }

        // ---------- Ablauf ----------
        /// <summary>Beim Start und danach regelmaessig aufrufen; sendet nur, wenn etwas faellig ist.</summary>
        public static void Tick(string version)
        {
            try
            {
                lock (Gate)
                {
                    if (_job != null && _job.IsAlive) return;
                    if (Blocked || !IsDue(Num("StatZuletzt"), Now())) return;
                    Bank();
                    SetNum("StatZuletzt", Now());          // schon der Versuch zaehlt: keine Wiederholungsschleife
                    string id = Id;
                    if (id == null) { id = Guid.NewGuid().ToString("N"); Set("StatKennung", id); }
                    int minutes = (int)Math.Min(MaxMin, Num("StatSek") / 60);
                    _job = new Thread(() => Run(id, version, minutes)) { IsBackground = true, Name = "Nutzungsstatistik" };
                    _job.Start();
                }
            }
            catch (Exception) { }                          // Statistik darf nie stoeren
        }

        static void Run(string id, string version, int minutes)
        {
            try
            {
                string answer;
                int code = Post(Body(id, version, minutes), out answer);
                lock (Gate)
                {
                    if (code == 204) SetNum("StatSek", Math.Max(0, Num("StatSek") - minutes * 60L));
                    // Nur beides zusammen ist eine Sperre; jede andere 410 gilt als fehlgeschlagene Meldung
                    if (code == 410 && IsBlock(answer)) Forget();
                }
            }
            catch (Exception) { }
        }

        /// <summary>Beim Schliessen: restliche Laufzeit verbuchen, auf keine Meldung warten.</summary>
        public static void Stop() { try { lock (Gate) Bank(); } catch (Exception) { } }

        public static bool IsBlock(string answer)
        {
            return answer != null && answer.Replace(" ", "").Replace("\r", "").Replace("\n", "") == "{\"status\":\"widersprochen\"}";
        }

        public static string Body(string id, string version, int minutes)
        {
            return "{\"produkt\":\"ntfs-pa\",\"installation\":\"" + id + "\",\"version\":\"" + version
                + "\",\"laufzeit_min\":" + minutes.ToString(CultureInfo.InvariantCulture) + "}";
        }

        // Harte Gesamtfrist, auch fuer Namensaufloesung und Proxy-Suche. Rueckgabe: Statuscode, 0 = keine Verbindung.
        static int Post(string body, out string answer)
        {
            int code = 0; string text = null;
            var t = new Thread(() => { string a; int c = PostNow(body, out a); text = a; code = c; }) { IsBackground = true };
            t.Start();
            bool done = t.Join(TimeoutMs);
            answer = done ? text : null;
            return done ? code : 0;
        }

        static int PostNow(string body, out string answer)
        {
            answer = null;
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                var req = (HttpWebRequest)WebRequest.Create(Url);
                req.Method = "POST";
                req.ContentType = "application/json";
                req.UserAgent = "NTFS-PA";
                req.AllowAutoRedirect = false;
                req.Timeout = req.ReadWriteTimeout = TimeoutMs;
                byte[] data = Encoding.ASCII.GetBytes(body);
                req.ContentLength = data.Length;
                using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
                using (var resp = (HttpWebResponse)req.GetResponse()) return (int)resp.StatusCode;
            }
            catch (WebException ex)
            {
                using (var r = ex.Response as HttpWebResponse)
                {
                    if (r == null) return 0;
                    using (var rd = new StreamReader(r.GetResponseStream(), Encoding.UTF8))
                    {
                        var buf = new char[256];
                        answer = new string(buf, 0, rd.ReadBlock(buf, 0, buf.Length));
                    }
                    return (int)r.StatusCode;
                }
            }
            catch (Exception) { return 0; }
        }
    }
}
