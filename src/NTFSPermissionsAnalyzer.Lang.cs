// Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at – MIT License, siehe LICENSE
// NTFSPermissionsAnalyzer.Lang.cs
// Texte Deutsch/Englisch. Der deutsche Text im Code ist der Schluessel, die englische Fassung steht in lang-en.txt
// (je Zeile "Deutsch => English"). Fehlt ein Eintrag, erscheint der deutsche Text.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace NTFSPermissionsAnalyzer
{
    public static class Lang
    {
        static Dictionary<string, string> _en;
        public static volatile bool English;
        public static bool Loaded { get { return _en != null; } }

        public static void Load(string file)
        {
            var d = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string line in File.ReadAllLines(file, Encoding.UTF8))
            {
                int i = line.IndexOf(" => ", StringComparison.Ordinal);
                if (i > 0 && line[0] != '#') d[line.Substring(0, i).Trim()] = line.Substring(i + 4).Trim();
            }
            _en = d;
        }

        /// <summary>True, wenn der Text ein uebersetzbarer deutscher Schluessel ist.</summary>
        public static bool Has(string s) { return !string.IsNullOrEmpty(s) && _en != null && _en.ContainsKey(s.Trim()); }

        /// <summary>Text in der gewaehlten Sprache. Leerzeichen am Rand bleiben erhalten.</summary>
        public static string T(string s)
        {
            if (!English || _en == null || string.IsNullOrEmpty(s)) return s;
            string key = s.Trim(), en;
            if (!_en.TryGetValue(key, out en)) return s;
            if (key.Length == s.Length) return en;
            int start = s.Length - s.TrimStart().Length;
            return s.Substring(0, start) + en + s.Substring(start + key.Length);
        }
    }
}
