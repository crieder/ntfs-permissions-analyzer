# NTFS Permissions Analyzer

Windows-Werkzeug zur Analyse und zum Vergleich von Berechtigungen auf SMB-Freigaben und NTFS-Ordnern.
Es liest nur und ändert keine Berechtigungen.

Hersteller: **Software.Solutions.ForYou.at** ([Impressum](https://software.solutions.foryou.at/impressum/))

![GUI](docs/screenshot-gui.png)

## Funktionen

- **Zwei Pfade vergleichen (A/B):** rekursiver Scan beider Bäume, Vergleich pro relativem Pfad:
  Ordner nur in A oder nur in B, ACE-Unterschiede (Identität, Zulassen/Verweigern, Rechte, Vererbungs- und
  Weitergabe-Flags, geerbt/explizit), Owner, Schalter „Vererbung deaktiviert“.
- **Filter „Lokale Konten“ (optional, Standard aus):** lokale Konten zweier Fileserver gleichsetzen
  (feste Konten wie Administrator über die RID, eigene lokale Konten über den Namen) oder ganz ausblenden
  (BUILTIN- und maschinenlokale Konten). In der GUI als Kästchen in der Filterzeile, in der Kommandozeile
  `-LokaleKontenGleich` bzw. `-LokaleKontenAus`.
- **Vererbungsanalyse:** zeigt, wo die Vererbung unterbrochen ist und wo explizite ACEs die Rechte in der Tiefe ändern.
- **Gruppenauflösung:** für einen Benutzer oder eine Gruppe alle verschachtelten Gruppen mit Pfad
  (z. B. `max -> GrpA -> GrpB -> Projekt-RW`), inklusive Primary Group, Zirkelbezügen, Well-known SIDs und lokalen
  Gruppen des Fileservers.
- **Effektive Rechte** pro Ordner, getrennt für A und B, mit Markierung, wo Rechte verloren gehen, und Grund:
  Deny-ACE, Vererbungsbruch, fehlendes ACE oder Folge eines Verlusts weiter oben.
- **Zwei Benutzer/Gruppen vergleichen (X/Y):** effektive Rechte von X und Y im selben Pfad nebeneinander,
  Unterschiede mit Grund und Gruppenpfad.
- **SMB-Freigaberechte** (`Get-SmbShareAccess`) zusätzlich zu NTFS, mit effektiver Schnittmenge.
- **Verwaiste SIDs** und nicht auflösbare Identitäten werden gekennzeichnet.
- **GUI** mit zweigeteilter Baumansicht und Farbmarkierung, Detailbereich, Suche, Filter, Fortschritt, Abbrechen.
- **Deutsch und Englisch, Hell und Dunkel:** voreingestellt wie das System, umstellbar im Menü „Ansicht“.
  Die Kommandozeile kennt dafür `-Language de|en`; auch die Spaltennamen im Export folgen der Sprache.
- **Export** nach XLSX, HTML und CSV (ohne Excel, ohne Zusatzmodule). Beginnt ein Name mit `=`, `+`, `-` oder `@`,
  steht in CSV und HTML ein Hochkomma davor, damit Excel ihn nicht als Formel ausführt.
- Lange Pfade über 260 Zeichen, Zugriffsfehler werden protokolliert statt abzubrechen, Caches für ACLs und SIDs.

## Voraussetzungen

- Windows mit Windows PowerShell 5.1 (oder PowerShell 7)
- Leserechte auf den zu prüfenden Ordnern; für Freigaberechte Leserechte auf dem Fileserver
- Für Gruppenauflösung im Active Directory: ein Domänen-PC. Das ActiveDirectory-Modul ist nicht nötig,
  die Abfrage läuft lesend über LDAP (.NET).

Keine Installation: Ordner kopieren und starten. Die zeitkritischen Teile sind C#, das beim Start mit dem
in Windows enthaltenen .NET-Compiler übersetzt wird. Lege den Ordner deshalb dort ab, wo nur Administratoren
schreiben dürfen, zum Beispiel unter `C:\Program Files`.

## Start

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\NTFSPermissionsAnalyzer.ps1
```

Kommandozeile:

```powershell
# Zwei Pfade vergleichen, effektive Rechte für einen Benutzer, Export nach Excel
.\NTFSPermissionsAnalyzer-Cli.ps1 -PathA \\srv1\daten\Projekte -PathB \\srv2\daten\Projekte -MaxDepth 3 -Principal FIRMA\max -Export .\vergleich.xlsx

# Zwei Fileserver vergleichen, lokale Konten gleichsetzen
.\NTFSPermissionsAnalyzer-Cli.ps1 -PathA \\srv1\daten -PathB \\srv2\daten -LokaleKontenGleich

# Zwei Benutzer/Gruppen im selben Pfad vergleichen
.\NTFSPermissionsAnalyzer-Cli.ps1 -Path \\srv1\daten\Projekte -PrincipalX FIRMA\max -PrincipalY FIRMA\eva -Export .\xy.html
```

Exitcode: 0 = keine Unterschiede, 1 = Unterschiede, 2 = Fehler oder Abbruch.
Das Protokoll liegt unter `%TEMP%\NTFSPermissionsAnalyzer-<Zeit>.log`, GUI-Exporte standardmäßig unter `Dokumente\NTFS-PA`,
danach im zuletzt gewählten Ordner.

## Testen ohne Domäne

Testskripte und Anleitungen liegen nur im Repository, nicht im Download-Paket:
`tests\New-TestTree.ps1` legt zwei kleine Testbäume unter `%TEMP%\NTFSPermissionsAnalyzer-Test` an,
`tests\mock-directory.json` enthält eine erfundene Test-Domäne „CORP“. Anleitungen:
[Vergleich A/B](https://github.com/crieder/ntfs-permissions-analyzer/blob/main/docs/TEST-Stufe1.md), [Gruppen und effektive Rechte](https://github.com/crieder/ntfs-permissions-analyzer/blob/main/docs/TEST-Stufe2.md),
[GUI](https://github.com/crieder/ntfs-permissions-analyzer/blob/main/docs/TEST-Stufe3.md), [Vergleich X/Y](https://github.com/crieder/ntfs-permissions-analyzer/blob/main/docs/TEST-Stufe4.md).

## Aufbau

| Datei | Zweck |
|---|---|
| `NTFSPermissionsAnalyzer.ps1` | grafische Oberfläche (WPF) |
| `NTFSPermissionsAnalyzer-Cli.ps1` | Kommandozeile |
| `src/NTFSPermissionsAnalyzer.Core.cs` | Scanner, ACL-Modell, SID-Auflösung, Vergleich, Protokoll |
| `src/NTFSPermissionsAnalyzer.Groups.cs` | Verzeichnis (AD, lokal, Mock), Gruppenauflösung, effektive Rechte, Freigaberechte |
| `src/NTFSPermissionsAnalyzer.Gui.cs`, `src/MainWindow.xaml` | Baummodell und Fenster |
| `src/Ui.ps1`, `src/Theme.xaml`, `src/InfoWindow.xaml` | Menü „Ansicht“, Sprache, Darstellung, Info-Fenster |
| `src/NTFSPermissionsAnalyzer.Lang.cs`, `src/lang-en.txt` | Übersetzung Deutsch/Englisch |
| `src/NTFSPermissionsAnalyzer.Stats.cs` | Nutzungsstatistik der Oberfläche |
| `src/VERSION` | Versionsnummer, einzige Quelle für Anzeige und Statistik |
| `src/NTFSPermissionsAnalyzer.psm1` | PowerShell-Funktionen und Export |
| `tests/` | Testbäume und Mock-Domäne (nur im Repository) |

## Grenzen

- ACEs werden über die SID verglichen. Lokale Konten zweier Fileserver haben verschiedene SIDs und erscheinen
  deshalb als Abweichung, auch bei gleichem Namen; dafür gibt es den Filter „Lokale Konten“. Er erkennt lokale
  Konten am Rechnernamen des Fileservers (bei einer IP-Adresse über den Server selbst oder die
  DNS-Rückwärtsauflösung); verwaiste lokale SIDs (gelöschte Konten) bleiben ungefiltert.
  Die Reihenfolge der ACEs wird beim Vergleich ignoriert.
- Effektive Rechte werden wie bei Windows in DACL-Reihenfolge ausgewertet; Besitzer erhalten implizit
  „Berechtigungen lesen/ändern“. Nicht berücksichtigt: Dynamic Access Control (Claims), Privilegien wie
  Sicherungs-Operatoren, SID-History.
- Junctions und symbolische Links werden aufgeführt, aber nicht verfolgt.
- Das Werkzeug selbst ändert nichts. Einzige Ausnahme im Repository ist das Testskript `tests\New-TestTree.ps1`:
  Es legt eigene Testordner unter `%TEMP%` an und setzt nur dort Berechtigungen.
- Für die Analyse spricht das Werkzeug mit den Fileservern und Domänencontrollern, die Du selbst angibst.
  Weitere Angaben stehen in den [rechtlichen Hinweisen](NOTICE).

## Haftungsausschluss und Grenzen

Der NTFS Permissions Analyzer **liest Berechtigungen nur aus und ändert nichts** an Dateien, Ordnern, Freigaben oder Gruppen. Er wird kostenlos und **ohne Gewähr** bereitgestellt. Wir übernehmen keine Garantie dafür, dass die Ergebnisse vollständig, richtig oder für einen bestimmten Zweck geeignet sind. Effektive Rechte können zum Beispiel durch Gruppenverschachtelung, explizite Verweigerungen, Vererbung, lokale Richtlinien oder fehlende Leserechte anders ausfallen als angezeigt. Prüfe wichtige Ergebnisse deshalb selbst, bevor Du Rechte änderst oder Entscheidungen darauf stützt.

Berichte und Exporte können personenbezogene Daten enthalten, etwa Benutzer- und Gruppennamen. Für deren Verarbeitung, Speicherung und Weitergabe bist Du selbst verantwortlich.

Die Nutzung erfolgt auf eigene Verantwortung. Wir haften nur, soweit das Gesetz eine Haftung zwingend vorsieht, insbesondere bei Vorsatz, grober Fahrlässigkeit oder Personenschäden. Im Übrigen gilt die [MIT-Lizenz](LICENSE).

Windows und NTFS sind Marken der Microsoft Corporation. Dieses Tool ist kein Produkt von Microsoft und steht in keiner Verbindung zu Microsoft.

### Disclaimer and limitations

NTFS Permissions Analyzer **only reads permissions and does not change** any files, folders, shares or groups. It is provided free of charge and **without warranty**. We do not guarantee that the results are complete, correct or fit for a particular purpose. Effective permissions may differ from what is shown, for example because of nested groups, explicit deny entries, inheritance, local policies or missing read access. Please verify important results yourself before you change permissions or base decisions on them.

Reports and exports may contain personal data such as user and group names. You are responsible for how you process, store and share them.

You use this tool at your own risk. We are liable only where the law requires it, in particular for intent, gross negligence or personal injury. Otherwise the [MIT License](LICENSE) applies.

Windows and NTFS are trademarks of Microsoft Corporation. This tool is not a Microsoft product and is not affiliated with Microsoft.

## Lizenz

[MIT](LICENSE) – Copyright (c) 2026 Carsten Rieder, Software.Solutions.ForYou.at

Rechtliche Hinweise / legal notices: [NOTICE](NOTICE)
