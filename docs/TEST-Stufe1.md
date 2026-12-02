# Testanleitung Stufe 1 – Scan- und Vergleichskern (CLI)

Das Werkzeug liest nur. Die einzigen Rechteänderungen macht das Testskript, und zwar ausschließlich in
seinem eigenen Ordner `%TEMP%\NTFSPermissionsAnalyzer-Test`.

Voraussetzung: Windows PowerShell 5.1 (oder PowerShell 7). Kein Modul, keine Installation.

## 1. Testbäume anlegen

```powershell
cd <Werkzeugordner>   # Ordner mit NTFSPermissionsAnalyzer.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\New-TestTree.ps1
```

Das Skript legt `A` und `B` mit diesen Unterschieden an:

| Pfad | Unterschied |
|---|---|
| `\Projekte\Alpha` | A: Benutzer „Ändern“, B: Benutzer „Lesen“ |
| `\Projekte\Beta` | B: Vererbung deaktiviert, Benutzer entfernt |
| `\Archiv` | A: Jeder „Schreiben“ verweigert, B: verwaiste SID mit Lesen |
| `\NurA`, `\NurB` | gibt es nur auf einer Seite |
| `\Projekte\Alpha\Doku\plan.txt` | B: explizites ACE (nur mit `-IncludeFiles`) |
| `\Lang\…` | Pfad mit über 300 Zeichen, in B mit Zusatz-ACE |

## 2. Vergleichen

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\NTFSPermissionsAnalyzer-Cli.ps1 -PathA $env:TEMP\NTFSPermissionsAnalyzer-Test\A -PathB $env:TEMP\NTFSPermissionsAnalyzer-Test\B -IncludeFiles -Csv $env:TEMP\NTFSPermissionsAnalyzer-Test\diff.csv
```

Erwartet:

- Zusammenfassung: `identisch 8, abweichend 9, nur in A 1, nur in B 1`, 0 Fehler
- `\Projekte\Alpha`: `Rechte A: Modify | B: Read`
- `\Projekte\Beta`: `Vererbung deaktiviert nur in B`, die vorher geerbten ACEs als `Herkunft A: geerbt | B: explizit`
- `\Archiv`: Verweigern-ACE nur in A, verwaiste SID `S-1-5-21-1111111111-…-4711` nur in B
- Block „Verwaiste/unaufloesbare SIDs“: die absichtlich verwaiste SID `…-4711` sowie die SIDs der Mock-Domäne CORP (Stufe 2). Ohne Mock kennt Windows sie nicht, mit `-MockDirectory` erhalten sie Namen.
- der lange Pfad unter `\Lang\…` erscheint ohne Fehler
- Exitcode 1 (Abweichungen gefunden)

Farben: gelb = abweichend, cyan = nur in A, magenta = nur in B, rot = Fehler.
Rechts neben dem Pfad steht die Änderungsstelle: `Vererbung deaktiviert` oder `explizite ACEs`.

## 3. Weitere Schalter

| Aufruf | Erwartung |
|---|---|
| `-MaxDepth 1` | nur Wurzel und erste Ebene (je 5 Einträge) |
| ohne `-IncludeFiles` | `plan.txt` fehlt |
| `-ExplicitOnly` | Pfade mit nur geerbten Abweichungen (z. B. `\Projekte\Beta\Intern`) fallen weg |
| UNC, z. B. `-PathA \\server\share\ordner` | gleiche Ausgabe, SIDs werden gegen den Fileserver aufgelöst |
| Strg+C während eines großen Scans | sauberer Abbruch, Hinweis „Abbruch durch Benutzer“ im Log, Exitcode 2 |

Die CSV (Semikolon, UTF-8) öffnet direkt in Excel: eine Zeile pro Abweichung, mit `-Csv` auch die identischen Pfade.
Das Log liegt unter `%TEMP%\NTFSPermissionsAnalyzer-<Zeit>.log` (Pfad steht am Ende der Ausgabe). Zugriffsfehler stehen dort
mit Pfad und Windows-Fehlertext, der Scan läuft trotzdem weiter.

## 4. Eigener Teilbaum

Für einen echten Test reicht ein kleiner Ordner mit 2–3 Ebenen auf beiden Shares:

```powershell
.\NTFSPermissionsAnalyzer-Cli.ps1 -PathA \\srv1\daten\Abteilung -PathB \\srv2\daten\Abteilung -MaxDepth 3 -Csv .\abteilung.csv
```

## 5. Aufräumen

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\New-TestTree.ps1 -Remove
```

## Gemessen (Entwickler-PC, 2026-12-02)

- Testbäume: alle Fälle wie oben erkannt, Langpfad über 300 Zeichen ok, PowerShell 5.1 und 7 ok
- Tempo: `C:\Windows\System32` gegen `SysWOW64`, Tiefe 3, mit Dateien: 19 657 Einträge in 4 s
  (557 Zugriffsfehler geloggt, Scan lief weiter)
- Abbruch über `CompareJob.Cancel()` mitten im Scan von `C:\Windows`: sauber beendet
