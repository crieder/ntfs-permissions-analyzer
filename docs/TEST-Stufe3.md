# Testanleitung Stufe 3 – GUI

Voraussetzung: die Testbäume aus Stufe 1/2 (`tests\New-TestTree.ps1`).

## 1. Starten

```powershell
cd <Werkzeugordner>   # Ordner mit NTFSPermissionsAnalyzer.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\NTFSPermissionsAnalyzer.ps1
```

Vorbelegt mit den Testbäumen und der Mock-Domäne (Scan startet sofort):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\NTFSPermissionsAnalyzer.ps1 -PathA $env:TEMP\NTFSPermissionsAnalyzer-Test\A -PathB $env:TEMP\NTFSPermissionsAnalyzer-Test\B -Principal max -MockDirectory tests\mock-directory.json -IncludeFiles
```

![GUI](screenshot-gui.png)

## 2. Prüfpunkte

| Schritt | Erwartung |
|---|---|
| Pfade eintragen, „Scannen“ | Fortschritt unten zählt A/B-Einträge, Fenster bleibt bedienbar |
| Bei großem Pfad (z. B. `C:\Windows` gegen `C:\Windows`) „Abbrechen“ | Scan stoppt, Statuszeile „ABGEBROCHEN, unvollständig“ |
| Baum A und B | gleiche Struktur, Auf-/Zuklappen und Auswahl laufen synchron |
| Farben | gelb abweichend, hellgelb nur geerbt abweichend, blau nur in A, rosa nur in B, violett/fett Vererbung aus, rot Rechteverlust, grau fehlt |
| Knoten anklicken | Reiter „Unterschiede“, „ACEs A“, „ACEs B“ zeigen Owner, Vererbung, ACE-Tabellen |
| Benutzer/Gruppe `max` + Test-Verzeichnis, „Rechte berechnen“ | Reiter „Gruppenpfade“ mit Pfaden und Zirkel, Reiter „Effektive Rechte“ mit Quelle und Grund |
| `\Archiv\2024` | A rot: Verlust Delete, Grund „fehlendes ACE“ |
| `\Projekte\Alpha\Doku` | A rot: Verlust Write, Grund „Deny-ACE … über max -> GrpA -> GrpB“ |
| `\Projekte\Beta` (B) | rot und fett: Vererbung aus, Verlust, Grund „Vererbungsbruch“ |
| Suche „Doku“ | nur `Doku` mit seinen Elternordnern |
| Anzeigen „Rechteverlust“ | 8 von 18 Pfaden |
| Häkchen „Nur-geerbte Abweichungen ausblenden“ | Pfade, die nur wegen geerbter ACEs abweichen, verschwinden |
| Mauszeiger auf Knoten | Tooltip mit Status, effektiven Rechten und Grund |
| „Exportieren…“ als .xlsx, .html, .csv | XLSX mit Blättern „Vergleich“, „Effektive Rechte“, „Gruppenpfade“; HTML mit Farben; CSV mit `-effektiv.csv` und `-gruppen.csv` |
| Reiter „Protokoll“ | Start, Dauer, Zugriffsfehler aus dem Log |

## 3. Automatischer Schnappschuss (für Tests ohne Klicken)

```powershell
.\NTFSPermissionsAnalyzer.ps1 -PathA $env:TEMP\NTFSPermissionsAnalyzer-Test\A -PathB $env:TEMP\NTFSPermissionsAnalyzer-Test\B -Principal max -MockDirectory tests\mock-directory.json -Filter Rechteverlust -Snapshot $env:TEMP\gui.png
```

Das Fenster öffnet unsichtbar, scannt, rechnet, speichert ein PNG und schließt sich.

## Gemessen (Entwickler-PC, 2026-12-02)

- PowerShell 5.1 und 7: Fenster, Scan, Rechteberechnung, Filter und Schnappschuss ok
- XLSX-Export in Excel geöffnet: drei Blätter, Kopfzeile fett, Filter aktiv
- Klicktest per Bildschirmsteuerung auf dem Entwickler-PC: Knotenauswahl (synchron A/B), Detailreiter, Filter, Häkchen, Ordnerauswahl, Export XLSX/HTML/CSV über den Speichern-Dialog, Abbrechen mitten im Scan (40.000 Ordner) – alles ok. Suche über das Baummodell geprüft (Tippen war im Test nicht möglich).
- Exporte landen standardmäßig im Unterordner `export\` des Werkzeugs.
