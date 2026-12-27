# Testanleitung – Vergleich zweier Benutzer/Gruppen (X/Y)

Ein Pfad, zwei Principals X und Y: pro Ordner stehen die effektiven Rechte von X und Y nebeneinander.
Unterschiede werden farbig markiert und wie beim A/B-Vergleich begründet (Deny-ACE, Vererbungsbruch,
Folge eines Verlusts weiter oben, ACE gewährt weniger, Freigabe begrenzt), jeweils mit Gruppenpfad.

Voraussetzung: Testbäume aus `tests\New-TestTree.ps1`. Alle Befehle im Werkzeugordner ausführen.

## 1. CLI mit Mock-Domäne

```powershell
.\NTFSPermissionsAnalyzer-Cli.ps1 -Path $env:TEMP\NTFSPermissionsAnalyzer-Test\A -PrincipalX max -PrincipalY eva -MockDirectory .\tests\mock-directory.json -Export $env:TEMP\xy.xlsx
```

Mock: `max` ist über `GrpA -> GrpB -> Projekt-RW` berechtigt, `eva` direkt über `Projekt-RW`.
In `\Projekte\Alpha\Doku` verweigert ein ACE der Gruppe `GrpB` das Schreiben.

Erwartet:

- Gruppenpfade für X und Y, bei X der Zirkel `GrpA -> GrpB -> GrpA`
- `\Projekte\Alpha\Doku`: X `Delete, ReadAndExecute`, Y `Modify`,
  `X/Y: X fehlt Write: Deny-ACE: CORP\GrpB Write (explizit), wirkt über CORP\max -> CORP\GrpA -> CORP\GrpB`
- `\Archiv\2024`: beide verlieren `Delete` (fehlendes ACE), kein Unterschied zwischen X und Y
- `Unterschiedlich: 1 von 17 Pfaden`, Exitcode 1
- XLSX mit den Blättern „X/Y-Vergleich“, „Gruppenpfade X“, „Gruppenpfade Y“

Mit `-AllPaths` erscheinen auch Pfade ohne Unterschied. `-Export` nimmt `.xlsx`, `.html` oder `.csv`.

## 2. CLI mit lokalen Konten

```powershell
.\NTFSPermissionsAnalyzer-Cli.ps1 -Path $env:TEMP\NTFSPermissionsAnalyzer-Test\A -PrincipalX $env:USERNAME -PrincipalY S-1-5-32-545 -MaxDepth 1
```

Erwartet: Dein Konto (Ersteller der Testbäume, Vollzugriff) gegen `VORDEFINIERT\Benutzer` (Lesen/Ausführen).
Jeder Ordner ist unterschiedlich, Grund: `ACEs gewähren hier nur ReadAndExecute`.

## 3. GUI

```powershell
.\NTFSPermissionsAnalyzer.ps1 -Mode XY -PathA $env:TEMP\NTFSPermissionsAnalyzer-Test\A -Principal max -PrincipalY eva -MockDirectory tests\mock-directory.json
```

Oder ohne Parameter starten und links oben „Benutzer/Gruppen X/Y vergleichen“ wählen.

| Prüfpunkt | Erwartung |
|---|---|
| Baum links | X, rechts Y, gleicher Pfad, Auf-/Zuklappen synchron |
| `\Projekte\Alpha\Doku` | links rot „weniger · Verlust“, rechts gelb „mehr“ |
| Reiter „Effektive Rechte“ | Rechte, Quellen und Gruppenpfade für X und Y, darunter der Grund |
| Reiter „Gruppenpfade“ | Spalte „Principal“ mit X und Y |
| Anzeigen „X/Y unterschiedlich“ | nur `Doku` mit seinen Elternordnern (4 von 17) |
| Anzeigen „X hat mehr“ / „Y hat mehr“ | Pfade, auf denen nur einer mehr Rechte hat |
| „Rechte berechnen“ mit anderen Namen | neuer Vergleich ohne neuen Scan |
| „Exportieren…“ | XLSX, HTML oder CSV wie in der CLI |

## Gemessen (Entwickler-PC, 2026-12-02)

- CLI mit Mock und mit lokalen Konten wie oben, Export XLSX/HTML/CSV ok
- GUI im Schnappschussmodus in beiden Modi ok; Moduswechsel per Klick nicht separat geprüft
