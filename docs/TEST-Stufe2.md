# Testanleitung Stufe 2 – Gruppenauflösung, effektive Rechte, Freigaberechte

Ohne Domäne wird mit einem Mock-Verzeichnis getestet (`tests\mock-directory.json`, Domäne „CORP“).
Die Testbäume aus Stufe 1 enthalten dafür ACEs mit den SIDs der Mock-Domäne.

## 1. Testbäume neu anlegen

```powershell
cd <Werkzeugordner>   # Ordner mit NTFSPermissionsAnalyzer.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\New-TestTree.ps1
```

## 2. Gruppenauflösung und effektive Rechte für CORP\max

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\NTFSPermissionsAnalyzer-Cli.ps1 -PathA $env:TEMP\NTFSPermissionsAnalyzer-Test\A -PathB $env:TEMP\NTFSPermissionsAnalyzer-Test\B -Principal max -MockDirectory .\tests\mock-directory.json -Csv $env:TEMP\NTFSPermissionsAnalyzer-Test\diff.csv
```

Mock-Aufbau: `max` ist Mitglied von `GrpA` (primäre Gruppe `Domain Users`), `GrpA` ist in `GrpB`, `GrpB` in `GrpA`
(Zirkel) und in `Projekt-RW`. Die lokale Gruppe `VORDEFINIERT\Benutzer` enthält `Domain Users`.

Erwartet im Abschnitt **Gruppenauflösung**:

- `CORP\max -> CORP\GrpA -> CORP\GrpB -> CORP\Projekt-RW`
- `CORP\max -> CORP\Domain Users (primaer) -> VORDEFINIERT\Benutzer (lokal)`
- `Jeder`, `Authentifizierte Benutzer`, `NETZWERK` als `(implizit)`
- rot: `Zirkelbezug: CORP\max -> CORP\GrpA -> CORP\GrpB -> CORP\GrpA`

Erwartet bei den **Freigaben** (aus dem Mock): A = Jeder Vollzugriff, B = Jeder Lesen.
Die Spalte „Netz“ zeigt die Schnittmenge NTFS ∩ Freigabe.

Erwartet bei den **effektiven Rechten** (rot = Rechteverlust gegenüber dem Elternordner, gelb = Unterschied A/B):

| Pfad | Ergebnis |
|---|---|
| `\Projekte` | A: Modify, B: ReadAndExecute. Grund: „ACEs gewaehren hier nur ReadAndExecute“. Quelle über `… -> Projekt-RW` |
| `\Projekte\Alpha\Doku` | A verliert `Write`. Grund: `Deny-ACE: CORP\GrpB Write …, wirkt ueber CORP\max -> CORP\GrpA -> CORP\GrpB` |
| `\Projekte\Beta` | B verliert alles. Grund: `Vererbungsbruch (Vererbung deaktiviert)` |
| `\Projekte\Beta\Intern` | B: `Folge von \Projekte\Beta: Vererbungsbruch …` |
| `\Archiv\2024` | A verliert `Delete`. Grund: `fehlendes ACE` (das Projekt-RW-ACE in `\Archiv` gilt nur für diesen Ordner) |

Unter jedem auffälligen Pfad stehen die Quellen: welches ACE über welchen Gruppenpfad ein Recht gibt oder verweigert.
Mit `-AllPaths` erscheinen auch die Pfade ohne Auffälligkeit. Mit `-Csv` entsteht zusätzlich `diff-effektiv.csv`.

## 3. Mit echten Konten (ohne Mock)

Ohne `-MockDirectory` fragt das Werkzeug Windows: auf Domänen-PCs das AD per LDAP (nur lesend, kein RSAT nötig),
sonst nur lokale Konten. Die lokalen Gruppen liest es immer vom Fileserver des jeweiligen Pfades.

```powershell
.\NTFSPermissionsAnalyzer-Cli.ps1 -PathA $env:TEMP\NTFSPermissionsAnalyzer-Test\A -PathB $env:TEMP\NTFSPermissionsAnalyzer-Test\B -Principal $env:USERNAME -MaxDepth 1
```

Erwartet: Ihr Konto mit `Jeder`, `Authentifizierte Benutzer`, `NETZWERK` (implizit) und Ihren lokalen Gruppen.

Freigaberechte echt testen (liest `Get-SmbShareAccess`, ändert nichts):

```powershell
.\NTFSPermissionsAnalyzer-Cli.ps1 -PathA \\localhost\C$\temp\NTFSPermissionsAnalyzer-Test\A -PathB $env:TEMP\NTFSPermissionsAnalyzer-Test\B -Principal S-1-5-32-545 -MaxDepth 1
```

Erwartet: Freigabe A `\\localhost\C$` (Administratoren, Sicherungs-Operatoren, INTERACTIVE). Für `VORDEFINIERT\Benutzer`
steht dort „kein Zugriff“, deshalb Netz A = kein Zugriff, Grund „Freigaberechte begrenzen“.

Mit AD in einer Domäne: `-Principal DOMAENE\user` und bei Bedarf `-Domain dc01.firma.local`.

## Gemessen (Entwickler-PC ohne Domäne, 2026-12-02)

- Mock: alle Fälle oben wie beschrieben, PowerShell 5.1 und 7
- Lokales Konto und `\\localhost\C$`-Freigabe: wie beschrieben
- AD per LDAP: **noch nicht getestet** (keine Domäne verfügbar)
