# vt-scan

Prüft Dateien und Ordner direkt aus dem Kontextmenü des Dateimanagers mit
[VirusTotal](https://www.virustotal.com) – wahlweise per SHA-256-Hash (keine Datei
verlässt den Rechner) oder per Upload nach ausdrücklicher Bestätigung.

> **Status:** Meilenstein M4: Kern, API-Client, Kommandozeile, Fenster,
> Kontextmenü und Installer. Details: [docs/DESIGN.md](docs/DESIGN.md).

Plattformen: Windows (Explorer), Ubuntu und Pop!_OS (Nautilus, COSMIC Files); macOS später.

## Wichtige Hinweise

- **Eigener API-Key nötig.** Er wird im Credential-Speicher des Betriebssystems abgelegt.
- **Nutzungsbedingungen von VirusTotal:** Die kostenlose Public API darf nicht in
  kommerziellen Produkten oder Diensten verwendet werden. Für kommerziellen Einsatz ist
  ein Premium-Key erforderlich. Es gelten die
  [Terms of Service](https://docs.virustotal.com/docs/terms-of-service) von VirusTotal.
- **Uploads sind nicht privat.** Hochgeladene Dateien können von VirusTotal-Kunden
  eingesehen werden. Keine vertraulichen Dateien hochladen.
- Dieses Projekt steht in keiner Verbindung zu VirusTotal oder Google.

## Installation

Die Pakete hängen an den [Releases](https://github.com/DUG-nick/virus-total-scan/releases)
(und bei jedem Build als Artefakt des Workflows „Packages“).

- **Windows:** `vt-scan-<Version>-x64.msi` installiert für den aktuellen Benutzer, ohne
  Administratorrechte, nach `%LOCALAPPDATA%\Programs\vt-scan`. Es trägt das Programm in
  den `PATH` ein und richtet das Kontextmenü ein. Beim Deinstallieren verschwindet
  beides wieder. Das MSI ist noch nicht signiert, SmartScreen warnt deshalb.
- **Ubuntu, Pop!_OS (22.04 und neuer):** `sudo apt install ./vt-scan_<Version>-1_amd64.deb`.
  Das Kontextmenü richtet sich für jeden Benutzer bei der nächsten Anmeldung ein, sofort
  mit `vt-scan install`. Vor dem Entfernen des Pakets bitte `vt-scan uninstall` aufrufen,
  sonst bleiben die Einträge ohne Programm zurück.

Jedes Release enthält `SHA256SUMS` und einen Herkunftsnachweis (Build Provenance).
Prüfen lässt sich ein Paket mit `sha256sum -c SHA256SUMS --ignore-missing` oder mit
`gh attestation verify <Datei> --repo DUG-nick/virus-total-scan`.

Danach einmal den API-Key hinterlegen, mit `vt-scan key set` oder beim ersten Aufruf im
Fenster.

## Kontextmenü

```sh
vt-scan install             # Einträge für den aktuellen Benutzer anlegen
vt-scan install --lang en   # Texte der Einträge auf Englisch
vt-scan uninstall           # Einträge wieder entfernen
vt-scan install --once      # nur, wenn noch nie installiert oder entfernt (Anmeldung)
```

Es gibt zwei Einträge: „Mit VirusTotal prüfen (Hash)“ und „Zu VirusTotal hochladen“.
Sie gelten für Dateien und Ordner, Administratorrechte sind nicht nötig.

| System | Ort der Einträge |
|---|---|
| Windows | Explorer, unter Windows 11 bei „Weitere Optionen anzeigen“ |
| Ubuntu, Pop!_OS 22.04 (Nautilus) | direkt im Menü, wenn `python3-nautilus` installiert ist (Nautilus danach neu starten: `nautilus -q`), sonst unter „Skripte“ |
| Pop!_OS 24.04 (COSMIC Files) | direkt im Menü |

Bei mehreren markierten Dateien öffnet sich ein gemeinsames Fenster.
Unter Windows startet das Menü `vt-scan-gui.exe`, das kein Konsolenfenster öffnet.

## Fenster

Mit `--gui` öffnet `vt-scan` ein Fenster (Deutsch oder Englisch, nach Systemsprache).
Das Kontextmenü verwendet genau diese Aufrufe.

```sh
vt-scan hash --gui ordner/       # Assistent: Umfang, Übersicht, Fortschritt, Ergebnis
vt-scan upload --gui datei.exe   # nach der Abfrage direkt zur Upload-Auswahl
vt-scan hash --gui --lang en x   # Sprache erzwingen
```

Ist noch kein API-Key gespeichert, fragt das Fenster danach. Ordner führen durch einen
Assistenten. Unbekannte Dateien lädt das Programm nur hoch, wenn du sie einzeln
auswählst und den Datenschutzhinweis bestätigst. Das Ergebnis lässt sich als CSV oder
JSON kopieren.

| Upload-Auswahl | Ergebnis |
|---|---|
| ![Upload-Auswahl](docs/screenshots/upload-choice.png) | ![Ergebnis](docs/screenshots/results.png) |

## Kommandozeile

```sh
vt-scan key set                  # API-Key eingeben (ohne Echo), landet im Credential-Speicher
vt-scan hash datei.exe ordner/   # per SHA-256 nachschlagen, nichts wird hochgeladen
vt-scan upload datei.exe         # Unbekannte Dateien nach Rückfrage hochladen
vt-scan --help                   # alle Optionen (Rekursion, versteckte Dateien, Limits, Rate)
```

Exit-Codes: 0 nichts gefunden, 1 Funde, 2 Fehler, 3 nicht alle Dateien geprüft (auch: Dateien, die VirusTotal nicht kennt).

## Entwicklung

```sh
cargo clippy --workspace --all-targets          # pedantic, Warnungen sind Fehler
cargo test --workspace
scripts/coverage.sh                             # 100 % Zeilen/Regionen/Branches je Crate
cargo mutants --workspace
cargo +nightly fuzz list                         # parse_digest, parse_response, parse_frame, parse_context_actions
cargo +nightly fuzz run parse_frame fuzz/corpus/parse_frame fuzz/seeds/parse_frame
cargo deny check
scripts/third-party-licenses.sh && cargo deb -p vt-scan   # .deb bauen
scripts/test-deb.sh target/debian/*.deb                    # installieren, prüfen, entfernen
```

## Lizenz

Wahlweise [MIT](LICENSE-MIT) oder [Apache-2.0](LICENSE-APACHE). Ohne Gewährleistung,
Nutzung auf eigene Gefahr.
