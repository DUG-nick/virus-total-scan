# vt-scan

Prüft Dateien und Ordner direkt aus dem Kontextmenü des Dateimanagers mit
[VirusTotal](https://www.virustotal.com) – wahlweise per SHA-256-Hash (keine Datei
verlässt den Rechner) oder per Upload nach ausdrücklicher Bestätigung.

> **Status:** Meilenstein M1: Kern, API-Client und Kommandozeile. Oberfläche und
> Kontextmenü folgen. Details: [docs/DESIGN.md](docs/DESIGN.md).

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

## Kommandozeile

```sh
vt-scan key set                  # API-Key eingeben (ohne Echo), landet im Credential-Speicher
vt-scan hash datei.exe ordner/   # per SHA-256 nachschlagen, nichts wird hochgeladen
vt-scan upload datei.exe         # Unbekannte Dateien nach Rückfrage hochladen
vt-scan --help                   # alle Optionen (Rekursion, versteckte Dateien, Limits, Rate)
```

Exit-Codes: 0 nichts gefunden, 1 Funde, 2 Fehler, 3 nicht alle Dateien geprüft.

## Entwicklung

```sh
cargo clippy --workspace --all-targets          # pedantic, Warnungen sind Fehler
cargo test --workspace
scripts/coverage.sh                             # 100 % Zeilen/Regionen/Branches je Crate
cargo mutants --workspace
cargo +nightly fuzz run parse_digest fuzz/corpus/parse_digest fuzz/seeds/parse_digest
cargo deny check
```

## Lizenz

Wahlweise [MIT](LICENSE-MIT) oder [Apache-2.0](LICENSE-APACHE). Ohne Gewährleistung,
Nutzung auf eigene Gefahr.
