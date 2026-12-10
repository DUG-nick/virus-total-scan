# vt-scan – Design

Stand: 2026-12-09 · Status: M4 umgesetzt

## 1. Ziel

`vt-scan` ist ein Rust-Programm, das sich in das Kontextmenü des Dateimanagers
einträgt und markierte Dateien oder Ordner mit VirusTotal prüft. Es gibt zwei
getrennte Befehle:

| Befehl im Menü (de / en)                          | Wirkung                                                                 |
|---------------------------------------------------|-------------------------------------------------------------------------|
| „Mit VirusTotal prüfen (Hash)“ / „Check with VirusTotal (hash)“ | SHA-256 lokal berechnen, Bericht abfragen. Keine Datei verlässt den Rechner. |
| „Zu VirusTotal hochladen“ / „Upload to VirusTotal“ | Datei(en) nach ausdrücklicher Bestätigung hochladen und Analyse abwarten. |

Zielplattformen:

| Plattform       | Dateimanager                     | Phase |
|-----------------|----------------------------------|-------|
| Windows 10/11   | Explorer                         | 1     |
| Ubuntu (GNOME)  | Nautilus („Dateien“)             | 1     |
| Pop!_OS 24.04+  | COSMIC Files                     | 1     |
| Pop!_OS 22.04   | Nautilus                         | 1     |
| macOS           | Finder                           | später |

## 2. Rahmenbedingungen

### 2.1 VirusTotal API (v3)

- Der API-Key wird vom Nutzer gestellt und im Credential-Speicher des Betriebssystems
  abgelegt (Windows Credential Manager, Secret Service/GNOME Keyring, später macOS Keychain).
  Er erscheint nie in Konfigurationsdateien, Logs oder Kommandozeilen.
- Public API: 4 Anfragen/Minute, 500/Tag. Das Programm hält das Limit selbst ein
  (Token-Bucket, konfigurierbar für Premium-Keys) und behandelt `429 QuotaExceededError` sauber.
- **Nutzungsbedingungen:** Die Public API darf nicht in kommerziellen Produkten oder
  Diensten verwendet werden. Unsere Softwarelizenz erlaubt kommerzielle Nutzung, aber wer
  das Programm kommerziell einsetzt, braucht einen Premium-Key. Das steht deutlich im README
  und im Einrichtungsdialog.
- Endpunkte:
  - `GET /api/v3/files/{sha256}`: Bericht; `404 NotFoundError` heißt „unbekannt“.
  - `POST /api/v3/files`: Upload bis 32 MB.
  - `GET /api/v3/files/upload_url` + `POST <url>`: Upload 32 MB – 650 MB.
  - `GET /api/v3/analyses/{id}`: Analyse abfragen (Polling mit Backoff).
  - Dateien > 650 MB werden übersprungen und im Ergebnis als solche markiert.

### 2.2 Datenschutz beim Upload

Hochgeladene Dateien sind für zahlende VirusTotal-Kunden einsehbar. Vor **jedem** Upload
zeigt das Programm einen Bestätigungsdialog mit dieser Warnung und der Liste der Dateien.
Es gibt keine Option „nicht mehr fragen“.

## 3. Ablauf und Benutzeroberfläche

### 3.1 Einzelne Datei(en)

1. Hash: Fenster öffnet sich mit Fortschritt, danach Ergebnistabelle.
2. Upload: Bestätigungsdialog → Upload → Analyse abwarten → Ergebnistabelle.

### 3.2 Ordner – Assistent

Ordner (oder eine Auswahl, die Ordner enthält) führen durch einen Assistenten:

1. **Umfang**: Unterordner einbeziehen (ja/nein), versteckte Dateien (ja/nein),
   Symlinks folgen (Standard: nein), Obergrenze Dateianzahl und Dateigröße.
2. **Übersicht**: Anzahl Dateien, Gesamtgröße, geschätzte Dauer anhand des Rate-Limits.
   Start oder Zurück.
3. **Hash-Phase**: Fortschritt pro Datei, Abbrechen jederzeit möglich, Zwischenergebnisse
   bleiben erhalten.
4. **Unbekannte Dateien**: Liste mit Checkboxen, darüber der Datenschutzhinweis (2.2).
   Anfangs ist keine Datei angehakt; der Nutzer wählt, welche hochgeladen werden – oder keine. Der Knopf
   „N Dateien hochladen“ ist die Bestätigung; ein zweiter Dialog entfällt.
5. **Upload-Phase**: Fortschritt, Abbrechen. Ein laufender Upload wird zu Ende
   gesendet; der Abbruch greift danach. Das Hashen bricht sofort ab.
6. **Ergebnis**: siehe 3.3.

Der Befehl „Hochladen“ auf einem Ordner startet denselben Assistenten; Schritt 4 ist dann
mit allen Dateien vorbelegt, Hashes bekannter Dateien werden trotzdem zuerst geprüft, um
Kontingent zu sparen (abschaltbar).

### 3.3 Ergebnisdarstellung

Ein natives Fenster (egui/eframe):

- Tabelle: Datei, Status, Erkennungen (z. B. `3 / 72`), Link zur VirusTotal-Seite.
- Status: sauber · verdächtig · bösartig · unbekannt · übersprungen · Fehler – farbig und
  mit Symbol (nicht nur Farbe, wegen Barrierefreiheit).
- Filter „nur Auffällige“, Export als CSV/JSON (in die Zwischenablage).
- Optional: Systembenachrichtigung am Ende, wenn das Fenster nicht im Vordergrund ist.

### 3.4 Mehrfachauswahl und Einzelinstanz

Explorer startet bei Mehrfachauswahl je nach Registrierung einen Prozess **pro Datei**.
Deshalb läuft `vt-scan` als Einzelinstanz:

- Der erste Prozess öffnet einen lokalen IPC-Kanal (Named Pipe unter Windows,
  Unix-Socket im `$XDG_RUNTIME_DIR` unter Linux, pro Benutzer).
- Weitere Prozesse schicken ihre Pfade dorthin und beenden sich.
- Der erste Prozess sammelt Pfade in einem kurzen Zeitfenster (300 ms nach dem letzten
  Eingang, höchstens 5 s) und öffnet ein gemeinsames Fenster. Hash- und Upload-Aufrufe werden getrennt
  gebündelt.
- Das IPC-Nachrichtenformat ist versioniert und wird gefuzzt.

### 3.5 Sprache

Deutsch und Englisch über Fluent (`fluent-bundle`). Sprache aus der Systemeinstellung
(`sys-locale`), Fallback Englisch, in den Einstellungen überschreibbar.

## 4. Kontextmenü-Integration

### 4.1 Windows

- Phase 1: klassisches Menü über `HKCU\Software\Classes\*\shell\…` und
  `…\Directory\shell\…`. Keine Adminrechte nötig. Unter Windows 11 erscheinen die Einträge
  unter „Weitere Optionen anzeigen“.
- Später (optional): Eintrag im neuen Windows-11-Menü über `IExplorerCommand` und ein
  Sparse-Package. Das erfordert ein Code-Signing-Zertifikat (siehe offene Punkte).

### 4.2 Ubuntu / Pop!_OS 22.04 – Nautilus

- Standard: Skripte unter `~/.local/share/nautilus/scripts/`. Erscheinen im Untermenü
  „Skripte“. Nautilus übergibt alle markierten Dateien in einem Aufruf.
- Wenn `python3-nautilus` installiert ist: eine kleine `nautilus-python`-Erweiterung, die
  die Befehle direkt ins Kontextmenü setzt und nur `vt-scan` aufruft.

### 4.3 Pop!_OS 24.04+ – COSMIC Files

- COSMIC Files unterstützt seit April 2026 benutzerdefinierte Kontextaktionen
  (pop-os/cosmic-files#1728) in
  `~/.config/cosmic/com.system76.CosmicFiles/v1/context_actions` (RON-Liste).
- Unsere Einträge: `selection: Any`, `steps: ["'<Pfad>/vt-scan' hash --gui %F"]` bzw. `upload`.
  `%F` übergibt alle markierten Pfade in einem Aufruf.
- Die Datei kann Einträge des Nutzers enthalten. `vt-scan install/uninstall` liest sie,
  ändert nur die eigenen Einträge und schreibt atomar zurück. Der Parser wird gefuzzt.
- Das Format ist noch nicht offiziell dokumentiert (pop-os/cosmic-files#2083); wir
  beobachten Änderungen.

### 4.4 Registrierung

`vt-scan install` / `vt-scan uninstall` tragen die Menüs für den aktuellen Benutzer ein bzw.
aus. Der Installer ruft das auf; es geht auch manuell.

## 5. Architektur

Cargo-Workspace:

| Crate            | Inhalt                                                                  | OS-abhängig |
|------------------|-------------------------------------------------------------------------|-------------|
| `vt-core`        | Datenmodell, SHA-256, Dateisammlung, Rate-Limiter, Ablaufsteuerung (Zustandsautomat) | nein |
| `vt-api`         | VirusTotal-v3-Client hinter einem Trait (`ureq` + `rustls`, blockierend in Worker-Threads) | nein |
| `vt-integration` | Kontextmenü, Credential-Speicher, IPC – je Plattform hinter Traits      | ja |
| `vt-scan`        | Binary: CLI (`clap`), GUI (egui), i18n, Verdrahtung                     | gering |

Leitlinien:

- Kein `tokio`: blockierende HTTP-Aufrufe in Worker-Threads, Kommunikation mit der GUI über
  Kanäle. Weniger Abhängigkeiten, einfacher zu testen.
- Alle Effekte (Netz, Dateisystem, Registry, Keyring, Uhr) hinter Traits, damit die Logik
  vollständig ohne echtes System getestet werden kann.
- `#![forbid(unsafe_code)]` in allen Crates außer, falls nötig, der Windows-COM-Integration.
- Clippy: `pedantic` als Fehler, zusätzlich u. a. `unwrap_used`, `expect_used`, `panic`.

## 6. Qualitätssicherung

| Maßnahme                    | Werkzeug                                   | Wann |
|-----------------------------|--------------------------------------------|------|
| Formatierung                | `rustfmt`                                  | jeder Push |
| Lints                       | `clippy -D warnings` mit `pedantic`        | jeder Push, Linux + Windows |
| Unit- und Integrationstests | `cargo test`                               | jeder Push, Linux + Windows |
| 100 % Zeilen- und Branch-Coverage | `cargo +nightly llvm-cov --branch` + `scripts/check-coverage.sh` | jeder Push, Linux + Windows |
| Mutation Testing            | `cargo-mutants` (PR: nur Diff; wöchentlich: alles) | PR / wöchentlich |
| Fuzzing                     | `cargo-fuzz` (Hash-Parser, API-JSON, COSMIC-RON, IPC, CLI) | Kurzlauf pro Push, lang wöchentlich |
| Property-Tests              | `proptest`                                 | in `cargo test` |
| HTTP-Attrappe               | `wiremock`/lokaler Testserver, keine echten API-Aufrufe in CI | in `cargo test` |
| GUI-Tests                   | `egui_kittest` (headless)                  | in `cargo test` |
| Snapshot-Tests              | `insta` (Ausgaben, Registry-/RON-Inhalte)  | in `cargo test` |
| Abhängigkeiten              | `cargo-deny` (Lizenzen, Advisories, Quellen) | jeder Push |
| Ungenutzte Abhängigkeiten   | `cargo-machete`                            | jeder Push |
| Rechtschreibung             | `typos`                                    | jeder Push |
| MSRV                        | Build mit `rust-version`                   | jeder Push |

Code, der direkt OS-APIs aufruft, wird auf dem jeweiligen CI-Runner real getestet
(Registry-Schreibzugriff unter `HKCU` in einem Testschlüssel, Dateien in temporären
Verzeichnissen). Was sich nachweislich nicht in Tests ausführen lässt (z. B. `main`),
bleibt minimal und wird mit `#[coverage(off)]` markiert; jede solche Stelle wird im Review
begründet.

## 7. Lizenz

`MIT OR Apache-2.0` (Rust-üblich). Beide Lizenzen: keine Gewährleistung, keine Haftung,
private und kommerzielle Nutzung erlaubt, kein Copyleft. `cargo-deny` lässt nur
kompatible Lizenzen der Abhängigkeiten zu (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode,
MPL-2.0 nur als unveränderte Abhängigkeit, BSL-1.0). Die eingebetteten Schriften von egui
stehen unter OFL-1.1 und der Ubuntu Font Licence; beide gelten nur für die Schriften und
verlangen, ihre Lizenztexte mitzuliefern. Die Installer (M4) enthalten deshalb eine Datei
mit den Lizenzhinweisen aller Abhängigkeiten. Hinweis „nicht mit VirusTotal verbunden“ und
Verweis auf die VirusTotal-Nutzungsbedingungen im README.

## 8. Installer und Verteilung

- **Windows:** MSI, gebaut mit WiX 5 aus `packaging/windows/vt-scan.wxs`. Installation
  pro Benutzer (`Scope="perUser"`) nach `%LOCALAPPDATA%\Programs\vt-scan`, ohne
  Adminrechte, mit Eintrag im Benutzer-`PATH`. Benutzerdefinierte Aktionen rufen nach
  dem Kopieren `vt-scan-gui.exe install` und vor dem Entfernen
  `vt-scan-gui.exe uninstall` auf. Bei einem Update bleibt das Menü stehen.
  WiX 6 verlangt eine Wartungsgebühr für Organisationen mit Einnahmen; WiX 5 (MS-RL)
  nicht, und das gebaute MSI ist von der WiX-Lizenz nicht betroffen.
  `cargo-wix` unterstützt nur WiX 3 und wird deshalb nicht verwendet.
- **Linux:** `.deb` über `cargo-deb`, gebaut auf Ubuntu 22.04. So passt die
  glibc-Anforderung zu Ubuntu und Pop!_OS ab 22.04. Inhalt: `/usr/bin/vt-scan`,
  `/usr/bin/vt-scan-gui`, die Dokumentation mit Lizenzhinweisen und
  `/etc/xdg/autostart/vt-scan-menu.desktop`. Dieser Autostart-Eintrag ruft bei der
  Anmeldung `vt-scan install --once` auf. So bekommt jeder Benutzer das Menü, ohne dass
  das Paket in Home-Verzeichnisse schreibt. `--once` tut nichts mehr, sobald der Benutzer
  installiert oder deinstalliert hat (Markierung in `~/.local/state/vt-scan/`).
  Ein entferntes Menü kommt also nicht wieder. Paketskripte können die Einträge in den
  Home-Verzeichnissen nicht entfernen; vor `apt remove` ist `vt-scan uninstall` nötig.
- **Lizenzhinweise:** `cargo about` erzeugt `THIRD-PARTY-LICENSES.txt` mit den
  Lizenztexten aller Abhängigkeiten, auch denen der eingebetteten Schriften. Beide Pakete
  liefern die Datei mit.
- **Tests:** Der Workflow „Packages“ baut beide Pakete bei jedem Push, prüft das `.deb`
  mit lintian und installiert beide: `scripts/test-deb.sh` simuliert eine Anmeldung mit
  Nautilus, `scripts/test-msi.ps1` prüft Dateien, `PATH` und Registry und deinstalliert.
- **Release:** Ein Tag `v*` veröffentlicht beide Pakete als GitHub-Release.

## 9. Meilensteine

1. **M0 Grundgerüst**: Workspace, Lints, CI, Lizenz, Design, erster Kern (SHA-256) als
   Nachweis der Pipeline.
2. **M1 Kern + CLI**: Dateisammlung, Rate-Limiter, API-Client mit Attrappe, Hash- und
   Upload-Ablauf auf der Kommandozeile.
3. **M2 GUI + i18n + Keyring**: Assistent, Bestätigungsdialog, Ergebnisfenster.
4. **M3 Integration**: Kontextmenüs Windows/Nautilus/COSMIC, Einzelinstanz-IPC.
5. **M4 Installer**: MSI, `.deb`, Release-Workflow.
6. **M5 (optional)**: Windows-11-Menü, macOS.

## 10. Entscheidungen

- **Kommandozeile**: `vt-scan hash|upload|key`. Sie ist die erste nutzbare Oberfläche
  und dient später dem Kontextmenü als Einstieg. Texte vorerst nur Englisch; die
  Übersetzung (Fluent, de/en) kommt mit der GUI in M2. `upload` schlägt zuerst per Hash
  nach und lädt nur Unbekanntes hoch (`--always-upload` schaltet das ab); vor dem Upload
  steht immer die Datenschutz-Warnung, bestätigt interaktiv oder mit `--yes`.
- **Exit-Codes**: 0 nichts gefunden, 1 Funde, 2 Fehler, 3 nicht alle Dateien geprüft.
- **HTTP**: `ureq` 3 mit `rustls` (aws-lc-rs) und dem Zertifikatsspeicher des
  Betriebssystems, damit TLS-prüfende Firmen-Proxys funktionieren. `ureq` hängt in einer
  Endlosschleife, wenn ein Body mit fester Länge zu früh endet (Datei schrumpft während
  des Uploads); ein eigener Reader macht daraus einen Fehler.
- **Coverage pro Crate**: Jede Crate muss ihren Code mit eigenen Tests vollständig
  abdecken (`scripts/coverage.sh`). Ausnahmen (`coverage(off)`, `.cargo/mutants.toml`)
  sind auf Einzeiler beschränkt, die ein echtes Terminal oder einen echten
  Credential-Speicher brauchen, und dort begründet.

- **Name**: `vt-scan` (ohne „VirusTotal“ im Produktnamen). Beschreibung „für VirusTotal“
  und Hinweis „nicht mit VirusTotal verbunden“.
- **Pop!_OS**: 22.04 (Nautilus) und 24.04+ (COSMIC Files) werden beide unterstützt.
  `vt-scan install` erkennt vorhandene Dateimanager und registriert sich in allen.

- **Fenster (M2)**: `vt-scan hash|upload --gui [--lang de|en] <Pfade>`. egui/eframe
  0.38 (wgpu); dafür steigt die MSRV auf Rust 1.95. Aufbau nach dem Muster
  Ansicht → `Action` → `Flow` (reiner Zustandsautomat) → `Request` → Worker-Thread →
  `Msg` → `Flow`. Der Worker teilt den Rate-Limiter zwischen Abfrage und Upload, damit
  der Upload direkt nach der Abfrage das Limit einhält.
- **Einzeldateien** werden ohne Assistent sofort geprüft; der Befehl „Hochladen“ führt
  danach direkt zur Upload-Auswahl, „Hash“ zeigt das Ergebnis mit dem Angebot
  „Unbekannte Dateien hochladen…“.
- **Ergebnisliste**: auffälligste Dateien zuerst; Pfade relativ zum Ordner der Auswahl,
  der volle Pfad erscheint beim Darüberfahren.
- **Schrift**: Die Standardschrift von egui 0.38 enthält die Statussymbole (✔ ✖ ⚠ …)
  nicht; das Feature `monochrome_emoji_fonts` bindet Noto Emoji ein. Fehlende Zeichen
  lassen die Oberflächentests scheitern.
- **Übersetzung**: Fluent (`locales/en.ftl`, `locales/de.ftl`). Tests prüfen, dass beide
  Sprachen dieselben Texte haben, alle Texte fehlerfrei formatiert werden und jede im
  Code verwendete Id existiert. Die Kommandozeile bleibt vorerst Englisch.
- **Oberflächentests**: `egui_kittest` bedient das Fenster ohne Bildschirm über den
  Barrierefreiheitsbaum (AccessKit), inklusive Worker-Threads und simulierter API.
  Nur `System::show_window` (öffnet das echte Fenster) ist von Coverage und Mutanten
  ausgenommen.
- **Noch offen in der Oberfläche**: Systembenachrichtigung am Ende, Speichern statt
  Kopieren beim Export, Einstellungen (Sprache, Rate) dauerhaft speichern.

- **Kontextmenü (M3)**: `vt-scan install [--lang de|en]` und `vt-scan uninstall`,
  immer nur für den aktuellen Benutzer.
  - Windows: Verben `VtScan.Hash` und `VtScan.Upload` unter
    `HKCU\Software\Classes\*\shell` und `…\Directory\shell`, mit
    `MultiSelectModel=Player` (keine Grenze von 15 Dateien). Sie starten
    `vt-scan-gui.exe`, dasselbe Programm im GUI-Subsystem, damit kein Konsolenfenster
    aufgeht. Fehlt es, startet das Menü `vt-scan.exe`.
  - Nautilus: Gibt es `libnautilus-python.so` (Erweiterungs-API 3.0 oder 4.0), wird
    eine Python-Erweiterung geschrieben, die mit beiden APIs läuft. Sonst entsteht ein
    Skript pro Eintrag. Jede Datei trägt eine Markierungszeile. `uninstall` löscht nur
    Dateien mit dieser Zeile, `install` überschreibt keine fremden Dateien.
  - COSMIC Files: Die Konfiguration wird mit unbekannten Feldern abgelehnt und dann
    nicht verändert, damit Einstellungen einer neueren Version nicht verloren gehen.
    Geschrieben wird selbst (RON-Rohstrings, also ohne Escapes), atomar über eine
    temporäre Datei. Der Fuzzer prüft, dass alles Gelesene unverändert zurückgelesen
    wird.
  - Erkannt werden die Dateimanager über `nautilus` bzw. `cosmic-files` im `PATH`.
- **Einzelinstanz (M3)**: Der erste Prozess eines Befehls (`hash` bzw. `upload`) lauscht
  auf einem lokalen Socket. Unter Linux liegt er in `$XDG_RUNTIME_DIR` (ohne diese
  Variable gibt es keine Bündelung), unter Windows ist es eine Named Pipe
  `vt-scan-<Domäne>-<Benutzer>-<Befehl>`. Weitere Prozesse schicken ihre Pfade und
  warten auf eine Bestätigung. Der erste sammelt, bis 300 ms lang nichts kommt,
  höchstens 5 s. Jeder Fehler führt zu einem eigenen Fenster statt zu verlorenen Pfaden.
  Rahmenformat: `VTS1`, Länge, Anzahl, je Pfad Länge und Bytes (UTF-16 unter Windows),
  höchstens 16 MiB; gefuzzt.
  - Andere Benutzer (Windows): Die Standard-Zugriffsrechte einer Named Pipe geben
    anderen Benutzern nur Lesezugriff. Sie können also keine Pfade in ein offenes
    Fenster schicken. Sie könnten aber eine Pipe mit dem Namen zuerst anlegen und so
    Pfade abfangen. Deshalb prüft jeder weitere Prozess, ob der Server-Prozess der Pipe
    demselben Benutzer gehört (`sysinfo`); sonst öffnet er ein eigenes Fenster.
  - Bekannte Grenze: Named Pipes haben unter Windows keine Zeitlimits. Ein Prozess
    desselben Benutzers, der sich verbindet und nichts schickt, hält den ersten auf.

### Ergebnisse des Code-Audits vor v0.1.0

- CSV-Export: Felder, die mit `=`, `+`, `-`, `@`, Tab oder CR beginnen, bekommen ein
  führendes `'`, damit Tabellenprogramme sie nicht als Formel ausführen.
- Upload-Auswahl: Anfangs ist nichts angehakt.
- Terminal: Steuerzeichen in Dateinamen und Meldungen erscheinen als Escape
  (`\u{1b}`), damit sie das Terminal nicht steuern.
- Upload-URL: Nur eine Adresse auf dem Server der API wird angenommen, sonst würde
  der API-Key an einen fremden Server gehen. `http` wird zu `https`.
- API-Key: genau 64 Hex-Zeichen; der Speicher wird beim Freigeben überschrieben
  (`zeroize`). Kopien in Eingabefeldern und Systempuffern erfasst das nicht.
- Exit-Code 3 auch bei Dateien, die VirusTotal nicht kennt: Niemand hat sie geprüft.
- Große Uploads zählen zwei Anfragen (Upload-URL und Upload) im Anfragelimit.
- Ergebnisse von Uploads werden nicht unter dem vorher berechneten Hash
  zwischengespeichert, denn die Datei kann sich inzwischen geändert haben.
- Kontextmenü: Programmpfade mit `%` werden abgelehnt (Platzhalter). Eine
  COSMIC-Konfiguration hinter einem Symlink wird über den Link geschrieben.
- `vt-scan-gui` zeigt Fehler unter Windows in einem Dialog, wenn keine Konsole da ist.
- CI: Actions auf Commit-SHAs festgelegt, Werkzeuge auf Versionen, Dependabot für
  Actions und Cargo; Releases mit `SHA256SUMS` und Build-Provenance.

## 11. Offene Punkte

- **Code-Signing**: Ohne Zertifikat warnt Windows SmartScreen beim MSI; für das
  Windows-11-Menü ist Signierung Pflicht. Wird später geklärt; bis dahin unsigniert
  und nur klassisches Kontextmenü.
