### Texte des Fensters auf Deutsch. Die Ids müssen zu en.ftl passen.

-virustotal = VirusTotal

files = { $count ->
    [one] { $count } Datei
   *[other] { $count } Dateien
}
close = Schließen
next = Weiter
back = Zurück
start = Starten
cancel = Abbrechen
cancelling = Wird abgebrochen…

key-title = { -virustotal }-API-Key
key-explain = vt-scan braucht deinen persönlichen API-Key von { -virustotal }. Er wird im Anmeldeinformationsspeicher deines Systems abgelegt.
key-link = API-Key bei { -virustotal } abrufen
key-label = API-Key
key-save = Speichern und weiter
key-invalid = Ein API-Key besteht aus genau 64 Zeichen 0–9 und a–f.
key-store-error = Der Anmeldeinformationsspeicher ist nicht verfügbar: { $error }

scope-title = Welche Dateien?
scope-selection = { $count ->
    [one] Ein Eintrag ausgewählt.
   *[other] { $count } Einträge ausgewählt.
}
scope-recursive = Unterordner einbeziehen
scope-hidden = Versteckte Dateien einbeziehen
scope-symlinks = Symbolischen Links folgen
scope-max-files = Höchstens so viele Dateien
scope-max-size = Dateien überspringen größer als
scope-max-size-hint = Bei 0 MB werden Dateien jeder Größe geprüft.

collecting = Dateien werden gesammelt…

overview-title = Übersicht
overview-files = { $count ->
    [one] Eine Datei, { $size }.
   *[other] { $count } Dateien, zusammen { $size }.
}
overview-estimate = { $minutes ->
    [one] Die Prüfung dauert etwa eine Minute.
   *[other] Die Prüfung dauert etwa { $minutes } Minuten.
}
overview-quota = Die kostenlose Public API erlaubt { $max } Abfragen pro Tag. Eventuell können heute nicht alle Dateien geprüft werden.
skipped-files = { $count ->
    [one] Eine Datei wird übersprungen.
   *[other] { $count } Dateien werden übersprungen.
}
truncated = Nur die ersten { $max } Dateien werden geprüft.

checking-title = Dateien werden geprüft
uploading-title = Dateien werden hochgeladen
progress = { $done } / { $total }
step-hashing = Hash von { $name } wird berechnet
step-querying = { $name } wird abgefragt
step-uploading = { $name } wird hochgeladen
step-analysing = Warte auf die Analyse von { $name }
waiting = Warte { $seconds } s wegen des Anfragelimits der API.

choose-title = Unbekannte Dateien hochladen?
choose-explain = { $count ->
    [one] { -virustotal } kennt eine Datei nicht. Wähle, ob sie hochgeladen werden soll.
   *[other] { -virustotal } kennt { $count } Dateien nicht. Wähle, welche hochgeladen werden sollen.
}
upload-warning = Hochgeladene Dateien und ihre Namen können von Kunden von { -virustotal } eingesehen und heruntergeladen werden. Lade keine vertraulichen oder persönlichen Dateien hoch.
select-all = Alle auswählen
select-none = Keine auswählen
upload = { $count ->
    [one] Eine Datei hochladen
   *[other] { $count } Dateien hochladen
}
skip-upload = Nicht hochladen

results-title = Ergebnis
only-flagged = Nur auffällige Dateien zeigen
column-status = Status
column-file = Datei
column-detections = Erkennungen
column-report = Bericht
open-report = Bericht öffnen
offer-upload = Unbekannte Dateien hochladen…
change-key = API-Key ändern
copy-csv = Als CSV kopieren
copy-json = Als JSON kopieren
too-large-hint = { $size } ist mehr, als { -virustotal } annimmt.

status-malicious = bösartig
status-suspicious = verdächtig
status-error = Fehler
status-unknown = unbekannt
status-pending = Analyse läuft
status-too-large = zu groß
status-not-checked = nicht geprüft
status-clean = sauber

stopped-cancelled = Die Prüfung wurde abgebrochen.
stopped-unauthorized = { -virustotal } hat den API-Key abgelehnt.
stopped-quota = Das Anfragekontingent des API-Keys ist aufgebraucht. Versuche es später erneut.
stopped-error = Die Prüfung wurde beendet: { $error }

## Context menu of the file manager
menu-hash = Mit { -virustotal } prüfen (Hash)
menu-upload = Zu { -virustotal } hochladen
