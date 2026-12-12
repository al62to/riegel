# konfig

- `standard_einordnung.yaml`: Regeln, die bekannten Lärm automatisch als "kein Befund" einordnen (mit Begründung im Bericht).
- `bekannte_fehlalarme.yaml`: GuardDog-Funde, die ein Mensch geprüft und für harmlos befunden hat. Ein Eintrag gilt nur, wenn Paket, Version, Prüfsumme, Regeln und Fundstellen genau passen; sonst erscheint der Fund normal mit dem Hinweis „bitte neu prüfen“. Einträge mit `art: datei` gelten für Funde von Betterleaks und Opengrep: Werkzeug, Regel, SHA-256 der Datei und Zeile müssen genau passen.
- `beispiel-app.yaml`: Beispiel einer Einstellungsdatei mit erfundenen Werten. Kopieren nach `konfig/<name>.yaml` und anpassen.
- `beispiel-app.yaml` zeigt auch `abhaengigkeiten_auslassen`: Ordner, die nur die Abhängigkeitsprüfung auslässt (Grund ist Pflicht, Funde darin gelten als akzeptiert, nie als behoben).
- `betterleaks_lauf.toml`: Einstellung für Betterleaks (Standardregeln, Build-Ordner ausgelassen).

Eigene Einstellungsdateien (`konfig/<name>.yaml`) sind in `.gitignore` eingetragen und bleiben bei dir. Keine Schlüssel in diese Dateien schreiben.

*(EN)* `beispiel-app.yaml` is an example settings file with made-up values; copy it to `konfig/<name>.yaml`. Your own settings files are git-ignored. Never put keys in them.
