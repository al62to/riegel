# ASH-Plugins: Betterleaks und OSV-Scanner

Kleines Python-Paket `sicherheit_ash_plugins` (Lizenz von Riegel, Copyright 2026 Ali Tonc, siehe `NOTICE`).
Es ergänzt den Automated Security Helper (ASH, v3.8.0) um zwei Scanner, die ASH selbst nicht kennt.

## betterleaks
- Ruft das festgenagelte `betterleaks` aus dem PATH auf: `dir`-Modus, immer `--redact=100`, nie `--validation`
  (kein Schlüssel geht an einen Anbieter).
- Im ASH-Ergebnis stehen nur Datei, Zeile, Art (Regel) und Schwere (nach Vertrauen: hoch, mittel, niedrig), nie der Wert.
- Rohausgabe mit Rechten 600 in einem Ordner mit Rechten 700, wird gleich nach dem Einlesen gelöscht.
- Ignorier-Dateien und `betterleaks:allow`-Kommentare des geprüften Repos werden nicht beachtet
  (Option `repo_ausnahmen_beachten`). Eigene Konfig nur vom Betreiber (`config_datei`).

## osv-scanner
- `osv-scanner scan source -r --no-ignore`, JSON, in SARIF umgesetzt: Paket, Version, Meldung, Schwere (CVSS), behobene Version.
- **Festgelegt** (Sperrdatei oder `paket==version`): Befund, Schwere nach CVSS.
- **Nur beim Auflösen angenommen** (nicht festgelegte Anforderungen, Abhängigkeiten ohne Sperre): Hinweis (INFO) mit
  dem Vermerk „angenommene Version, nicht belegt“.
- Netz: nur Paketnamen und Versionen an osv.dev und deps.dev.

## Benutzen

    PATH=<ordner mit betterleaks und osv-scanner>:$PATH PYTHONPATH=<dieser Ordner> \
      ash scan --mode local --source-dir PROJEKT --output-dir AUSGABE \
      --ash-plugin-modules sicherheit_ash_plugins --scanners betterleaks,osv-scanner

Wichtig: Immer `--output-dir` außerhalb des geprüften Ordners angeben. Ohne diese Angabe legt ASH
`.ash/ash_output/` im geprüften Ordner an (geprüft am 02.12.2026).

## Tests

    PATH=<bin>:<venv-ash/bin>:$PATH PYTHONPATH=. <venv-ash>/bin/python -m unittest -v tests.test_plugins

Nur erfundene, öffentlich dokumentierte Beispielwerte (Stripe-Testschlüssel aus der Stripe-Doku, AWS-Beispielschlüssel,
alte Paketversionen `requests` 2.19.0 und `lodash` 4.17.4); sie werden erst zur Laufzeit zusammengesetzt.
