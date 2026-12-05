# werkzeuge

versionen.md: Werkzeug, Version, Quelle, Lizenz, Pruefsumme. Nur feste Versionen.
pruefsummen.txt: feste Pruefsummen, die `pruefen` vor dem Einsatz von testssl.sh, bundletool, Betterleaks
(Bundle) und MobSF (Digest) prueft.
ANLEITUNG.md: Kurzanleitung (Deutsch).

installieren: richtet das Werkzeug mit einem Befehl ein: ohne Docker, ohne sudo, alles in einem Benutzerordner
(`~/.sicherheit-werkzeug`). Prueft Voraussetzungen, laedt die festen Versionen fuer macOS und Linux (arm64, x86_64) und
prueft jede Datei gegen `pruefsummen_alle.txt`; Python-Pakete mit Hash gesperrt (`anforderungen/`). Wiederholbar.
deinstallieren: entfernt nur diesen Benutzerordner. Windows nur ueber WSL2. Tests: `python3 -I werkzeuge/test_installieren.py`.

pruefen: ein Befehl fuer ein ganzes Projekt, z. B. `werkzeuge/pruefen beispiel-app --downloads ~/Downloads`
(Hilfe: `--help`, nur Teile: `--teile code,aussen,app`). Ganz ohne KI, kein Wochenlimit.
- code: frische flache Kopien von main nach roh/<projekt>/, ASH mit Betterleaks, OSV-Scanner (eigene Plugins),
  zizmor und Opengrep; danach GuardDog und hadolint (Dockerfiles, nur wenn es welche gibt).
- aussen: Websites und Server nur passiv (plugins/aussen), nur mit `eigene_domains_bestaetigt: true`.
- app: MobSF ohne Netz und Betterleaks ueber das Bundle, nur wenn sich der Fingerabdruck des Release
  geaendert hat (plugins/app). Ohne Docker: Grundstufe ohne MobSF (Manifest, Geheimnisse, Bibliotheken; iPhone-Pruefung).
  PDF nur mit Chrome oder Chromium, die HTML-Datei kommt immer.
Gradle-Lockfiles mit eigenem Namen (`*.lockfile` im Gradle-Format) gibt das OSV-Plugin ausdruecklich weiter; je Fund
stehen die Konfigurationen dabei, der Anhang listet alle gelesenen Abhaengigkeitsdateien (AP-SEC13a).
Gleicht mit berichte/<projekt>/befunde.json ab und schreibt Bericht (MD, HTML, PDF) und Weitergabe-Datei
(`Befunde_<Kurzname>_Gesamtlauf_<Datum>.md`, beim Teil-Lauf `_Teil-Lauf_` und `_teil-<teile>` in allen Namen, ohne Note)
nach berichte/<projekt>/. Danach wird roh/<projekt>/ geloescht. Belegt-Zettel und Warteliste nur, wenn eingeschaltet
(`--belegt-ordner` oder `konfig/lokal.yaml`, siehe ANLEITUNG „Gemeinsamer Rechner“).

mac_warten.py: wartet ruhig auf den Mac (eigene Zeile mit PID in der Warteliste) und startet dann einen Befehl.

Tests: `werkzeuge/venv-ash/bin/python -I werkzeuge/test_pruefen.py`.

`werkzeugstatus.py` (kein stiller Ausfall: je Werkzeug gelaufen, übersprungen, ausgefallen; bei Ausfall „unvollständig“ in Note und Bericht),
Stufe (Grundstufe, volle Stufe) im Bericht und am Ende von `installieren`, PDF mit unsichtbarem Chrome. Skill, Plugin und Gemini-Erweiterung: `verteilung/`.
Tests: `python3 -I werkzeuge/test_werkzeugstatus.py`, `werkzeuge/alle_tests.sh`.
