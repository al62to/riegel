#!/bin/sh
# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
#
# Laesst alle Testsuiten laufen und nennt je Suite das Ergebnis (AP-SEC8a). Aufruf: werkzeuge/alle_tests.sh
# Braucht die Umgebung von `werkzeuge/installieren` (oder die alte in werkzeuge/venv-ash).
HIER=$(cd "$(dirname "$0")" && pwd)
BASIS=$(dirname "$HIER")
if [ -n "$SICHERHEIT_HOME" ]; then W="$SICHERHEIT_HOME"; elif [ -x "$HOME/.sicherheit-werkzeug/venv-ash/bin/python" ]; then W="$HOME/.sicherheit-werkzeug"; else W="$HIER"; fi
PY="$W/venv-ash/bin/python"
[ -x "$PY" ] || { echo "Zuerst werkzeuge/installieren ausfuehren." >&2; exit 5; }
FEHLER=0
# AP-SEC14e Teil A: kein pycache. -I ignoriert PYTHON*-Variablen, darum zusaetzlich -B bei jedem Aufruf.
PYTHONDONTWRITEBYTECODE=1; export PYTHONDONTWRITEBYTECODE
PYC_LISTE="import os, sys; print(chr(10).join(sorted(os.path.join(r, d) for r, ds, _ in os.walk(sys.argv[1]) for d in ds if d == '__pycache__')))"
PYC_VORHER=$("$PY" -I -B -B -c "$PYC_LISTE" "$BASIS" 2>&1)
# AP-SEC13a Teil B: Belegt-Zettel und Warteliste des Rechners (nur Zeitstempel und Pruefsumme, nie der Inhalt) vorher und nachher
ABDRUCK="import sys; sys.path.insert(0, sys.argv[1]); import test_wege; print(test_wege.zettel_abdruck())"
ZETTEL_VORHER=$("$PY" -I -B -c "$ABDRUCK" "$HIER" 2>&1)
# AP-SEC13b Teil C1: kein Temp-Ordner der Tests (riegel_test_*) bleibt liegen; gezaehlt werden nur neue Ordner
TEMP_LISTE="import os, tempfile; print(' '.join(sorted(d for d in os.listdir(tempfile.gettempdir()) if d.startswith('riegel_test_'))))"
TEMP_VORHER=$("$PY" -I -B -c "$TEMP_LISTE" 2>&1)
for T in plugins/app/test_app.py plugins/app/test_ios.py plugins/app/test_leicht.py plugins/aussen/test_aussen.py \
         plugins/bericht_vorlage/test_bauen.py plugins/github/test_github.py plugins/ki/test_angriff_lauf.py \
         plugins/ki/test_ki_stellen.py plugins/ki/test_kontrollen.py plugins/ki/test_lokal.py plugins/ki/test_steckbrief.py \
         werkzeuge/test_einordnung.py werkzeuge/test_pruefen.py werkzeuge/test_quellen.py werkzeuge/test_stelle.py \
         werkzeuge/test_wege.py werkzeuge/test_installieren.py werkzeuge/test_werkzeugstatus.py werkzeuge/test_bericht_teile.py werkzeuge/test_sprache.py werkzeuge/test_aufgaben.py werkzeuge/test_regelsaetze.py werkzeuge/test_dockerdateien.py verteilung/test_verteilung.py\
         werkzeuge/test_opengrep_erklaerung.py werkzeuge/test_nur_debug.py werkzeuge/test_fehlalarme.py werkzeuge/test_oeffentlich.py werkzeuge/test_mac_warten.py; do
  [ -f "$BASIS/$T" ] || continue
  R=$(cd "$BASIS/$(dirname "$T")" && "$PY" -I -B "$(basename "$T")" 2>&1 | tail -3 | tr '\n' ' ')
  case "$R" in *OK*) printf '%s: OK\n' "$T";; *) printf '%s: FEHLER %s\n' "$T" "$R"; FEHLER=1;; esac
done
ZETTEL_NACHHER=$("$PY" -I -B -c "$ABDRUCK" "$HIER" 2>&1)
if [ "$ZETTEL_VORHER" = "$ZETTEL_NACHHER" ]; then echo "Belegt-Zettel des Rechners: unberuehrt"; else echo "Belegt-Zettel des Rechners: VERAENDERT (FEHLER)"; FEHLER=1; fi
TEMP_NEU=$("$PY" -I -B -c "import sys; v = set(sys.argv[1].split()); print(' '.join(d for d in sys.argv[2].split() if d not in v))" "$TEMP_VORHER" "$("$PY" -I -B -c "$TEMP_LISTE" 2>&1)")
if [ -z "$TEMP_NEU" ]; then echo "Temp-Ordner der Tests: keiner uebrig"; else echo "Temp-Ordner der Tests: UEBRIG (FEHLER): $TEMP_NEU"; FEHLER=1; fi
# AP-SEC14e Teil A: nur die waehrend des Laufs neu entstandenen __pycache__-Ordner loeschen; bestehende bleiben
PYC_NEU=$("$PY" -I -B -c "import sys; v = set(sys.argv[1].splitlines()); print(chr(10).join(d for d in sys.argv[2].splitlines() if d and d not in v))" "$PYC_VORHER" "$("$PY" -I -B -c "$PYC_LISTE" "$BASIS" 2>&1)")
if [ -n "$PYC_NEU" ]; then
  printf '%s\n' "$PYC_NEU" | while IFS= read -r D; do [ -d "$D" ] && rm -rf -- "$D"; done
  echo "pycache: neu entstandene Ordner geloescht"
else
  echo "pycache: keiner neu entstanden"
fi
exit $FEHLER
