# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Lauftest fuer den App-Teil mit einer ERFUNDENEN Mini-App (kein Projekt, kein echter Schluessel).

Baut mit dem Android-SDK ein kleines AAB (Paket com.example.pruefung, eine exportierte Empfaenger-Klasse,
ein Doku-Beispielwert in einer Asset-Datei) in roh/_lauftest_app/, traegt sich in den Belegt-Zettel ein (wenn eingeschaltet)
und laesst pruefung_app.pruefen() wirklich laufen: Betterleaks, bundletool mit Wegwerf-Schluessel,
MobSF im Container ohne Netz, Uebersetzung, Aufraeumen. Danach wird geprueft:
  - Betterleaks findet den Beispielwert, der Wert steht in keinem Ergebnis,
  - MobSF meldet den exportierten Empfaenger,
  - nichts bleibt in roh/ liegen, der Container ist weg, colima nur gestoppt, wenn hier gestartet.

Aufruf:  werkzeuge/venv-ash/bin/python -I plugins/app/lauftest_mobsf.py
"""

import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HIER = Path(__file__).resolve().parent
BASIS = HIER.parent.parent
sys.path.insert(0, str(HIER))
sys.path.insert(0, str(BASIS / "werkzeuge"))
import pruefung_app  # noqa: E402
import pruefen  # noqa: E402

SDK = Path.home() / "Library" / "Android" / "sdk"
# Oeffentlich dokumentierter Testwert (Stripe-Dokumentation), erst zur Laufzeit zusammengesetzt.
BEISPIEL = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.pruefung">
  <application android:label="Pruefung" android:allowBackup="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/></intent-filter>
    </activity>
    <receiver android:name=".OffenerEmpfaenger" android:exported="true">
      <intent-filter><action android:name="com.example.pruefung.TEST"/></intent-filter>
    </receiver>
  </application>
</manifest>
"""
JAVA = {
    "MainActivity": "package com.example.pruefung; public class MainActivity extends android.app.Activity {}",
    "OffenerEmpfaenger": ("package com.example.pruefung; public class OffenerEmpfaenger extends android.content.BroadcastReceiver {"
                          " public void onReceive(android.content.Context c, android.content.Intent i) {} }"),
}


def neuestes(ordner: Path) -> Path:
    return sorted(p for p in ordner.iterdir() if p.is_dir())[-1]


def lauf(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise SystemExit(f"Fehler bei {cmd[0]}: {r.stderr[-400:]}")
    return r


def aab_bauen(ordner: Path) -> Path:
    bt = neuestes(SDK / "build-tools")
    jar = sorted((SDK / "platforms").glob("android-*/android.jar"))[0]
    (ordner / "src/com/example/pruefung").mkdir(parents=True)
    for name, code in JAVA.items():
        (ordner / f"src/com/example/pruefung/{name}.java").write_text(code)
    (ordner / "AndroidManifest.xml").write_text(MANIFEST)
    klassen = ordner / "klassen"
    klassen.mkdir()
    lauf(["javac", "--release", "17", "-cp", str(jar), "-d", str(klassen)]
         + [str(p) for p in (ordner / "src").rglob("*.java")])
    dex = ordner / "dex"
    dex.mkdir()
    lauf([str(bt / "d8"), "--lib", str(jar), "--output", str(dex), "--min-api", "26"]
         + [str(p) for p in klassen.rglob("*.class")])
    proto = ordner / "proto.apk"
    lauf([str(bt / "aapt2"), "link", "--proto-format", "-o", str(proto), "-I", str(jar), "--manifest",
          str(ordner / "AndroidManifest.xml"), "--min-sdk-version", "26", "--target-sdk-version", "35",
          "--version-code", "1", "--version-name", "1.0-lauftest"])
    modul = ordner / "base.zip"
    with zipfile.ZipFile(proto) as q, zipfile.ZipFile(modul, "w") as z:
        z.writestr("manifest/AndroidManifest.xml", q.read("AndroidManifest.xml"))
        z.writestr("resources.pb", q.read("resources.pb"))
        z.write(dex / "classes.dex", "dex/classes.dex")
        z.writestr("assets/einstellungen.txt", "zahlung_schluessel=" + BEISPIEL + "\n")
    aab = ordner / "lauftest.aab"
    bundletool = Path(pruefen.pruefsummen_lesen()["bundletool_pfad"])
    lauf(["java", "-jar", str(bundletool), "build-bundle", f"--modules={modul}", f"--output={aab}"])
    return aab


def main() -> int:
    ordner = BASIS / "roh" / "_lauftest_app"
    if ordner.exists():
        shutil.rmtree(ordner)
    ordner.mkdir(parents=True)
    os.chmod(ordner, 0o700)
    belegt = pruefen.Belegt(pruefen.belegt_ordner_waehlen(None), BASIS.name, "AP-SEC4b Lauftest MobSF (erfundene App)", 40)
    colima_vorher = subprocess.run(["colima", "status"], capture_output=True).returncode == 0
    try:
        bau = ordner / "bau"
        bau.mkdir()
        aab = aab_bauen(bau)
        print("Erfundenes AAB gebaut:", aab.stat().st_size, "Bytes", flush=True)
        belegt.belegen()
        konfig = {"release_bundle": {"pfad": str(aab), "version": "1.0-lauftest"}}
        berichte = ordner / "berichte"
        berichte.mkdir()
        erg = pruefung_app.pruefen(konfig, berichte, ordner / "arbeit", pruefen.pruefsummen_lesen(),
                                   BASIS / "werkzeuge" / "bin" / "betterleaks", None, "2000-01-01", "Lauftest")
        text = json.dumps(erg, ensure_ascii=False)
        pruefungen = {
            "kein Fehler": not erg["fehler"],
            "Betterleaks findet den Beispielwert": any(f["werkzeug"] == "betterleaks-bundle" for f in erg["funde"]),
            "Wert steht nirgends im Ergebnis": BEISPIEL not in text and "4eC39Hq" not in text,
            "MobSF meldet den Empfaenger": any(f["werkzeug"] == "mobsf" and "OffenerEmpfaenger" in f["datei"] for f in erg["funde"]),
            "Fingerabdruck geschrieben": (berichte / "app_fingerabdruck.json").exists(),
            "Arbeitsordner geloescht": not (ordner / "arbeit" / "app").exists(),
            "Container entfernt": "mobsf-pruefen-" not in subprocess.run(
                ["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
            if subprocess.run(["colima", "status"], capture_output=True).returncode == 0 else True,
            "colima wie vorher": (subprocess.run(["colima", "status"], capture_output=True).returncode == 0) == colima_vorher,
        }
        # Zweiter Aufruf: gleicher Fingerabdruck -> MobSF wird uebersprungen
        erg2 = pruefung_app.pruefen(konfig, berichte, ordner / "arbeit", pruefen.pruefsummen_lesen(),
                                    BASIS / "werkzeuge" / "bin" / "betterleaks", None, "2000-01-02", "Lauftest 2")
        pruefungen["zweiter Lauf erkennt unveraendert"] = bool(erg2.get("unveraendert_seit"))
        print("\nFunde (gefiltert):")
        for f in erg["funde"]:
            print(f"  {f['werkzeug']} | {f['regel']} | {f['datei']} | {f['schwere']} | {f['text'][:90]}")
        print("Zeilen:")
        for z in erg["zeilen"]:
            print("  " + " | ".join(z))
        print("Aufraeumen:", erg["aufraeumen"], "Fehler:", erg["fehler"])
        print("\nPruefungen:")
        for k, v in pruefungen.items():
            print(f"  {'OK  ' if v else 'FEHLT'} {k}")
        return 0 if all(pruefungen.values()) else 1
    finally:
        belegt.freigeben()
        shutil.rmtree(ordner, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
