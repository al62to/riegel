# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests der ASH-Plugins mit erfundenen, oeffentlich dokumentierten Beispielwerten.

Aufruf (aus dem Ordner plugins/ash, mit der Python-Umgebung von ASH):
    PATH=<werkzeuge/bin>:$PATH PYTHONPATH=. <venv-ash>/bin/python -m unittest -v tests.test_plugins

Die Tests ``LaufMitAsh`` starten ASH, Betterleaks und OSV-Scanner wirklich (OSV fragt
osv.dev und deps.dev nach Paketnamen und Versionen, also Netz noetig). Ohne die
Werkzeuge im PATH werden sie uebersprungen.

Testdaten:
- Stripe-Testschluessel aus der oeffentlichen Stripe-Dokumentation (nur Testmodus).
- AWS-Beispielschluessel aus der AWS-Dokumentation (endet auf EXAMPLE; Betterleaks
  ignoriert ihn absichtlich, das ist mitgeprueft).
- requests 2.19.0 (alt, oeffentlich bekannte Meldungen) in einer requirements.txt
  und lodash 4.17.4 in einer package-lock.json.
- AP-SEC13a: erfundene Gradle-Lockfiles (Standardname und eigener Name) mit
  jackson-databind 2.9.8 und snakeyaml 1.26 (alt, oeffentlich bekannte Meldungen).
- AP-SEC13b: erfundene kaputte Dateien: Gradle-Lockfile mit einer kaputten Zeile und zwei
  zusammengeklebten Eintraegen (snakeyaml 1.26 steht im zweiten), Lockfile mit nur kaputten
  Zeilen, unlesbare package-lock.json.
  Ohne Netz: Attrappe einer OSV-Ausgabe mit erfundenem Paket.
Die Werte werden erst zur Laufzeit zusammengesetzt, damit im Repo kein
schluesselaehnlicher Text steht.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from sicherheit_ash_plugins.betterleaks_scanner import betterleaks_zu_sarif
from sicherheit_ash_plugins.osv_scanner import (
    VERMERK_ANGENOMMEN,
    _behoben_ab,
    abhaengigkeiten_liste,
    REGEL_FEHLERHAFT,
    abhaengigkeiten_gesamt,
    lockfile_typ,
    eigene_gradle_lockfiles,
    fehlerhaft_ergebnisse,
    gradle_bereinigt,
    gradle_konfigurationen,
    gradle_lesen,
    gradle_lockfiles,
    osv_protokoll_lesen,
    zusammengeklebt_trennen,
    ist_bau_konfiguration,
    nur_bauen,
    osv_zu_sarif,
    requirements_zeilen,
    schwere_aus_cvss,
)

# Oeffentliche Doku-Beispielwerte, in Teilen.
STRIPE_DOKU_TESTWERT = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
AWS_DOKU_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
AWS_DOKU_GEHEIM = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
MERKWERT = "NIE-IM-BERICHT-" + "7f3a"

LODASH_LOCK = {
    "name": "beispiel",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {"name": "beispiel", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}},
        "node_modules/lodash": {
            "version": "4.17.4",
            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",
        },
    },
}


GRADLE_STANDARD_TEXT = (
    "# This is a Gradle generated file for dependency locking.\n"
    "com.fasterxml.jackson.core:jackson-databind:2.9.8=debugRuntimeClasspath,releaseRuntimeClasspath\n"
    "org.yaml:snakeyaml:1.26=kotlinCompilerClasspath\n"
    "empty=\n"
)
GRADLE_EIGEN_TEXT = (
    "# This is a Gradle generated file for dependency locking.\n"
    "org.yaml:snakeyaml:1.26=kotlinCompilerPluginClasspath,swiftExportClasspathResolvable\n"
    "empty=annotationProcessor\n"
)

# AP-SEC13b: erfundene kaputte Dateien
GRADLE_KAPUTT_TEXT = (
    "# This is a Gradle generated file for dependency locking.\n"
    "org.example.erfunden:sauber:1.0.0=releaseRuntimeClasspath\n"
    "org.example.erfunden:ohne-version=releaseRuntimeClasspath\n"
    "org.example.erfunden:vorn:2.0.0=debugRuntimeClasspath,releaseRuntimeClasspathorg.yaml:snakeyaml:1.26=releaseRuntimeClasspath\n"
    "empty=\n"
)
GRADLE_NUR_KAPUTT_TEXT = (
    "# This is a Gradle generated file for dependency locking.\n"
    "org.example.erfunden:alpha\n"
    "das ist keine Paketzeile\n"
)
PACKAGE_LOCK_KAPUTT = '{ "name": "erfunden", "lockfileVersion": 3, "packages": { "": {}, "node_modules/x": {"version": "1.0.0"'


def testprojekt(ordner: Path) -> Path:
    (ordner / "app").mkdir(parents=True)
    (ordner / "web").mkdir()
    (ordner / "app" / "einstellungen.py").write_text(
        "# Erfundene Testdatei mit oeffentlichen Doku-Beispielwerten\n"
        f'AWS_ID = "{AWS_DOKU_ID}"\n'
        f'AWS_GEHEIM = "{AWS_DOKU_GEHEIM}"\n'
        f'ZAHLUNG = "{STRIPE_DOKU_TESTWERT}"\n',
        encoding="utf-8",
    )
    (ordner / "app" / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (ordner / "web" / "package-lock.json").write_text(json.dumps(LODASH_LOCK), encoding="utf-8")
    (ordner / "android").mkdir()
    (ordner / "android" / "gradle.lockfile").write_text(GRADLE_STANDARD_TEXT, encoding="utf-8")
    (ordner / "werkzeuge").mkdir()
    (ordner / "werkzeuge" / "bau-werkzeuge.lockfile").write_text(GRADLE_EIGEN_TEXT, encoding="utf-8")
    (ordner / "kaputt").mkdir()
    (ordner / "kaputt" / "gradle.lockfile").write_text(GRADLE_KAPUTT_TEXT, encoding="utf-8")
    (ordner / "kaputt" / "nur-kaputt.lockfile").write_text(GRADLE_NUR_KAPUTT_TEXT, encoding="utf-8")
    (ordner / "defekt").mkdir()
    (ordner / "defekt" / "package-lock.json").write_text(PACKAGE_LOCK_KAPUTT, encoding="utf-8")
    return ordner


def osv_attrappe(wurzel: str) -> dict:
    """Erfundene OSV-Ausgabe (--all-packages) fuer beide Formen der Gradle-Lockfile, ohne Netz."""
    def paket(name, version, ids=None, cvss=None):
        p = {"package": {"name": name, "version": version, "ecosystem": "Maven"}}
        if ids:
            p["vulnerabilities"] = [{"id": i, "summary": "Erfundene Luecke", "affected": [
                {"package": {"name": name}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]}]}
                for i in ids]
            p["groups"] = [{"ids": ids, "max_severity": cvss}]
        return p
    return {"results": [
        {"source": {"path": f"{wurzel}/android/gradle.lockfile", "type": "lockfile"}, "packages": [
            paket("org.example.erfunden:laufzeit", "1.0.0", ["OSV-TEST-1"], "5.3"),
            paket("org.example.erfunden:werkzeug", "2.0.0", ["OSV-TEST-2"], "7.5"),
            paket("org.example.erfunden:sauber", "3.0.0")]},
        {"source": {"path": f"{wurzel}/werkzeuge/bau-werkzeuge.lockfile", "type": "lockfile"}, "packages": [
            paket("org.example.erfunden:werkzeug", "2.0.0", ["OSV-TEST-2"], "7.5")]},
    ]}


ERFUNDEN_STANDARD = (
    "org.example.erfunden:laufzeit:1.0.0=releaseRuntimeClasspath\n"
    "org.example.erfunden:werkzeug:2.0.0=kotlinCompilerClasspath\n"
    "org.example.erfunden:sauber:3.0.0=releaseRuntimeClasspath\nempty=\n"
)
ERFUNDEN_EIGEN = "org.example.erfunden:werkzeug:2.0.0=swiftExportClasspathResolvable,kotlinCompilerPluginClasspath\n"


def abbild(ordner: Path) -> dict:
    """Alle Dateien mit Groesse und Aenderungszeit (fuer "schreibt ASH hinein?")."""
    return {
        p.relative_to(ordner).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in ordner.rglob("*")
    }


class Umsetzung(unittest.TestCase):
    def test_betterleaks_ohne_wert(self):
        roh = [
            {
                "RuleID": "stripe-access-token",
                "Description": "Stripe",
                "StartLine": 4,
                "File": "app/einstellungen.py",
                "Secret": MERKWERT,
                "Match": MERKWERT,
                "Line": MERKWERT,
                "Fingerprint": "app/einstellungen.py:stripe-access-token:4",
                "Entropy": 4.5,
                "Author": MERKWERT,
                "Attributes": {"confidence": "high"},
            }
        ]
        s = betterleaks_zu_sarif(roh, Path("/wurzel"))
        text = json.dumps(s)
        self.assertNotIn(MERKWERT, text)
        r = s["runs"][0]["results"][0]
        self.assertEqual(r["ruleId"], "stripe-access-token")
        self.assertEqual(r["properties"]["issue_severity"], "HIGH")
        loc = r["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "/wurzel/app/einstellungen.py")
        self.assertEqual(loc["region"]["startLine"], 4)

    def test_betterleaks_leer(self):
        s = betterleaks_zu_sarif([], Path("/w"))
        self.assertEqual(s["runs"][0]["results"], [])

    def test_cvss(self):
        self.assertEqual(schwere_aus_cvss("9.1"), "CRITICAL")
        self.assertEqual(schwere_aus_cvss("7.5"), "HIGH")
        self.assertEqual(schwere_aus_cvss("5.3"), "MEDIUM")
        self.assertEqual(schwere_aus_cvss("2.3"), "LOW")
        self.assertEqual(schwere_aus_cvss(""), "MEDIUM")

    def test_requirements_zeilen(self):
        z = requirements_zeilen("# x\nRequests==2.19.0 \\\n    --hash=sha256:abc\nfoo>=1\nbar_baz[x]==1.0 # k\n")
        self.assertEqual(z["requests"], (2, "2.19.0"))
        self.assertEqual(z["bar-baz"], (5, "1.0"))
        self.assertNotIn("foo", z)

    def test_osv_festgelegt_und_angenommen(self):
        daten = {
            "results": [
                {
                    "source": {"path": "/w/app/requirements.txt", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-x",
                                    "summary": "Beispiel",
                                    "affected": [
                                        {
                                            "package": {"name": "requests"},
                                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}],
                                        }
                                    ],
                                }
                            ],
                            "groups": [{"ids": ["GHSA-x", "CVE-1"], "max_severity": "7.5"}],
                        }
                    ],
                },
                {
                    "source": {"path": "/w/app/requirements.txt", "type": "unknown"},
                    "packages": [
                        {
                            "package": {"name": "urllib3", "version": "1.23.0", "ecosystem": "PyPI"},
                            "vulnerabilities": [{"id": "GHSA-y"}],
                            "groups": [{"ids": ["GHSA-y"], "max_severity": "9.8"}],
                        }
                    ],
                },
            ]
        }
        s = osv_zu_sarif(daten, lambda p: "requests==2.19.0\n")
        res = s["runs"][0]["results"]
        self.assertEqual(len(res), 2)
        fest, angen = res
        self.assertEqual(fest["properties"]["issue_severity"], "HIGH")
        self.assertTrue(fest["properties"]["festgelegt"])
        self.assertEqual(fest["properties"]["behoben_ab"], ["2.20.0"])
        self.assertEqual(fest["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertEqual(angen["properties"]["issue_severity"], "INFO")
        self.assertFalse(angen["properties"]["festgelegt"])
        self.assertIn(VERMERK_ANGENOMMEN, angen["message"]["text"])

    def test_osv_nicht_gepinnt_in_lockfile_typ(self):
        # requirements.txt ohne == : auch bei Typ lockfile nur Hinweis.
        daten = {
            "results": [
                {
                    "source": {"path": "/w/requirements.txt", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "pygments", "version": "2.9.0", "ecosystem": "PyPI"},
                            "groups": [{"ids": ["GHSA-z"], "max_severity": "6.8"}],
                        }
                    ],
                }
            ]
        }
        s = osv_zu_sarif(daten, lambda p: "pygments>=2.0\n")
        r = s["runs"][0]["results"][0]
        self.assertEqual(r["properties"]["issue_severity"], "INFO")

    def test_gradle_format(self):
        k = gradle_konfigurationen(GRADLE_STANDARD_TEXT)
        self.assertEqual(k["org.yaml:snakeyaml"], ["kotlinCompilerClasspath"])
        self.assertEqual(k["com.fasterxml.jackson.core:jackson-databind"], ["debugRuntimeClasspath", "releaseRuntimeClasspath"])
        self.assertIsNone(gradle_konfigurationen("# nur Kommentar\nempty=\n"))      # keine Paketzeile
        self.assertIsNone(gradle_konfigurationen("lockfileVersion = 1\n[[package]]\n"))   # anderes Format
        self.assertEqual(gradle_konfigurationen("a:b:1=x\nirgendwas\n"), {"a:b": ["x"]})   # seit AP-SEC13b: Rest lesen

    def test_bau_konfigurationen(self):
        for k in ("kotlinCompilerClasspath", "kotlinCompilerPluginClasspath", "swiftExportClasspathResolvable",
                  "kotlinNativeCompilerPluginClasspath", "classpath", "lintClassPath", "detekt"):
            self.assertTrue(ist_bau_konfiguration(k), k)
        for k in ("releaseRuntimeClasspath", "debugCompileClasspath", "runtimeClasspath", "testRuntimeClasspath",
                  "implementation", "apiElements"):
            self.assertFalse(ist_bau_konfiguration(k), k)
        self.assertFalse(nur_bauen([]))
        self.assertFalse(nur_bauen(["kotlinCompilerClasspath", "releaseRuntimeClasspath"]))
        self.assertTrue(nur_bauen(["kotlinCompilerClasspath", "swiftExportClasspathResolvable"]))

    def test_eigene_gradle_lockfiles_finden(self):
        with tempfile.TemporaryDirectory() as t:
            w = Path(t)
            testprojekt(w)
            (w / "anderes.lockfile").write_text("[[package]]\nname = 'x'\n", encoding="utf-8")   # kein Gradle-Inhalt
            (w / "buildscript-gradle.lockfile").write_text("org.example:a:1=classpath\n", encoding="utf-8")   # findet OSV selbst
            (w / ".git").mkdir()
            (w / ".git" / "x.lockfile").write_text(ERFUNDEN_EIGEN, encoding="utf-8")
            (w / "link.lockfile").symlink_to(w / "werkzeuge" / "bau-werkzeuge.lockfile")
            gef = [p.relative_to(w).as_posix() for p in eigene_gradle_lockfiles(w)]
            self.assertEqual(gef, ["kaputt/nur-kaputt.lockfile", "werkzeuge/bau-werkzeuge.lockfile"])   # AP-SEC13b: Kopf von Gradle
            self.assertEqual(eigene_gradle_lockfiles(w, [w / "werkzeuge", w / "kaputt"]), [])

    def test_osv_gradle_beide_formen_ohne_netz(self):
        texte = {"/w/android/gradle.lockfile": ERFUNDEN_STANDARD, "/w/werkzeuge/bau-werkzeuge.lockfile": ERFUNDEN_EIGEN}
        res = osv_zu_sarif(osv_attrappe("/w"), texte.get)["runs"][0]["results"]
        je = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["properties"]["paket"]): r for r in res}
        self.assertEqual(len(res), 3)   # das saubere Paket ergibt keinen Fund
        lauf = je[("/w/android/gradle.lockfile", "org.example.erfunden:laufzeit")]
        self.assertEqual(lauf["properties"]["konfigurationen"], ["releaseRuntimeClasspath"])
        self.assertFalse(lauf["properties"]["nur_bauen"])
        self.assertEqual(lauf["properties"]["issue_severity"], "MEDIUM")
        self.assertNotIn("Nur beim Bauen", lauf["message"]["text"])
        for pfad in ("/w/android/gradle.lockfile", "/w/werkzeuge/bau-werkzeuge.lockfile"):
            r = je[(pfad, "org.example.erfunden:werkzeug")]
            self.assertTrue(r["properties"]["nur_bauen"], pfad)
            self.assertEqual(r["properties"]["issue_severity"], "HIGH")   # die Schwere bleibt
            self.assertTrue(r["properties"]["festgelegt"])
            self.assertIn("Nur beim Bauen, nicht in der laufenden App.", r["message"]["text"])
        self.assertEqual(je[("/w/werkzeuge/bau-werkzeuge.lockfile", "org.example.erfunden:werkzeug")]["properties"]["konfigurationen"],
                         ["swiftExportClasspathResolvable", "kotlinCompilerPluginClasspath"])

    def test_osv_gradle_ohne_text_ohne_konfigurationen(self):
        res = osv_zu_sarif(osv_attrappe("/w"), lambda p: None)["runs"][0]["results"]
        self.assertTrue(res)
        self.assertTrue(all(r["properties"]["konfigurationen"] == [] and not r["properties"]["nur_bauen"] for r in res))

    def test_abhaengigkeiten_liste(self):
        liste = abhaengigkeiten_liste(osv_attrappe("/w"), None)
        self.assertEqual([(e["pfad"], e["pakete"], e["gradle"], e["oekosysteme"]) for e in liste],
                         [("/w/android/gradle.lockfile", 3, True, ["Maven"]), ("/w/werkzeuge/bau-werkzeuge.lockfile", 1, True, ["Maven"])])
        with tempfile.TemporaryDirectory() as t:
            liste = abhaengigkeiten_liste(osv_attrappe(t), Path(t))
            self.assertEqual([e["pfad"] for e in liste], ["android/gradle.lockfile", "werkzeuge/bau-werkzeuge.lockfile"])

    # ------------------------------------------------ AP-SEC13b: nichts still verwerfen

    def test_kaputte_zeile_ueberspringen_rest_lesen(self):
        l = gradle_lesen(GRADLE_KAPUTT_TEXT)
        self.assertEqual([(e[0], e[1] + ":" + e[2], e[3]) for e in l["eintraege"]],
                         [(2, "org.example.erfunden:sauber", "1.0.0"), (4, "org.example.erfunden:vorn", "2.0.0"),
                          (4, "org.yaml:snakeyaml", "1.26")])
        self.assertEqual([(f["zeile"], f["getrennt"]) for f in l["fehler"]], [(3, False), (4, True)])
        self.assertEqual(l["fehler"][0]["inhalt"], "org.example.erfunden:ohne-version=releaseRuntimeClasspath")
        b = gradle_bereinigt(l)
        self.assertIn("org.yaml:snakeyaml:1.26=releaseRuntimeClasspath\n", b)
        self.assertNotIn("ohne-version", b)
        self.assertEqual(gradle_lesen(b)["fehler"], [])

    def test_zusammengeklebt_nur_wenn_eindeutig(self):
        bek = {"releaseRuntimeClasspath", "debugRuntimeClasspath"}
        t = zusammengeklebt_trennen("a.b:c:1=releaseRuntimeClasspathd.e:f:2=debugRuntimeClasspath", bek)
        self.assertEqual([(g, n, v, k) for g, n, v, k in t], [("a.b", "c", "1", ["releaseRuntimeClasspath"]),
                                                              ("d.e", "f", "2", ["debugRuntimeClasspath"])])
        self.assertIsNone(zusammengeklebt_trennen("a.b:c:1=unbekanntd.e:f:2=x", bek))           # Grenze nicht bestimmbar
        self.assertIsNone(zusammengeklebt_trennen("a.b:c:1=d.e:f:2=x", bek))                    # vorn ohne Konfiguration
        self.assertIsNone(zusammengeklebt_trennen("a.b:c:1=releaseRuntimeClasspath", bek))      # nur ein Eintrag
        mehrdeutig = {"releaseRuntimeClasspath", "releaseRuntimeClasspathd"}
        self.assertIsNone(zusammengeklebt_trennen("a.b:c:1=releaseRuntimeClasspathd.e:f:2=x", mehrdeutig))

    def test_nur_kaputte_zeilen(self):
        l = gradle_lesen(GRADLE_NUR_KAPUTT_TEXT)
        self.assertEqual(l["eintraege"], [])
        self.assertEqual([f["zeile"] for f in l["fehler"]], [2, 3])
        self.assertIsNone(gradle_konfigurationen(GRADLE_NUR_KAPUTT_TEXT))
        self.assertEqual(gradle_lesen("[[package]]\nname = 'x'\n")["kopf"], False)   # anderes Format, kein Kopf

    def test_gradle_lockfiles_finden_auch_kaputte(self):
        with tempfile.TemporaryDirectory() as t:
            w = testprojekt(Path(t))
            (w / "anderes.lockfile").write_text("[[package]]\nname = 'x'\n", encoding="utf-8")   # kein Gradle
            gef = {p.relative_to(w).as_posix(): l for p, l in gradle_lockfiles(w)}
            self.assertEqual(sorted(gef), ["android/gradle.lockfile", "kaputt/gradle.lockfile", "kaputt/nur-kaputt.lockfile",
                                           "werkzeuge/bau-werkzeuge.lockfile"])
            self.assertEqual([p.relative_to(w).as_posix() for p in eigene_gradle_lockfiles(w)],
                             ["kaputt/nur-kaputt.lockfile", "werkzeuge/bau-werkzeuge.lockfile"])

    def test_protokoll_lesen(self):
        prot = osv_protokoll_lesen(
            "Scanning dir /w\n"
            "Scanned /w/app/requirements.txt file and found 1 package\n"
            "Scanned /w/leer/package-lock.json file and found 0 packages\n"
            "Error during extraction: (extracting as javascript/packagelockjson) w/defekt/package-lock.json: could not extract: "
            "unexpected end of JSON input\n"
            "Error during extraction: (extracting as vulnmatch/osvlocal) could not load db for Maven ecosystem\n")
        self.assertEqual(prot["gelesen"], {"/w/app/requirements.txt": 1, "/w/leer/package-lock.json": 0})
        self.assertEqual(prot["fehler"], {"w/defekt/package-lock.json": ("javascript/packagelockjson",
                                                                          "could not extract: unexpected end of JSON input")})

    def test_liste_nichts_still_verworfen(self):
        with tempfile.TemporaryDirectory() as t:
            w = Path(os.path.realpath(t))
            prot = {"gelesen": {f"{w}/leer/package-lock.json": 0},
                    "fehler": {f"{str(w)[1:]}/defekt/package-lock.json": ("javascript/packagelockjson", "could not extract: x")}}
            fehler = {"kaputt/gradle.lockfile": gradle_lesen(GRADLE_KAPUTT_TEXT),
                      "kaputt/nur-kaputt.lockfile": gradle_lesen(GRADLE_NUR_KAPUTT_TEXT)}
            daten = {"results": [{"source": {"path": f"{w}/kaputt/gradle.lockfile", "type": "lockfile"}, "packages": [
                {"package": {"name": "org.yaml:snakeyaml", "version": "1.26", "ecosystem": "Maven"}}]}]}
            liste = {e["pfad"]: e for e in abhaengigkeiten_gesamt(daten, w, prot, fehler, ["weg/eigen.lockfile"])}
            self.assertEqual(sorted(liste), ["defekt/package-lock.json", "kaputt/gradle.lockfile", "kaputt/nur-kaputt.lockfile",
                                             "leer/package-lock.json", "weg/eigen.lockfile"])
            self.assertEqual((liste["defekt/package-lock.json"]["nicht_geprueft"], liste["defekt/package-lock.json"]["grund"]),
                             (True, "lesefehler"))
            self.assertIn("could not extract", liste["defekt/package-lock.json"]["detail"])
            self.assertEqual(liste["kaputt/nur-kaputt.lockfile"]["grund"], "keine_zeile")
            self.assertEqual(liste["weg/eigen.lockfile"]["grund"], "unbekannt")
            k = liste["kaputt/gradle.lockfile"]
            self.assertEqual((k["pakete"], k["fehlerhafte_zeilen"], k["getrennte_zeilen"], k.get("nicht_geprueft")), (1, [3, 4], [4], None))
            self.assertEqual((liste["leer/package-lock.json"]["pakete"], liste["leer/package-lock.json"].get("nicht_geprueft")), (0, None))

    def test_befund_je_kaputter_zeile_ohne_inhalt_im_text(self):
        regeln, erg = fehlerhaft_ergebnisse({"kaputt/gradle.lockfile": gradle_lesen(GRADLE_KAPUTT_TEXT)}, Path("/w"))
        self.assertIn(REGEL_FEHLERHAFT, regeln)
        self.assertEqual([r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in erg], [3, 4])
        self.assertTrue(all(r["properties"]["issue_severity"] == "LOW" and r["ruleId"] == REGEL_FEHLERHAFT for r in erg))
        self.assertEqual(erg[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "/w/kaputt/gradle.lockfile")
        self.assertIn("Die Pakete darin wurden nicht auf Lücken geprüft.", erg[0]["message"]["text"])
        self.assertIn("getrennt und alle geprüft", erg[1]["message"]["text"])
        for r in erg:
            self.assertNotIn("ohne-version", r["message"]["text"])
            self.assertNotIn("snakeyaml", r["message"]["text"])
        self.assertEqual(erg[0]["properties"]["zeileninhalt"], "org.example.erfunden:ohne-version=releaseRuntimeClasspath")
        self.assertEqual(fehlerhaft_ergebnisse({}, None), ({}, []))

    def test_behoben_ab_ohne_commit_kennungen(self):
        # AP-SEC9b: Bereiche vom Typ GIT nennen Commits, keine Versionen; sie gehören nicht in "behoben ab".
        vuln = {"affected": [{"package": {"name": "requests"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]},
            {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "a" * 40}]}]}]}
        self.assertEqual(_behoben_ab(vuln, "requests"), ["2.20.0"])


# ---------------------------------------------------------------- AP-SEC14b Teil A: nicht aufloesbare Pakete

ERFUNDEN_PROTOKOLL = (
    "Scanning dir .\n"
    "Scanned /w/requirements.txt file and found 1 package\n"
    "Scanned /w/sub/requirements.txt file and found 1 package\n"
    "failed resolution for w/requirements.txt: package System(7):erfundenes-paket: not found\n"
    "Error during extraction: (extracting as transitivedependency/requirements) failed resolution for w/requirements.txt: "
    "package System(7):erfundenes-paket: not found\n"
    "failed resolution for w/sub/requirements.txt: package System(7):erfundenes-paket: not found\n"
)


def plugin_mit_dateien(ordner: Path, roh: str | None, protokoll: str):
    """OSV-Plugin ohne ASH-Lauf, mit erfundener Ergebnisdatei und erfundenem Fehlerprotokoll."""
    from automated_security_helper.base.plugin_context import PluginContext
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.models.asharp_model import AshAggregatedResults
    from sicherheit_ash_plugins.osv_scanner import OsvScanner
    AshConfig.model_rebuild()
    AshAggregatedResults.model_rebuild()
    OsvScanner.model_rebuild()
    s = OsvScanner(context=PluginContext(source_dir=ordner, output_dir=ordner / "o"))
    s._ordner = ordner
    s._roh = ordner / "osv.roh.json"
    if roh is not None:
        (ordner / "osv.roh.json").write_text(roh, encoding="utf-8")
    (ordner / "OsvScanner.stderr.log").write_text(protokoll, encoding="utf-8")
    return s


class NichtAufloesbar(unittest.TestCase):
    """Rueckgabewert 127 des OSV-Scanners, wenn ein Paket oeffentlich nicht gefunden wird (erfundene Ausgaben)."""

    def test_protokoll_nennt_aufloesung_je_datei(self):
        prot = osv_protokoll_lesen(ERFUNDEN_PROTOKOLL)
        self.assertEqual(sorted(prot["aufloesung"]), ["w/requirements.txt", "w/sub/requirements.txt"])
        self.assertEqual(prot["aufloesung"]["w/requirements.txt"]["paket"], "erfundenes-paket")
        self.assertEqual(prot["aufloesung"]["w/requirements.txt"]["leser"], "transitivedependency/requirements")
        self.assertEqual(prot["fehler"], {})       # keine Datei mit dem Vorsatz "failed resolution for" als Pfad
        self.assertEqual(prot["lesefehler"], 1)
        self.assertEqual(sorted(prot["gelesen"]), ["/w/requirements.txt", "/w/sub/requirements.txt"])

    def test_127_mit_gueltigem_json_und_lesefehler_ist_gelaufen(self):
        with tempfile.TemporaryDirectory() as t:
            s = plugin_mit_dateien(Path(t), json.dumps({"results": []}), ERFUNDEN_PROTOKOLL)
            s._record_target_exit_code({"returncode": 127})
            self.assertTrue(s._exit_code_accepted())
            self.assertTrue(s._code_is_accepted(127))

    def test_127_mit_ungueltigem_json_bleibt_ausfall(self):
        for roh in ("", "{kaputt", "[]", json.dumps({"ohne": "results"})):
            with tempfile.TemporaryDirectory() as t:
                s = plugin_mit_dateien(Path(t), roh, ERFUNDEN_PROTOKOLL)
                s._record_target_exit_code({"returncode": 127})
                self.assertFalse(s._exit_code_accepted(), roh)

    def test_127_ohne_rohdatei_oder_ohne_lesefehler_bleibt_ausfall(self):
        with tempfile.TemporaryDirectory() as t:
            s = plugin_mit_dateien(Path(t), None, ERFUNDEN_PROTOKOLL)
            s._record_target_exit_code({"returncode": 127})
            self.assertFalse(s._exit_code_accepted())
        with tempfile.TemporaryDirectory() as t:
            s = plugin_mit_dateien(Path(t), json.dumps({"results": []}), "Scanning dir .\nScanned /w/a file and found 1 package\n")
            s._record_target_exit_code({"returncode": 127})
            self.assertFalse(s._exit_code_accepted())

    def test_werkzeug_nicht_gestartet_bleibt_ausfall(self):
        # ASH kennzeichnet einen Startfehler mit spawn_failed; dann zaehlt 127 nie als gelaufen, auch mit gueltiger Datei
        with tempfile.TemporaryDirectory() as t:
            s = plugin_mit_dateien(Path(t), json.dumps({"results": []}), ERFUNDEN_PROTOKOLL)
            s._record_target_exit_code({"returncode": 127, "spawn_failed": True})
            self.assertFalse(s._exit_code_accepted())

    def test_rueckgabewert_1_mit_lesefehler_gelaufen_und_datei_aufgefuehrt(self):
        with tempfile.TemporaryDirectory() as t:
            w = Path(os.path.realpath(t))
            s = plugin_mit_dateien(w, json.dumps({"results": []}), ERFUNDEN_PROTOKOLL)
            s._record_target_exit_code({"returncode": 1})
            self.assertTrue(s._exit_code_accepted())
        prot = osv_protokoll_lesen(ERFUNDEN_PROTOKOLL.replace("w/", str(w)[1:] + "/"))
        daten = {"results": [{"source": {"path": f"{w}/requirements.txt", "type": "lockfile"},
                              "packages": [{"package": {"name": "erfundenes-paket", "version": "1.0.0", "ecosystem": "PyPI"}}]}]}
        liste = {e["pfad"]: e for e in abhaengigkeiten_gesamt(daten, w, prot, {}, None, None)}
        self.assertIn("requirements.txt", liste)
        self.assertIn("sub/requirements.txt", liste)

    def test_zweiter_versuch_gelungen_ist_geprueft_ohne_aufloesung(self):
        with tempfile.TemporaryDirectory() as t:
            w = Path(os.path.realpath(t))
            prot = osv_protokoll_lesen(ERFUNDEN_PROTOKOLL.replace("w/", str(w)[1:] + "/"))
            zweiter = {"requirements.txt": {"gelesen": True, "pakete": 1}, "sub/requirements.txt": {"gelesen": True, "pakete": 1}}
            liste = {e["pfad"]: e for e in abhaengigkeiten_gesamt({"results": []}, w, prot, {}, None, None, zweiter)}
            for rel in ("requirements.txt", "sub/requirements.txt"):
                e = liste[rel]
                self.assertTrue(e["ohne_aufloesung"], rel)
                self.assertFalse(e.get("nicht_geprueft"), rel)
                self.assertEqual(e["aufloesung_paket"], "erfundenes-paket")
                self.assertEqual(e["pakete"], 1)

    def test_zweiter_versuch_gescheitert_ist_nicht_geprueft_mit_gekuerzter_meldung(self):
        with tempfile.TemporaryDirectory() as t:
            w = Path(os.path.realpath(t))
            prot = osv_protokoll_lesen(ERFUNDEN_PROTOKOLL.replace("w/", str(w)[1:] + "/"))
            liste = {e["pfad"]: e for e in abhaengigkeiten_gesamt({"results": []}, w, prot, {}, None, None,
                                                                   {"requirements.txt": {"gelesen": False, "pakete": 0}})}
            e = liste["requirements.txt"]
            self.assertEqual((e["nicht_geprueft"], e["grund"], e["aufloesung_paket"]), (True, "aufloesung", "erfundenes-paket"))
            self.assertLessEqual(len(e["detail"]), 200)
            self.assertNotIn(str(w), e["detail"])
            self.assertTrue(liste["sub/requirements.txt"]["nicht_geprueft"])   # ohne zweiten Versuch: nicht geprueft

    def test_lockfile_typ(self):
        self.assertEqual(lockfile_typ("transitivedependency/requirements", "x/a.txt"), "requirements.txt")
        self.assertEqual(lockfile_typ("", "x/requirements-dev.txt"), "requirements.txt")
        self.assertEqual(lockfile_typ("transitivedependency/pomxml", "x/pom.xml"), "pom.xml")
        self.assertIsNone(lockfile_typ("", "x/unbekannt.lock"))

    def test_ausgelassene_ordner_nur_innerhalb_des_scan_ordners(self):
        # Option "auslassen": absolute Pfade und ".." werden nie als --x-exclude uebergeben
        with tempfile.TemporaryDirectory() as t:
            w = Path(os.path.realpath(t))
            s = plugin_mit_dateien(w, None, "")
            s.config.options.auslassen = ["tests/beispiele", "/etc", "../aussen", ""]
            args, _, _ = s._execute_scan(w, "source", [])
            ausgeschlossen = [args[i + 1] for i, a in enumerate(args) if a == "--x-exclude"]
            self.assertIn((w / "tests" / "beispiele").as_posix(), ausgeschlossen)
            self.assertFalse([x for x in ausgeschlossen if x.endswith("/etc") or ".." in x])


WERKZEUGE_DA = all(shutil.which(w) for w in ("ash", "betterleaks", "osv-scanner"))


@unittest.skipUnless(WERKZEUGE_DA, "ash, betterleaks oder osv-scanner nicht im PATH")
class LaufMitAsh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="ash_plugin_test_"))
        os.chmod(cls.tmp, 0o700)
        cls.projekt = testprojekt(cls.tmp / "projekt")
        cls.vorher = abbild(cls.projekt)
        cls.aus = cls.tmp / "ausgabe"
        cmd = [
            "ash", "scan", "--mode", "local",
            "--source-dir", str(cls.projekt),
            "--output-dir", str(cls.aus),
            "--ash-plugin-modules", "sicherheit_ash_plugins",
            "--scanners", "betterleaks,osv-scanner",
            "--no-progress", "--simple",
        ]
        cls.lauf = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        cls.nachher = abbild(cls.projekt)
        agg = cls.aus / "ash_aggregated_results.json"
        cls.sarif_pfad = cls.aus / "reports" / "ash.sarif"
        cls.sarif = json.loads(cls.sarif_pfad.read_text()) if cls.sarif_pfad.exists() else None
        cls.agg_text = agg.read_text() if agg.exists() else ""

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def ergebnisse(self, werkzeug):
        self.assertIsNotNone(self.sarif, "ash.sarif fehlt; Ausgabe: " + self.lauf.stdout[-2000:] + self.lauf.stderr[-2000:])
        out = []
        for run in self.sarif["runs"]:
            for r in run.get("results") or []:
                tags = (r.get("properties") or {}).get("scanner_details", {}) or {}
                name = tags.get("tool_name") or run["tool"]["driver"]["name"]
                if werkzeug in json.dumps(r) or werkzeug in str(name):
                    out.append(r)
        return out

    def test_betterleaks_findet_stripe_testwert(self):
        res = [r for r in self.ergebnisse("betterleaks") if r.get("ruleId") == "stripe-access-token"]
        self.assertEqual(len(res), 1, self.lauf.stdout[-1500:])

    def test_aws_beispiel_wird_ignoriert(self):
        res = [r for r in self.ergebnisse("betterleaks") if r.get("ruleId", "").startswith("aws")]
        self.assertEqual(res, [])

    def test_osv_findet_requests_und_lodash(self):
        res = self.ergebnisse("osv-scanner")
        pakete = {(r.get("properties") or {}).get("paket") for r in res}
        self.assertIn("requests", pakete)
        self.assertIn("lodash", pakete)
        fest = [r for r in res if (r.get("properties") or {}).get("paket") == "requests"]
        self.assertTrue(all(r["properties"]["festgelegt"] for r in fest))
        angen = [r for r in res if (r.get("properties") or {}).get("paket") == "urllib3"]
        self.assertTrue(angen, "urllib3 sollte als angenommene Version auftauchen")
        self.assertTrue(all(not r["properties"]["festgelegt"] for r in angen))

    def test_osv_liest_beide_gradle_lockfiles(self):
        # AP-SEC13a Teil A: Standardname von OSV selbst, eigener Name ausdruecklich uebergeben
        res = self.ergebnisse("osv-scanner")
        orte = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], (r.get("properties") or {}).get("paket"))
                for r in res}
        self.assertTrue(any(o.endswith("android/gradle.lockfile") and p == "com.fasterxml.jackson.core:jackson-databind" for o, p in orte), orte)
        self.assertTrue(any(o.endswith("werkzeuge/bau-werkzeuge.lockfile") and p == "org.yaml:snakeyaml" for o, p in orte), orte)
        eigen = [r for r in res if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("bau-werkzeuge.lockfile")]
        self.assertTrue(all(r["properties"]["nur_bauen"] for r in eigen))

    def test_liste_der_abhaengigkeitsdateien(self):
        dateien = list(self.aus.rglob("abhaengigkeiten.json"))
        self.assertTrue(dateien, "abhaengigkeiten.json fehlt")
        pfade = {e["pfad"] for d in dateien for e in json.loads(d.read_text())}
        for p in ("android/gradle.lockfile", "werkzeuge/bau-werkzeuge.lockfile", "web/package-lock.json", "app/requirements.txt"):
            self.assertIn(p, pfade)

    def test_kaputte_lockfiles_nichts_still_verworfen(self):
        # AP-SEC13b Teil A: Rest geprueft (snakeyaml aus der getrennten Zeile), Befund mit richtigen Zeilennummern
        res = self.ergebnisse("osv-scanner")
        kaputt = [r for r in res if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("kaputt/gradle.lockfile")]
        self.assertTrue(any((r.get("properties") or {}).get("paket") == "org.yaml:snakeyaml" for r in kaputt), kaputt)
        fehl = sorted((r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].split("projekt/")[-1],
                       r["locations"][0]["physicalLocation"].get("region", {}).get("startLine")) for r in res if r.get("ruleId") == REGEL_FEHLERHAFT)
        self.assertEqual(fehl, [("kaputt/gradle.lockfile", 3), ("kaputt/gradle.lockfile", 4),
                                ("kaputt/nur-kaputt.lockfile", 2), ("kaputt/nur-kaputt.lockfile", 3)])
        liste = {e["pfad"]: e for d in self.aus.rglob("abhaengigkeiten.json") for e in json.loads(d.read_text())}
        self.assertEqual(liste["defekt/package-lock.json"].get("grund"), "lesefehler", liste.get("defekt/package-lock.json"))
        self.assertEqual(liste["kaputt/nur-kaputt.lockfile"].get("grund"), "keine_zeile")
        self.assertFalse(liste["kaputt/gradle.lockfile"].get("nicht_geprueft"))
        self.assertEqual(liste["kaputt/gradle.lockfile"]["fehlerhafte_zeilen"], [3, 4])
        self.assertEqual(liste["kaputt/gradle.lockfile"]["pakete"], 3)
        self.assertFalse(any("gradle_bereinigt" in p for p in liste))   # die Kopie erscheint nie als eigene Datei

    def test_kein_wert_in_ausgaben(self):
        for p in self.aus.rglob("*"):
            if p.is_file():
                inhalt = p.read_bytes()
                for wert in (STRIPE_DOKU_TESTWERT, AWS_DOKU_GEHEIM):
                    self.assertNotIn(wert.encode(), inhalt, f"Wert in {p.relative_to(self.aus)}")

    def test_rohdateien_geloescht(self):
        rohe = [p.name for p in self.aus.rglob("*.roh.json")]
        self.assertEqual(rohe, [])

    def test_ergebnisordner_privat(self):
        for p in self.aus.rglob("scanners/*/source"):
            self.assertEqual(p.stat().st_mode & 0o777, 0o700, p)

    def test_ash_schreibt_nicht_in_den_geprueften_ordner(self):
        self.assertEqual(self.vorher, self.nachher)


@unittest.skipUnless(WERKZEUGE_DA, "ash, betterleaks oder osv-scanner nicht im PATH")
class LaufNichtAufloesbar(unittest.TestCase):
    """Echter Kurztest (AP-SEC14b Teil A6): requirements.txt mit erfundenem Paketnamen, den es oeffentlich nicht gibt."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="ash_plugin_test_"))
        os.chmod(cls.tmp, 0o700)
        cls.projekt = cls.tmp / "projekt"
        (cls.projekt / "alt").mkdir(parents=True)
        (cls.projekt / "requirements.txt").write_text("beispiel-laufzeit-erfunden==1.0.0\n", encoding="utf-8")
        (cls.projekt / "tests" / "beispiele").mkdir(parents=True)
        (cls.projekt / "tests" / "beispiele" / "requirements.txt").write_text("beispiel-laufzeit-erfunden==2.0.0\n", encoding="utf-8")
        cls.aus = cls.tmp / "ausgabe"
        cls.lauf = subprocess.run(
            ["ash", "scan", "--mode", "local", "--source-dir", str(cls.projekt), "--output-dir", str(cls.aus),
             "--ash-plugin-modules", "sicherheit_ash_plugins", "--scanners", "osv-scanner", "--no-progress", "--simple"],
            capture_output=True, text=True, timeout=900)
        agg = cls.aus / "ash_aggregated_results.json"
        cls.agg = json.loads(agg.read_text()) if agg.exists() else {}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_osv_ist_gelaufen(self):
        st = (self.agg.get("scanner_results") or {}).get("osv-scanner") or {}
        self.assertIn(st.get("status"), ("PASSED", "FAILED"), self.lauf.stdout[-1500:] + self.lauf.stderr[-800:])

    def test_dateien_ohne_aufloesung_geprueft(self):
        liste = {e["pfad"]: e for d in self.aus.rglob("abhaengigkeiten.json") for e in json.loads(d.read_text())}
        for rel in ("requirements.txt", "tests/beispiele/requirements.txt"):
            self.assertTrue(liste[rel].get("ohne_aufloesung"), liste)
            self.assertFalse(liste[rel].get("nicht_geprueft"))
            self.assertEqual(liste[rel]["aufloesung_paket"], "beispiel-laufzeit-erfunden")

    def test_ausgelassener_ordner_wird_nicht_gelesen(self):
        # AP-SEC14b Teil C: Option "auslassen" des Plugins -> --x-exclude; der Ordner steht dann nicht in der Liste
        konf = self.tmp / "ash.yaml"
        konf.write_text("project_name: kurz\nscanners:\n  osv-scanner:\n    options:\n      auslassen: [tests/beispiele]\n", encoding="utf-8")
        aus = self.tmp / "ausgabe2"
        subprocess.run(["ash", "scan", "--mode", "local", "--source-dir", str(self.projekt), "--output-dir", str(aus),
                        "--config", str(konf), "--ash-plugin-modules", "sicherheit_ash_plugins", "--scanners", "osv-scanner",
                        "--no-progress", "--simple"], capture_output=True, text=True, timeout=900)
        liste = {e["pfad"]: e for d in aus.rglob("abhaengigkeiten.json") for e in json.loads(d.read_text())}
        self.assertIn("requirements.txt", liste)
        self.assertNotIn("tests/beispiele/requirements.txt", liste, liste)


if __name__ == "__main__":
    unittest.main()
