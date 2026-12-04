# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer pruefung_app.py ohne Docker und ohne Netz (nur erfundene Werte).

Aufruf:  python3 -I test_app.py
Schluesselaehnliche Testwerte werden erst zur Laufzeit zusammengesetzt.
"""
import io
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pruefung_app as pa  # noqa: E402
import pruefung_ios as pi  # noqa: E402
import pruefung_leicht as pl  # noqa: E402
import echtheit  # noqa: E402
import sprache  # noqa: E402  (pruefung_app legt werkzeuge/ in den Suchpfad)
import test_leicht as tl  # noqa: E402  (Bauhilfen für Manifeste; setzt beim Import Deutsch, daher hier oben)

sprache.setzen("de")   # die Tests prüfen deutsche Sätze; LANG ist hier oft leer (leer = Englisch)

GOOGLE_ARTIG = "AI" + "za" + "Sy" + "X" * 33
HEX = "ab12" * 10


class Filter(unittest.TestCase):
    def test_schwaerzen(self):
        for wert in (GOOGLE_ARTIG, HEX, "sk-" + "a1B2" * 6, "gh" + "p_" + "Z" * 30, "A" * 20 + "b" * 30 + "=="):
            t = pa.schwaerzen(f"Wert {wert} im Text")
            self.assertNotIn(wert, t)
            self.assertIn("[geschwärzt]", t)

    def test_html_und_normaler_text_bleiben(self):
        t = pa.schwaerzen("<strong>Broadcast Receiver</strong> (com.example.app.Empfaenger) ist exportiert")
        self.assertEqual(t, "Broadcast Receiver (com.example.app.Empfaenger) ist exportiert")


class Fingerabdruck(unittest.TestCase):
    def test_vergleich(self):
        self.assertFalse(pa.vergleichen("a" * 64, None))
        self.assertFalse(pa.vergleichen("a" * 64, {"sha256": "b" * 64}))
        self.assertTrue(pa.vergleichen("a" * 64, {"sha256": "a" * 64, "datum": "2030-01-01"}))

    def test_unveraendert_ueberspringt(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            b = t / "x.aab"
            b.write_bytes(b"inhalt")
            (t / "app_fingerabdruck.json").write_text(json.dumps({"sha256": pa.sha256(b), "datum": "2030-01-01"}))
            r = pa.pruefen({"release_bundle": {"pfad": str(b), "version": "1.0"}}, t, t / "roh", {}, Path("/x"), None,
                           "2030-02-01", "Test", meldung=lambda *_: None)
            self.assertEqual(r["unveraendert_seit"], "2030-01-01")
            self.assertIn("unverändert seit 01.01.2030", r["uebersprungen"])
            self.assertFalse((t / "roh").exists())

    def test_ohne_bundle(self):
        r = pa.pruefen({}, Path("/x"), Path("/x"), {}, Path("/x"), None, "2030-01-01", "T", meldung=lambda *_: None)
        self.assertIn("release_bundle", r["uebersprungen"])


class Entpacken(unittest.TestCase):
    def test_kein_ausbruch(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            z = t / "b.zip"
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr("base/manifest/AndroidManifest.xml", "x")
                zf.writestr("../draussen.txt", "boese")
                zf.writestr("/abs.txt", "boese")
            pa.sicher_entpacken(z, t / "ziel")
            self.assertTrue((t / "ziel/base/manifest/AndroidManifest.xml").exists())
            self.assertFalse((t / "draussen.txt").exists())
            self.assertFalse(Path("/abs.txt").exists() and Path("/abs.txt").read_text() == "boese")


class Uebersetzen(unittest.TestCase):
    def test_betterleaks_ohne_wert(self):
        roh = [{"RuleID": "generic-api-key", "File": "/r/entpackt/base/res/x.xml", "StartLine": 3,
                "Secret": GOOGLE_ARTIG, "Match": "key=" + GOOGLE_ARTIG, "Line": GOOGLE_ARTIG, "Fingerprint": "f"}]
        f = pa.betterleaks_funde(roh, "/r/entpackt")
        self.assertEqual(f, [{"regel": "generic-api-key", "datei": "base/res/x.xml", "zeile": 3}])
        self.assertNotIn(GOOGLE_ARTIG, json.dumps(f))

    def test_mobsf(self):
        bericht = {
            "app_name": "Beispiel", "package_name": "com.example.app", "version_name": "1.2.3", "version_code": "7",
            "target_sdk": "36", "min_sdk": "26",
            "manifest_analysis": {"manifest_findings": [
                {"rule": "exported_receiver", "severity": "warning", "title": "<strong>Broadcast Receiver</strong> "
                 "(com.example.app.Empfaenger) is not Protected.", "component": ["Broadcast Receiver", "com.example.app.Empfaenger"]},
                {"rule": "vulnerable_os_version2", "severity": "warning", "title": "App can be installed on a vulnerable "
                 "Android version 8.0, minSdk=26]", "component": ["8.0", "26"]},
                {"rule": "app_is_debuggable", "severity": "high", "title": "Debug Enabled For App"},
                {"rule": "x", "severity": "info", "title": "nur Info"},
            ]},
            "network_security": {"network_findings": [{"severity": "high", "description": "Base config is insecurely "
                                                       "configured to permit clear text traffic to all domains."}]},
            "permissions": {"android.permission.INTERNET": {"status": "normal"},
                            "android.permission.CAMERA": {"status": "dangerous"}},
            "trackers": {"trackers": [{"name": "Beispiel Analytics"}]},
            "code_analysis": {"summary": {"high": 1, "warning": 2}},
            "secrets": ["\"api_key\" : \"" + GOOGLE_ARTIG + "\""],
            "firebase_urls": [{"url": "https://example.firebaseio.com", "key": GOOGLE_ARTIG}],
            "appsec": {"security_score": 55},
        }
        funde, zeilen = pa.mobsf_uebersetzen(bericht)
        self.assertEqual([(f["regel"], f["datei"], f["schwere"]) for f in funde], [
            ("manifest-exported_receiver", "com.example.app.Empfaenger", "niedrig"),
            ("manifest-vulnerable_os_version2", "AndroidManifest.xml", "niedrig"),
            ("manifest-app_is_debuggable", "AndroidManifest.xml", "mittel"),
            ("netz-base-config-is-insecurely-configured-to", "network_security_config", "mittel"),
        ])
        alles = json.dumps([funde, zeilen], ensure_ascii=False)
        self.assertNotIn(GOOGLE_ARTIG, alles)
        self.assertNotIn("firebaseio", alles)
        self.assertIn("android.permission.CAMERA", alles)
        self.assertIn("Beispiel Analytics", alles)
        self.assertIn(("Mögliche Geheimnisse laut MobSF (Werte nicht übernommen)", "1"), zeilen)


# ---------------------------------------------------------------- Deutsch und Englisch (AP-SEC9e)

DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|geprüft|Befund|Hinweis|oder|der|die|das|ist|mit|für|kein|keine|gefunden|vorhanden|"
                     r"Prüfung|übersprungen|Einstellungsdatei|Tage|Treffer|Meldungen)\b")
KENNWERTE = {"regel", "werkzeug", "schwere", "repo", "datei", "zustand", "status"}


def texte(x) -> list:
    """Alle Anzeige-Texte eines Ergebnisses (ohne Kennwerte wie Regel, Schwere, Zustand)."""
    if isinstance(x, dict):
        return [t for k, v in x.items() if k not in KENNWERTE for t in texte(v)]
    if isinstance(x, (list, tuple)):
        return [t for v in x for t in texte(v)]
    return [x] if isinstance(x, str) else []


BERICHT = {"app_name": "Beispiel", "package_name": "com.example.app", "version_name": "1.2.3", "version_code": "7", "target_sdk": "36",
           "min_sdk": "26", "permissions": {"android.permission.CAMERA": {"status": "dangerous"}}, "trackers": {"trackers": []},
           "code_analysis": {"summary": {}}, "secrets": [], "appsec": {"security_score": 55},
           "manifest_analysis": {"manifest_findings": [{"rule": "exported_receiver", "severity": "warning", "title": "Receiver (a.b.C) is not Protected."}]}}


def leicht_manifest():
    return tl.lesen(tl.manifest_pb(app_attrs=[("debuggable", "true"), ("testOnly", "true"), ("usesCleartextTraffic", "true")], sdk=("27", "21"),
                                   komponenten=[tl.komp("service", ".S", exported="true"), tl.komp("activity", ".A", exported="true"),
                                                tl.komp("provider", ".P", exported="true", extra=[("grantUriPermissions", "true")])]))


def alles_app() -> list:
    """Typische Ausgaben aller App-Teile (Android mit und ohne MobSF, iPhone, Echtheit) in der eingestellten Sprache."""
    out = []
    out += texte(pa.mobsf_uebersetzen(BERICHT))
    out += texte(pa.pruefen({}, Path("/x"), Path("/x"), {}, Path("/x"), None, "2030-01-01", "T", meldung=lambda *_: None))
    out += texte(pa.pruefen({"release_bundle": {"pfad": "/gibt/es/nicht.aab"}}, Path("/x"), Path("/x"), {}, Path("/x"), None,
                            "2030-01-01", "T", meldung=lambda *_: None))
    out += texte(pa.docker_stufe(ohne=True)) + texte(pa.docker_stufe({"PATH": "/gibt/es/nicht"}))
    out += [pa.schwaerzen("Wert " + GOOGLE_ARTIG)]
    out += texte(pl.manifest_pruefen(leicht_manifest()))
    out += texte(pi.info_plist_pruefen({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True, "NSExceptionDomains": {"a.test": {}}},
                                        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["x"]}], "NSCameraUsageDescription": "x",
                                        "ITSAppUsesNonExemptEncryption": False}))
    out += texte(pi.entitlements_pruefen({"get-task-allow": True, "aps-environment": "development"}))
    out += texte(pi.entitlements_pruefen(None))
    out += texte(pi.datenschutz_manifest_pruefen(None))
    out += texte(pi.datenschutz_manifest_pruefen({"NSPrivacyTracking": True, "NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType": "x"}]}))
    out += texte(pi.mobsf_uebersetzen_ios({}))
    out += texte(pi.pruefen({}, Path("/x"), Path("/x"), {}, Path("/x"), None, "2030-01-01", "T", meldung=lambda *_: None))
    e = {"hat_android": True, "hat_ios": True, "app": {"android": ["r/a.kt:3"], "ios": []}, "server": {"android": [], "ios": []}}
    out += texte(echtheit.bewerten(e, True)) + texte(echtheit.bewerten(e, False))
    out += texte(echtheit.bewerten({"hat_android": False, "hat_ios": False}, True))
    out += [pa.container_zeile("MobSF startet nicht")]
    return out


class Sprachen(unittest.TestCase):
    def tearDown(self):
        sprache.setzen("de")

    def test_englisch_ohne_deutsche_woerter(self):
        sprache.setzen("en")
        for t in alles_app():
            self.assertIsNone(DEUTSCH.search(t), t)
        self.assertEqual(pa.docker_stufe({"PATH": "/gibt/es/nicht"}), (False, "Docker not found"))
        self.assertIn("release_bundle", pa.pruefen({}, Path("/x"), Path("/x"), {}, Path("/x"), None, "2030-01-01", "T",
                                                   meldung=lambda *_: None)["uebersprungen"])   # pruefen.py sucht danach

    def test_deutsch_unveraendert(self):
        sprache.setzen("en")
        alles_app()
        sprache.setzen("de")
        _, zeilen = pa.mobsf_uebersetzen(BERICHT)
        self.assertIn(("App", "Beispiel (com.example.app), Version 1.2.3 (Code 7), Ziel-SDK 36, Mindest-SDK 26"), zeilen)
        self.assertIn(("Manifest und Netzwerk", "1 Meldung mit Schwere hoch oder Warnung"), zeilen)   # AP-SEC9f D3: Einzahl
        self.assertEqual(pa.docker_stufe(ohne=True), (False, "auf Wunsch abgeschaltet mit --ohne-docker"))
        self.assertEqual(pa.container_zeile("MobSF startet nicht"), "MobSF startet nicht")
        e = echtheit.bewerten({"hat_android": True, "hat_ios": False, "app": {"android": [], "ios": []}, "server": {"android": [], "ios": []}}, True)
        self.assertEqual(e["text"], "Android: Play Integrity in der App nicht gefunden; vom Server nicht verlangt (kein Prüfmuster im Server-Code) (nur Muster)")
        self.assertEqual(e["zustand"], "geprüft")   # Kennwert bleibt in jeder Sprache
        sprache.setzen("en")
        self.assertEqual(echtheit.bewerten({"hat_android": False}, True)["zustand"], "nicht vorhanden")

    def test_ein_und_mehrzahl(self):
        for n, de, en in ((0, "0 Meldungen", "0 issues"), (1, "1 Meldung ", "1 issue rated"), (2, "2 Meldungen", "2 issues")):
            b = dict(BERICHT, manifest_analysis={"manifest_findings": [{"rule": f"r{i}", "severity": "high", "title": "t"} for i in range(n)]})
            sprache.setzen("de")
            self.assertTrue(dict(pa.mobsf_uebersetzen(b)[1])["Manifest und Netzwerk"].startswith(de))
            sprache.setzen("en")
            self.assertTrue(dict(pa.mobsf_uebersetzen(b)[1])["Manifest and network"].startswith(en))
        sprache.setzen("en")
        self.assertEqual([pa._anz("treffer_mb", n, mb=3) for n in (0, 1, 2)], ["0 hits in 3 MB", "1 hit in 3 MB", "2 hits in 3 MB"])
        self.assertEqual([pi._anz("teil_domains", n) for n in (0, 1, 2)], ["0 exception domains", "1 exception domain", "2 exception domains"])
        self.assertEqual([pa._anz("mobsf_lauf_wert", n) for n in (0, 1, 2)],
                         ["without network, 0 seconds", "without network, 1 second", "without network, 2 seconds"])
        sprache.setzen("de")
        self.assertEqual([pa._anz("treffer_mb", n, mb=3) for n in (0, 1, 2)], ["0 Treffer in 3 MB", "1 Treffer in 3 MB", "2 Treffer in 3 MB"])

    def test_ablauf_in_tagen(self):
        import datetime as _dt
        import plistlib
        def app(ende):
            d = Path(tempfile.mkdtemp()) / "B.app"
            d.mkdir()
            pl_ = plistlib.dumps({"ExpirationDate": _dt.datetime.fromisoformat(ende + "T12:00:00")})
            (d / "embedded.mobileprovision").write_bytes(b"\x30" + pl_)
            return d
        for ende, de, en in (("2001-01-01", "in 0 Tagen", "in 0 days"), ("2001-01-02", "in 1 Tag)", "in 1 day)"),
                             ("2001-01-03", "in 2 Tagen", "in 2 days")):
            sprache.setzen("de")
            self.assertIn(de, pi.ablauf_pruefen(app(ende), "2001-01-01")[0][0]["text"])
            sprache.setzen("en")
            f, z = pi.ablauf_pruefen(app(ende), "2001-01-01")
            self.assertIn(en, f[0]["text"])
            self.assertIn(ende, f[0]["text"])            # englisch: Datum als JJJJ-MM-TT
            self.assertIn("Provisioning profile expiry", dict(z))


if __name__ == "__main__":
    unittest.main()
