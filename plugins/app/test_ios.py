# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer pruefung_ios.py ohne Docker und ohne Netz (nur erfundene Werte, erfundene Mini-App).

Aufruf:  python3 -I test_ios.py
"""
import json
import os
import plistlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pruefung_ios as pi  # noqa: E402
import sprache  # noqa: E402

sprache.setzen("de")   # die Tests prüfen deutsche Sätze (AP-SEC9e)

GOOGLE_ARTIG = "AI" + "za" + "Sy" + "X" * 33


def regeln(funde):
    return sorted(f["regel"] for f in funde)


class InfoPlist(unittest.TestCase):
    def test_sauber(self):
        funde, zeilen = pi.info_plist_pruefen({"NSCameraUsageDescription": "Die Beispiel-App braucht die Kamera für Strichcodes.",
                                               "MinimumOSVersion": "17.0"})
        self.assertEqual(funde, [])
        self.assertIn(("App Transport Security", "Standard (nur verschlüsselte Verbindungen), keine Ausnahmen"), zeilen)

    def test_ats_aus_und_ausnahme(self):
        info = {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True, "NSAllowsArbitraryLoadsInWebContent": True,
                                           "NSExceptionDomains": {"beispiel.test": {"NSExceptionAllowsInsecureHTTPLoads": True}}}}
        funde, _ = pi.info_plist_pruefen(info)
        self.assertEqual(regeln(funde), ["ats-alles-erlaubt", "ats-ausnahme-http", "ats-webinhalt"])
        self.assertEqual({f["regel"]: f["schwere"] for f in funde}["ats-alles-erlaubt"], "mittel")

    def test_url_schema_nur_hinweis(self):
        funde, zeilen = pi.info_plist_pruefen({"CFBundleURLTypes": [{"CFBundleURLSchemes": ["meineapp"]}]})
        self.assertEqual([(f["regel"], f["schwere"]) for f in funde], [("url-schema-eigen", "hinweis")])
        self.assertIn(("URL-Schemata der App", "meineapp"), zeilen)

    def test_berechtigungstexte(self):
        funde, _ = pi.info_plist_pruefen({"NSCameraUsageDescription": "Kamera", "NSContactsUsageDescription": "Damit wir Kontakte finden können."})
        self.assertEqual(regeln(funde), ["berechtigung-heikel", "berechtigungstext-leer"])
        for f in funde:
            self.assertIn(f["schwere"], ("niedrig", "hinweis"))

    def test_schluessel_im_text_wird_nicht_ausgegeben(self):
        funde, _ = pi.info_plist_pruefen({"NSAppTransportSecurity": {"NSExceptionDomains": {GOOGLE_ARTIG: {"NSExceptionAllowsInsecureHTTPLoads": True}}}})
        t = pi._fund("ios-pruefung", "x", "Info.plist", None, "niedrig", funde[0]["text"])["text"]
        self.assertNotIn(GOOGLE_ARTIG, t)


class Entitlements(unittest.TestCase):
    def test_nicht_lesbar(self):
        funde, zeilen = pi.entitlements_pruefen(None)
        self.assertEqual(funde, [])
        self.assertIn("nicht lesbar", zeilen[0][1])

    def test_debug_und_push(self):
        funde, _ = pi.entitlements_pruefen({"get-task-allow": True, "aps-environment": "development",
                                            "keychain-access-groups": ["ABC.*"],
                                            "com.apple.developer.associated-domains": ["applinks:*.beispiel.test"]})
        self.assertEqual(regeln(funde), ["entitlement-domain-wildcard", "entitlement-get-task-allow",
                                         "entitlement-keychain-wildcard", "entitlement-push-entwicklung"])

    def test_sauber(self):
        funde, zeilen = pi.entitlements_pruefen({"com.apple.developer.associated-domains": ["applinks:beispiel.test"]})
        self.assertEqual(funde, [])
        self.assertIn(("Zugeordnete Domains (Universal Links)", "applinks:beispiel.test"), zeilen)


class EntitlementsText(unittest.TestCase):
    def test_textform(self):
        text = ("[Dict]\n\t[Key] com.apple.developer.associated-domains\n\t[Value]\n\t\t[Array]\n\t\t\t[String] applinks:beispiel.test\n"
                "\t[Key] get-task-allow\n\t[Value]\n\t\t[Bool] true\n\t[Key] aps-environment\n\t[Value]\n\t\t[String] development\n")
        e = pi.entitlements_text_lesen(text)
        self.assertEqual(e["com.apple.developer.associated-domains"], ["applinks:beispiel.test"])
        self.assertIs(e["get-task-allow"], True)
        self.assertEqual(e["aps-environment"], "development")
        funde, _ = pi.entitlements_pruefen(e)
        self.assertEqual(regeln(funde), ["entitlement-get-task-allow", "entitlement-push-entwicklung"])

    def test_leer_ist_nicht_lesbar(self):
        self.assertIsNone(pi.entitlements_text_lesen("nichts"))

    def test_datei_xcent_hat_vorrang(self):
        with tempfile.TemporaryDirectory() as t:
            app = Path(t) / "X.app"
            app.mkdir()
            (app / "archived-expanded-entitlements.xcent").write_bytes(plistlib.dumps({"get-task-allow": False}))
            self.assertEqual(pi.entitlements_lesen(app), {"get-task-allow": False})


class Datenschutz(unittest.TestCase):
    def test_fehlt(self):
        funde, _ = pi.datenschutz_manifest_pruefen(None)
        self.assertEqual([(f["regel"], f["schwere"]) for f in funde], [("datenschutz-manifest-fehlt", "mittel")])

    def test_plausibel(self):
        m = {"NSPrivacyTracking": False, "NSPrivacyTrackingDomains": [], "NSPrivacyCollectedDataTypes": [],
             "NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults",
                                            "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]}]}
        funde, zeilen = pi.datenschutz_manifest_pruefen(m)
        self.assertEqual(funde, [])
        self.assertIn(("Abgefragte Systemfunktionen (mit Grund)", "UserDefaults"), zeilen)

    def test_probleme(self):
        m = {"NSPrivacyTracking": True, "NSPrivacyTrackingDomains": [],
             "NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryDiskSpace", "NSPrivacyAccessedAPITypeReasons": []},
                                           {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp", "NSPrivacyAccessedAPITypeReasons": ["falsch"]},
                                           {"NSPrivacyAccessedAPIType": "Erfunden", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]}]}
        funde, _ = pi.datenschutz_manifest_pruefen(m)
        self.assertEqual(regeln(funde), ["datenschutz-grund-fehlt", "datenschutz-grund-form", "datenschutz-kategorie-unbekannt",
                                         "datenschutz-tracking-ohne-domains"])

    def test_domains_ohne_tracking(self):
        funde, _ = pi.datenschutz_manifest_pruefen({"NSPrivacyTracking": False, "NSPrivacyTrackingDomains": ["a.test"]})
        self.assertEqual(regeln(funde), ["datenschutz-domains-ohne-tracking"])


class Ablauf(unittest.TestCase):
    """AP-SEC9b Teil C4: Ablauf von Profil und Zertifikat, Hinweis 30 Tage vorher (erfundenes Profil)."""
    def app(self, ende, zerts=()):
        import datetime as _dt
        d = Path(tempfile.mkdtemp()) / "Beispiel.app"
        d.mkdir()
        pl = plistlib.dumps({"Name": "Beispiel", "ExpirationDate": _dt.datetime.fromisoformat(ende + "T12:00:00"),
                             "DeveloperCertificates": list(zerts)})
        (d / "embedded.mobileprovision").write_bytes(b"\x30\x80SIGNIERT" + pl + b"\x00\x00ENDE")
        return d

    def test_gueltig(self):
        funde, zeilen = pi.ablauf_pruefen(self.app("2001-06-01"), "2001-01-01")
        self.assertEqual(funde, [])
        self.assertIn("gültig bis 01.06.2001", dict(zeilen)["Ablauf Bereitstellungsprofil"])
        self.assertEqual(dict(zeilen)["Ablauf Signaturzertifikat"], "kein Zertifikat im Profil")

    def test_laeuft_bald_ab(self):
        funde, zeilen = pi.ablauf_pruefen(self.app("2001-01-20"), "2001-01-01")
        self.assertEqual(regeln(funde), ["profil-laeuft-ab"])
        self.assertEqual(funde[0]["werkzeug"], "ios-ablauf")
        self.assertEqual(funde[0]["schwere"], "mittel")
        self.assertIn("in 19 Tagen", funde[0]["text"])

    def test_abgelaufen(self):
        funde, _ = pi.ablauf_pruefen(self.app("2000-12-01"), "2001-01-01")
        self.assertEqual(regeln(funde), ["profil-abgelaufen"])
        self.assertEqual(funde[0]["schwere"], "hoch")

    def test_ohne_profil(self):
        d = Path(tempfile.mkdtemp()) / "X.app"
        d.mkdir()
        self.assertEqual(pi.ablauf_pruefen(d, "2001-01-01"), ([], [("Ablauf Profil und Zertifikat",
                                                                    "kein Bereitstellungsprofil im Archiv (embedded.mobileprovision fehlt)")]))

    def test_zertifikat_mit_openssl(self):
        import shutil as _sh, subprocess as _sp, datetime as _dt
        o = _sh.which("openssl")
        if not o:
            self.skipTest("openssl fehlt")
        t = Path(tempfile.mkdtemp())
        _sp.run([o, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "10", "-subj", "/CN=Beispiel Wegwerf",
                 "-keyout", str(t / "k.pem"), "-outform", "DER", "-out", str(t / "c.der")], check=True, capture_output=True)
        (t / "k.pem").unlink()   # Wegwerf-Schlüssel nur für diesen Test
        heute = _dt.date.today()
        funde, zeilen = pi.ablauf_pruefen(self.app((heute + _dt.timedelta(days=200)).isoformat(), [(t / "c.der").read_bytes()]),
                                          heute.isoformat(), o)
        self.assertEqual(regeln(funde), ["zertifikat-laeuft-ab"])
        self.assertIn("läuft am", dict(zeilen)["Ablauf Signaturzertifikat"])


class MiniApp(unittest.TestCase):
    """Erfundene Mini-App als Ordner: Fingerabdruck, Verpacken, Bibliotheken, ganzer Ablauf mit uebersprungenem Docker."""

    def bauen(self, t: Path) -> Path:
        arch = t / "Test.xcarchive"
        app = arch / "Products" / "Applications" / "Beispiel.app"
        (app / "Frameworks" / "Lib.framework").mkdir(parents=True)
        (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "test.beispiel", "NSCameraUsageDescription": "Kamera für Beispiele."}))
        (app / "Beispiel").write_bytes(b"\xcf\xfa\xed\xfe" + b"x" * 20)
        (app / "Frameworks" / "Lib.framework" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.2.3"}))
        (app / "Frameworks" / "Lib.framework" / "Lib").write_bytes(b"lib")
        return arch

    def test_fingerabdruck_stabil_und_aenderung(self):
        with tempfile.TemporaryDirectory() as t:
            app = self.bauen(Path(t)) / "Products" / "Applications" / "Beispiel.app"
            a = pi.app_fingerabdruck(app)
            self.assertEqual(a, pi.app_fingerabdruck(app))
            (app / "Beispiel").write_bytes(b"anders")
            self.assertNotEqual(a, pi.app_fingerabdruck(app))

    def test_ipa(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            app = self.bauen(t) / "Products" / "Applications" / "Beispiel.app"
            ipa = t / "x.ipa"
            n = pi.ipa_verpacken(app, ipa)
            with zipfile.ZipFile(ipa) as z:
                namen = z.namelist()
            self.assertEqual(n, len(namen))
            self.assertIn("Payload/Beispiel.app/Info.plist", namen)
            self.assertTrue(all(x.startswith("Payload/Beispiel.app/") for x in namen))

    def test_bibliotheken(self):
        with tempfile.TemporaryDirectory() as t:
            app = self.bauen(Path(t)) / "Products" / "Applications" / "Beispiel.app"
            self.assertEqual(pi.bibliotheken_lesen(app), [("Lib", "1.2.3")])

    def test_unveraendert_ueberspringt(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            arch = self.bauen(t)
            fp = pi.app_fingerabdruck(arch / "Products" / "Applications" / "Beispiel.app")
            (t / "ios_fingerabdruck.json").write_text(json.dumps({"sha256": fp, "datum": "2030-01-01"}))
            r = pi.pruefen({"release_ios": {"archiv": str(arch), "version": "1.0"}}, t, t / "roh", {}, Path("/x"), None,
                           "2030-02-01", "Test", meldung=lambda *_: None)
            self.assertEqual(r["unveraendert_seit"], "2030-01-01")
            self.assertIn("unverändert seit 01.01.2030", r["uebersprungen"])
            self.assertFalse((t / "roh").exists())

    def test_archiv_fehlt_oder_nicht_konfiguriert(self):
        r = pi.pruefen({}, Path("/x"), Path("/x"), {}, Path("/x"), None, "2030-01-01", "T", meldung=lambda *_: None)
        self.assertIn("release_ios", r["uebersprungen"])
        r = pi.pruefen({"release_ios": {"archiv": "/gibt/es/nicht"}}, Path("/x"), Path("/x"), {}, Path("/x"), None,
                       "2030-01-01", "T", meldung=lambda *_: None)
        self.assertIn("nicht gefunden", r["uebersprungen"])
        self.assertEqual(r["fehler"], ["iPhone-Archiv fehlt"])

    def test_archiv_bleibt_unveraendert(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            arch = self.bauen(t)
            app = arch / "Products" / "Applications" / "Beispiel.app"
            vorher = pi.app_fingerabdruck(app)
            # Lauf scheitert absichtlich am Docker (kein colima im Test); Archiv muss trotzdem unberuehrt sein.
            pi.pa.Docker.bereit = lambda self: (_ for _ in ()).throw(RuntimeError("kein Docker im Test"))
            bl = t / "bl"
            bl.write_text("#!/bin/sh\nexit 1\n")
            bl.chmod(0o755)
            r = pi.pruefen({"release_ios": {"archiv": str(arch)}}, t, t / "roh", {}, bl, None, "2030-01-01", "T", meldung=lambda *_: None)
            self.assertEqual(vorher, pi.app_fingerabdruck(app))
            self.assertFalse((t / "roh" / "ios").exists())
            self.assertFalse((t / "ios_fingerabdruck.json").exists())     # kein Fingerabdruck nach unvollstaendigem Lauf
            self.assertTrue(any("kein Docker" in f or "Betterleaks" in f for f in r["fehler"]))
            self.assertEqual(r["status"]["app:ios"]["mobsf-ios"], "FEHLER")
            # die eigenen Pruefungen sind trotzdem gelaufen
            self.assertIn("ios-pruefung", r["status"]["app:ios"])

    def test_betterleaks_steht_in_der_werkzeugliste(self):
        """AP-SEC9d: Bei „nur App“ in der Grundstufe war die Tabelle „Werkzeug-Versionen“ leer."""
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            arch = self.bauen(t)
            bl = t / "bl"
            bl.write_text('#!/bin/sh\nif [ "$1" = "--version" ]; then echo "betterleaks version 1.10.1"; exit 0; fi\n'
                          'while [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then echo "[]" > "$2"; fi; shift; done\nexit 0\n')
            bl.chmod(0o755)
            r = pi.pruefen({"release_ios": {"archiv": str(arch)}}, t, t / "roh", {}, bl, None, "2030-01-01", "T",
                           meldung=lambda *_: None, mobsf=False)
            self.assertIn(("Betterleaks über die iPhone-App (eigenes Plugin)", "1.10.1"), r["werkzeuge"])


class ArchivUndIpa(unittest.TestCase):
    """AP-SEC12b Teil A: .ipa und .xcarchive über --app; fehlende Signatur bei Archiven nur Hinweis (erfundene Mini-App)."""

    BL = ('#!/bin/sh\nif [ "$1" = "--version" ]; then echo "betterleaks version 1.10.1"; exit 0; fi\n'
          'while [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then echo "[]" > "$2"; fi; shift; done\nexit 0\n')

    def bl(self, t: Path) -> Path:
        b = t / "bl"
        b.write_text(self.BL)
        b.chmod(0o755)
        return b

    def lauf(self, t: Path, archiv: Path) -> dict:
        return pi.pruefen({"release_ios": {"archiv": str(archiv)}}, t, t / "roh", {}, self.bl(t), None, "2030-01-01", "T",
                          meldung=lambda *_: None, mobsf=False)

    def test_unsigniertes_archiv_nur_hinweis(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            r = self.lauf(t, MiniApp().bauen(t))
            sig = [f for f in r["funde"] if f["regel"] == "ios-signatur-archiv"]
            self.assertEqual(len(sig), 1)
            self.assertEqual(sig[0]["schwere"], "hinweis")
            self.assertIn("Archiv vor dem Hochladen", sig[0]["text"])
            self.assertIn(("Signatur", "noch nicht signiert: Xcode-Archiv vor dem Export (normal, kein Befund)"), r["zeilen"])

    def test_signiertes_archiv_ohne_hinweis(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            arch = MiniApp().bauen(t)
            cs = arch / "Products" / "Applications" / "Beispiel.app" / "_CodeSignature"
            cs.mkdir()
            (cs / "CodeResources").write_bytes(plistlib.dumps({"files": {}}))
            r = self.lauf(t, arch)
            self.assertFalse([f for f in r["funde"] if f["regel"] == "ios-signatur-archiv"])
            self.assertIn(("Signatur", "signiert (Xcode-Export)"), r["zeilen"])

    def ipa_bauen(self, t: Path, signiert=True, boese=None) -> Path:
        arch = MiniApp().bauen(t)
        app = arch / "Products" / "Applications" / "Beispiel.app"
        if signiert:
            (app / "_CodeSignature").mkdir()
            (app / "_CodeSignature" / "CodeResources").write_bytes(b"x")
        ipa = t / "Beispiel.ipa"
        pi.ipa_verpacken(app, ipa)
        if boese:
            with zipfile.ZipFile(ipa, "a") as z:
                z.writestr(boese, b"x")
        return ipa

    def test_ipa_wird_entpackt_und_geprueft(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            ipa = self.ipa_bauen(t)
            r = self.lauf(t, ipa)
            self.assertIsNone(r["uebersprungen"])
            self.assertIn("ios-pruefung", r["status"]["app:ios"])
            self.assertIn(("Signatur", "signiert (Xcode-Export)"), r["zeilen"])
            self.assertFalse((t / "roh" / "ios_ipa").exists())   # Entpacktes wird gelöscht
            self.assertTrue((t / "ios_fingerabdruck.json").exists())

    def test_unsignierte_ipa_hinweis(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            r = self.lauf(t, self.ipa_bauen(t, signiert=False))
            sig = [f for f in r["funde"] if f["regel"] == "ios-signatur-archiv"]
            self.assertEqual([f["schwere"] for f in sig], ["hinweis"])
            self.assertIn("Entwicklungs-Build", sig[0]["text"])

    def test_ipa_mit_pfad_nach_aussen(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            r = self.lauf(t, self.ipa_bauen(t, boese="Payload/Beispiel.app/../../ausbruch.txt"))
            self.assertIn("nicht lesbar", r["uebersprungen"])
            self.assertFalse((t / "ausbruch.txt").exists())
            self.assertFalse((t / "roh" / "ios_ipa").exists())

    def test_mobsf_signatur_meldungen_gelten_als_archiv_normal(self):
        for regel, text in (("macho-code-signature", "This binary does not have a code signature."),
                            ("macho-encrypted", "This binary is not encrypted.")):
            self.assertTrue(pi.ARCHIV_NORMAL.search(regel + " " + text))
        self.assertFalse(pi.ARCHIV_NORMAL.search("ats-nsallowsarbitraryloads App Transport Security is disabled"))

    def test_app_art(self):
        import quellen
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            for name, art in (("a.aab", "android"), ("a.apk", "android"), ("a.ipa", "ios"), ("a.zip", None)):
                (t / name).write_bytes(b"x")
                self.assertEqual(quellen.app_art(t / name), art, name)
            (t / "B.xcarchive").mkdir()
            self.assertEqual(quellen.app_art(t / "B.xcarchive"), "ios")
            self.assertIn("release_ios:\n  archiv:", quellen.minimale_konfig("b", [], [], str(t / "B.xcarchive"), False, "2030-01-01"))
            self.assertIn("release_bundle:\n  pfad:", quellen.minimale_konfig("b", [], [], str(t / "a.aab"), False, "2030-01-01"))


class MobsfUebersetzen(unittest.TestCase):
    def test_nur_warnungen_und_zahlen(self):
        r = {"app_name": "Beispiel", "bundle_id": "test.beispiel", "app_version": "1.0", "min_os_version": "17.0",
             "ats_analysis": {"ats_findings": [{"issue": "App Transport Security ausgeschaltet", "severity": "high", "description": "x"},
                                               {"issue": "Hinweis", "severity": "info"}]},
             "macho_analysis": {"pie": {"has_pie": True, "severity": "info", "description": "ok"},
                                "stack_canary": {"has_canary": False, "severity": "warning", "description": "Kein Stack-Canary"}},
             "binary_analysis": [], "secrets": [GOOGLE_ARTIG, "b"], "libraries": ["libc"], "trackers": {"trackers": []},
             "appsec": {"security_score": 70}}
        funde, zeilen = pi.mobsf_uebersetzen_ios(r)
        self.assertEqual(sorted((f["regel"], f["schwere"]) for f in funde),
                         [("ats-app-transport-security-ausgeschaltet", "mittel"), ("macho-stack-canary", "niedrig")])
        text = json.dumps(zeilen) + json.dumps(funde)
        self.assertNotIn(GOOGLE_ARTIG, text)
        self.assertIn(("Mögliche Geheimnisse laut MobSF (Werte nicht übernommen)", "2"), zeilen)

    def test_leer(self):
        funde, zeilen = pi.mobsf_uebersetzen_ios({})
        self.assertEqual(funde, [])
        self.assertTrue(zeilen)


class Zusammenfuehren(unittest.TestCase):
    def leer(self, **k):
        d = {"uebersprungen": None, "unveraendert_seit": None, "funde": [], "status": {}, "zeilen": [], "fehler": [],
             "aufraeumen": [], "werkzeuge": []}
        d.update(k)
        return d

    def test_beide_uebersprungen(self):
        a = self.leer(uebersprungen="A unverändert", unveraendert_seit="2030-01-02")
        i = self.leer(uebersprungen="I unverändert", unveraendert_seit="2030-01-03")
        e = pi.zusammenfuehren(a, i)
        self.assertEqual(e["unveraendert_seit"], "2030-01-02")
        self.assertIn("iPhone:", e["uebersprungen"])

    def test_einer_geprueft(self):
        e = pi.zusammenfuehren(self.leer(uebersprungen="A", unveraendert_seit="2030-01-02"),
                               self.leer(funde=[{"x": 1}], zeilen=[("P", "E")], status={"app:ios": {"mobsf-ios": "PASSED"}}))
        self.assertIsNone(e["uebersprungen"])
        self.assertIsNone(e["unveraendert_seit"])
        self.assertEqual(e["zeilen"], [("iPhone: P", "E")])
        self.assertEqual(len(e["funde"]), 1)

    def test_ohne_android(self):
        i = self.leer(zeilen=[("P", "E")])
        self.assertIs(pi.zusammenfuehren(None, i), i)


if __name__ == "__main__":
    unittest.main()
