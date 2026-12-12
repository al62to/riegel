# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests für AP-SEC12b C4 (nur erfundene Daten, ohne Netz, ohne Docker): Opengrep-Funde ohne eigene Erklärung zeigen
die Meldung der Regel und einen allgemeinen Satz zur Einschätzung; die häufigen Regeln der freien Regelsätze haben eigene
Erklärungen in de.yaml und en.yaml.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_opengrep_erklaerung.py
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

os.environ["SICHERHEIT_SALZ_DATEI"] = str(Path(tempfile.mkdtemp()) / "salz")
HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
sys.path.insert(0, str(HIER.parent / "plugins" / "bericht_vorlage"))
import pruefen  # noqa: E402
import erklaerungen  # noqa: E402
import sprache  # noqa: E402

HEUTE = "2000-01-02"
ORDNER = HIER.parent / "konfig" / "erklaerungen"
ALT_DE = "noch keine eigene Erklärung"
ALT_EN = "no plain-language explanation for this rule yet"

# Häufige Regeln der freien Regelsätze (patched, mobsfscan, njsscan); die ersten fünf aus einem echten Lauf gesetzt.
LISTE = [
    "android_kotlin_logging", "android_logging", "android_ssl_pinning", "ios_log", "ios_keychain_weak_accessibility_value",
    "python_assert_rule-assert-used", "python_urlopen_rule-urllib-urlopen", "python_xml_rule-element", "python_xml_rule-minidom",
    "python_exec_rule-subprocess-call", "python_exec_rule-subprocess-popen-shell-true", "python_exec_rule-subprocess-shell-TRUE",
    "generic_os_command_exec", "javascript_eval_rule-eval-with-expression", "python_eval_rule-eval",
    "python_crypto_rule-hash-sha1", "python_crypto_rule-hash-md5", "android_kotlin_md5", "android_kotlin_sha1", "node_md5",
    "python_tmpdir_rule-hardcodedtmp", "ios_cert_pinning", "ios_keychain_weak_acl_device_passcode", "ios_biometric_acl",
    "ios_biometric_bool", "android_kotlin_sql_raw_query", "android_kotlin_pending_intent_not_immutable",
    "android_pending_intent_not_immutable", "android_kotlin_webview", "webview_javascript_interface", "world_readable",
    "android_kotlin_world_readable", "regex_dos", "express_open_redirect2",
    "riegel_python_yaml_unsicher",   # eigene Regel von Riegel (AP-SEC14h)
]

MELDUNG = ("The application was found doing something\nthat might be risky in some cases. " + "Lorem ipsum dolor sit amet. " * 20
           + "{projekt} bleibt so.")


def fund(**kw) -> dict:
    f = {"repo": "app", "werkzeug": "opengrep", "regel": "beispiel_rule-ganz-unbekannt", "datei": "a.py", "zeile": 3,
         "schwere": "mittel", "text": MELDUNG, "paket": None, "version": None, "festgelegt": None, "behoben_ab": None}
    f.update(kw)
    return f


def karte(spr: str, f: dict) -> dict:
    sprache.setzen(spr)
    erklaerungen._CACHE.clear()
    tmp = Path(tempfile.mkdtemp())
    (tmp / "a.py").write_text("x = 1\ny = 2\nz = 3\n")
    repos = {"app": {"name": "app", "ok": True, "pfad": tmp, "quelle": "ordner"}}
    laeufe = {"app": {"status": {w: "PASSED" for w in pruefen.SCANNER}}}
    l = {"befunde": [], "kein_befund": []}
    pruefen.abgleichen(l, [f], repos, laeufe, HEUTE, "L", projekt="beispiel")
    return pruefen.fuer_vorlage(l["befunde"][0], "beispiel")


class UnbekannteRegel(unittest.TestCase):
    def tearDown(self):
        sprache.setzen("de")
        erklaerungen._CACHE.clear()

    def test_meldung_statt_altem_satz_de(self):
        d = karte("de", fund())
        r = d["risiko"]
        self.assertNotIn(ALT_DE, r)
        self.assertIn("Opengrep sagt dazu (englisch):", r)
        self.assertIn("The application was found doing something that might be risky", r)   # Zeilenumbruch entfernt
        self.assertNotIn("\n", r)
        self.assertIn("Tests", r)                     # allgemeiner Satz zur Einschätzung
        self.assertIn("Nutzerdaten", r)
        self.assertIn(" …“", r)                       # gekürzt
        self.assertNotIn("{projekt} bleibt so", r)    # Ende abgeschnitten
        self.assertNotIn(ALT_DE, d["kleingedruckt"])
        self.assertIn("Allgemeiner Baustein", d["kleingedruckt"])

    def test_meldung_statt_altem_satz_en(self):
        d = karte("en", fund())
        self.assertNotIn(ALT_EN, d["risiko"])
        self.assertIn('Opengrep says (original): "The application was found doing something that might', d["risiko"])
        self.assertIn("user data", d["risiko"])
        self.assertNotIn("no specific explanation", d["kleingedruckt"])

    def test_kuerzen(self):
        k = erklaerungen.meldung_kurz(MELDUNG)
        self.assertLessEqual(len(k), erklaerungen.MELDUNG_LAENGE + 2)
        self.assertTrue(k.endswith(" …"))
        self.assertEqual(erklaerungen.meldung_kurz("Kurz.\n  Zwei  Zeilen."), "Kurz. Zwei Zeilen.")
        self.assertEqual(erklaerungen.meldung_kurz(None), "")

    def test_platzhalter_in_der_meldung_bleiben_text(self):
        d = karte("de", fund(text="Rule text with {projekt} and {repo} inside."))
        self.assertIn("„Rule text with {projekt} and {repo} inside.“", d["risiko"])

    def test_ohne_meldung_alter_satz(self):
        d = karte("de", fund(text=""))
        self.assertIn(ALT_DE, d["risiko"])

    def test_anderes_werkzeug_unveraendert(self):
        d = karte("de", fund(werkzeug="zizmor", regel="zizmor/ganz-unbekannt", datei=".github/workflows/a.yml", text="Some text."))
        self.assertIn(ALT_DE, d["risiko"])


class EigeneErklaerungen(unittest.TestCase):
    def test_jede_listen_regel_hat_eigene_art_in_de_und_en(self):
        self.assertGreaterEqual(len(LISTE), 20)
        de, en = erklaerungen.laden("de"), erklaerungen.laden("en")
        roh_de = yaml.safe_load((ORDNER / "de.yaml").read_text(encoding="utf-8"))["arten"]
        roh_en = yaml.safe_load((ORDNER / "en.yaml").read_text(encoding="utf-8"))["arten"]
        for regel in LISTE:
            for r in (regel, "tmp.konfig.regeln.satz." + regel):   # auch mit Pfad vor der Kennung
                k = erklaerungen.art_fuer({"werkzeug": "opengrep", "regel": r}, de)
                self.assertTrue(k.startswith("og_"), f"{r}: {k}")
                self.assertEqual(k, erklaerungen.art_fuer({"werkzeug": "opengrep", "regel": r}, en))
            for feld in ("titel", "risiko", "vorschlag", "aufwand", "fix"):
                self.assertTrue(str(roh_de[k].get(feld) or "").strip(), f"{k}: {feld} fehlt in de")
                self.assertTrue(str(roh_en[k].get(feld) or "").strip(), f"{k}: {feld} fehlt in en")
            self.assertNotEqual(roh_de[k]["titel"], roh_en[k]["titel"], k)
            self.assertEqual(roh_de[k]["treffer"], roh_en[k]["treffer"], k)
        og_de = {k for k in roh_de if k.startswith("og_")}
        self.assertEqual(og_de, {k for k in roh_en if k.startswith("og_")})

    def test_grobe_muster_bleiben(self):
        # Ähnliche, aber andere Kennungen fallen weiter auf die groben Arten.
        self.assertEqual(erklaerungen.art_fuer({"werkzeug": "opengrep", "regel": "python.lang.security.audit.eval-detected"}), "unsichere_funktion")
        self.assertEqual(erklaerungen.art_fuer({"werkzeug": "opengrep", "regel": "android_logging_extra"}), "allgemein")
        self.assertEqual(erklaerungen.art_fuer({"werkzeug": "zizmor", "regel": "android_logging"}), "allgemein")

    def test_vorher_falsch_als_geheimnis(self):
        # „hardcodedtmp“ ist kein Schlüssel: früher passte das grobe Muster „hardcoded“ der Geheimnisse.
        self.assertEqual(erklaerungen.art_fuer({"werkzeug": "opengrep", "regel": "python_tmpdir_rule-hardcodedtmp"}), "og_tmp")

    def test_karte_mit_eigener_art(self):
        d = karte("de", fund(regel="android_kotlin_logging", datei="a.py"))
        self.assertIn("Geräte-Protokoll", d["titel"])
        self.assertNotIn("Opengrep sagt dazu", d["risiko"])
        self.assertNotIn("Allgemeiner Baustein", d["kleingedruckt"])
        sprache.setzen("de")
        erklaerungen._CACHE.clear()


if __name__ == "__main__":
    sprache.setzen("de")
    unittest.main(verbosity=2)
