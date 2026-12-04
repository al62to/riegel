# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests für AP-SEC9e: Wahl der Sprache, Ein- und Mehrzahl, gleiche Schlüssel in de.yaml und en.yaml.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_sprache.py
"""

import sys
import unittest
from pathlib import Path

import yaml

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
import sprache  # noqa: E402

ORDNER = HIER.parent / "konfig" / "erklaerungen"


def flach(s: str) -> set:
    """Alle Schlüssel einer Sprachdatei (Befund-Karten und texte)."""
    return sprache.schluessel_flach(yaml.safe_load((ORDNER / f"{s}.yaml").read_text(encoding="utf-8")) or {})


class Wahl(unittest.TestCase):
    def test_argument_vor_einstellung_vor_umgebung(self):
        env = {"LANG": "de_AT.UTF-8"}
        self.assertEqual(sprache.waehlen("en", {"sprache": "de"}, env), "en")
        self.assertEqual(sprache.waehlen(None, {"sprache": "en"}, env), "en")
        self.assertEqual(sprache.waehlen(None, {}, env), "de")
        self.assertEqual(sprache.waehlen(None, None, {"LANG": "en_US.UTF-8"}), "en")

    def test_umgebung(self):
        self.assertEqual(sprache.aus_umgebung({"LC_ALL": "de_DE.UTF-8", "LANG": "en_US.UTF-8"}), "de")
        self.assertEqual(sprache.aus_umgebung({"LC_ALL": "en_GB.UTF-8", "LANG": "de_DE.UTF-8"}), "en")
        self.assertEqual(sprache.aus_umgebung({"LANG": "de"}), "de")
        for leer in ({}, {"LANG": ""}, {"LANG": "C"}, {"LANG": "POSIX"}, {"LANG": "fr_FR.UTF-8"}, {"LANG": "tr_TR.UTF-8"}):
            self.assertEqual(sprache.aus_umgebung(leer), "en", leer)

    def test_ungueltig_gilt_als_nicht_gesetzt(self):
        self.assertEqual(sprache.waehlen("fr", {"sprache": "xx"}, {"LANG": "de_CH.UTF-8"}), "de")

    def test_datum(self):
        self.assertEqual(sprache.datum("2026-12-03", "de"), "03.12.2026")
        self.assertEqual(sprache.datum("2026-12-03", "en"), "2026-12-03")


class Texte(unittest.TestCase):
    def test_aufzaehlen(self):
        self.assertEqual(sprache.aufzaehlen(["a", "b", "c"], "de"), "a, b und c")
        self.assertEqual(sprache.aufzaehlen(["a", "b"], "en"), "a and b")

    def test_fehlender_text_ist_ein_fehler(self):
        with self.assertRaises(KeyError):
            sprache.t("gibt.es.nicht", "de")


class GleicheSchluessel(unittest.TestCase):
    def test_jeder_schluessel_in_beiden_sprachen(self):
        de, en = flach("de"), flach("en")
        self.assertEqual(sorted(de - en), [], "fehlen in en.yaml")
        self.assertEqual(sorted(en - de), [], "fehlen in de.yaml")


if __name__ == "__main__":
    unittest.main()
