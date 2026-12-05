# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer "Einordnung nur fuer die genaue Stelle" (AP-SEC7b Teil B) und Testordner bei der Geheimnis-Suche (Teil A).

Nur erfundene Daten. Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_stelle.py
"""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["SICHERHEIT_SALZ_DATEI"] = str(Path(tempfile.mkdtemp()) / "salz")   # eigenes Salz fuer die Tests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import einordnung  # noqa: E402
import pruefen  # noqa: E402
import sprache  # noqa: E402


def setUpModule():
    sprache.setzen("de")   # LANG ist hier leer (= Englisch); die Tests prüfen deutsche Sätze

REGELN = pruefen.standard_regeln_laden()
HEUTE = "2000-01-02"
XML = "python.lang.security.use-defused-xml.use-defused-xml"
SQL = "python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query"


def fund(**kw):
    f = {"repo": "app", "werkzeug": "opengrep", "regel": XML, "datei": "tools/gen.py", "zeile": 3, "schwere": "mittel",
         "text": "x", "paket": None, "version": None, "festgelegt": None, "behoben_ab": None}
    f.update(kw)
    return f


class Basis(unittest.TestCase):
    def setUp(self):
        self.pfad = Path(tempfile.mkdtemp())
        self.repos = {"app": {"name": "app", "ok": True, "pfad": self.pfad}}
        self.laeufe = {"app": {"status": {w: "PASSED" for w in pruefen.SCANNER}}}
        self.schreibe("tools/gen.py", ["import a", "import b", "x = parse(a)", "y = 1", "z = 2"])
        self.schreibe("db.py", ["import sqlite3", "c = 1", "c.execute('ALTER ' + t)", "d = 2", "e = 3"])
        self.liste = {"befunde": [], "kein_befund": []}

    def schreibe(self, rel, zeilen):
        p = self.pfad / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(zeilen) + "\n")

    def lauf(self, funde, **kw):
        return pruefen.abgleichen(self.liste, funde, self.repos, self.laeufe, HEUTE, "Lauf", einordnung_regeln=REGELN, **kw)


class Fingerabdruck(Basis):
    def test_stabil_und_nur_fuer_genaue_stelle(self):
        a = einordnung.fingerabdruck(fund(), self.repos)
        self.assertEqual(a, einordnung.fingerabdruck(fund(), self.repos))
        self.assertNotEqual(a, einordnung.fingerabdruck(fund(zeile=4), self.repos))             # andere Zeile
        self.assertNotEqual(a, einordnung.fingerabdruck(fund(regel=SQL), self.repos))            # andere Regel
        self.assertNotEqual(a, einordnung.fingerabdruck(fund(datei="db.py"), self.repos))        # andere Datei

    def test_kein_klartext_hash_der_zeile(self):
        """Der Fingerabdruck ist kein einfacher SHA-256 der Zeile (sonst waeren kurze Geheimnisse ratbar)."""
        f = fund()
        zeile = "x = parse(a)"
        roh = "\x1f".join(["opengrep", XML, "tools/gen.py", "3", "3", zeile])
        self.assertNotEqual(einordnung.fingerabdruck(f, self.repos), hashlib.sha256(roh.encode()).hexdigest()[:20])
        self.assertNotIn(zeile, einordnung.fingerabdruck(f, self.repos))

    def test_nicht_lesbar_ist_none(self):
        self.assertIsNone(einordnung.fingerabdruck(fund(datei="gibt_es_nicht.py"), self.repos))
        self.assertIsNone(einordnung.fingerabdruck(fund(zeile=999), self.repos))
        self.assertIsNone(einordnung.fingerabdruck(fund(datei="../x"), self.repos))
        self.assertIsNone(einordnung.fingerabdruck(fund(datei="../x", zeile=None), self.repos))

    def test_stelle_ohne_zeile(self):
        """AP-SEC12b Teil D: Datei ohne Zeile (Schlüsselspeicher) bekommt einen Fingerabdruck aus Pfad und Größe, ohne Inhalt."""
        p = self.pfad / "app/src/androidTest/assets/test.p12"
        p.parent.mkdir(parents=True)
        p.write_bytes(b"ATTRAPPE")
        f = fund(werkzeug="betterleaks", regel="pkcs12-file", datei="app/src/androidTest/assets/test.p12", zeile=None)
        a = einordnung.fingerabdruck(f, self.repos)
        self.assertTrue(a)
        self.assertEqual(a, einordnung.fingerabdruck(f, self.repos))
        p.write_bytes(b"ANDERE ATTRAPPE")
        self.assertNotEqual(a, einordnung.fingerabdruck(f, self.repos))          # andere Datei, andere Größe
        nicht_kopiert = einordnung.fingerabdruck({**f, "datei": "signatur/nicht_kopiert.p12"}, self.repos)
        self.assertTrue(nicht_kopiert)                                            # nur Pfad (Ordner-Weg kopiert keine Schlüssel)

    def test_akzeptieren_haelt_bei_datei_ohne_zeile(self):
        """Fehler aus einem echten Lauf: Akzeptieren mit einer Stelle ohne Zeile hielt nur bis zum nächsten Lauf."""
        p = self.pfad / "app/src/androidTest/assets/test.p12"
        p.parent.mkdir(parents=True)
        p.write_bytes(b"ATTRAPPE")
        funde = [fund(werkzeug="betterleaks", regel="pkcs12-file", datei="app/src/androidTest/assets/test.p12", zeile=None, schwere="hoch"),
                 fund(werkzeug="betterleaks", regel="pkcs12-file", datei="db.py", zeile=2, schwere="hoch")]
        self.lauf(funde)
        self.assertEqual(len(self.liste["befunde"]), 1)
        b = self.liste["befunde"][0]
        self.assertEqual(len(b["stellen_fp"]), 2)
        b["status"], b["akzeptiert_fp"] = "akzeptiert", list(b["stellen_fp"])   # wie --akzeptieren
        a = self.lauf(funde)
        self.assertEqual(b["status"], "akzeptiert")
        self.assertEqual(a["neu_pruefen"], [])
        p.write_bytes(b"ANDERE ATTRAPPE")                                          # Datei ersetzt: neu prüfen
        a = self.lauf(funde)
        self.assertEqual(b["status"], "offen")
        self.assertEqual(a["neu_pruefen"], [b["id"]])

    def test_mehrzeilige_stelle(self):
        a = einordnung.fingerabdruck(fund(zeile=3, zeile_ende=4), self.repos)
        self.schreibe("tools/gen.py", ["import a", "import b", "x = parse(a)", "y = 99", "z = 2"])   # Zeile 4 geaendert
        self.assertNotEqual(a, einordnung.fingerabdruck(fund(zeile=3, zeile_ende=4), self.repos))


class AutomatischNurGenaueStelle(Basis):
    def test_gleiche_stelle_bleibt_eingeordnet(self):
        a1 = self.lauf([fund()])
        self.assertEqual(len(a1["auto_eingeordnet"]), 1)
        self.assertEqual(self.liste["befunde"], [])
        a2 = self.lauf([fund()])                       # zweiter Lauf, nichts geaendert
        self.assertEqual(len(a2["auto_eingeordnet"]), 1)
        self.assertEqual(a2["neu_pruefen"], [])
        self.assertEqual(self.liste["befunde"], [])

    def test_neue_luecke_in_derselben_datei_wird_gefunden(self):
        self.lauf([fund()])
        # andere Regel in derselben Datei, nicht von einer Regel gedeckt: Befund
        a = self.lauf([fund(), fund(regel="python.lang.security.audit.eval-detected", zeile=4, schwere="hoch")])
        self.assertEqual(len(a["auto_eingeordnet"]), 1)
        self.assertEqual(len(self.liste["befunde"]), 1)
        self.assertIn("eval-detected", self.liste["befunde"][0]["beleg"])
        self.assertEqual(self.liste["befunde"][0]["baustein"], "unsichere_funktion")

    def test_zweite_stelle_gleiche_regel_gleiche_datei_ist_neu_pruefen(self):
        self.lauf([fund()])
        self.schreibe("tools/gen.py", ["import a", "import b", "x = parse(a)", "y = parse(b)", "z = 2"])
        a = self.lauf([fund(), fund(zeile=4)])
        self.assertEqual(len(a["auto_eingeordnet"]), 1)           # die alte Stelle bleibt eingeordnet
        self.assertEqual(len(a["neu_pruefen"]), 1)                # die neue nicht: nicht still weggeordnet
        b = self.liste["befunde"][0]
        self.assertIn("Neu prüfen", b["neu_pruefen"])
        self.assertEqual(b["status"], "neu")

    def test_geaenderte_stelle_ist_neu_pruefen(self):
        self.lauf([fund()])
        self.schreibe("tools/gen.py", ["import a", "import b", "x = parse(evil)", "y = 1", "z = 2"])   # Zeile 3 geaendert
        a = self.lauf([fund()])
        self.assertEqual(a["auto_eingeordnet"], [])
        self.assertEqual(a["neu_pruefen"], ["X1"])

    def test_verschobene_stelle_ist_neu_pruefen(self):
        self.lauf([fund()])
        self.schreibe("tools/gen.py", ["# neu", "import a", "import b", "x = parse(a)", "y = 1", "z = 2"])   # eine Zeile davor
        a = self.lauf([fund(zeile=4)])
        self.assertEqual(a["auto_eingeordnet"], [])
        self.assertEqual(a["neu_pruefen"], ["X1"])

    def test_zurueck_auf_alten_stand_ist_wieder_eingeordnet(self):
        self.lauf([fund()])
        alt = (self.pfad / "tools/gen.py").read_text()
        self.schreibe("tools/gen.py", ["import a", "import b", "x = parse(evil)", "y = 1", "z = 2"])
        self.assertEqual(self.lauf([fund()])["auto_eingeordnet"], [])
        (self.pfad / "tools/gen.py").write_text(alt)
        liste2 = {"befunde": [], "kein_befund": [], "auto_stellen": self.liste["auto_stellen"]}
        self.liste = liste2
        self.assertEqual(len(self.lauf([fund()])["auto_eingeordnet"]), 1)

    def test_nicht_lesbare_stelle_bleibt_befund(self):
        a = self.lauf([fund(datei="tools/weg.py")])
        self.assertEqual(a["auto_eingeordnet"], [])
        self.assertEqual(len(self.liste["befunde"]), 1)

    def test_fund_ohne_datei_stelle_gilt_wie_bisher(self):
        a = self.lauf([{"repo": "app:bundle", "werkzeug": "mobsf", "regel": "manifest-vulnerable_os_version", "datei": "AndroidManifest.xml",
                        "zeile": None, "schwere": "mittel", "text": "x"}])
        self.assertEqual(len(a["auto_eingeordnet"]), 1)
        self.assertIsNone(a["auto_eingeordnet"][0]["fingerabdruck"])


class HandNurGenaueStelle(Basis):
    def eintrag(self, muster):
        self.liste["kein_befund"] = [{"ort": "db.py Zeile 3", "werkzeug": "Opengrep", "begruendung": "erfunden", "muster": [muster]}]

    def test_alte_datei_einordnung_hat_keine_wirkung_mehr(self):
        self.eintrag({"repo": "app", "werkzeug": "opengrep", "regel": "sqlalchemy", "datei": "db.py"})
        a = self.lauf([fund(regel=SQL, datei="db.py", zeile=3)])
        self.assertEqual(a["fehlalarme"], [])
        self.assertEqual(a["neu_pruefen"], ["X1"])           # nicht still weggeordnet

    def test_umstellen_setzt_fingerabdruck_nur_fuer_die_zeile(self):
        self.eintrag({"repo": "app", "werkzeug": "opengrep", "regel": "sqlalchemy", "datei": "db.py", "zeile": 3})
        # zweiter Fund in derselben Datei (Zeile 4), nicht die gemeldete Zeile
        a = self.lauf([fund(regel=SQL, datei="db.py", zeile=3), fund(regel=SQL, datei="db.py", zeile=4)], hand_umstellen=True)
        self.assertEqual(a["hand_umgestellt"], [("db.py Zeile 3", 1)])
        m = self.liste["kein_befund"][0]["muster"][0]
        self.assertEqual(len(m["fingerabdruck"]), 1)
        self.assertEqual(a["neu_pruefen"], [])
        self.assertEqual(len(self.liste["befunde"]), 1)       # Zeile 4 ist ein Befund, nicht eingeordnet
        self.assertIn("db.py", self.liste["befunde"][0]["ort"])

    def test_gleiche_stelle_bleibt_eingeordnet(self):
        self.eintrag({"repo": "app", "werkzeug": "opengrep", "regel": "sqlalchemy", "datei": "db.py", "zeile": 3})
        self.lauf([fund(regel=SQL, datei="db.py", zeile=3)], hand_umstellen=True)
        a = self.lauf([fund(regel=SQL, datei="db.py", zeile=3)])
        self.assertEqual(a["fehlalarme"], [("db.py Zeile 3", 1)])
        self.assertEqual(self.liste["befunde"], [])

    def test_neue_luecke_in_derselben_datei_wird_gefunden(self):
        self.eintrag({"repo": "app", "werkzeug": "opengrep", "regel": "sqlalchemy", "datei": "db.py", "zeile": 3})
        self.lauf([fund(regel=SQL, datei="db.py", zeile=3)], hand_umstellen=True)
        self.schreibe("db.py", ["import sqlite3", "c = 1", "c.execute('ALTER ' + t)", "c.execute('DROP ' + u)", "e = 3"])
        a = self.lauf([fund(regel=SQL, datei="db.py", zeile=3), fund(regel=SQL, datei="db.py", zeile=4)])
        self.assertEqual(a["fehlalarme"], [("db.py Zeile 3", 1)])
        self.assertEqual(len(self.liste["befunde"]), 1)       # die neue Zeile 4 ist ein Befund
        self.assertIn("Zeile 4", self.liste["befunde"][0]["ort"])

    def test_geaenderte_oder_verschobene_stelle_ist_neu_pruefen(self):
        self.eintrag({"repo": "app", "werkzeug": "opengrep", "regel": "sqlalchemy", "datei": "db.py", "zeile": 3})
        self.lauf([fund(regel=SQL, datei="db.py", zeile=3)], hand_umstellen=True)
        self.schreibe("db.py", ["import sqlite3", "c = 1", "c.execute('ALTER ' + t + u)", "d = 2", "e = 3"])   # geaendert
        a = self.lauf([fund(regel=SQL, datei="db.py", zeile=3)])
        self.assertEqual(a["fehlalarme"], [])
        self.assertEqual(a["neu_pruefen"], ["X1"])

    def test_eintrag_mit_zeile_stellt_andere_zeile_nicht_um(self):
        self.eintrag({"repo": "app", "werkzeug": "opengrep", "regel": "sqlalchemy", "datei": "db.py", "zeile": 3})
        a = self.lauf([fund(regel=SQL, datei="db.py", zeile=4)], hand_umstellen=True)
        self.assertEqual(a["hand_umgestellt"], [("db.py Zeile 3", 0)])
        self.assertNotIn("fingerabdruck", self.liste["kein_befund"][0]["muster"][0])


class Testordner(Basis):
    """Teil A: ein Geheimnis in `tests/` wird wie ueberall behandelt."""

    def setUp(self):
        super().setUp()
        self.schreibe("tests/test_x.py", ["import os", "KEY = 'erfunden-1'", "def test(): pass"])
        self.schreibe("tests/fixture_y.py", ["import os", "KEY = 'erfunden-2'", "def test(): pass"])

    def bl(self, datei, **kw):
        return fund(werkzeug="betterleaks", regel="generic-api-key", datei=datei, zeile=2, schwere="hoch", **kw)

    def test_echtes_geheimnis_im_testordner_bleibt_befund(self):
        a = self.lauf([self.bl("tests/test_x.py")])
        self.assertEqual(a["auto_eingeordnet"], [])
        self.assertEqual(len(self.liste["befunde"]), 1)
        self.assertIn("tests/test_x.py", self.liste["befunde"][0]["ort"])

    def test_belegter_fehlalarm_nach_genauem_muster_wird_eingeordnet(self):
        regel = {"id": "Z1", "gruppe": "bekannte-fehlalarme", "werkzeug": "betterleaks", "regel": "^generic-api-key$",
                 "datei": "tests/fixture_y.py", "belegter_fehlalarm": True, "beleg": "erfunden, nur fuer den Test",
                 "schwere_max": "hoch", "begruendung": "erfundene Attrappe"}
        einordnung.regeln_pruefen({"regeln": [regel]})
        uebrig, ein = einordnung.einordnen([self.bl("tests/fixture_y.py"), self.bl("tests/test_x.py")], [regel], {}, self.repos, {})
        self.assertEqual([e["datei"] for e in ein], ["tests/fixture_y.py"])
        self.assertEqual([f["datei"] for f in uebrig], ["tests/test_x.py"])      # die andere Datei bleibt Befund
        self.assertTrue(ein[0]["fingerabdruck"])

    def test_standardregeln_ordnen_kein_geheimnis_ein(self):
        for datei in ("tests/test_x.py", "test/a.py", "src/__tests__/b.ts", "tests/fixture_y.py"):
            uebrig, ein = einordnung.einordnen([self.bl(datei)], REGELN, {}, {})
            self.assertEqual(ein, [], datei)

    def test_betterleaks_konfig_laesst_test_und_tests_nicht_aus(self):
        konfig = (Path(__file__).resolve().parent.parent / "konfig" / "betterleaks_lauf.toml").read_text()
        for ordner in ("test", "tests"):
            self.assertNotIn(f"/{ordner}/", konfig)
            self.assertNotIn(f"'{ordner}'", konfig)
        self.assertIn("node_modules", konfig)   # nur diese Abhaengigkeits- und Cache-Ordner sind ausgelassen
        # AP-SEC9e: der Satz steht in der Sprachdatei (texte unter konfig/erklaerungen), nicht mehr in pruefen.py
        sprachdateien = Path(__file__).resolve().parent.parent / "konfig" / "erklaerungen"
        texte = Path(pruefen.__file__).read_text() + "".join(p.read_text(encoding="utf-8") for p in sorted(sprachdateien.rglob("*.de.yaml")))
        texte += (sprachdateien / "de.yaml").read_text(encoding="utf-8")
        self.assertIn("Betterleaks (Geheimnisse) liest alle Dateien", texte)


if __name__ == "__main__":
    unittest.main(verbosity=2)
