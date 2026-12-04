# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests für die freien Regelsätze (AP-SEC9g), offline und mit erfundenen Daten.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_regelsaetze.py
"""

import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
import pruefen  # noqa: E402
import regelsaetze  # noqa: E402
import sprache  # noqa: E402
import yaml  # noqa: E402

BASIS = HIER.parent

LISTE = HIER / "pruefsummen_alle.txt"
COMMIT = "c" * 40


def setUpModule():
    sprache.setzen("de")


def fake_satz(wurzel: Path, name: str) -> Path:
    """Erfundener Satz: zwei Regeldateien, eine Datei ohne rules:, Test- und .github-Ordner (werden nicht gezählt)."""
    p = wurzel / "regeln" / name
    (p / "regeln" / "python").mkdir(parents=True)
    (p / "regeln" / "python" / "a.yml").write_text("rules:\n- id: a-eins\n  languages: [python]\n  message: m\n  severity: ERROR\n  pattern: eval(...)\n"
                                                  "- id: a-zwei\n  languages: [python]\n  message: m\n  severity: INFO\n  pattern: exec(...)\n", encoding="utf-8")
    (p / "regeln" / "b.yaml").write_text("rules:\n- id: b\n  languages: [js]\n  message: m\n  severity: WARNING\n  pattern: eval(...)\n", encoding="utf-8")
    (p / "regeln" / "kein.yml").write_text("name: kein Regelsatz\n", encoding="utf-8")
    (p / "regeln" / "tests").mkdir()
    (p / "regeln" / "tests" / "t.yml").write_text("rules: []\n", encoding="utf-8")
    (p / "regeln" / ".github").mkdir()
    (p / "regeln" / ".github" / "w.yml").write_text("on: push\n", encoding="utf-8")
    (p / ".git").mkdir()
    (p / ".git" / "HEAD").write_text(COMMIT + "\n", encoding="utf-8")
    return p


class Auswahl(unittest.TestCase):
    def test_leer_und_auto_sind_alle(self):
        alle = list(regelsaetze.SAETZE)
        self.assertEqual(pruefen.regelsaetze_waehlen(None), (alle, False))
        self.assertEqual(pruefen.regelsaetze_waehlen([]), (alle, False))
        self.assertEqual(pruefen.regelsaetze_waehlen(["auto"]), (alle, False))

    def test_einzelne_saetze(self):
        self.assertEqual(pruefen.regelsaetze_waehlen(["mobsfscan", "patched", "mobsfscan"]), (["mobsfscan", "patched"], False))

    def test_alte_semgrep_angabe_wird_auto_mit_hinweis(self):
        self.assertEqual(pruefen.regelsaetze_waehlen(["p/ci", "p/python"]), (list(regelsaetze.SAETZE), True))

    def test_unbekannt_bricht_ab(self):
        with self.assertRaises(SystemExit) as e:
            pruefen.regelsaetze_waehlen(["semgrep-rules"])
        self.assertIn("auto, patched", str(e.exception.code))


class Inhalt(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.p = fake_satz(self.t, "patched")

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def test_dateien_ohne_tests_und_punktordner(self):
        rel = [r for r, _ in regelsaetze.dateien(self.p, ["regeln"])]
        self.assertEqual(rel, ["regeln/b.yaml", "regeln/kein.yml", "regeln/python/a.yml"])

    def test_summe_fest_und_empfindlich(self):
        s1, n = regelsaetze.inhalt_summe(self.p, ["regeln"])
        self.assertEqual(n, 3)
        self.assertEqual(s1, regelsaetze.inhalt_summe(self.p, ["regeln"])[0])
        self.assertRegex(s1, r"^[0-9a-f]{64}$")
        (self.p / "regeln" / "b.yaml").write_text("rules: []\n", encoding="utf-8")
        self.assertNotEqual(s1, regelsaetze.inhalt_summe(self.p, ["regeln"])[0])

    def test_testordner_aendert_summe_nicht(self):
        s1 = regelsaetze.inhalt_summe(self.p, ["regeln"])[0]
        (self.p / "regeln" / "tests" / "t.yml").write_text("rules: [x]\n", encoding="utf-8")
        self.assertEqual(s1, regelsaetze.inhalt_summe(self.p, ["regeln"])[0])

    def liste(self, summe=None, commit=COMMIT):
        summe = summe or regelsaetze.inhalt_summe(self.p, ["regeln"])[0]
        return [dict(summe=commit, name="regeln-patched", version="2024-07-05", plattform="alle", art="git", quelle="x", ziel="x"),
                dict(summe=summe, name="regeln-patched", version="2024-07-05", plattform="alle", art="regeln", quelle="regeln", ziel="x")]

    def test_vorbereiten_kopiert_nur_regeldateien(self):
        ziel = self.t / "ziel"
        erg = regelsaetze.vorbereiten(self.t, ziel, self.liste(), ["patched"])
        self.assertEqual(len(erg), 1)
        e = erg[0]
        self.assertEqual((e["satz"], e["regeln"], e["dateien"], e["commit"], e["lizenz"]), ("patched", 3, 2, COMMIT, "MIT, Apache-2.0"))
        kopiert = sorted(p.relative_to(ziel).as_posix() for p in ziel.rglob("*") if p.is_file())
        self.assertEqual(kopiert, ["patched/regeln/b.yaml", "patched/regeln/python/a.yml"])

    def test_unlesbare_regel_wird_ausgelassen(self):
        """Regeln in ohne_regeln (Opengrep 2.1 kann sie nicht lesen) fehlen in der Kopie; die übrigen der Datei bleiben."""
        (self.p / "regeln" / "c.yml").write_text(
            "rules:\n- id: csharp_crypto_rule-CertificateValidationDisabled\n  languages: [csharp]\n  message: m\n  severity: ERROR\n"
            "  pattern: (...) => true;\n- id: bleibt\n  languages: [csharp]\n  message: ä\n  severity: INFO\n  pattern: X()\n", encoding="utf-8")
        ziel = self.t / "ziel"
        e = regelsaetze.vorbereiten(self.t, ziel, self.liste(), ["patched"])[0]
        self.assertEqual(e["ausgelassen"], ["csharp_crypto_rule-CertificateValidationDisabled"])
        self.assertEqual(e["regeln"], 4)
        import yaml
        d = yaml.safe_load((ziel / "patched" / "regeln" / "c.yml").read_text(encoding="utf-8"))
        self.assertEqual([r["id"] for r in d["rules"]], ["bleibt"])
        self.assertEqual(d["rules"][0]["message"], "ä")

    def test_falsche_summe_oder_commit_oder_fehlend(self):
        with self.assertRaises(regelsaetze.RegelFehler):
            regelsaetze.vorbereiten(self.t, self.t / "z1", self.liste(summe="0" * 64), ["patched"])
        with self.assertRaises(regelsaetze.RegelFehler):
            regelsaetze.vorbereiten(self.t, self.t / "z2", self.liste(commit="d" * 40), ["patched"])
        with self.assertRaises(regelsaetze.RegelFehler):
            regelsaetze.vorbereiten(self.t, self.t / "z3", self.liste(), ["mobsfscan"])
        with self.assertRaises(regelsaetze.RegelFehler):   # semsec ist bewusst nicht gewählt
            regelsaetze.vorbereiten(self.t, self.t / "z4", self.liste(), ["semsec"])

    def test_pruefen_laedt_bei_fehler_nichts(self):
        alt = pruefen.WURZEL
        try:
            pruefen.WURZEL = self.t   # nur patched ist da, Liste ist die echte: Summe passt nicht
            regeln, fehler = pruefen.regelsaetze_laden(["patched"], self.t / "z")
        finally:
            pruefen.WURZEL = alt
        self.assertEqual(regeln, [])
        self.assertIn("regeln-patched", fehler)
        self.assertFalse((self.t / "z").exists())


class Liste(unittest.TestCase):
    def test_jeder_satz_mit_commit_und_summe(self):
        liste = regelsaetze.liste_lesen(LISTE)
        for n in regelsaetze.SAETZE:
            g, i = regelsaetze.eintraege(liste, n)
            self.assertRegex(g["summe"], r"^[0-9a-f]{40}$", n)
            self.assertRegex(i["summe"], r"^[0-9a-f]{64}$", n)
            self.assertTrue(g["quelle"].startswith("https://github.com/"), n)
            self.assertEqual(g["quelle"], regelsaetze.SAETZE[n]["adresse"], n)
            self.assertRegex(g["version"], r"^\d{4}-\d{2}-\d{2}$", n)

    def test_keine_semgrep_quelle_mehr(self):
        for d in (HIER / "pruefen.py", HIER / "quellen.py", HIER / "installieren.py", LISTE):
            self.assertNotIn("semgrep.dev", d.read_text(encoding="utf-8"), d.name)

    def test_lizenzen_nur_frei(self):
        erlaubt = {"MIT", "Apache-2.0", "LGPL-3.0", "BSD-3-Clause", "BSD-2-Clause", "LGPL-2.1"}
        for n, m in regelsaetze.SAETZE.items():
            self.assertTrue(set(re.split(r",\s*", m["lizenz_kurz"])) <= erlaubt, n)

    def test_installierte_saetze_stimmen(self):
        """Nur wenn die Sätze eingerichtet sind (privat in werkzeuge/regeln, sonst im Benutzerordner)."""
        if not all((pruefen.WURZEL / "regeln" / n).is_dir() for n in regelsaetze.SAETZE):
            self.skipTest("Regelsätze nicht eingerichtet")
        t = Path(tempfile.mkdtemp())
        try:
            erg = regelsaetze.vorbereiten(pruefen.WURZEL, t, regelsaetze.liste_lesen(LISTE))
        finally:
            shutil.rmtree(t, ignore_errors=True)
        self.assertEqual([e["satz"] for e in erg], list(regelsaetze.SAETZE))
        self.assertTrue(all(e["regeln"] > 50 for e in erg), [(e["satz"], e["regeln"]) for e in erg])
        # jede Regel in ohne_regeln gibt es im festen Stand wirklich (sonst ist die Liste veraltet)
        for e in erg:
            self.assertEqual(set(e["ausgelassen"]), set(regelsaetze.SAETZE[e["satz"]].get("ohne_regeln") or ()), e["satz"])


class Texte(unittest.TestCase):
    def test_beide_sprachen(self):
        for s in ("de", "en"):
            sprache.setzen(s)
            try:
                for k in ("konsole.regeln_alt", "bericht.werkzeuge.sha"):
                    self.assertTrue(sprache.t(k, version="1", commit="2", wert="3"))
                self.assertIn("auto", sprache.t("konsole.konfig_regelsatz", satz="x", erlaubt="auto, patched"))
                self.assertTrue(sprache.roh("status.wort").get("REGELN"))
            finally:
                sprache.setzen("de")


class Schwere(unittest.TestCase):
    """AP-SEC9g2 Teil B: feste Zuordnung je Regelsatz; kritisch nur über die Kritisch-Liste."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        for satz, regeln in {"njsscan": [("generic_os_command_exec", "ERROR"), ("express_open_redirect2", "ERROR"), ("x_warn", "WARNING")],
                             "patched": [("python_exec_rule-subprocess-popen-shell-true", "ERROR"), ("python_assert_rule-assert-used", "INFO")],
                             "mobsfscan": [("ios_biometric_acl", "ERROR")]}.items():
            p = self.tmp / satz / "r" / "a.yaml"
            p.parent.mkdir(parents=True)
            p.write_text(yaml.safe_dump({"rules": [{"id": i, "severity": s, "languages": ["generic"], "message": "m", "pattern": "x"}
                                                   for i, s in regeln]}), encoding="utf-8")
        self.index = regelsaetze.stufen_index(self.tmp)
        self.z = regelsaetze.schwere_zuordnung_pruefen(
            (yaml.safe_load((BASIS / "konfig" / "standard_einordnung.yaml").read_text(encoding="utf-8")) or {})["opengrep_schwere"])

    def s(self, regel, ash="CRITICAL"):
        return regelsaetze.schwere_fuer(regel, ash, self.index, self.z)

    def test_error_ohne_liste_nie_kritisch(self):
        self.assertEqual(self.s("python_exec_rule-subprocess-popen-shell-true"), ("hoch", "satz"))
        self.assertEqual(self.s("ios_biometric_acl"), ("hoch", "satz"))
        for regel, (satz, stufe) in self.index.items():
            if not any(e["regel"] == regel for e in self.z["kritisch"]):
                self.assertNotEqual(self.s(regel)[0], "kritisch", regel)

    def test_regel_aus_kritisch_liste_ist_kritisch(self):
        self.assertEqual(self.s("generic_os_command_exec"), ("kritisch", "kritisch-liste"))

    def test_stufen_je_satz_und_einzelregel(self):
        self.assertEqual(self.s("x_warn", "MEDIUM"), ("mittel", "satz"))
        self.assertEqual(self.s("python_assert_rule-assert-used", "LOW"), ("niedrig", "satz"))
        self.assertEqual(self.s("express_open_redirect2"), ("mittel", "regel"))

    def test_assert_in_hilfsskripten_hinweis_im_server_niedrig(self):
        f = lambda d: regelsaetze.schwere_fuer("python_assert_rule-assert-used", "LOW", self.index, self.z, d)  # noqa: E731
        self.assertEqual(f("tests/test_a.py")[0], "hinweis")
        self.assertEqual(f("werkzeuge/pruefe.py")[0], "hinweis")
        self.assertEqual(f("server/app/db.py"), ("niedrig", "satz"))   # z. B. assert als Erlaubnisliste: bleibt Befund

    def test_unbekannte_regel_nie_ueber_hoch(self):
        self.assertEqual(self.s("gibt_es_nicht", "CRITICAL"), ("hoch", "ash"))
        self.assertEqual(self.s("gibt_es_nicht", "MEDIUM"), ("mittel", "ash"))

    def test_zuordnung_ohne_kritisch_als_stufe(self):
        falsch = {"saetze": {n: {"ERROR": "kritisch", "WARNING": "mittel", "INFO": "niedrig"} for n in regelsaetze.SAETZE}}
        with self.assertRaises(regelsaetze.SchwereFehler):
            regelsaetze.schwere_zuordnung_pruefen(falsch)
        with self.assertRaises(regelsaetze.SchwereFehler):
            regelsaetze.schwere_zuordnung_pruefen({"saetze": falsch["saetze"] | {"patched": {"ERROR": "hoch"}}})
        ok = {"saetze": {n: {"ERROR": "hoch", "WARNING": "mittel", "INFO": "niedrig"} for n in regelsaetze.SAETZE},
              "kritisch": [{"satz": "njsscan", "regel": "r"}]}
        with self.assertRaises(regelsaetze.SchwereFehler):   # Begründung fehlt
            regelsaetze.schwere_zuordnung_pruefen(ok)


if __name__ == "__main__":
    unittest.main()
