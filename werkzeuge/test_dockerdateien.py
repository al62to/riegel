# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests für die Dockerfile-Prüfung mit hadolint (AP-SEC9h Teil B). Ohne Netz; hadolint wird durch ein kleines Skript ersetzt,
nur der echte Lauf (falls hadolint installiert ist) nutzt das Programm selbst."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
import dockerdateien as dd  # noqa: E402
import werkzeugstatus as ws  # noqa: E402
import sprache  # noqa: E402

ZUORDNUNG = dd.zuordnung_pruefen({"regeln": [{"regel": "DL3002", "schwere": "mittel", "begruendung": "root"}]})
ANTWORT = [
    {"code": "DL3007", "file": "Dockerfile", "level": "warning", "line": 1, "message": "Using latest"},
    {"code": "DL3002", "file": "Dockerfile", "level": "warning", "line": 3, "message": "Last USER should not be root"},
    {"code": "DL1000", "file": "Dockerfile", "level": "error", "line": 4, "message": "unexpected"},
    {"code": "DL3015", "file": "Dockerfile", "level": "info", "line": 2, "message": "no-install-recommends"},
    {"code": "SC2086", "file": "Dockerfile", "level": "style", "line": 2, "message": "quote"},
]


def ersatz(ordner: Path, ausgabe, code: int = 0) -> Path:
    """Kleines Skript an Stelle von hadolint: schreibt die Argumente in args.json und gibt `ausgabe` aus."""
    p = ordner / "hadolint"
    p.write_text("#!/bin/sh\n"
                 f"printf '%s\\n' \"$@\" > '{ordner}/args.txt'\n"
                 f"cat <<'ENDE'\n{json.dumps(ausgabe)}\nENDE\nexit {code}\n", encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


class Zuordnung(unittest.TestCase):
    def test_stufen_und_ausnahme(self):
        funde = dd.funde_lesen(ANTWORT, "r", ZUORDNUNG)
        self.assertEqual([(f["regel"], f["schwere"]) for f in funde],
                         [("hadolint/DL3007", "niedrig"), ("hadolint/DL3002", "mittel"), ("hadolint/DL1000", "mittel"),
                          ("hadolint/DL3015", "hinweis"), ("hadolint/SC2086", "hinweis")])
        self.assertEqual(funde[1]["zeile"], 3)
        self.assertEqual(funde[1]["werkzeug"], "hadolint")

    def test_unbekannte_stufe_im_zweifel_mittel(self):
        self.assertEqual(dd.schwere_fuer("DL9999", "neu", ZUORDNUNG), "mittel")

    def test_zuordnung_wird_geprueft(self):
        for falsch in ({"stufen": {"error": "kritisch"}}, {"stufen": {"fatal": "hoch"}},
                       {"regeln": [{"regel": "DL3002", "schwere": "mittel"}]},            # ohne Begründung
                       {"regeln": [{"regel": "X1", "schwere": "mittel", "begruendung": "x"}]},
                       {"regeln": [{"regel": "DL3002", "schwere": "mittel", "begruendung": "x"}] * 2}):
            with self.assertRaises(dd.ZuordnungFehler, msg=falsch):
                dd.zuordnung_pruefen(falsch)

    def test_echte_einstellung(self):
        import pruefen
        z = pruefen.hadolint_schwere_laden()
        self.assertEqual(z["stufen"], {"error": "mittel", "warning": "niedrig", "info": "hinweis", "style": "hinweis"})
        self.assertEqual(z["regeln"]["DL3002"], "mittel")


class Suchen(unittest.TestCase):
    def test_namen_und_ausgelassene_ordner(self):
        with tempfile.TemporaryDirectory() as t:
            w = Path(t)
            for rel in ("Dockerfile", "server/Dockerfile.prod", "web/app.Dockerfile", "Containerfile", ".devcontainer/Dockerfile",
                        "node_modules/x/Dockerfile", "build/Dockerfile", "README.md", "Dockerfile-alt.txt.bak", "docker-compose.yml"):
                (w / rel).parent.mkdir(parents=True, exist_ok=True)
                (w / rel).write_text("FROM x\n")
            self.assertEqual(dd.dateien_finden(w), [".devcontainer/Dockerfile", "Containerfile", "Dockerfile",
                                                    "server/Dockerfile.prod", "web/app.Dockerfile"])


class Laufen(unittest.TestCase):
    def setUp(self):
        sprache.setzen("de") if hasattr(sprache, "setzen") else None
        self.t = tempfile.TemporaryDirectory()
        self.b = Path(self.t.name)
        self.mit = self.b / "mit"
        self.ohne = self.b / "ohne"
        self.mit.mkdir()
        self.ohne.mkdir()
        (self.mit / "Dockerfile").write_text("FROM ubuntu:latest\nUSER root\n")
        (self.ohne / "main.py").write_text("print(1)\n")
        self.repos = [{"name": "mit", "pfad": str(self.mit), "ok": True}, {"name": "ohne", "pfad": str(self.ohne), "ok": True},
                      {"name": "kaputt", "pfad": str(self.b / "fehlt"), "ok": False}]
        self.env = {"PATH": "/usr/bin:/bin"}

    def tearDown(self):
        self.t.cleanup()

    def test_ohne_dockerfiles_entfaellt(self):
        erg = dd.laufen(self.b / "gibtsnicht", [self.repos[1]], self.env, ZUORDNUNG, meldung=lambda s: None)
        self.assertEqual(erg["status"], {"ohne": "SKIPPED"})
        self.assertIn("keine Dockerfiles", erg["grund"]["ohne"])

    def test_lauf_mit_funden_ohne_repo_einstellung_und_ohne_ignorier_kommentare(self):
        prog = ersatz(self.b, ANTWORT[:2])
        summe = hashlib.sha256(prog.read_bytes()).hexdigest()
        erg = dd.laufen(prog, self.repos, self.env, ZUORDNUNG, summe, meldung=lambda s: None)
        self.assertEqual(erg["status"], {"mit": "FAILED", "ohne": "SKIPPED"})
        self.assertEqual(len(erg["funde"]), 2)
        args = (self.b / "args.txt").read_text().split("\n")
        for a in ("--no-fail", "--disable-ignore-pragma", "-c", "--format", "json", "Dockerfile"):
            self.assertIn(a, args)
        self.assertEqual(args[args.index("--") + 1], "Dockerfile")

    def test_ohne_funde_gelaufen(self):
        erg = dd.laufen(ersatz(self.b, []), self.repos, self.env, ZUORDNUNG, meldung=lambda s: None)
        self.assertEqual(erg["status"]["mit"], "PASSED")
        self.assertIn("1 Dockerfile", erg["grund"]["mit"])

    def test_falsche_pruefsumme_startet_nicht(self):
        prog = ersatz(self.b, ANTWORT)
        erg = dd.laufen(prog, self.repos, self.env, ZUORDNUNG, "0" * 64, meldung=lambda s: None)
        self.assertEqual(erg["status"]["mit"], "FEHLER")
        self.assertFalse((self.b / "args.txt").exists())
        self.assertEqual(erg["funde"], [])

    def test_programm_fehlt_oder_kaputte_antwort_ist_ausfall(self):
        erg = dd.laufen(self.b / "fehlt", self.repos, self.env, ZUORDNUNG, meldung=lambda s: None)
        self.assertEqual(erg["status"], {"mit": "FEHLER", "ohne": "SKIPPED"})
        prog = self.b / "hadolint"
        prog.write_text("#!/bin/sh\necho kaputt\nexit 1\n")
        prog.chmod(0o755)
        self.assertEqual(dd.laufen(prog, self.repos, self.env, ZUORDNUNG, meldung=lambda s: None)["status"]["mit"], "FEHLER")

    @unittest.skipUnless((HIER / "bin" / "hadolint").is_file() or (Path.home() / ".sicherheit-werkzeug/bin/hadolint").is_file(),
                         "hadolint nicht installiert")
    def test_echtes_hadolint(self):
        prog = HIER / "bin" / "hadolint"
        if not prog.is_file():
            prog = Path.home() / ".sicherheit-werkzeug/bin/hadolint"
        (self.mit / ".hadolint.yaml").write_text("ignored: [DL3002, DL3007]\n")       # Einstellung des Repos gilt nicht
        (self.mit / "Dockerfile").write_text("# hadolint ignore=DL3002\nFROM ubuntu:latest\nUSER root\n")   # Kommentar gilt nicht
        erg = dd.laufen(prog, self.repos, dict(os.environ), ZUORDNUNG, meldung=lambda s: None)
        regeln = {f["regel"]: f["schwere"] for f in erg["funde"]}
        self.assertEqual(regeln.get("hadolint/DL3002"), "mittel")
        self.assertEqual(regeln.get("hadolint/DL3007"), "niedrig")


class Status(unittest.TestCase):
    def test_zeilen_und_uebersicht(self):
        repos = [{"name": "a", "ok": True}]
        for s, zustand in (("SKIPPED", ws.UEBERSPRUNGEN), ("FAILED", ws.GELAUFEN), ("FEHLER", ws.AUSGEFALLEN)):
            laeufe = {"a": {"status": {"hadolint": s}}}
            z = [x for x in ws.sammeln({"code"}, repos, laeufe, None, None, None, None, []) if x["werkzeug"] == "hadolint"]
            self.assertEqual([x["zustand"] for x in z], [zustand], s)
        self.assertIn("Dockerfiles", ws.BEREICHE)
        self.assertIn(("Dockerfiles", "dockerfiles"), ws.CODE_SATZ.PAARE)


if __name__ == "__main__":
    unittest.main(verbosity=1)
