# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Lauf mit echten Scannern (AP-SEC7a Teil B): drei Wege hinein an einer erfundenen Mini-App.

Lokaler Ordner, Git-Adresse (lokal bereitgestellte Ablage per file://) und der GitHub-Weg (Basis-Adresse
auf dieselbe lokale Ablage umgestellt) muessen am selben Stand dieselben Funde liefern. Braucht Netz
(Opengrep-Regeln) und die ASH-Umgebung; dauert einige Minuten. Aufruf:
    werkzeuge/venv-ash/bin/python -I werkzeuge/test_wege.py
Alle Werte sind erfunden; das "Geheimnis" ist eine Zufallsfolge im Format eines GitHub-Tokens und wird nie ausgegeben.
AP-SEC13a Teil B: Die Laeufe nutzen einen eigenen Belegt-Zettel und eine eigene Warteliste im Temp-Ordner
(--belegt-ordner). Der Zettel des Rechners (konfig/lokal.yaml) wird nie gelesen oder geschrieben; test_5 prueft das.
"""

import hashlib
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
BASIS = HIER.parent
PRUEFEN = HIER / "pruefen"
PROJEKTE = ("probe-ordner", "probe-git", "probe-github")


def falsches_token() -> str:
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def zettel_abdruck() -> dict:
    """Aenderungszeit und Pruefsumme von Belegt-Zettel und Warteliste des Rechners (nie der Inhalt); leer ohne Einstellung."""
    sys.path.insert(0, str(HIER))
    import pruefen
    ordner = pruefen.belegt_ordner_waehlen(None, pruefen.lokale_einstellung())
    if ordner is None:
        return {}
    out = {}
    for n in ("mac_belegt.txt", "mac_warteliste.txt"):
        p = ordner / n
        out[n] = (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) if p.exists() else None
    return out


def git(*args, cwd):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)


class Wege(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.zettel_vorher = zettel_abdruck()
        cls.tmp = Path(tempfile.mkdtemp(prefix="wege_", dir=os.environ.get("TMPDIR")))
        # Eigener Belegt-Zettel und eigene Warteliste (leer), nie die des Rechners
        cls.belegt = cls.tmp / "belegt"
        cls.belegt.mkdir()
        (cls.belegt / "mac_belegt.txt").write_text("")
        (cls.belegt / "mac_warteliste.txt").write_text("")
        cls.app = cls.tmp / "arbeit" / "mini-app"
        for rel, inhalt in {
            "app.py": "import subprocess\n\n\ndef lauf(eingabe):\n    subprocess.run('echo ' + eingabe, shell=True)\n",
            "config.py": f'TOKEN = "{falsches_token()}"\n',
            "tools/gen.py": "import xml.etree.ElementTree as ET\n\nET.parse('eigene.xml')\n",
            "tests/test_a.py": f'TOKEN = "{falsches_token()}"\n',
            ".github/workflows/ci.yml": ("name: ci\non: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                                         "      - uses: actions/checkout@v4\n      - run: echo \"${{ github.event.issue.title }}\"\n"),
        }.items():
            p = cls.app / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(inhalt)
        # AP-SEC12a Teil C: erfundene Schluesselspeicher (Zufallsbytes, kein echter Schluessel). Einer versioniert,
        # einer nur lokal (von Git ignoriert). Beide Wege muessen dieselbe Note ergeben.
        (cls.app / "release").mkdir()
        (cls.app / "release" / "upload.p12").write_bytes(secrets.token_bytes(64))
        (cls.app / ".gitignore").write_text("lokal/\n")
        git("init", "-q", "-b", "main", cwd=cls.app)
        git("add", "-A", cwd=cls.app)
        git("commit", "-q", "-m", "stand", cwd=cls.app)
        # Ablage fuer Git-Adresse und nachgestelltes GitHub
        cls.ablage = cls.tmp / "gh" / "beispielnutzer"
        cls.ablage.mkdir(parents=True)
        subprocess.run(["git", "clone", "-q", "--bare", str(cls.app), str(cls.ablage / "mini-app.git")], check=True, capture_output=True)
        # Erzeugte Ordner nach dem Commit: duerfen im Ordner-Weg nicht kopiert und nicht gefunden werden
        (cls.app / "node_modules" / "p").mkdir(parents=True)
        (cls.app / "node_modules" / "p" / "x.js").write_text(f'var t = "{falsches_token()}";\n')
        (cls.app / "build").mkdir()
        (cls.app / "build" / "o.py").write_text(f'T = "{falsches_token()}"\n')
        (cls.app / "lokal").mkdir()
        (cls.app / "lokal" / "debug.keystore").write_bytes(secrets.token_bytes(64))
        cls.funde = {}

    @classmethod
    def tearDownClass(cls):
        for p in PROJEKTE:
            (BASIS / "konfig" / f"{p}.yaml").unlink(missing_ok=True)
            shutil.rmtree(BASIS / "berichte" / p, ignore_errors=True)
            shutil.rmtree(BASIS / "roh" / p, ignore_errors=True)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def lauf(self, name, *args, env_extra=None):
        ziel = self.tmp / f"{name}.json"
        env = {**os.environ, **(env_extra or {})}
        r = subprocess.run([str(PRUEFEN), name, "--teile", "code", "--kein-pdf", "--funde-json", str(ziel), "--sprache", "de",
                            "--belegt-ordner", str(self.belegt), *args],
                           capture_output=True, text=True, env=env, cwd=BASIS, timeout=1800)
        self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-1500:])
        # eigener Zettel nach dem Lauf wieder leer, keine Zeile in der eigenen Warteliste
        self.assertEqual((self.belegt / "mac_belegt.txt").read_text(), "")
        self.assertEqual((self.belegt / "mac_warteliste.txt").read_text(), "")
        d = json.loads(ziel.read_text())
        schluessel = lambda f: (f["repo"], f["werkzeug"], f["regel"], f["datei"], f["zeile"], f["schwere"])  # noqa: E731
        return sorted(map(schluessel, d["funde"])), d, r.stdout

    def test_1_ordner(self):
        f, d, out = self.lauf("probe-ordner", "--ordner", str(self.app))
        self.assertTrue(any(x[1] == "opengrep" and x[3] == "app.py" for x in f), f)
        type(self).funde["ordner"] = f
        self.assertTrue(any(x[1] == "betterleaks" and x[3] == "config.py" for x in f), "Token in config.py nicht gefunden")
        # AP-SEC7b Teil A: die Geheimnis-Suche liest auch den Ordner tests/ (Opengrep laesst ihn aus)
        self.assertTrue(any(x[1] == "betterleaks" and x[3] == "tests/test_a.py" for x in f), "Token in tests/ nicht gefunden")
        self.assertFalse(any("node_modules" in x[3] or x[3].startswith("build") for x in f), "erzeugte Ordner wurden geprueft")
        self.assertTrue((BASIS / "konfig" / "probe-ordner.yaml").exists())
        md = next((BASIS / "berichte" / "probe-ordner").glob("*_pruefen.md")).read_text()
        self.assertIn("nicht fest, ob das der aktuelle Stand", md)
        self.assertIn("node_modules", md)
        self.assertIn("build", md)
        # Lärm: Bau-Werkzeug eingeordnet, Geheimnis in der Testdatei bleibt Befund, Geheimnis im Code bleibt Befund
        self.assertTrue(any(e["regel_id"] in ("B01", "B04") and e["datei"] == "tools/gen.py" for e in d["auto_eingeordnet"]), d["auto_eingeordnet"])
        bl = json.loads((BASIS / "berichte" / "probe-ordner" / "befunde.json").read_text())
        orte = " ".join(b.get("ort", "") for b in bl["befunde"])
        self.assertIn("config.py", orte)
        self.assertIn("tests/test_a.py", orte)   # Geheimnis in einer Testdatei bleibt Befund
        self.assertIn("app.py", orte)        # subprocess mit shell=True im ausgelieferten Code bleibt Befund
        self.assertTrue(any(x[1] == "opengrep" for x in f), "Opengrep hat nichts geprueft")
        # AP-SEC12a Teil C: versionierter Schluesselspeicher ist ein Befund, der nur lokale nicht
        self.assertIn(("mini-app", "schluesseldatei", "schluesselspeicher-im-repo", "release/upload.p12", None, "hoch"), f)
        self.assertFalse(any("debug.keystore" in x[3] for x in f), "lokaler Schluesselspeicher als Befund")
        html = next((BASIS / "berichte" / "probe-ordner").glob("Sicherheitsbericht_*.html")).read_text()
        self.assertIn("lokal/debug.keystore", html)   # als Hinweis genannt (ohne Einfluss auf die Note)
        self.assertFalse((BASIS / "roh" / "probe-ordner").exists() and any((BASIS / "roh" / "probe-ordner").rglob("*.p12")))

    def test_2_git_adresse(self):
        f, d, out = self.lauf("probe-git", "--git", "file://" + str(self.ablage / "mini-app.git"))
        type(self).funde["git"] = f
        self.assertTrue(f)
        md = next((BASIS / "berichte" / "probe-git").glob("*_pruefen.md")).read_text()
        # AP-SEC9c Teil C: der Grund steht einmal in der Übersicht (hier: Teil github nicht gewählt), kein doppelter Satz im Anhang
        self.assertIn("| GitHub-Einstellungen | nicht geprüft |", md)
        self.assertNotIn("(Teil github) entfallen", md)
        self.assertNotIn("Kopie fehlgeschlagen", out)

    def test_3_github_weg(self):
        (BASIS / "konfig" / "probe-github.yaml").write_text(
            "projekt: probe-github\nkurzname: ProbeGithub\npl: Test\nstrenge: normal\nrepos:\n  - name: mini-app\n    github: beispielnutzer/mini-app\n"
            "opengrep_regeln: [auto]\n")
        f, d, out = self.lauf("probe-github", env_extra={"SICHERHEIT_GITHUB_BASIS": "file://" + str(self.tmp / "gh") + "/"})
        type(self).funde["github"] = f
        self.assertTrue(f)

    def test_4_gleiche_funde(self):
        self.assertEqual(set(self.funde), {"ordner", "git", "github"}, "vorherige Teile fehlen")
        self.assertEqual(self.funde["ordner"], self.funde["git"])
        self.assertEqual(self.funde["git"], self.funde["github"])
        # AP-SEC12a Teil C: dieselbe Note im Ordner- und im Git-Weg (aus der Befundliste wie in pruefen.py)
        sys.path.insert(0, str(HIER))
        import pruefen
        noten = {p: pruefen.note_kurz(json.loads((BASIS / "berichte" / p / "befunde.json").read_text())["befunde"])[0] for p in PROJEKTE}
        self.assertEqual(len(set(noten.values())), 1, noten)

    def test_5_zettel_des_rechners_unberuehrt(self):
        # AP-SEC13a Teil B: Zeitstempel und Inhalt (nur als Pruefsumme) vorher und nachher gleich
        self.assertEqual(zettel_abdruck(), self.zettel_vorher, "Belegt-Zettel oder Warteliste des Rechners wurde veraendert")


if __name__ == "__main__":
    unittest.main(verbosity=2)
