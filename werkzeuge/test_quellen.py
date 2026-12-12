# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer die drei Wege hinein (AP-SEC7a), offline und nur mit erfundenen Daten.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_quellen.py
Der Lauf mit echten Scannern steht in test_wege.py.
"""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pruefen  # noqa: E402
import quellen  # noqa: E402
import sprache  # noqa: E402
import yaml  # noqa: E402


def setUpModule():
    sprache.setzen("de")   # LANG ist hier leer (= Englisch); die Tests prüfen deutsche Sätze


class Deutsch(unittest.TestCase):
    """Jeder Test beginnt deutsch (ein Lauf von pruefen.main setzt die Sprache für den ganzen Prozess)."""

    def setUp(self):
        sprache.setzen("de")


class Adressen(Deutsch):
    def test_erlaubt(self):
        for a in ("https://gitlab.example/gruppe/repo.git", "ssh" + "://git@host.example/gruppe/repo.git",
                  "git@bitbucket.example:team/repo.git", "file:///tmp/ablage/repo.git"):
            self.assertEqual(quellen.adresse_pruefen(a), a)

    def test_verboten(self):
        for a in ("", "-evil", "--upload-pack=x", "http://unsicher.example/r.git", "https://nutzer:geheim@host.example/r.git",
                  "https://host.example/a b.git", "https://host.example/../x", "ext::sh -c id", "/lokaler/pfad", "https://host.example/r;rm"):
            with self.assertRaises(ValueError, msg=a):
                quellen.adresse_pruefen(a)

    def test_namen(self):
        self.assertEqual(quellen.name_aus_adresse("https://gitlab.example/gruppe/mein-repo.git"), "mein-repo")
        self.assertEqual(quellen.name_aus_adresse("git@host.example:team/app.git"), "app")
        self.assertEqual(quellen.name_aus_ordner(Path("/tmp/Mein Ordner")), "Mein-Ordner")

    def test_hostnamen(self):
        self.assertEqual(quellen.hostnamen_aus(["https://Beispiel.example/pfad", "beispiel.example", "a.b-c.example."]),
                         ["beispiel.example", "a.b-c.example"])
        with self.assertRaises(ValueError):
            quellen.hostnamen_aus(["kein host"])
        with self.assertRaises(ValueError):
            quellen.hostnamen_aus(["localhost"])


class OrdnerKopie(Deutsch):
    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp())
        self.q = self.tmp / "quelle"
        for rel, inhalt in (("app/main.py", "print(1)\n"), ("README.md", "x\n"), ("node_modules/a/index.js", "x"),
                            ("build/out.txt", "x"), (".venv/lib/x.py", "x"), ("sub/node_modules/b.js", "x"),
                            (".git/config", "x"), ("signatur/release.jks", "binaer"), ("a.egg-info/PKG", "x")):
            p = self.q / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(inhalt)
        os.symlink("/etc/hosts", self.q / "verknuepft")
        (self.q / "gross.bin").write_bytes(b"\0" * 10)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_kopie_und_auslassungen(self):
        vorher = sorted(str(p.relative_to(self.q)) for p in self.q.rglob("*"))
        k = quellen.ordner_kopieren(self.q, self.tmp / "ziel")
        kopiert = sorted(str(p.relative_to(self.tmp / "ziel")) for p in (self.tmp / "ziel").rglob("*") if p.is_file())
        self.assertEqual(kopiert, ["README.md", "app/main.py", "gross.bin"])
        self.assertEqual(set(k["ausgelassen_ordner"]), {"node_modules", "build", ".venv", ".git", "a.egg-info"})
        self.assertEqual(k["ausgelassen_ordner"]["node_modules"], 2)
        self.assertEqual(k["verknuepfungen"], 1)
        self.assertEqual(k["schluesseldateien"], 1)
        # Original unveraendert
        self.assertEqual(vorher, sorted(str(p.relative_to(self.q)) for p in self.q.rglob("*")))
        text = " ".join(quellen.ordner_text({"ordner": str(self.q), "kopie": k}))
        for wort in ("nicht fest", "node_modules", "Schlüssel- oder Zertifikatsdatei", "nur auf diesem Rechner", "Verknüpfung"):
            self.assertIn(wort, text)

    def test_grosse_datei(self):
        alt = quellen.GROSSE_DATEI
        quellen.GROSSE_DATEI = 5
        try:
            k = quellen.ordner_kopieren(self.q, self.tmp / "ziel")
        finally:
            quellen.GROSSE_DATEI = alt
        self.assertGreaterEqual(k["grosse_dateien"], 1)
        self.assertFalse((self.tmp / "ziel" / "gross.bin").exists())

    def test_fehlender_ordner(self):
        with self.assertRaises(ValueError):
            quellen.ordner_kopieren(self.tmp / "gibtsnicht", self.tmp / "z")


class MinimaleKonfig(Deutsch):
    def test_laedt_und_ohne_schluessel(self):
        t = quellen.minimale_konfig("meine-app", [{"name": "x", "ordner": "/tmp/mein ordner"}], ["beispiel.example"], None, False, "2000-01-02")
        d = yaml.safe_load(t)
        self.assertEqual(d["repos"], [{"name": "x", "ordner": "/tmp/mein ordner"}])
        self.assertFalse(d["eigene_domains_bestaetigt"])
        self.assertEqual(d["websites"], ["beispiel.example"])
        d2 = yaml.safe_load(quellen.minimale_konfig("m", [{"name": "r", "git": "https://gitlab.example/g/r.git", "zweig": "dev"}], [], "/x/a.aab", True, "2000-01-02"))
        self.assertEqual(d2["repos"][0]["git"], "https://gitlab.example/g/r.git")
        self.assertEqual(d2["release_bundle"]["pfad"], "/x/a.aab")


class Aufruf(Deutsch):
    """Fehlerfaelle der Kommandozeile, ohne Scanner und ohne Netz."""

    def lauf(self, *args):
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            rc = pruefen.main(list(args) + ["--sprache", "de"])
        return rc, o.getvalue() + e.getvalue()

    def test_fehler(self):
        for args in (["probe-nix"], ["probe-nix", "--ordner", "/gibt/es/nicht"], ["probe-nix", "--git", "http://x.example/r.git"],
                     ["probe-nix", "--ordner", "/tmp", "--git", "https://x.example/r.git"], ["probe-nix", "--zweig", "x"],
                     ["Gross"], ["probe-nix", "--website", "kein host"], ["probe-nix", "--app", "/gibt/es/nicht.aab"]):
            rc, text = self.lauf(*args)
            self.assertEqual(rc, 5, args)
        self.assertFalse((pruefen.BASIS / "konfig" / "probe-nix.yaml").exists())


class NurWebsite(Deutsch):
    """Ohne Code-Quelle: Bericht sagt "Code nicht geprueft"; Teile ohne Quelle entfallen ohne Fehler."""

    NAME = "probe-nurweb"

    def tearDown(self):
        (pruefen.BASIS / "konfig" / f"{self.NAME}.yaml").unlink(missing_ok=True)
        shutil.rmtree(pruefen.BASIS / "berichte" / self.NAME, ignore_errors=True)
        shutil.rmtree(pruefen.BASIS / "roh" / self.NAME, ignore_errors=True)

    def test_nur_website(self):
        def stub(konfig, *a, **k):
            return {"funde": [], "status": {"aussen:beispiel.example": {}}, "zeilen": [("beispiel.example", "Abruf", "erfunden")],
                    "fehler": [], "ziele": {"websites": ["beispiel.example"], "server": [], "domains": ["beispiel.example"]},
                    "gesehen_eigene": konfig.get("eigene_domains_bestaetigt")}
        alt = pruefen.pruefung_aussen.pruefen
        pruefen.pruefung_aussen.pruefen = stub
        leer = Path(tempfile.mkdtemp())
        try:
            o, e = io.StringIO(), io.StringIO()
            with redirect_stdout(o), redirect_stderr(e):
                rc = pruefen.main([self.NAME, "--website", "beispiel.example", "--eigene-domains", "--kein-pdf",
                                   "--mac-ordner", str(leer), "--sprache", "de"])
        finally:
            pruefen.pruefung_aussen.pruefen = alt
            shutil.rmtree(leer, ignore_errors=True)
        self.assertEqual(rc, 0, o.getvalue() + e.getvalue())
        d = yaml.safe_load((pruefen.BASIS / "konfig" / f"{self.NAME}.yaml").read_text())
        self.assertEqual(d["websites"], ["beispiel.example"])
        self.assertTrue(d["eigene_domains_bestaetigt"])
        self.assertNotIn("repos", d)
        md = next((pruefen.BASIS / "berichte" / self.NAME).glob("*_pruefen.md")).read_text()
        self.assertIn("Code nicht geprüft", md)
        self.assertIn("Entfallen (kein Fehler)", md)
        self.assertIn("keine Code-Quelle", md)
        # AP-SEC12b Teil F4: Note nur für den geprüften Bereich, nicht als Gesamtnote
        self.assertIn("Note für die Website: A, Code nicht geprüft", o.getvalue() + e.getvalue())
        daten = json.loads(next((pruefen.BASIS / "berichte" / self.NAME).glob("bericht_daten_*_pruefen.json")).read_text())
        self.assertEqual(daten["bereich_note"]["text"], "Note für die Website: A, Code nicht geprüft")
        self.assertTrue(daten["ergebnis"].startswith("Note für die Website: A, Code nicht geprüft."))

    def test_ohne_bestaetigung_laeuft_aussen_nicht(self):
        gesehen = {}

        def stub(konfig, *a, **k):
            gesehen["eigene"] = konfig.get("eigene_domains_bestaetigt")
            return {"funde": [], "status": {}, "zeilen": [], "fehler": [], "ziele": {}, "uebersprungen": "übersprungen (erfunden)"}
        alt = pruefen.pruefung_aussen.pruefen
        pruefen.pruefung_aussen.pruefen = stub
        leer = Path(tempfile.mkdtemp())
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = pruefen.main([self.NAME, "--website", "beispiel.example", "--kein-pdf", "--mac-ordner", str(leer), "--sprache", "de"])
        finally:
            pruefen.pruefung_aussen.pruefen = alt
            shutil.rmtree(leer, ignore_errors=True)
        self.assertEqual(rc, 0)
        self.assertFalse(gesehen["eigene"])


class TeilLauf(Deutsch):
    """AP-SEC12a Teil F: Teil-Lauf mit eigenem Bericht, ohne Gesamtnote und ohne Plakette; der volle Bericht bleibt."""

    NAME = "probe-teillauf"

    def tearDown(self):
        (pruefen.BASIS / "konfig" / f"{self.NAME}.yaml").unlink(missing_ok=True)
        shutil.rmtree(pruefen.BASIS / "berichte" / self.NAME, ignore_errors=True)
        shutil.rmtree(pruefen.BASIS / "roh" / self.NAME, ignore_errors=True)

    def lauf(self, *extra):
        def stub(konfig, *a, **k):   # erfunden: ein hoher Befund an einer erfundenen Website
            return {"funde": [{"repo": "aussen:beispiel.example", "werkzeug": "header", "regel": "header-fehlt-hsts", "datei": "beispiel.example",
                               "zeile": None, "schwere": "hoch", "text": "erfunden", "paket": None, "version": None, "festgelegt": None,
                               "behoben_ab": None}],
                    "status": {"aussen:beispiel.example": {"header": "FAILED"}}, "zeilen": [], "fehler": [],
                    "ziele": {"websites": ["beispiel.example"], "server": [], "domains": []}}
        alt = pruefen.pruefung_aussen.pruefen
        pruefen.pruefung_aussen.pruefen = stub
        leer = Path(tempfile.mkdtemp())
        try:
            o, e = io.StringIO(), io.StringIO()
            with redirect_stdout(o), redirect_stderr(e):
                rc = pruefen.main([self.NAME, "--website", "beispiel.example", "--eigene-domains", "--kein-pdf", "--datum", "2000-01-02",
                                   "--sprache", "de", "--belegt-ordner", str(leer), *extra])
        finally:
            pruefen.pruefung_aussen.pruefen = alt
            shutil.rmtree(leer, ignore_errors=True)
        self.assertEqual(rc, 0, o.getvalue() + e.getvalue())
        return o.getvalue()

    def test_teil_lauf_ohne_note_und_voller_bericht_bleibt(self):
        b = pruefen.BASIS / "berichte" / self.NAME
        out = self.lauf("--plakette")
        self.assertIn("Note für die Website: C, Code nicht geprüft", out)   # AP-SEC12b F4: nur Website, keine Gesamtnote
        voll = {p.name: p.read_bytes() for p in b.iterdir() if p.is_file() and p.name != "befunde.json"}
        self.assertEqual(len([n for n in voll if re.fullmatch(r"2000-01-02_\d{4}_pruefen\.md", n)]), 1, sorted(voll))   # AP-SEC14f Teil C
        self.assertTrue((b / "plakette" / "plakette.svg").exists())
        shutil.rmtree(b / "plakette")
        out = self.lauf("--teile", "github", "--plakette")
        self.assertIn("Teil-Lauf: nur GitHub geprüft, keine Note.", out)
        self.assertNotIn("Note A", out)
        self.assertIn("Keine Plakette", out)
        self.assertFalse((b / "plakette").exists())
        for name, inhalt in voll.items():                       # voller Bericht unverändert
            self.assertEqual((b / name).read_bytes(), inhalt, name)
        md = next(b.glob("2000-01-02_*_teil-github_pruefen.md")).read_text()
        self.assertIn("Teil-Lauf: nur GitHub geprüft, keine Note.", md.splitlines()[2])
        self.assertNotRegex(md.splitlines()[2], r"Note [A-E]")
        html = next(b.glob("Sicherheitsbericht_*_teil-github_2000-01-02_*.html")).read_text()
        self.assertIn('class="buchst">–<', html)
        self.assertIn("unvoll teillauf", html)
        daten = json.loads(next(b.glob("bericht_daten_2000-01-02_*_teil-github_pruefen.json")).read_text())
        self.assertEqual(daten["teil_lauf"]["teile"], ["github"])
        self.assertTrue(json.loads((b / "befunde.json").read_text())["letzter_lauf"]["teil_lauf"])

    def test_zwei_laeufe_am_selben_tag_ueberschreiben_nichts(self):
        """AP-SEC14f Teil C: zwei Läufe, zwei Dateisätze; alte Dateien ohne Uhrzeit bleiben unverändert."""
        b = pruefen.BASIS / "berichte" / self.NAME
        b.mkdir(parents=True, exist_ok=True)
        alt = b / "2000-01-02_pruefen.md"
        alt.write_text("alter Bericht ohne Uhrzeit (erfunden)", encoding="utf-8")
        dauernd = {"befunde.json", "SICHERHEIT_AUFGABEN.md"}   # laufender Stand, bewusst ohne Zeit im Namen
        saetze, vorher = [], {alt.name: alt.read_bytes()}
        for _ in range(2):
            self.lauf()
            jetzt = {p.name: p.read_bytes() for p in b.iterdir() if p.is_file() and p.name not in dauernd}
            for name, inhalt in vorher.items():
                self.assertEqual(jetzt[name], inhalt, name)
            saetze.append(sorted(set(jetzt) - set(vorher)))
            vorher = jetzt
        self.assertEqual(len(saetze[0]), 4, saetze)   # Markdown, Weitergabe, HTML, Berichtsdaten (ohne PDF und KI)
        self.assertEqual(len(saetze[1]), 4, saetze)
        for satz in saetze:
            stempel = {re.search(r"2000-01-02_\d{4}(?:_\d+)?(?=[_.])", n).group(0) for n in satz}
            self.assertEqual(len(stempel), 1, satz)
        self.assertTrue((b / "befunde.json").exists())


class LaufStempel(unittest.TestCase):
    """AP-SEC14f Teil C: Datum und Uhrzeit im Namen, Laufnummer in derselben Minute."""

    def test_stempel_und_laufnummer(self):
        import datetime as dt
        t = Path(tempfile.mkdtemp(prefix="riegel_test_stempel_"))
        try:
            zeit = dt.datetime(2000, 1, 2, 1, 54)
            s = lambda: quellen.lauf_stempel(t, "2000-01-02", zeit)  # noqa: E731
            (t / "2000-01-02_pruefen.md").write_text("alt")
            self.assertEqual(s(), "2000-01-02_0154")
            self.assertEqual(quellen.lauf_stempel(t / "gibt-es-nicht", "2000-01-02", zeit), "2000-01-02_0154")
            (t / "Sicherheitsbericht_Probe_2000-01-02_0154.pdf").write_text("1")
            self.assertEqual(s(), "2000-01-02_0154_2")
            (t / "bericht_daten_2000-01-02_0154_2_teil-code_pruefen.json").write_text("2")
            self.assertEqual(s(), "2000-01-02_0154_3")
            self.assertEqual(quellen.lauf_stempel(t, "2000-01-02", zeit.replace(minute=55)), "2000-01-02_0155")
        finally:
            shutil.rmtree(t, ignore_errors=True)


class Entfallen(Deutsch):
    def test_github_einmal_mit_grund_aus_der_uebersicht(self):
        """AP-SEC9c Teil C2: kein doppelter Satz; der Grund kommt aus der Übersicht (eine Quelle)."""
        uebers = [{"bereich": "GitHub-Einstellungen", "zustand": "nicht geprüft", "text": "lokaler Ordner, keine GitHub-Einstellungen"}]
        s = pruefen.entfallen_saetze({"teile": {"code", "github"}, "entfallen": []}, None, uebers)
        self.assertEqual(s, ["GitHub-Einstellungen: lokaler Ordner, keine GitHub-Einstellungen."])
        self.assertEqual(pruefen.entfallene_teile([{"name": "c", "ok": True, "quelle": "ordner"}],
                                                  {"c": {"status": {"zizmor": "SKIPPED"}}}), [])
        # GitHub gelesen: kein Satz
        self.assertEqual(pruefen.entfallen_saetze({"teile": {"github"}}, {"ergebnisse": []}, uebers), [])



def git(*args, cwd):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)


class OrdnerWegGit(Deutsch):
    """AP-SEC12a Teil B und C: Git-Repo nur mit bekannten oder nicht ignorierten Dateien, Grenzen, --ausschluss,
    Schlüsselspeicher versioniert oder nur lokal. Alles erfunden, Attrappen statt Schlüssel (Inhalt wird nie gelesen)."""

    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp())
        self.q = self.tmp / "app"
        for rel, inhalt in ((".gitignore", "arbeit_*/\n*.log\nlokal/\n"), ("main.py", "print(1)\n"),
                            ("package.json", '{"name": "x", "version": "1.0.0"}\n'), ("package-lock.json", '{"lockfileVersion": 3}\n'),
                            ("requirements.txt", "requests==2.0.0\n"), ("signatur/test.p12", "ATTRAPPE"), ("certs/ca.pem", "ATTRAPPE")):
            p = self.q / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(inhalt)
        git("init", "-q", "-b", "main", cwd=self.q)
        git("add", "-A", cwd=self.q)
        git("commit", "-q", "-m", "stand", cwd=self.q)
        # danach: ignoriert, nicht versioniert, erzeugt, lokale Schlüssel
        for rel in ("arbeit_ap1/gross.txt", "arbeit_ap1/b.txt", "x.log", "lokal/release.jks", "neu.py", "node_modules/p/i.js",
                    "privat.key", "docs/handbuch.pdf"):
            p = self.q / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def kopiert(self, ziel):
        return sorted(p.relative_to(ziel).as_posix() for p in ziel.rglob("*") if p.is_file())

    def test_nur_bekannte_und_nicht_ignorierte(self):
        k = quellen.ordner_kopieren(self.q, self.tmp / "ziel")
        self.assertTrue(k["git"])
        self.assertEqual(self.kopiert(self.tmp / "ziel"), [".gitignore", "certs/ca.pem", "docs/handbuch.pdf", "main.py", "neu.py",
                                                         "package-lock.json", "package.json", "requirements.txt"])
        self.assertEqual(k["ignoriert"], 4)                              # arbeit_ap1 (2), x.log, lokal/release.jks
        self.assertEqual(k["ausgelassen_ordner"], {"node_modules": 1})   # nicht versioniert, nicht ignoriert, aber erzeugt
        self.assertEqual(k["schluessel_versioniert"], ["signatur/test.p12"])
        self.assertEqual(sorted(k["schluessel_lokal"]), ["lokal/release.jks", "privat.key"])
        text = " ".join(quellen.ordner_text({"ordner": str(self.q), "kopie": k}))
        self.assertIn("4 ignorierte Dateien", text)
        self.assertIn("1 Schlüsselspeicher-Datei, die im Repo liegt", text)
        self.assertIn("2 Schlüssel- oder Zertifikatsdateien, die nur auf diesem Rechner liegen", text)

    def test_unterordner_eines_repos(self):
        k = quellen.ordner_kopieren(self.q / "signatur", self.tmp / "ziel")
        self.assertTrue(k["git"])
        self.assertEqual(k["schluessel_versioniert"], ["test.p12"])
        self.assertEqual(self.kopiert(self.tmp / "ziel"), [])

    def test_lockfiles_und_manifeste_bleiben(self):
        quellen.ordner_kopieren(self.q, self.tmp / "ziel")
        for d in ("package.json", "package-lock.json", "requirements.txt"):
            self.assertTrue((self.tmp / "ziel" / d).is_file(), d)

    def test_ausschluss(self):
        k = quellen.ordner_kopieren(self.q, self.tmp / "ziel", ausschluss=["docs", "*.py"])
        self.assertNotIn("docs/handbuch.pdf", self.kopiert(self.tmp / "ziel"))
        self.assertNotIn("main.py", self.kopiert(self.tmp / "ziel"))
        self.assertEqual(k["ausschluss"], 3)
        self.assertIn("--ausschluss `docs`, `*.py`", " ".join(quellen.ordner_text({"ordner": "x", "kopie": k})))
        self.assertTrue(quellen.ausgeschlossen("arbeit_ap9/x/y.txt", ["arbeit_*"]))
        self.assertTrue(quellen.ausgeschlossen("a/b/c.pdf", ["a/b/*.pdf"]))
        self.assertFalse(quellen.ausgeschlossen("a/b/c.pdf", ["*.txt"]))

    def test_grenzen_halten_an_ohne_kopie(self):
        with self.assertRaises(quellen.ZuGross) as e:
            quellen.ordner_kopieren(self.q, self.tmp / "ziel", grenze_dateien=3)
        self.assertFalse((self.tmp / "ziel").exists())
        self.assertIn("--git", str(e.exception))
        self.assertIn("--ausschluss", str(e.exception))
        self.assertIn("8 Dateien", str(e.exception))
        with self.assertRaises(quellen.ZuGross):
            quellen.ordner_kopieren(self.q, self.tmp / "ziel2", grenze_bytes=10)
        plan = quellen.ordner_plan(self.q)
        self.assertEqual(len(plan["dateien"]), 8)
        self.assertGreater(plan["bytes"], 0)

    def test_kein_git_repo(self):
        shutil.rmtree(self.q / ".git")
        k = quellen.ordner_kopieren(self.q, self.tmp / "ziel")
        self.assertFalse(k["git"])
        self.assertIn("node_modules", k["ausgelassen_ordner"])
        self.assertEqual(k["schluessel_versioniert"], [])
        self.assertEqual(sorted(k["schluessel_lokal"]), ["certs/ca.pem", "lokal/release.jks", "privat.key", "signatur/test.p12"])

    def test_git_weg_kopie_ohne_schluessel(self):
        kopie = self.tmp / "klon"
        subprocess.run(["git", "clone", "-q", str(self.q), str(kopie)], check=True, capture_output=True)
        self.assertEqual(quellen.schluessel_aus_kopie(kopie), ["signatur/test.p12"])
        self.assertFalse((kopie / "signatur" / "test.p12").exists())
        self.assertTrue((kopie / "certs" / "ca.pem").exists())      # Textformat: die Geheimnis-Suche liest es wie im Ordner-Weg


class GithubAusAdresse(Deutsch):
    """AP-SEC12b Teil B: GitHub-Teil aus der Git-Adresse (--git) oder aus origin (--ordner), ohne Netz, erfundene Adressen."""

    def test_adressen(self):
        for adr in ("https://github.com/beispiel-org/beispiel-app", "https://github.com/beispiel-org/beispiel-app.git",
                    "git@github.com:beispiel-org/beispiel-app.git", "ssh:" + "//git@github.com/beispiel-org/beispiel-app.git",
                    "https://x-access-token:" + "ERFUNDEN" + "@github.com/beispiel-org/beispiel-app.git"):   # Attrappe, zur Laufzeit zusammengesetzt
            self.assertEqual(quellen.github_aus_adresse(adr), "beispiel-org/beispiel-app", adr)
        for adr in ("https://git.beispiel.example/team/app.git", "https://github.com/nur-besitzer", "", None,
                    "https://github.com.beispiel.example/a/b"):
            self.assertIsNone(quellen.github_aus_adresse(adr), adr)

    def test_git_und_origin(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            mit, fremd, ohne, kein = t / "mit", t / "fremd", t / "ohne", t / "kein"
            for o in (mit, fremd, ohne):
                o.mkdir()
                git("init", "-q", "-b", "main", cwd=o)
            kein.mkdir()
            git("remote", "add", "origin", "git@github.com:beispiel-org/beispiel-app.git", cwd=mit)
            git("remote", "add", "origin", "https://git.beispiel.example/team/app.git", cwd=fremd)
            ziele, ohne_gh = quellen.github_ziele({"repos": [
                {"name": "a", "ordner": str(mit)}, {"name": "b", "ordner": str(fremd)}, {"name": "c", "ordner": str(ohne)},
                {"name": "d", "ordner": str(kein)}, {"name": "e", "git": "https://github.com/beispiel-org/zweite-app.git"},
                {"name": "f", "github": "beispiel-org/dritte-app"}]})
            self.assertEqual(ziele, [("beispiel-org/beispiel-app", "origin"), ("beispiel-org/zweite-app", "git"),
                                     ("beispiel-org/dritte-app", "github")])
            self.assertEqual(ohne_gh, [("b", "anderer_dienst"), ("c", "kein_origin"), ("d", "kein_git")])
            # ausdrücklich eingestellt: keine Begründung mehr, Eintrag zuerst
            ziele, ohne_gh = quellen.github_ziele({"github_einstellungen": ["beispiel-org/vierte-app"], "repos": [{"name": "b", "ordner": str(fremd)}]})
            self.assertEqual((ziele, ohne_gh), ([("beispiel-org/vierte-app", "einstellung")], []))

    def test_startmeldung_und_attrappe(self):
        """Ganzer Lauf nur mit dem Teil github: Ordner mit origin auf GitHub, Antworten aus einer Attrappe statt gh."""
        name = "probe-ghorigin"
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            q = t / "app"
            q.mkdir()
            (q / "a.py").write_text("print(1)\n")
            git("init", "-q", "-b", "main", cwd=q)
            git("remote", "add", "origin", "https://github.com/beispiel-org/beispiel-app.git", cwd=q)
            gesehen = []

            def attrappe(repos, aufruf=None, meldung=print):
                gesehen.extend(repos)
                return {"ergebnisse": [], "tabelle": {"kopf": [], "zeilen": []}, "hinweise": [], "fehler": []}
            alt = pruefen.pruefung_github.pruefen
            pruefen.pruefung_github.pruefen = attrappe
            o = io.StringIO()
            try:
                with redirect_stdout(o), redirect_stderr(o):
                    rc = pruefen.main([name, "--ordner", str(q), "--teile", "github", "--kein-pdf", "--mac-ordner", str(t), "--sprache", "de"])
            finally:
                pruefen.pruefung_github.pruefen = alt
                (pruefen.BASIS / "konfig" / f"{name}.yaml").unlink(missing_ok=True)
                shutil.rmtree(pruefen.BASIS / "berichte" / name, ignore_errors=True)
                shutil.rmtree(pruefen.BASIS / "roh" / name, ignore_errors=True)
            self.assertEqual(rc, 0, o.getvalue())
            self.assertEqual(gesehen, ["beispiel-org/beispiel-app"])
            self.assertIn("aus der Adresse von origin im Ordner abgeleitet (beispiel-org/beispiel-app)", o.getvalue())
            self.assertIn("Riegel legt sie jetzt an:", o.getvalue())   # Teil C1: vorher sagen, wo und warum

    def test_startmeldung_ohne_github(self):
        name = "probe-ghohne"
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            q = t / "app"
            q.mkdir()
            (q / "a.py").write_text("print(1)\n")
            o = io.StringIO()
            try:
                with redirect_stdout(o), redirect_stderr(o):
                    pruefen.main([name, "--ordner", str(q), "--teile", "github", "--kein-pdf", "--mac-ordner", str(t), "--sprache", "de"])
            finally:
                (pruefen.BASIS / "konfig" / f"{name}.yaml").unlink(missing_ok=True)
                shutil.rmtree(pruefen.BASIS / "berichte" / name, ignore_errors=True)
                shutil.rmtree(pruefen.BASIS / "roh" / name, ignore_errors=True)
            self.assertIn("Der Ordner ist kein Git-Repo", o.getvalue())
            self.assertIn("github_einstellungen: [BESITZER/NAME]", o.getvalue())


class Englisch(Deutsch):
    """AP-SEC9e: Sätze für „Wie geprüft“, Fehlermeldungen und Einstellungsdatei in der gewählten Sprache."""
    DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|geprüft|Befund|Hinweis|oder|der|die|das|ist|mit|für|kein|keine)\b", re.I)
    KOPIE = {"zeit": "2026-12-03T10:11:12+01:00", "dateien": 2, "ausgelassen_ordner": {"node_modules": 2}, "grosse_dateien": 2,
             "grosse_namen": ["a.bin", "b.bin"], "schluessel_lokal": ["a.p12", "b.p12"], "verknuepfungen": 2}

    def tearDown(self):
        sprache.setzen("de")

    def test_ordner_text_ein_und_mehrzahl(self):
        sprache.setzen("en")
        zwei = quellen.ordner_text({"ordner": "/x", "kopie": self.KOPIE})
        eins = quellen.ordner_text({"ordner": "/x", "kopie": {**self.KOPIE, "dateien": 1, "grosse_dateien": 1, "schluessel_lokal": ["a.p12"],
                                                              "verknuepfungen": 1}})
        null = quellen.ordner_text({"ordner": "/x", "kopie": {"zeit": "2026-12-03T10:11", "dateien": 0}})
        for t in zwei + eins + null:
            self.assertIsNone(self.DEUTSCH.search(t), t)
        self.assertIn("copied on 2026-12-03 10:11 (2 files)", zwei[0])
        self.assertIn("(1 file)", eins[0])
        self.assertIn("(0 files)", null[0])
        self.assertEqual(zwei[2], "Not copied (over 25 MB): 2 files, for example `a.bin`, `b.bin`.")
        self.assertEqual(eins[2], "Not copied (over 25 MB): 1 file, for example `a.bin`, `b.bin`.")
        self.assertIn("1 key or certificate file ", eins[3])
        self.assertIn("2 key or certificate files ", zwei[3])
        self.assertEqual(eins[4], "Not followed: 1 link or special file.")
        self.assertEqual(zwei[4], "Not followed: 2 links and special files.")

    def test_deutsch_unveraendert(self):
        z = quellen.ordner_text({"ordner": "/x", "kopie": {**self.KOPIE, "dateien": 1, "verknuepfungen": 1}})
        self.assertEqual(z[0], "Lokaler Ordner `/x` am 2026-12-03 10:11 kopiert (1 Datei); nur die Kopie wurde geprüft, am Ordner "
                               "wurde nichts geändert. Es steht nicht fest, ob das der aktuelle Stand des Projekts ist.")
        self.assertEqual(z[4], "Nicht gefolgt: 1 Verknüpfung oder Sonderdatei.")   # AP-SEC9f D3: Ein- und Mehrzahl statt „(en)“
        t = quellen.minimale_konfig("p", [{"name": "a", "github": "o/a"}], ["a.example"], None, True, "2000-01-02")
        self.assertTrue(t.startswith("# Minimale Einstellungsdatei, vom Werkzeug angelegt am 2000-01-02 (AP-SEC7a). Ohne Schluessel.\n"))
        self.assertIn("pl: Besitzer\n", t)
        self.assertIn("# true nur, wenn dir die Domains gehoeren", t)

    def test_fehlermeldungen_englisch(self):
        sprache.setzen("en")
        for f, arg in ((quellen.adresse_pruefen, "-x"), (quellen.adresse_pruefen, "https://u:p@h.example/r"),
                       (quellen.adresse_pruefen, "https://h.example/../r"), (quellen.projekt_name_pruefen, "Gross"),
                       (quellen.hostnamen_aus, ["kaputt"])):
            with self.assertRaises(ValueError) as e:
                f(arg)
            self.assertIsNone(self.DEUTSCH.search(str(e.exception)), str(e.exception))
        with self.assertRaises(ValueError) as e:
            quellen.ordner_kopieren(Path("/gibt/es/nicht"), Path(tempfile.mkdtemp()))
        self.assertTrue(str(e.exception).startswith("Folder not found: "))

    def test_einstellungsdatei_englisch_und_gueltig(self):
        sprache.setzen("en")
        t = quellen.minimale_konfig("p", [{"name": "a", "github": "o/a"}], ["a.example"], "x.aab", False, "2026-12-03")
        self.assertIsNone(self.DEUTSCH.search(t), t)
        d = yaml.safe_load(t)
        self.assertEqual(d["pl"], "Owner")
        self.assertFalse(d["eigene_domains_bestaetigt"])
        self.assertEqual(d["opengrep_regeln"], ["auto"])


# AP-SEC13a Teil B: Tests lesen nie die lokale Einstellung des Rechners (Belegt-Zettel, Warteliste);
# ohne --belegt-ordner ist der Zettel damit aus, mit --belegt-ordner gilt nur der eigene Temp-Ordner.
pruefen.LOKAL_EINSTELLUNG = Path(tempfile.mkdtemp(prefix="riegel_test_lokal_")) / "lokal.yaml"
# (am Dateiende, damit sich keine Zeilennummer darueber verschiebt; laeuft beim Import vor allen Tests)


def tearDownModule():
    """AP-SEC13b Teil C1: den Temp-Ordner der lokalen Einstellung nach dem Lauf löschen."""
    shutil.rmtree(pruefen.LOKAL_EINSTELLUNG.parent, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
