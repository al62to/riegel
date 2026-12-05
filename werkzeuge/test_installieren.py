# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer installieren.py ohne Netz und ohne echte Installation (AP-SEC8a).

Aufruf:  python3 -I test_installieren.py
"""
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import installieren as ins  # noqa: E402

PLATTFORMEN = ["darwin-arm64", "darwin-x86_64", "linux-x86_64", "linux-arm64"]


class Liste(unittest.TestCase):
    def setUp(self):
        self.liste = ins.liste_lesen(ins.LISTE)

    def test_alle_plattformen_alle_werkzeuge(self):
        for p in PLATTFORMEN:
            for n in ("betterleaks", "zizmor"):
                self.assertTrue(ins.finden(self.liste, n, "archiv", p)["quelle"].startswith("https://github.com/"))
                self.assertRegex(ins.finden(self.liste, n, "binaer", p)["summe"], r"^[0-9a-f]{64}$")
            for n in ("osv-scanner", "opengrep", "bundletool"):
                self.assertRegex(ins.finden(self.liste, n, "datei", p)["summe"], r"^[0-9a-f]{64}$")
        self.assertRegex(ins.finden(self.liste, "ash", "git", "linux-arm64")["summe"], r"^[0-9a-f]{40}$")
        self.assertRegex(ins.finden(self.liste, "testssl.sh", "git-datei", "alle")["summe"], r"^[0-9a-f]{64}$")

    def test_nur_github_und_feste_summen(self):
        for e in self.liste:
            if e["art"] in ("archiv", "datei"):
                self.assertTrue(e["quelle"].startswith(ins.ERLAUBTE_QUELLE), e)
                self.assertRegex(e["summe"], r"^[0-9a-f]{64}$")
        namen = {e["name"] for e in self.liste}
        self.assertNotIn("trivy", namen)

    def test_mac_summen_gleich_bisheriger_einrichtung(self):
        alt = Path(__file__).resolve().parent / "pruefsummen.txt"
        text = alt.read_text(encoding="utf-8")
        self.assertIn(ins.finden(self.liste, "betterleaks", "binaer", "darwin-arm64")["summe"], text)
        self.assertIn(ins.finden(self.liste, "bundletool", "datei", "darwin-arm64")["summe"], text)
        self.assertIn(ins.finden(self.liste, "testssl.sh", "git-datei", "alle")["summe"], text)

    def test_fehlende_plattform(self):
        with self.assertRaises(ins.Abbruch):
            ins.finden(self.liste, "opengrep", "datei", "linux-riscv")

    def test_anforderungen_haben_hashes(self):
        for n in ("ash.txt", "ash_bau.txt", "guarddog.txt"):
            text = (ins.ANFORDERUNGEN / n).read_text(encoding="utf-8")
            bloecke = re.split(r"\n(?=[A-Za-z0-9][^\s]*==)", text)
            pakete = [b for b in bloecke if re.match(r"[A-Za-z0-9][^\s]*==", b)]
            self.assertGreater(len(pakete), 3, n)
            for b in pakete:
                self.assertIn("--hash=sha256:", b, n + ": " + b[:40])


class Plattform(unittest.TestCase):
    def test_erkennung(self):
        for osname, cpu, soll in (("darwin", "arm64", "darwin-arm64"), ("darwin", "x86_64", "darwin-x86_64"),
                                  ("linux", "x86_64", "linux-x86_64"), ("linux", "aarch64", "linux-arm64")):
            with mock.patch.object(sys, "platform", osname), mock.patch("platform.machine", return_value=cpu):
                self.assertEqual(ins.plattform(), soll)

    def test_windows_nur_wsl2(self):
        with mock.patch.object(sys, "platform", "win32"):
            with self.assertRaises(ins.Abbruch) as c:
                ins.plattform()
        self.assertIn("WSL2", str(c.exception))
        self.assertEqual(c.exception.code, 2)

    def test_unbekannter_prozessor(self):
        with mock.patch.object(sys, "platform", "linux"), mock.patch("platform.machine", return_value="riscv64"):
            with self.assertRaises(ins.Abbruch):
                ins.plattform()


class Laden(unittest.TestCase):
    def antwort(self, daten):
        r = io.BytesIO(daten)
        r.__enter__ = lambda s: s
        r.__exit__ = lambda s, *a: None
        return r

    def test_summe_stimmt(self):
        daten = b"hallo" * 1000
        with tempfile.TemporaryDirectory() as t, mock.patch("urllib.request.urlopen", return_value=self.antwort(daten)):
            ziel = Path(t) / "datei"
            ins.laden("https://github.com/x/y/releases/download/v1/datei", ziel, hashlib.sha256(daten).hexdigest(), Path(t) / "arbeit")
            self.assertEqual(ziel.read_bytes(), daten)

    def test_summe_falsch_bricht_ab_und_loescht(self):
        with tempfile.TemporaryDirectory() as t, mock.patch("urllib.request.urlopen", return_value=self.antwort(b"manipuliert")):
            ziel = Path(t) / "datei"
            with self.assertRaises(ins.Abbruch) as c:
                ins.laden("https://github.com/x/y/datei", ziel, "0" * 64, Path(t) / "arbeit")
            self.assertEqual(c.exception.code, 3)
            self.assertIn("Prüfsumme stimmt nicht", str(c.exception))
            self.assertIn("nicht benutzt", str(c.exception))
            self.assertFalse(ziel.exists())
            self.assertEqual(list((Path(t) / "arbeit").glob("*")), [])

    def test_fremde_quelle_abgelehnt(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ins.Abbruch) as c:
                ins.laden("https://example.org/datei", Path(t) / "d", "0" * 64, Path(t))
            self.assertEqual(c.exception.code, 3)


class Einrichten(unittest.TestCase):
    def liste(self, summe_datei, summe_arch=None, summe_bin=None, name="osv-scanner", arch=False):
        if arch:
            return [dict(summe=summe_arch, name=name, version="1", plattform="linux-x86_64", art="archiv", quelle="https://github.com/a/b/c.tar.gz", ziel=name),
                    dict(summe=summe_bin, name=name, version="1", plattform="linux-x86_64", art="binaer", quelle=name, ziel="x")]
        return [dict(summe=summe_datei, name=name, version="1", plattform="linux-x86_64", art="datei", quelle="https://github.com/a/b/" + name, ziel="x")]

    def test_datei_dann_zweiter_aufruf_laedt_nichts(self):
        daten = b"programm"
        liste = self.liste(hashlib.sha256(daten).hexdigest())
        aufrufe = []

        def fake(url, ziel_datei, erwartet, arbeit):
            aufrufe.append(url)
            ziel_datei.write_bytes(daten)
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "laden", fake):
            b = {}
            ins.binaer_einrichten(Path(t), liste, "linux-x86_64", "osv-scanner", b)
            self.assertTrue(b["osv-scanner"]["neu"])
            self.assertTrue(os.access(Path(t) / "bin" / "osv-scanner", os.X_OK))
            b = {}
            ins.binaer_einrichten(Path(t), liste, "linux-x86_64", "osv-scanner", b)
            self.assertFalse(b["osv-scanner"]["neu"])
            self.assertEqual(len(aufrufe), 1)

    def test_veraenderte_installierte_datei_wird_neu_geladen(self):
        daten = b"programm"
        liste = self.liste(hashlib.sha256(daten).hexdigest())
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "laden", lambda u, z, e, a: z.write_bytes(daten)):
            (Path(t) / "bin").mkdir()
            (Path(t) / "bin" / "osv-scanner").write_bytes(b"veraendert")
            b = {}
            ins.binaer_einrichten(Path(t), liste, "linux-x86_64", "osv-scanner", b)
            self.assertTrue(b["osv-scanner"]["neu"])
            self.assertEqual((Path(t) / "bin" / "osv-scanner").read_bytes(), daten)

    def test_archiv_mit_falscher_binaersumme_bricht_ab(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("betterleaks")
            info.size = 5
            tf.addfile(info, io.BytesIO(b"abcde"))
        archiv = buf.getvalue()
        liste = self.liste(None, hashlib.sha256(archiv).hexdigest(), "0" * 64, name="betterleaks", arch=True)
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "laden", lambda u, z, e, a: (z.parent.mkdir(parents=True, exist_ok=True), z.write_bytes(archiv))):
            with self.assertRaises(ins.Abbruch) as c:
                ins.binaer_einrichten(Path(t), liste, "linux-x86_64", "betterleaks", {})
            self.assertEqual(c.exception.code, 3)
            self.assertFalse((Path(t) / "bin" / "betterleaks").exists())

    def test_archiv_mit_richtiger_summe(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("betterleaks")
            info.size = 5
            tf.addfile(info, io.BytesIO(b"abcde"))
        archiv = buf.getvalue()
        liste = self.liste(None, hashlib.sha256(archiv).hexdigest(), hashlib.sha256(b"abcde").hexdigest(), name="betterleaks", arch=True)
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "laden", lambda u, z, e, a: (z.parent.mkdir(parents=True, exist_ok=True), z.write_bytes(archiv))):
            b = {}
            ins.binaer_einrichten(Path(t), liste, "linux-x86_64", "betterleaks", b)
            self.assertEqual((Path(t) / "bin" / "betterleaks").read_bytes(), b"abcde")


class Voraussetzungen(unittest.TestCase):
    def test_git_und_python_fehlen(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "python_finden", return_value=(None, "Es fehlt Python ab Version 3.10.")), \
                mock.patch("shutil.which", return_value=None):
            with self.assertRaises(ins.Abbruch) as c:
                ins.voraussetzungen(Path(t) / "ziel")
        text = str(c.exception)
        self.assertEqual(c.exception.code, 2)
        self.assertIn("Python", text)
        self.assertIn("git", text)
        self.assertIn("brew install", text)
        self.assertIn("apt install", text)

    def test_zu_wenig_platz(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "python_finden", return_value=("/x/python3", "3.13")), \
                mock.patch("shutil.which", return_value="/usr/bin/git"), \
                mock.patch("shutil.disk_usage", return_value=mock.Mock(free=1024 ** 2)):
            with self.assertRaises(ins.Abbruch) as c:
                ins.voraussetzungen(Path(t))
        self.assertIn("freier Platz", str(c.exception))

    def test_alles_da(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "python_finden", return_value=("/x/python3", "3.13")), \
                mock.patch("shutil.which", return_value="/usr/bin/git"):
            self.assertEqual(ins.voraussetzungen(Path(t)), "/x/python3")


class Entfernen(unittest.TestCase):
    def test_nur_eigener_ordner_mit_marke(self):
        with tempfile.TemporaryDirectory() as t:
            fremd = Path(t) / "fremd"
            fremd.mkdir()
            (fremd / "wichtig.txt").write_text("x")
            with self.assertRaises(ins.Abbruch):
                ins.entfernen(fremd, True)
            self.assertTrue((fremd / "wichtig.txt").exists())
            eigen = Path(t) / "eigen"
            (eigen / "bin").mkdir(parents=True)
            (eigen / ins.MARKE).write_text("{}")
            self.assertEqual(ins.entfernen(eigen, True), 0)
            self.assertFalse(eigen.exists())
            self.assertTrue(fremd.exists())

    def test_nie_das_homeverzeichnis(self):
        with tempfile.TemporaryDirectory() as t, mock.patch("pathlib.Path.home", return_value=Path(t)):
            (Path(t) / ins.MARKE).write_text("{}")
            with self.assertRaises(ins.Abbruch):
                ins.entfernen(Path(t), True)
            self.assertTrue(Path(t).exists())

    def test_fehlt_schon(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(ins.entfernen(Path(t) / "gibtsnicht", True), 0)


class StufenHinweis(unittest.TestCase):
    """AP-SEC8b: Ohne Docker ein klarer Absatz am Ende, mit Docker kein Warnton."""

    def test_ohne_docker(self):
        with mock.patch.object(ins.shutil, "which", return_value=None):
            for plat in ("darwin-arm64", "linux-x86_64"):
                text = "\n".join(ins.stufen_hinweis(plat))
                self.assertIn("Docker nicht gefunden", text)
                self.assertIn("Grundstufe", text)
                self.assertIn("leichte App-Prüfung", text)
                self.assertIn("ANLEITUNG.md", text)
            self.assertIn("brew install colima docker", "\n".join(ins.stufen_hinweis("darwin-arm64")))
            self.assertIn("docs.docker.com", "\n".join(ins.stufen_hinweis("linux-arm64")))

    def attrappen(self, docker_code=None, colima=False):
        """Erfundene Programme in einem eigenen Ordner (AP-SEC12a Teil D): `docker` mit festem Exitcode für `docker info`."""
        t = Path(tempfile.mkdtemp())
        if docker_code is not None:
            (t / "docker").write_text(f"#!/bin/sh\n[ \"$1\" = info ] && exit {docker_code}\nexit 0\n")
            (t / "docker").chmod(0o755)
        if colima:
            (t / "colima").write_text("#!/bin/sh\nexit 0\n")
            (t / "colima").chmod(0o755)
        return str(t)

    def test_docker_laeuft(self):
        pfad = self.attrappen(0)
        self.assertEqual(ins.docker_zustand(pfad), ("laeuft", False))
        text = "\n".join(ins.stufen_hinweis("darwin-arm64", ins.docker_zustand(pfad)))
        self.assertIn("volle Stufe", text)
        self.assertIn("Dienst läuft", text)
        self.assertNotIn("nicht gefunden", text)

    def test_docker_aus_mit_colima(self):
        pfad = self.attrappen(1, colima=True)
        self.assertEqual(ins.docker_zustand(pfad), ("aus", True))
        text = "\n".join(ins.stufen_hinweis("darwin-arm64", ins.docker_zustand(pfad)))
        self.assertIn("läuft gerade nicht", text)
        self.assertIn("Riegel startet colima beim App-Lauf selbst", text)
        self.assertIn("`colima start`", text)

    def test_docker_aus_ohne_colima(self):
        pfad = self.attrappen(1)
        self.assertEqual(ins.docker_zustand(pfad), ("aus", False))
        mac = "\n".join(ins.stufen_hinweis("darwin-arm64", ins.docker_zustand(pfad)))
        self.assertIn("Grundstufe", mac)
        self.assertIn("open -a Docker", mac)
        self.assertNotIn("volle Stufe möglich", mac)
        linux = "\n".join(ins.stufen_hinweis("linux-x86_64", ins.docker_zustand(pfad)))
        self.assertIn("sudo systemctl start docker", linux)

    def test_docker_fehlt(self):
        pfad = self.attrappen(None, colima=True)   # colima allein ist kein Docker
        self.assertEqual(ins.docker_zustand(pfad)[0], "fehlt")
        text = "\n".join(ins.stufen_hinweis("darwin-arm64", ins.docker_zustand(pfad)))
        self.assertIn("Docker nicht gefunden", text)

    def test_nicht_doppelt_in_den_zusatzhinweisen(self):
        with mock.patch.object(ins.shutil, "which", return_value=None):
            self.assertFalse([h for h in ins.zusatz_hinweise("linux-x86_64") if "Docker" in h])


class WerkzeugPython(unittest.TestCase):
    """AP-SEC11b: nur Python 3.14 da -> festes Python 3.13 nur für die Werkzeug-Umgebungen, geprüft."""

    def _archiv(self, ordner: Path, namen=None) -> Path:
        tar = ordner / "py.tar.gz"
        skript = b"#!/bin/sh\necho 3.13.18\n"
        with tarfile.open(tar, "w:gz") as t:
            for n in (namen or ["python/bin/python3.13"]):
                i = tarfile.TarInfo(n)
                i.size, i.mode = len(skript), 0o755
                t.addfile(i, io.BytesIO(skript))
        return tar

    def _liste(self, tar: Path) -> list:
        summe = hashlib.sha256(tar.read_bytes()).hexdigest()
        return [dict(summe=summe, name="python", version="3.13.18+20261110", plattform="darwin-arm64", art="archiv",
                     quelle="https://github.com/astral-sh/python-build-standalone/x.tar.gz", ziel="python/bin/python3.13")]

    def _laden(self, tar: Path):
        def laden(url, ziel_datei, erwartet, arbeit):
            arbeit.mkdir(parents=True, exist_ok=True)
            if hashlib.sha256(tar.read_bytes()).hexdigest() != erwartet:
                raise ins.Abbruch("Pruefsumme", 3)
            ziel_datei.write_bytes(tar.read_bytes())
        return laden

    def test_liste_hat_python_fuer_alle_plattformen(self):
        liste = ins.liste_lesen(ins.LISTE)
        for p in PLATTFORMEN:
            e = ins.finden(liste, "python", "archiv", p)
            self.assertTrue(e["quelle"].startswith("https://github.com/astral-sh/python-build-standalone/releases/download/"))
            self.assertRegex(e["summe"], r"^[0-9a-f]{64}$")
            self.assertTrue(e["version"].startswith("3.13."))

    def test_bis_313_bleibt_das_gefundene(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(ins, "python_version", return_value=(3, 13, 9)), \
                mock.patch.object(ins, "laden") as l:
            self.assertEqual(ins.werkzeug_python(Path(t), [], "darwin-arm64", "/x/python3.13", {}), "/x/python3.13")
            l.assert_not_called()

    def test_nur_314_laedt_festes_313_und_beim_zweiten_mal_nicht(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            tar = self._archiv(t)
            liste = self._liste(tar)
            ziel = t / "home"
            (ziel / "venv-guarddog").mkdir(parents=True)
            echt = ins.python_version
            with mock.patch.object(ins, "python_version", side_effect=lambda p: (3, 14, 10) if p == "/x/python3.14" else echt(p)), \
                    mock.patch.object(ins, "laden", side_effect=self._laden(tar)) as l, mock.patch.object(ins, "say"):
                bericht = {}
                py = ins.werkzeug_python(ziel, liste, "darwin-arm64", "/x/python3.14", bericht)
                self.assertEqual(py, str(ziel / ins.PYTHON_ORDNER / "python/bin/python3.13"))
                self.assertTrue(bericht["python"]["neu"])
                self.assertFalse((ziel / "venv-guarddog").exists())      # Umgebung des alten Python wird neu angelegt
                bericht = {}
                self.assertEqual(ins.werkzeug_python(ziel, liste, "darwin-arm64", "/x/python3.14", bericht), py)
                self.assertFalse(bericht["python"]["neu"])
                self.assertEqual(l.call_count, 1)

    def test_archiv_mit_fremdem_pfad_bricht_ab(self):
        for namen in (["python/bin/python3.13", "../boese"], ["anderes/bin/python3.13"]):
            with tempfile.TemporaryDirectory() as t:
                t = Path(t)
                tar = self._archiv(t, namen)
                with mock.patch.object(ins, "python_version", return_value=(3, 14, 10)), \
                        mock.patch.object(ins, "laden", side_effect=self._laden(tar)), mock.patch.object(ins, "say"):
                    with self.assertRaises(ins.Abbruch):
                        ins.werkzeug_python(t / "home", self._liste(tar), "darwin-arm64", "/x/python3.14", {})
                self.assertFalse((t / "home" / ins.PYTHON_ORDNER).exists())

    def test_reihenfolge_314_zuletzt(self):
        self.assertEqual(ins.PYTHON_REIHENFOLGE[-1], "3.14")
        self.assertEqual(ins.PYTHON_REIHENFOLGE[0], "3.13")


class PythonVersionen(unittest.TestCase):
    """AP-SEC11c: jedes Python ab 3.10 wird angenommen, ohne obere Grenze (Attrappen im PATH)."""
    def _suche(self, namen_und_versionen):
        with tempfile.TemporaryDirectory() as t:
            for name, v in namen_und_versionen:
                f = Path(t) / name
                f.write_text(f"#!/bin/sh\necho {v}\n")
                f.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": t}), mock.patch.object(sys, "executable", ""):
                return ins.python_finden()

    def test_nur_315_wird_angenommen(self):
        py, v = self._suche([("python3.15", "3.15")])
        self.assertTrue(py and py.endswith("python3.15"))
        self.assertEqual(v, "3.15")

    def test_kuenftige_version_wird_nicht_abgewiesen(self):
        py, v = self._suche([("python3", "3.16")])
        self.assertTrue(py and py.endswith("python3"))
        self.assertEqual(v, "3.16")

    def test_neueres_python_nur_unter_dem_versionsnamen_wird_gefunden(self):
        py, v = self._suche([("python3", "3.9"), ("python3.15", "3.15")])
        self.assertTrue(py and py.endswith("python3.15"))

    def test_313_wird_vorgezogen(self):
        py, v = self._suche([("python3", "3.15"), ("python3.13", "3.13")])
        self.assertEqual(v, "3.13")

    def test_zu_altes_wird_abgewiesen(self):
        py, hinweis = self._suche([("python3", "3.9")])
        self.assertIsNone(py)
        self.assertIn("3.10", hinweis)

    def test_315_und_316_bekommen_das_feste_313(self):
        for v in ((3, 15, 2), (3, 16, 0)):
            with tempfile.TemporaryDirectory() as t:
                t = Path(t)
                (t / "home" / ins.PYTHON_ORDNER).mkdir(parents=True)
                with mock.patch.object(ins, "python_version", return_value=v), \
                        mock.patch.object(ins, "finden", side_effect=KeyError("fest")):
                    with self.assertRaises(KeyError):   # geht den Weg über das feste Python (nicht das gefundene)
                        ins.werkzeug_python(t / "home", [], "darwin-arm64", "/x/python3.15", {})


class PythonWahlSatz(unittest.TestCase):
    """AP-SEC12b Teil C2: Warum ein anderes Python als das eigene python3, in einem Satz; eigenes bleibt unverändert."""
    def test_anderes_python_wird_erklaert(self):
        v = {"/x/python3.13": (3, 13, 18), "/y/python3": (3, 15, 2)}
        with mock.patch.object(ins, "python_version", side_effect=lambda p: v[p]):
            satz = ins.python_wahl_satz("/x/python3.13", "/y/python3")
        self.assertIn("Python 3.13 nur für die Werkzeuge", satz)
        self.assertIn("dein python3 (3.15.2) bleibt unverändert", satz)

    def test_gleiches_python_ohne_satz(self):
        with mock.patch.object(ins, "python_version", return_value=(3, 13, 5)):
            self.assertEqual(ins.python_wahl_satz("/x/python3", "/x/python3"), "")
        self.assertEqual(ins.python_wahl_satz("/x/python3", None), "")


if __name__ == "__main__":
    unittest.main()
