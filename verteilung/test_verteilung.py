# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer Skill, Plugin und Gemini-Erweiterung . Nur Standardbibliothek; `claude plugin validate` nur, wenn claude da ist.

Aufruf:  python3 -I verteilung/test_verteilung.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
import erzeugen  # noqa: E402

W = erzeugen.WURZEL          # dort liegen die erzeugten Dateien (privat: neben dem Skript, oeffentlich: Wurzel des Repos)

E = erzeugen.einstellung_lesen()
N = E["name"]


def frontmatter(text: str) -> dict:
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    assert m, "kein Frontmatter"
    d, schluessel = {}, None
    for z in m.group(1).split("\n"):
        if re.match(r"^[a-z-]+:", z):
            schluessel, _, w = z.partition(":")
            d[schluessel] = w.strip().lstrip(">-").strip()
        elif schluessel and z.startswith("  "):
            d[schluessel] = (d[schluessel] + " " + z.strip()).strip()
    return d


class Konsistenz(unittest.TestCase):
    def test_dateien_passen_zur_einstellung(self):
        self.assertEqual(erzeugen.main(["--pruefen"]), 0)

    def test_name_ist_nur_an_einer_stelle(self):
        """Der Name darf nirgends sonst fest stehen: Vorlagen benutzen nur Platzhalter."""
        for v in (HIER / "vorlagen").iterdir():
            t = v.read_text(encoding="utf-8")
            self.assertNotIn(N + "-tools", t)
            self.assertNotRegex(t, rf"skills/{re.escape(N)}\b", v.name)
        self.assertNotIn(N, (HIER / "erzeugen.py").read_text(encoding="utf-8"), "Name im Generator")

    def test_versionen_gleich(self):
        p = json.loads((W / ".claude-plugin/plugin.json").read_text())
        m = json.loads((W / ".claude-plugin/marketplace.json").read_text())
        g = json.loads((W / "gemini-extension.json").read_text())
        s = frontmatter((W / "skills" / N / "SKILL.md").read_text(encoding="utf-8"))
        self.assertEqual({p["version"], m["plugins"][0]["version"], g["version"]}, {E["version"]})
        self.assertIn(E["version"], s["metadata"] if "metadata" in s else (W / "skills" / N / "SKILL.md").read_text())
        self.assertEqual({p["name"], m["plugins"][0]["name"], g["name"]}, {N})


# AP-SEC12a Teil G: alle Versionsangaben im Repo stimmen mit verteilung/einstellung.json überein (README, README.de, Plugin,
# Marktplatz, Gemini, Skill, Bericht-Fußzeile in Beispielbericht und Galerie, CHANGELOG oben). Der CHANGELOG darf ältere nennen.
VERSION_MUSTER = (re.compile(r"\bVersion (\d+\.\d+\.\d+)\b"), re.compile(r"\bRiegel (\d+\.\d+\.\d+)\b"),
                  re.compile(r'"version"\s*:\s*"(\d+\.\d+\.\d+)"'))
VERSION_SKILL = re.compile(r'^\s*version:\s*"?(\d+\.\d+\.\d+)"?\s*$', re.M)   # nur im Kopf von SKILL.md
VERSION_ENDUNGEN = (".md", ".json", ".html", ".txt", ".yaml", ".yml", ".toml", ".py")
VERSION_AUSLASSEN = {".git", "__pycache__", "berichte", "roh", "node_modules", "app"}   # app: erfundene Beispiel-App mit eigenen Paketversionen
VERSION_FREMD = {"pyproject.toml", "_gemeinsam.py", "versionen.md", "CHANGELOG.md", "package.json", "package-lock.json"}


def versions_wurzeln() -> list:
    """Öffentliches Repo: die Wurzel. Privat: die Ordner, aus denen das öffentliche Repo gebaut wird."""
    if (W / "README.md").exists():
        return [W]
    b = W.parent
    return [b / "oeffentlich_quelle", W, b / "plugins" / "bericht_vorlage", b / "plugins" / "app"]


def versionen_finden(wurzeln: list) -> dict:
    """{Datei: {gefundene Versionen}} für Riegel-eigene Versionsangaben."""
    out = {}
    for w in wurzeln:
        for wurzel, ordner, dateien in os.walk(w):
            ordner[:] = [o for o in ordner if o not in VERSION_AUSLASSEN and not o.startswith("venv")]
            for d in dateien:
                if not d.endswith(VERSION_ENDUNGEN) or d in VERSION_FREMD or d.startswith("test_"):   # Tests: erfundene Versionen
                    continue
                p = Path(wurzel) / d
                try:
                    t = p.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                gef = {m for rx in VERSION_MUSTER for m in rx.findall(t)}
                if d == "SKILL.md":
                    gef |= set(VERSION_SKILL.findall(t))
                if gef:
                    out[str(p)] = gef
    return out


class VersionenUeberall(unittest.TestCase):
    def test_alle_gleich(self):
        abweichend = {d: v for d, v in versionen_finden(versions_wurzeln()).items() if v != {E["version"]}}
        self.assertEqual(abweichend, {}, f"Version laut einstellung.json: {E['version']}")

    def test_readme_und_changelog(self):
        b = W if (W / "README.md").exists() else W.parent / "oeffentlich_quelle"
        for r in ("README.md", "README.de.md"):
            self.assertIn(f"Version {E['version']}", (b / r).read_text(encoding="utf-8"), r)
        oben = re.search(r"^## (\d+\.\d+\.\d+)", (b / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
        self.assertEqual(oben.group(1), E["version"], "CHANGELOG: oberster Eintrag")

    def test_abweichung_wird_gefunden(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "README.md").write_text(f"Version {E['version']}\n", encoding="utf-8")
            (Path(t) / "x.html").write_text("<p>Riegel 9.9.9. Grundprüfung</p>", encoding="utf-8")
            gef = versionen_finden([Path(t)])
            self.assertEqual(gef[str(Path(t) / "x.html")], {"9.9.9"})
            self.assertEqual(gef[str(Path(t) / "README.md")], {E["version"]})


# AP-SEC12b Teil C3: Platzbedarf nur aus der Messdatei (verteilung/groesse_messung.json) und immer als "etwa"/"about".
GROESSE = re.compile(r"\b(etwa|Etwa|about|About)\s+(\d[\d.,]*)\s*(MB|GB)\b")
GROESSE_OHNE_ETWA = re.compile(r"(?<!etwa )(?<!Etwa )(?<!about )(?<!About )\b(\d{3,})\s*MB\b")


def groesse_dateien() -> list:
    b = W if (W / "README.md").exists() else W.parent / "oeffentlich_quelle"
    w = W.parent / "werkzeuge" if not (W / "README.md").exists() else W / "werkzeuge"
    return [b / "README.md", b / "README.de.md", w / "ANLEITUNG.md", w / "GUIDE.md"]


class GroesseAusMessung(unittest.TestCase):
    def test_messdatei(self):
        m = json.loads((HIER / "groesse_messung.json").read_text(encoding="utf-8"))
        self.assertTrue(m["messungen"])
        for x in m["messungen"]:
            self.assertRegex(x["datum"], r"^\d{4}-\d{2}-\d{2}$")
            self.assertTrue(x["wie"])
        groesste = max(x["mb"] for x in m["messungen"])
        self.assertEqual(m["anzeige_mb"], round(groesste, -2), "anzeige_mb ist die größte Messung, auf 100 MB gerundet")

    def test_doku_nennt_die_gemessene_zahl(self):
        m = json.loads((HIER / "groesse_messung.json").read_text(encoding="utf-8"))
        gesehen = 0
        for d in groesse_dateien():
            t = d.read_text(encoding="utf-8")
            for _, zahl, einheit in GROESSE.findall(t):
                mb = float(zahl.replace(",", "."))
                if einheit == "MB" and mb >= 100:   # 25 MB (Python-Download, Dateigrenze) und GB (freier Platz) sind keine Installationsgröße
                    self.assertEqual(mb, m["anzeige_mb"], f"{d.name}: etwa {zahl} {einheit}")
                    gesehen += 1
            self.assertEqual(GROESSE_OHNE_ETWA.findall(t), [], f"{d.name}: Größe ohne 'etwa'")
        self.assertGreaterEqual(gesehen, 4)

    def test_abweichung_wird_gefunden(self):
        self.assertEqual(GROESSE.findall("etwa 850 MB"), [("etwa", "850", "MB")])
        self.assertEqual(GROESSE_OHNE_ETWA.findall("braucht 895 MB Platz"), ["895"])


class SkillNachStandard(unittest.TestCase):
    def setUp(self):
        self.pfad = W / "skills" / N / "SKILL.md"
        self.text = self.pfad.read_text(encoding="utf-8")
        self.fm = frontmatter(self.text)

    def test_pflichtfelder_und_grenzen(self):
        self.assertRegex(self.fm["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")
        self.assertLessEqual(len(self.fm["name"]), 64)
        self.assertEqual(self.fm["name"], self.pfad.parent.name)   # Name = Ordnername
        self.assertTrue(0 < len(self.fm["description"]) <= 1024, len(self.fm["description"]))
        self.assertTrue(0 < len(self.fm["compatibility"]) <= 500)
        self.assertLess(len(self.text.splitlines()), 500)

    def test_sprache_wird_mitgegeben(self):
        """AP-SEC9e Teil B2: Die KI ruft einrichten und pruefen mit --sprache in der Sprache des Nutzers auf (sonst Englisch)."""
        t = self.text
        self.assertIn("werkzeuge/einrichten my-app --lokal . --ja --sprache en", t)
        self.assertIn("werkzeuge/pruefen my-app --ordner . --sprache en", t)
        self.assertIn("`--sprache de` if the user writes German", t)
        self.assertIn("`--sprache en` for any other language", t)
        self.assertIn("--sprache", (W / "GEMINI.md").read_text(encoding="utf-8"))

    def test_beschreibung_zweisprachig(self):
        d = self.fm["description"]
        self.assertIn("Use when", d)
        self.assertIn("Deutsch", d)

    def test_reihenfolge_und_regeln(self):
        t = self.text
        schritte = [t.index(f"## Step {i}") for i in range(1, 7)]
        self.assertEqual(schritte, sorted(schritte))
        # Installation nur nach Erlaubnis: Frage steht vor dem Installationsbefehl
        self.assertLess(t.index("**Ask for permission.**"), t.index("Only after a yes: `" + E["name"].upper() + "_DIR/werkzeuge/installieren`"))
        self.assertIn("What:", t); self.assertIn("Where:", t); self.assertIn("How big:", t)
        for muss in ("einrichten", "--eigene-domains", "werkzeuge/pruefen my-app --ordner .", "one at a time", "follow-up check",
                     "unvollständig", "Grundstufe", "Never send the user's code", "Never show secret values", "explicit budget limit",
                     "No active tests against live systems", "Change nothing without a clear yes"):
            self.assertIn(muss, t)
        # Websites erst nach Bestaetigung: der Schalter steht nur im Abschnitt mit der Frage
        self.assertIn("Only on a clear yes", t)
        self.assertEqual(len(re.findall(r"--eigene-domains", t)), 1)   # nur in Schritt 3, hinter der Frage

    def test_keine_geheimnisse_oder_fremde_adressen(self):
        for url in re.findall(r"https?://[^\s)`>]+", self.text):
            self.assertTrue(url.startswith(("https://github.com/" + E["repo"], "https://github.com/")), url)
        self.assertNotRegex(self.text, r"(?i)api[_-]?key\s*[:=]\s*\S{12,}")


class Manifeste(unittest.TestCase):
    def test_plugin_und_marktplatz(self):
        p = json.loads((W / ".claude-plugin/plugin.json").read_text())
        m = json.loads((W / ".claude-plugin/marketplace.json").read_text())
        self.assertFalse(p["name"].startswith(erzeugen.RESERVIERT_PRAEFIX))
        self.assertNotIn(m["name"], erzeugen.RESERVIERT_NAMEN)
        self.assertFalse(m["name"].startswith(erzeugen.RESERVIERT_PRAEFIX))
        self.assertTrue(m["owner"]["name"])
        self.assertEqual(m["plugins"][0]["source"], "./")
        # AP-SEC9f Teil A5: Symbol nur in plugin.json, als relativer Pfad im Plugin; im öffentlichen Repo muss die Datei da sein
        self.assertRegex(p.get("icon", ""), r"^\./assets/[a-z0-9-]+\.png$")
        self.assertNotIn("icon", m["plugins"][0])
        if (W / "assets").is_dir():
            self.assertTrue((W / p["icon"]).is_file(), p["icon"])

    def test_gemini(self):
        g = json.loads((W / "gemini-extension.json").read_text())
        self.assertRegex(g["name"], r"^[a-z0-9-]+$")          # Kleinbuchstaben, Ziffern, Bindestriche
        self.assertEqual(g["contextFileName"], "GEMINI.md")
        self.assertTrue((W / g["contextFileName"]).is_file())
        self.assertTrue((W / "skills" / g["name"] / "SKILL.md").is_file())   # Gemini findet skills/<name>/SKILL.md selbst


class Umbenennen(unittest.TestCase):
    def test_neuer_name_ersetzt_alles(self):
        with tempfile.TemporaryDirectory() as t:
            ziel = Path(t) / "verteilung"
            shutil.copytree(HIER, ziel, ignore=shutil.ignore_patterns("__pycache__"))
            e = json.loads((ziel / "einstellung.json").read_text())
            e.update(name="schloss", anzeige="Schloss", marktplatz="schloss-tools", repo="beispielnutzer/schloss",
                     lizenz="LicenseRef-Schloss", lizenz_text="LicenseRef-Schloss (see LICENSE)")
            (ziel / "einstellung.json").write_text(json.dumps(e))
            r = subprocess.run([sys.executable, "-I", str(ziel / "erzeugen.py")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((ziel / "skills/schloss/SKILL.md").is_file())
            self.assertFalse((ziel / f"skills/{N}").exists())      # alter, erzeugter Skill-Ordner ist weg
            for rel in (".claude-plugin/plugin.json", ".claude-plugin/marketplace.json", "gemini-extension.json", "GEMINI.md",
                        "skills/schloss/SKILL.md"):
                text = (ziel / rel).read_text(encoding="utf-8")
                self.assertIn("schloss", text.lower())
                self.assertFalse(N in text.lower(), "alter Name noch in " + rel)
            self.assertEqual(subprocess.run([sys.executable, "-I", str(ziel / "erzeugen.py"), "--pruefen"], capture_output=True).returncode, 0)

    def test_reservierter_name_wird_abgelehnt(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "e.json"
            for schlecht in ("claude-riegel", "anthropic-x", "Gross", "a--b", "agent-skills"):
                e = dict(E, name=schlecht)
                p.write_text(json.dumps(e))
                with self.assertRaises(ValueError, msg=schlecht):
                    erzeugen.einstellung_lesen(p)


@unittest.skipUnless(shutil.which("claude"), "claude nicht da")
class ClaudeValidate(unittest.TestCase):
    def test_validate(self):
        with tempfile.TemporaryDirectory() as cfg:   # Wegwerf-Einstellungsordner, nie die echte Einrichtung
            env = dict(os.environ, CLAUDE_CONFIG_DIR=cfg)
            r = subprocess.run(["claude", "plugin", "validate", str(W)], capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("Validation passed", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
