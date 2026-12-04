# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer das Lesen der GitHub-Einstellungen (AP-SEC7a Teil C), nur erfundene Antworten, kein Netz.

Aufruf: werkzeuge/venv-ash/bin/python -I plugins/github/test_github.py
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
sys.path.insert(0, str(HIER.parent.parent / "werkzeuge"))
import pruefung_github as g  # noqa: E402
import sprache  # noqa: E402

sprache.setzen("de")   # die Tests prüfen deutsche Sätze (AP-SEC9e)

SECHS = ("secret_scanning", "secret_scanning_push_protection", "dependabot_security_updates")


def antworten(tabelle: dict):
    """Erfundene Antworten je Pfad; unbekannter Pfad: 404. Merkt sich alle Aufrufe."""
    gesehen = []

    def aufruf(pfad):
        gesehen.append(pfad)
        return tabelle.get(pfad, (404, {"message": "Not Found"}))
    aufruf.gesehen = gesehen
    return aufruf


def sa(**kw):
    return {f: {"status": kw.get(f, "enabled")} for f in SECHS}


class Auswertung(unittest.TestCase):
    def test_alles_an(self):
        r = "o/r"
        a = antworten({f"repos/{r}": (200, {"default_branch": "main", "private": False, "security_and_analysis": sa()}),
                       f"repos/{r}/vulnerability-alerts": (204, None),
                       f"repos/{r}/branches/main/protection": (200, {"required_pull_request_reviews": {}, "allow_force_pushes": {"enabled": False},
                                                                      "allow_deletions": {"enabled": False}})})
        e = g.repo_pruefen(r, a)
        self.assertTrue(e["erreichbar"])
        self.assertEqual({k: v["zustand"] for k, v in e["punkte"].items()}, {k: g.AN for k, _ in g.PUNKTE})
        self.assertIn("Pull Request nötig", e["punkte"]["zweig_schutz"]["detail"])

    def test_aus_und_nicht_verfuegbar(self):
        r = "o/r"
        a = antworten({f"repos/{r}": (200, {"default_branch": "main", "private": True,
                                            "security_and_analysis": {"dependabot_security_updates": {"status": "disabled"}}}),
                       f"repos/{r}/vulnerability-alerts": (404, None),
                       f"repos/{r}/branches/main/protection": (403, {"message": "Upgrade to GitHub Pro or make this repository public"})})
        p = g.repo_pruefen(r, a)["punkte"]
        self.assertEqual(p["dependabot_updates"]["zustand"], g.AUS)
        self.assertEqual(p["geheimnis_suche"]["zustand"], g.NICHT_VERFUEGBAR)
        self.assertEqual(p["push_schutz"]["zustand"], g.NICHT_VERFUEGBAR)
        self.assertEqual(p["dependabot_warnungen"]["zustand"], g.AUS)
        self.assertEqual(p["zweig_schutz"]["zustand"], g.NICHT_VERFUEGBAR)
        self.assertIn("bezahlten Tarif", p["zweig_schutz"]["detail"])

    def test_zweig_ungeschuetzt_und_regelsatz(self):
        r = "o/r"
        basis = {f"repos/{r}": (200, {"default_branch": "haupt", "private": False, "security_and_analysis": sa()}),
                 f"repos/{r}/vulnerability-alerts": (204, None)}
        self.assertEqual(g.repo_pruefen(r, antworten(basis))["punkte"]["zweig_schutz"]["zustand"], g.AUS)
        mit_regelsatz = {**basis, f"repos/{r}/rules/branches/haupt": (200, [{"type": "deletion"}, {"type": "non_fast_forward"}])}
        p = g.repo_pruefen(r, antworten(mit_regelsatz))["punkte"]["zweig_schutz"]
        self.assertEqual(p["zustand"], g.AN)
        self.assertIn("Regelsatz", p["detail"])

    def test_nicht_lesbar_und_keine_antwort(self):
        e = g.repo_pruefen("o/r", antworten({}))
        self.assertFalse(e["erreichbar"])
        self.assertTrue(all(v["zustand"] == g.UNBEKANNT for v in e["punkte"].values()))
        e0 = g.repo_pruefen("o/r", lambda p: (0, None))
        self.assertFalse(e0["erreichbar"])
        self.assertIn("angemeldet", e0["punkte"]["zweig_schutz"]["detail"])

    def test_nur_lesende_pfade_und_nur_erlaubte_namen(self):
        a = antworten({"repos/o/r": (200, {"default_branch": "main", "private": False, "security_and_analysis": sa()})})
        g.repo_pruefen("o/r", a)
        self.assertTrue(all(p.startswith("repos/o/r") for p in a.gesehen))
        for schlecht in ("o/r; rm", "../x", "o", "o/r/../x", "o r/x"):
            with self.assertRaises(ValueError, msg=schlecht):
                g.repo_pruefen(schlecht, a)
        with self.assertRaises(ValueError):
            g.gh_aufruf("user")                       # kein repos/-Pfad
        with self.assertRaises(ValueError):
            g.gh_aufruf("repos/o/r/../../orgs/x")     # Ausbruch

    def test_zweigname_mit_sonderzeichen_wird_nicht_abgefragt(self):
        a = antworten({"repos/o/r": (200, {"default_branch": "a b;x", "private": False, "security_and_analysis": sa()}),
                       "repos/o/r/vulnerability-alerts": (204, None)})
        p = g.repo_pruefen("o/r", a)["punkte"]["zweig_schutz"]
        self.assertEqual(p["zustand"], g.UNBEKANNT)
        self.assertFalse(any("branches" in x for x in a.gesehen))


class AufrufIstNurGet(unittest.TestCase):
    def test_befehlszeile(self):
        gemerkt = {}

        class R:
            stdout = "HTTP/2.0 204 No Content\r\nX-Foo: 1\r\n\r\n"
            stderr = ""
            returncode = 0
        alt = subprocess.run

        def falsch(cmd, **kw):
            gemerkt["cmd"] = cmd
            return R()
        subprocess.run = falsch
        try:
            st, d = g.gh_aufruf("repos/o/r/vulnerability-alerts")
        finally:
            subprocess.run = alt
        self.assertEqual((st, d), (204, None))
        cmd = gemerkt["cmd"]
        self.assertEqual(cmd[:2], ["gh", "api"])
        self.assertEqual(cmd[cmd.index("--method") + 1], "GET")
        for verboten in ("POST", "PUT", "PATCH", "DELETE", "-f", "-F", "--field", "--raw-field", "--input"):
            self.assertNotIn(verboten, cmd)

    def test_antwort_mit_json_und_fehler(self):
        class R:
            stdout = 'HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"default_branch": "main"}'
            stderr = ""
        alt = subprocess.run
        subprocess.run = lambda cmd, **kw: R()
        try:
            self.assertEqual(g.gh_aufruf("repos/o/r"), (200, {"default_branch": "main"}))
        finally:
            subprocess.run = alt

        def kaputt(cmd, **kw):
            raise OSError("gh fehlt")
        subprocess.run = kaputt
        try:
            self.assertEqual(g.gh_aufruf("repos/o/r"), (0, None))
        finally:
            subprocess.run = alt


class Bericht(unittest.TestCase):
    def erg(self):
        a = antworten({"repos/o/gut": (200, {"default_branch": "main", "private": False, "security_and_analysis": sa()}),
                       "repos/o/gut/vulnerability-alerts": (204, None),
                       "repos/o/gut/branches/main/protection": (200, {}),
                       "repos/o/schwach": (200, {"default_branch": "main", "private": True, "security_and_analysis": None}),
                       "repos/o/schwach/vulnerability-alerts": (404, None),
                       "repos/o/schwach/branches/main/protection": (403, {"message": "Upgrade"})})
        return g.pruefen(["o/gut", "o/schwach", "o/fehlt"], a, meldung=lambda *_: None)

    def test_tabelle_hinweise_fehler(self):
        e = self.erg()
        self.assertEqual(e["tabelle"]["kopf"][0], "Repo")
        self.assertEqual(len(e["tabelle"]["zeilen"]), 3)
        self.assertEqual(e["tabelle"]["zeilen"][0][1:], [g.AN] * 5)
        hs = g.hinweis_texte(e)
        self.assertEqual([h["id"] for h in hs], ["G1"])          # nur das Repo mit aus/nicht verfuegbar
        text = " ".join(hs[0]["text"])
        self.assertIn("Vorschlag", text)
        self.assertIn("nichts eingeschaltet", text)
        self.assertEqual(len(e["fehler"]), 1)
        self.assertIn("o/fehlt", e["fehler"][0])

    def test_im_gesamtbericht(self):
        import pruefen
        e = self.erg()
        liste = {"befunde": [], "kein_befund": []}
        aend = pruefen.abgleichen(liste, [], {}, {}, "2000-01-02", "Lauf")
        daten = pruefen.bericht_daten(liste, {"projekt": "Beispiel"}, [], {}, aend, [], {}, "2000-01-02", "Lauf",
                                      {"teile": {"github"}, "github": e})
        self.assertTrue(any(a["titel"] == "GitHub-Einstellungen (nur gelesen)" for a in daten["anhang"]))
        self.assertTrue(any(h["id"] == "G1" for h in daten["hinweise"]))
        self.assertTrue(any("GitHub-Einstellungen" in k for k in daten["kurzfassung"]))
        md = pruefen.markdown(daten, aend, liste, [])
        self.assertIn("## GitHub-Einstellungen (nur gelesen)", md)
        self.assertIn("`o/schwach`", md)
        # Note aendert sich durch Einstellungen nicht
        self.assertTrue(daten["ergebnis"].startswith("Note A"))


# ---------------------------------------------------------------- Deutsch und Englisch (AP-SEC9e)

DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|geprüft|Befund|Hinweis|oder|der|die|das|ist|mit|für|kein|keine|Zweig|Vorschlag|"
                     r"aus|an|Einstellungen)\b")


class Sprachen(unittest.TestCase):
    def tearDown(self):
        sprache.setzen("de")

    def erg(self):
        return Bericht.erg(self)

    def test_englisch_ohne_deutsche_woerter(self):
        sprache.setzen("en")
        e = self.erg()
        texte = list(e["tabelle"]["kopf"]) + [x for z in e["tabelle"]["zeilen"] for x in z] + e["fehler"]
        texte += [v["detail"] for r in e["ergebnisse"] for v in r["punkte"].values()]
        for h in g.hinweis_texte(e):
            texte += [h["titel"]] + h["text"]
        texte += [n for _, n in g.PUNKTE]
        meld = []
        g.pruefen(["o/r"], lambda p: (0, None), meldung=meld.append)
        texte += meld + [g.repo_pruefen("o/r", lambda p: (0, None))["punkte"]["zweig_schutz"]["detail"]]
        for t in texte:
            self.assertIsNone(DEUTSCH.search(t), t)
        self.assertEqual(e["tabelle"]["zeilen"][0][1:], ["on"] * 5)
        self.assertEqual(e["tabelle"]["kopf"][1], "Secret scanning")

    def test_kennwerte_bleiben(self):
        sprache.setzen("en")
        e = self.erg()
        self.assertEqual({v["zustand"] for v in e["ergebnisse"][0]["punkte"].values()}, {g.AN})
        self.assertEqual([k for k, _ in g.PUNKTE], ["geheimnis_suche", "push_schutz", "dependabot_warnungen", "dependabot_updates", "zweig_schutz"])
        self.assertTrue(all(h["zustand"] in (g.AUS, g.NICHT_VERFUEGBAR) for h in e["hinweise"]))
        self.assertEqual(g.zustand_anzeige(g.NICHT_VERFUEGBAR), "not available")

    def test_deutsch_unveraendert(self):
        sprache.setzen("en")
        self.erg()
        sprache.setzen("de")
        e = self.erg()
        self.assertEqual(e["tabelle"]["kopf"], ["Repo", "Geheimnis-Suche", "Push-Schutz", "Dependabot-Warnungen",
                                                "Dependabot-Sicherheitsupdates", "Schutz des Hauptzweigs"])
        self.assertEqual(e["tabelle"]["zeilen"][1][1:], ["nicht verfügbar", "nicht verfügbar", "aus", "nicht verfügbar", "nicht verfügbar"])
        h = g.hinweis_texte(e)[0]
        self.assertEqual(h["titel"], "GitHub-Einstellungen `o/schwach`: Geheimnis-Suche, Push-Schutz, Dependabot-Warnungen, "
                                     "Dependabot-Sicherheitsupdates, Schutz des Hauptzweigs nicht aktiv")
        self.assertEqual(h["text"][2], "Dependabot-Warnungen: aus. Vorschlag: Dependabot-Warnungen einschalten (Einstellungen, Sicherheit, "
                                       "Dependabot alerts): kostenlos, meldet bekannte Lücken in Bibliotheken.")
        self.assertTrue(h["text"][4].startswith("Schutz des Hauptzweigs: nicht verfügbar. Zweig `main`: Für private Repos"))
        self.assertEqual(h["text"][-1], "Es wurde nichts eingeschaltet oder geändert; das entscheidet der Besitzer.")


if __name__ == "__main__":
    unittest.main()
