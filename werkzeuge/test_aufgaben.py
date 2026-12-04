#!/usr/bin/env python3
# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests der Aufgabendatei für Nutzer ohne KI (AP-SEC9f Teil C), beide Sprachen."""
from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
import aufgaben  # noqa: E402
import sprache  # noqa: E402

def darstellung(md_text: str) -> list:
    """Stellt die Datei dar wie GitHub (CommonMark mit Tabellen und Aufgabenlisten: markdown-it-py mit dem Zusatz tasklists,
    beide fest in der ASH-Umgebung) und gibt je Kästchen zurück: Kennung, Unterpunkte im selben Listenpunkt, Schritte,
    ob die Liste eng ist (ohne Absätze). Wirft AssertionError, wenn ein „[ ]“ als Text stehen bleibt."""
    from markdown_it import MarkdownIt
    from mdit_py_plugins.tasklists import tasklists_plugin
    md = MarkdownIt("commonmark").use(tasklists_plugin)
    tok = md.parse(md_text)
    html = md.render(md_text)
    if "[ ]" in re.sub(r"<[^>]+>", "", html):
        raise AssertionError("„[ ]“ steht als Text da")
    out = []
    for i, t in enumerate(tok):
        if t.type != "list_item_open" or "task-list-item" not in str(t.attrGet("class") or ""):
            continue
        tiefe, j, inhalt = 1, i + 1, []
        while tiefe:
            x = tok[j]
            tiefe += 1 if x.type == "list_item_open" else -1 if x.type == "list_item_close" else 0
            inhalt.append(x)
            j += 1
        erster = next(x for x in inhalt if x.type == "inline")
        kennung = re.search(r"\b(X\d+):", erster.content)
        unter = [x.content for x in inhalt if x.type == "inline" and x is not erster]
        out.append({"id": kennung.group(1) if kennung else None, "kaestchen": 'type="checkbox"' in md.renderer.render([erster], md.options, {})
                    or any(c.type == "html_inline" and "checkbox" in c.content for c in erster.children or []),
                    "unter": unter, "schritte": sum(1 for x in inhalt if x.type == "ordered_list_open"),
                    "eng": all(x.hidden for x in inhalt if x.type == "paragraph_open")})
    return out


DEUTSCHE_WOERTER = re.compile(r"[äöüÄÖÜß„]|\b(und|nicht|geprüft|Befunde?|Hinweise?|oder|der|die|das|ist|mit|für|kein|keine|Was tun|Aufwand)\b")


def daten(spr: str, unvollstaendig: bool = False) -> dict:
    """Berichtsdaten wie von pruefen (nur die Felder, die die Aufgabendatei liest), Texte in der jeweiligen Sprache."""
    de = spr == "de"
    return {
        "sprache": spr, "projekt": "Beispiel-App", "datum": "03.12.2026" if de else "2026-12-03",
        "ergebnis": "Note D. Offen: 1 kritischer Befund." if de else "Grade D. Open: 1 critical finding.",
        "unvollstaendig": ["Betterleaks (Geheimnisse)" if de else "Betterleaks (secrets)"] if unvollstaendig else [],
        "unvollstaendig_satz": sprache.t("bericht.unvollstaendig_satz"),
        "ui": sprache.roh("vorlage"),
        "befunde": [
            {"id": "X10", "titel": "Low one" if not de else "Niedriger", "schwere": "niedrig", "status": "offen", "ort": "`app`: `a.py`",
             "vorschlag": "Fix it." if not de else "Beheben.", "aufwand": "small" if not de else "klein"},
            {"id": "X2", "titel": "High two" if not de else "Hoch zwei", "schwere": "hoch", "status": "neu", "ort": "`app`: `b.py` line 3",
             "vorschlag": ("Revoke the key at the provider (e.g. in its console). Read the new one from an environment variable, "
                           "never from `config.py`. Done." if not de else
                           "Den Schlüssel beim Anbieter ungültig machen (z. B. in der Konsole). Den neuen aus einer Umgebungsvariable lesen, "
                           "nie aus `config.py`. Fertig."),
             "aufwand": "medium" if not de else "mittel", "fix_auftrag": "FIXAUFTRAG-GEHEIM", "werkzeugtext": "WERKZEUGTEXT-ORIGINAL",
             "beleg": "BELEG-ZEILE"},
            {"id": "X1", "titel": "Critical one" if not de else "Kritisch eins", "schwere": "kritisch", "status": "neu", "ort": "`app`",
             "vorschlag": "Rotate." if not de else "Tauschen.", "aufwand": "small" if not de else "klein"},
            {"id": "X3", "titel": "High three" if not de else "Hoch drei", "schwere": "hoch", "status": "offen", "ort": "`app`",
             "vorschlag": "Pin it." if not de else "Festnageln.", "aufwand": "small" if not de else "klein"},
            {"id": "X4", "titel": "ACCEPTED", "schwere": "hoch", "status": "akzeptiert", "begruendung_akzeptiert": "test value"},
            {"id": "X5", "titel": "FIXED", "schwere": "kritisch", "status": "behoben"},
        ],
        "hinweise": [{"id": "X6", "titel": "HINWEIS-NICHT-DRIN", "text": ["x"]}],
        "kein_befund_auto": [{"ort": "AUTO-EINGEORDNET", "begruendung": "x"}],
    }


class Aufgaben(unittest.TestCase):
    def tearDown(self):
        sprache.setzen("de")

    def pruefe(self, spr: str):
        sprache.setzen(spr)
        t = aufgaben.text(daten(spr), "beispiel-app")
        # nur offene Befunde, nach Schwere, dann nach Kennung (X2 vor X3, X10 zuletzt)
        ids = re.findall(r"^- \[ \] \*\*(X\d+):", t, re.M)
        self.assertEqual(ids, ["X1", "X2", "X3", "X10"])
        for raus in ("ACCEPTED", "FIXED", "HINWEIS-NICHT-DRIN", "AUTO-EINGEORDNET", "FIXAUFTRAG-GEHEIM", "WERKZEUGTEXT-ORIGINAL", "BELEG-ZEILE"):
            self.assertNotIn(raus, t)
        # oben: neu prüfen, „behoben“ erst nach Bestätigung, Befehl mit Projekt
        kopf = t.split("\n## ")[0]
        self.assertIn("`werkzeuge/pruefen beispiel-app`", kopf)
        self.assertNotIn("> ", kopf)   # ohne „unvollständig“ kein Hinweis
        # Überschriften wie im Bericht, mit Anzahl
        self.assertEqual(re.findall(r"^## (.+)$", t, re.M),
                         ["Kritisch (1)", "Hoch (2)", "Niedrig (1)"] if spr == "de" else ["Critical (1)", "High (2)", "Low (1)"])
        # Was tun in Schritten, Abkürzungen und Code bleiben ganz
        block = t[t.index("**X2:"):t.index("**X3:")]
        schritte = re.findall(r"^    \d+\. (.+)$", block, re.M)
        self.assertEqual(len(schritte), 3, schritte)
        self.assertIn("z. B." if spr == "de" else "e.g.", schritte[0])
        self.assertIn("`config.py`", schritte[1])
        return t

    def test_deutsch(self):
        t = self.pruefe("de")
        self.assertTrue(t.startswith("# Sicherheitsaufgaben: Beispiel-App\n"))
        self.assertIn("Als behoben gilt eine Aufgabe erst, wenn Riegel es im nächsten Lauf bestätigt", t)
        self.assertIn("  - Ort: `app`: `b.py` line 3", t)
        self.assertIn("  - Aufwand: mittel", t)
        self.assertEqual(aufgaben.dateiname(), "SICHERHEIT_AUFGABEN.md")

    def test_englisch(self):
        t = self.pruefe("en")
        self.assertTrue(t.startswith("# Security tasks: Beispiel-App\n"))
        self.assertIn("A task counts as fixed only when Riegel confirms it in the next run", t)
        self.assertIn("  - What to do:", t)
        self.assertEqual(aufgaben.dateiname(), "SECURITY_TASKS.md")
        ohne_code = re.sub(r"`[^`]*`|Beispiel-App|werkzeuge/pruefen", "", t)
        self.assertIsNone(DEUTSCHE_WOERTER.search(ohne_code), DEUTSCHE_WOERTER.search(ohne_code))

    def test_unvollstaendig_oben(self):
        for spr, kasten in (("de", "**Unvollständig:**"), ("en", "**Incomplete:**")):
            sprache.setzen(spr)
            t = aufgaben.text(daten(spr, unvollstaendig=True), "beispiel-app")
            erste = t.split("\n\n")[1]
            self.assertTrue(erste.startswith("> " + kasten), erste)
            self.assertIn(sprache.t("bericht.unvollstaendig_satz"), erste)
            self.assertIn("> - Betterleaks", erste)

    def test_leer(self):
        for spr in ("de", "en"):
            sprache.setzen(spr)
            d = daten(spr)
            d["befunde"] = [b for b in d["befunde"] if b["status"] in ("akzeptiert", "behoben")]
            t = aufgaben.text(d, "beispiel-app")
            self.assertNotIn("- [ ]", t)
            self.assertIn(sprache.t("aufgaben.leer"), t)

    def test_schreiben_entfernt_andere_sprache(self):
        ordner = Path(tempfile.mkdtemp())
        sprache.setzen("en")
        p_en = aufgaben.schreiben(daten("en"), "beispiel-app", ordner)
        self.assertEqual(p_en.name, "SECURITY_TASKS.md")
        sprache.setzen("de")
        p_de = aufgaben.schreiben(daten("de"), "beispiel-app", ordner)
        self.assertEqual(sorted(x.name for x in ordner.iterdir()), ["SICHERHEIT_AUFGABEN.md"])
        self.assertIn("Sicherheitsaufgaben", p_de.read_text(encoding="utf-8"))

    def test_galerie_beispiel(self):
        """Beispiel der Galerie (Variante 1, beide Sprachen): vorhanden, mit Kästchen, englisch ohne Deutsch."""
        basis = HIER.parent
        for g in (basis / "oeffentlich_quelle" / "beispiel" / "galerie", basis / "beispiel" / "galerie"):
            v1 = g / "1-ordner-mit-docker"
            if not (v1 / "bericht.html").exists():
                continue
            en = (v1 / "SECURITY_TASKS.md").read_text(encoding="utf-8")
            de = (v1 / "SICHERHEIT_AUFGABEN.md").read_text(encoding="utf-8")
            for inhalt in (en, de):
                offen = re.findall(r"^- \[ \] \*\*(X\d+):", inhalt, re.M)
                self.assertTrue(offen)
                d = darstellung(inhalt)
                self.assertEqual([x["id"] for x in d], offen)
                self.assertTrue(all(x["kaestchen"] and x["eng"] and x["unter"] for x in d), d)
            ohne_code = re.sub(r"`[^`]*`|Beispiel-App|werkzeuge/pruefen", "", en)
            self.assertIsNone(DEUTSCHE_WOERTER.search(ohne_code), DEUTSCHE_WOERTER.search(ohne_code))

    def test_wie_github_jede_aufgabe_ein_kaestchen(self):
        """AP-SEC9g Teil D: jede offene Aufgabe ist ein Kästchen; Ort, Aufwand und Schritte stehen im selben Punkt; enge Liste."""
        for spr in ("de", "en"):
            sprache.setzen(spr)
            t = aufgaben.text(daten(spr), "beispiel-app")
            self.assertIsNone(re.search(r"^(- \[ \]|  ).*\n\n(- \[ \]|  )", t, re.M), "Leerzeile trennt die Liste")
            d = darstellung(t)
            self.assertEqual([x["id"] for x in d], ["X1", "X2", "X3", "X10"])
            for x in d:
                self.assertTrue(x["kaestchen"], x)
                self.assertTrue(x["eng"], x)
                self.assertTrue(any(u.startswith(sprache.t("aufgaben.feld.ort")) for u in x["unter"]), x)
                self.assertTrue(any(u.startswith(sprache.t("aufgaben.feld.aufwand")) for u in x["unter"]), x)
                self.assertEqual(x["schritte"], 1, x)
            self.assertEqual(len(d[1]["unter"]), 3 + 3, d[1])   # Ort, Aufwand, „Was tun“ und drei Schritte

    def test_alte_form_faellt_auf(self):
        """Gegenprobe: Mit Leerzeilen und zu wenig Einrückung erkennt der Test den Fehler aus AP-SEC9f."""
        kaputt = "## Hoch (2)\n\n- [ ] **X1: A**\n- Ort: a\n\n[ ] **X2: B**\n"
        with self.assertRaises(AssertionError):
            darstellung(kaputt)

    def test_schritte(self):
        self.assertEqual(aufgaben.schritte(""), [])
        self.assertEqual(aufgaben.schritte("Eins. Zwei! Drei?"), ["Eins.", "Zwei!", "Drei?"])
        self.assertEqual(aufgaben.schritte("Version 3.1.4 nehmen. Dann `a. B` prüfen."), ["Version 3.1.4 nehmen.", "Dann `a. B` prüfen."])
        self.assertEqual(aufgaben.schritte("Ist es ein Testwert: bewusst akzeptieren und begründen."),
                         ["Ist es ein Testwert: bewusst akzeptieren und begründen."])


if __name__ == "__main__":
    unittest.main(verbosity=2)
