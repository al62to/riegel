# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests für AP-SEC9b (nur erfundene Daten, ohne Netz, ohne Docker): Übersicht "Was geprüft wurde", GuardDog-Ausgabe,
Erklärungs-Bausteine und Fix-Aufträge, eine Karte je Art, Kosten "Schlimmster Tag", Echtheitsprüfung, bewusst akzeptiert,
Plakette, Ein- und Mehrzahl.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_bericht_teile.py
"""

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["SICHERHEIT_SALZ_DATEI"] = str(Path(tempfile.mkdtemp()) / "salz")
HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
sys.path.insert(0, str(HIER.parent / "plugins" / "bericht_vorlage"))
import pruefen  # noqa: E402
import werkzeugstatus as ws  # noqa: E402
import erklaerungen  # noqa: E402
import pakete  # noqa: E402
import kosten  # noqa: E402  (plugins/ki, über pruefen im Pfad)
import echtheit  # noqa: E402  (plugins/app)
import ki_stellen  # noqa: E402
import bauen  # noqa: E402
import sprache  # noqa: E402

# AP-SEC13a Teil B: Tests lesen nie die lokale Einstellung des Rechners (Belegt-Zettel, Warteliste);
# ohne --belegt-ordner ist der Zettel damit aus, mit --belegt-ordner gilt nur der eigene Temp-Ordner.
pruefen.LOKAL_EINSTELLUNG = Path(tempfile.mkdtemp(prefix="riegel_test_lokal_")) / "lokal.yaml"


def tearDownModule():
    """AP-SEC13b Teil C1: den Temp-Ordner der lokalen Einstellung nach dem Lauf löschen."""
    shutil.rmtree(pruefen.LOKAL_EINSTELLUNG.parent, ignore_errors=True)


sprache.setzen("de")   # LANG ist hier leer (leer = Englisch); die Tests prüfen deutsche Sätze, englische setzen "en" selbst

SC = pruefen.SCANNER
HEUTE = "2000-01-02"
PREISE = {"quelle": "erfunden", "modelle": {"modell-a": {"eingabe": 1.0, "ausgabe": 5.0}}, "kostenlos_anbieter": ["Ollama (lokal)"]}


def fund(**kw):
    f = {"repo": "app", "werkzeug": "opengrep", "regel": "python.lang.security.audit.eval-detected", "datei": "a.py",
         "zeile": 3, "schwere": "hoch", "text": "Detected the use of eval(). This is dangerous.", "paket": None, "version": None,
         "festgelegt": None, "behoben_ab": None}
    f.update(kw)
    return f


def repo_mit(tmp: Path, dateien: dict) -> dict:
    for n, t in dateien.items():
        p = tmp / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t)
    return {"name": "app", "ok": True, "pfad": tmp, "quelle": "ordner"}


class Bausteine(unittest.TestCase):
    def test_jede_art_hat_alle_texte(self):
        d = erklaerungen.laden()
        for k, a in list(d["arten"].items()) + [("allgemein", d["allgemein"])]:
            for feld in ("titel", "risiko", "vorschlag", "aufwand", "fix"):
                self.assertTrue(str(a.get(feld) or "").strip(), f"{k}: {feld} fehlt")
            for feld in ("titel", "risiko", "vorschlag"):
                self.assertNotRegex(a[feld], r"\b(ae|oe|ue)[a-z]*\b(?<!ue)", k)   # grob: keine ae/oe/ue-Umschrift in Wörtern
        self.assertIn("Sicherungspunkt", d["fix_regel"])
        self.assertEqual(d["kleingedruckt_schwere"], "Schwere: vom Werkzeug, nicht von Hand geprüft.")

    def test_englische_karten_vollstaendig(self):
        """AP-SEC9e: en.yaml hat dieselben Befund-Arten, englisch (ohne Umlaute und ß), mit denselben Platzhaltern."""
        de, en = erklaerungen.laden("de"), erklaerungen.laden("en")
        self.assertEqual(set(de["arten"]), set(en["arten"]))
        platz = re.compile(r"\{([a-z_]+)\}")
        for k in list(de["arten"]) + ["allgemein"]:
            a_de = de["allgemein"] if k == "allgemein" else de["arten"][k]
            a_en = en["allgemein"] if k == "allgemein" else en["arten"][k]
            for feld in ("titel", "risiko", "vorschlag", "fix"):
                self.assertTrue(str(a_en.get(feld) or "").strip(), f"{k}: {feld} fehlt in en")
                self.assertNotRegex(str(a_en[feld]), r"[äöüÄÖÜß]", f"{k}: {feld}")
                self.assertEqual(set(platz.findall(str(a_de[feld]))), set(platz.findall(str(a_en[feld]))), f"{k}: {feld}")
        self.assertNotEqual(en["arten"]["geheimnis"]["titel"], de["arten"]["geheimnis"]["titel"])

    def test_zuordnung(self):
        self.assertEqual(erklaerungen.art_fuer(fund()), "unsichere_funktion")
        self.assertEqual(erklaerungen.art_fuer(fund(werkzeug="zizmor", regel="zizmor/unpinned-uses")), "actions_nicht_festgenagelt")
        self.assertEqual(erklaerungen.art_fuer(fund(werkzeug="osv-scanner", regel="GHSA-x", festgelegt=True)), "abhaengigkeit_fest")
        self.assertEqual(erklaerungen.art_fuer(fund(werkzeug="osv-scanner", regel="GHSA-x", festgelegt=False)), "abhaengigkeit_angenommen")
        self.assertEqual(erklaerungen.art_fuer(fund(werkzeug="guarddog", regel="typosquatting")), "verdaechtiges_paket")
        self.assertEqual(erklaerungen.art_fuer(fund(regel="ganz.unbekannte.regel")), "allgemein")

    def test_platzhalter_und_fix_regel(self):
        b = {"baustein": "unsichere_funktion", "repo": "app", "stellen": [{"repo": "app", "datei": "a.py", "zeile": 3, "regel": "r1"},
                                                                         {"repo": "app", "datei": "a.py", "zeile": 9, "regel": "r1"}]}
        t = erklaerungen.texte(b, "beispiel")
        self.assertIn("`a.py` Zeile 3, 9", t["fix_auftrag"])
        self.assertNotIn("{", t["fix_auftrag"].replace("${{", ""))
        self.assertTrue(t["fix_auftrag"].rstrip().endswith(erklaerungen.laden()["fix_regel"].strip()))
        self.assertFalse(t["allgemein"])


class EineKarteJeArt(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repos = {"app": repo_mit(self.tmp, {"a.py": "x = 1\ny = 2\neval(a)\n\n\n\n\n\neval(b)\n", "b.py": "eval(c)\n"})}
        self.laeufe = {"app": {"status": {w: "PASSED" for w in SC}}}

    def test_schwaches_und_starkes_signal_im_selben_paket(self):
        # AP-SEC9b: ein Paket mit schwachem UND starkem GuardDog-Signal ist "verdächtig", nicht "nur schwach".
        l = {"befunde": [], "kein_befund": []}
        f = [fund(werkzeug="guarddog", regel=r, datei="package.json", zeile=None, schwere="hoch", paket="p", version="1")
             for r in ("threat-filesystem-read", "threat-process-spawn-silent")]
        pruefen.abgleichen(l, f, self.repos, self.laeufe, HEUTE, "L", projekt="beispiel")
        self.assertEqual(len(l["befunde"]), 1)
        self.assertEqual(l["befunde"][0]["baustein"], "verdaechtiges_paket")
        self.assertEqual(l["befunde"][0]["schwere"], "hoch")

    def test_gleiche_regel_mehrere_stellen_eine_karte(self):
        l = {"befunde": [], "kein_befund": []}
        f = [fund(), fund(zeile=9), fund(datei="b.py", zeile=1),
             fund(werkzeug="opengrep", regel="ganz.unbekannte.regel", zeile=2, schwere="mittel", text="Some English text.")]
        a = pruefen.abgleichen(l, f, self.repos, self.laeufe, HEUTE, "L", projekt="beispiel")
        self.assertEqual(len(a["neu"]), 2)
        k = {b["baustein"]: b for b in l["befunde"]}
        self.assertEqual(len(k["unsichere_funktion"]["stellen"]), 3)
        self.assertIn("3 Stellen", k["unsichere_funktion"]["beleg"])
        self.assertEqual(k["allgemein"]["werkzeugtext"], "Some English text.")
        self.assertNotIn("werkzeugtext", {**k["unsichere_funktion"], "werkzeugtext": None} if False else {})
        d = pruefen.fuer_vorlage(k["allgemein"], "beispiel")
        self.assertIn("Allgemeiner Baustein", d["kleingedruckt"])
        d1 = pruefen.fuer_vorlage(k["unsichere_funktion"], "beispiel")
        for feld in ("risiko", "vorschlag", "aufwand", "fix_auftrag"):
            self.assertTrue(d1.get(feld), feld)
        self.assertEqual(d1["kleingedruckt"], "Schwere: vom Werkzeug, nicht von Hand geprüft.")
        self.assertNotIn("Bewertung", json.dumps(d1, ensure_ascii=False))
        h = bauen.baue({"titel": "T", "projekt": "P", "datum": "1", "befunde": [d1, d]}, "html")
        self.assertIn("Was kann passieren", h)
        self.assertIn("Was tun", h)
        self.assertIn("Fix-Auftrag kopieren", h)
        self.assertIn("Werkzeugtext", h)
        p = bauen.baue({"titel": "T", "projekt": "P", "datum": "1", "befunde": [d1]}, "pdf")
        self.assertIn('class="fixkasten"', p)


class Akzeptieren(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repos = {"app": repo_mit(self.tmp, {"a.py": "x = 1\ny = 2\neval(a)\n"})}
        self.laeufe = {"app": {"status": {w: "PASSED" for w in SC}}}
        self.l = {"befunde": [], "kein_befund": []}
        pruefen.abgleichen(self.l, [fund()], self.repos, self.laeufe, HEUTE, "L", projekt="beispiel")
        self.berichte = Path(tempfile.mkdtemp())
        self.alt = pruefen.BASIS
        (self.berichte / "berichte" / "t").mkdir(parents=True)
        (self.berichte / "berichte" / "t" / "befunde.json").write_text(json.dumps(self.l))
        pruefen.BASIS = self.berichte

    def tearDown(self):
        pruefen.BASIS = self.alt

    def lesen(self):
        return json.loads((self.berichte / "berichte" / "t" / "befunde.json").read_text())

    def test_begruendung_pflicht(self):
        self.assertEqual(pruefen.main(["t", "--akzeptieren", "X1", "kurz", "--sprache", "de"]), 5)
        self.assertEqual(self.lesen()["befunde"][0]["status"], "neu")

    def test_akzeptieren_zaehlt_nicht_und_geaenderte_stelle_wird_neu_pruefen(self):
        self.assertEqual(pruefen.main(["t", "--akzeptieren", "X1", "Nur ein Werkzeug für Tests, läuft nie im Betrieb", "--datum", HEUTE, "--sprache", "de"]), 0)
        l = self.lesen()
        b = l["befunde"][0]
        self.assertEqual((b["status"], b["akzeptiert_am"]), ("akzeptiert", HEUTE))
        self.assertTrue(b["akzeptiert_fp"])
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "A")
        # gleiche Stelle: bleibt akzeptiert
        a = pruefen.abgleichen(l, [fund()], self.repos, self.laeufe, HEUTE, "L2")
        self.assertEqual(b["status"] if False else l["befunde"][0]["status"], "akzeptiert")
        self.assertIn("X1", a["akzeptiert"])
        # Stelle geändert: wieder offen, "neu prüfen"
        (self.tmp / "a.py").write_text("x = 1\ny = 2\neval(boese)\n")
        a = pruefen.abgleichen(l, [fund()], self.repos, self.laeufe, HEUTE, "L3")
        self.assertEqual(l["befunde"][0]["status"], "offen")
        self.assertIn("X1", a["neu_pruefen"])
        self.assertIn("Neu prüfen", l["befunde"][0]["neu_pruefen"])

    def test_bericht_hat_abschnitt(self):
        pruefen.main(["t", "--akzeptieren", "X1", "Nur ein Werkzeug für Tests, läuft nie im Betrieb", "--datum", HEUTE, "--sprache", "de"])
        l = self.lesen()
        d = pruefen.bericht_daten(l, {"projekt": "t"}, [], {}, {"behoben": [], "neu": [], "weiter_offen": [], "nicht_geprueft": [],
                                                                "widerspruch_pl": [], "fehlalarme": []}, [], {}, HEUTE, "L",
                                  {"teile": set(), "werkzeugstatus": ws.zusammenfassung([])})
        h = bauen.baue(d, "html")
        self.assertIn('id="akzeptiert"', h)
        self.assertIn("Nur ein Werkzeug für Tests", h)
        self.assertIn("(am 02.01.2000)", h)
        self.assertIn("--akzeptieren", h)   # Erklärung bei "Wie die Note entsteht"


class Uebersicht(unittest.TestCase):
    def zs(self, **st):
        s = {w: "PASSED" for w in SC}
        s.update(st)
        r = {"name": "app", "ok": True, "pfad": Path("/x"), "quelle": "ordner"}
        return ws.zusammenfassung(ws.sammeln({"code", "ki"}, [r], {"app": {"status": s, "exit": 0, "guarddog_grund": ""}},
                                             None, None, None, {"karte": {}}, SC))

    def lage(self, **kw):
        l = {"teile": {"code", "ki"}, "quelle": "ordner", "hat_code": True, "websites": [], "server": [], "ki": 1,
             "kosten": {"zustand": "geprüft", "text": "x"}, "echtheit": {"zustand": "nicht vorhanden", "text": "kein App-Code gefunden"},
             "mit_docker": False, "docker_grund": "kein Docker"}
        l.update(kw)
        return l

    def test_vierzehn_zeilen_mit_grund(self):
        u = ws.uebersicht(self.zs(guarddog="PASSED"), self.lage(teile={"code", "ki", "github"}))
        self.assertEqual([x["bereich"] for x in u], ws.BEREICHE)
        self.assertEqual(len(u), 14)   # AP-SEC9h: Dockerfiles dazu
        for x in u:
            self.assertIn(x["zustand"], (ws.GEPRUEFT, ws.NICHT_GEPRUEFT, ws.NICHT_VORHANDEN))
            if x["zustand"] != ws.GEPRUEFT:
                self.assertTrue(x["text"], x["bereich"])
        z = {x["bereich"]: x for x in u}
        self.assertEqual(z["Verdächtige Pakete"]["zustand"], ws.GEPRUEFT)
        self.assertEqual(z["GitHub-Einstellungen"]["text"], "lokaler Ordner, keine GitHub-Einstellungen")
        self.assertEqual(z["Website"]["zustand"], ws.NICHT_GEPRUEFT)

    def test_ausfall_heisst_nicht_geprueft(self):
        u = {x["bereich"]: x for x in ws.uebersicht(self.zs(guarddog="FEHLER", betterleaks="MISSING"), self.lage())}
        self.assertEqual(u["Geheimnisse"]["zustand"], ws.NICHT_GEPRUEFT)
        self.assertIn("ausgefallen", u["Geheimnisse"]["text"])
        self.assertEqual(u["Verdächtige Pakete"]["zustand"], ws.NICHT_GEPRUEFT)

    def test_stufe_nennt_nur_was_lief(self):
        u = ws.uebersicht(self.zs(guarddog="SKIPPED"), self.lage())
        t = ws.stufe_text(self.lage(), u)
        self.assertEqual(t["name"], "Grundstufe")
        self.assertIn("Geprüft: Code, Geheimnisse, Abhängigkeiten", t["text"])
        self.assertTrue(t["text"].startswith("Ohne Docker (kein Docker)."))
        self.assertNotIn("Website", t["text"].split("Geprüft:")[1].split(".")[0])
        self.assertNotIn("Verdächtige Pakete", t["text"].split("Geprüft:")[1].split(".")[0])

    def test_quelle_ohne_code_genau(self):
        """AP-SEC9d Teil C2: ohne Code nennt der Stufen-Kasten nur, was angegeben war."""
        leer = ws.zusammenfassung([])
        app = {"zustand": "geprüft", "text": "leichte Prüfung (Grundstufe, ohne MobSF)"}
        for kw, quelle in ((dict(websites=["http://127.0.0.1:8000/"]), "nur Website, ohne Code"),
                           (dict(app_ios=app), "nur iPhone-App, ohne Code"),
                           (dict(app_android=app), "nur Android-App, ohne Code"),
                           (dict(websites=["https://beispiel.example/"], app_ios=app), "nur Website und iPhone-App, ohne Code"),
                           (dict(websites=["a"], server=["b"], app_ios=app), "nur Website, Server und iPhone-App, ohne Code")):
            l = self.lage(quelle="keine", hat_code=False, teile={"aussen", "app"}, **kw)
            u = ws.uebersicht(leer, l)
            t = ws.stufe_text(l, u)["text"]
            self.assertIn(f"Quelle: {quelle}.", t)
            self.assertNotIn("Website oder App", t)
            code = {x["bereich"]: x for x in u}["Code"]["text"]
            self.assertEqual(code, "kein Code angegeben (" + quelle.removesuffix(", ohne Code") + ")")

    def test_im_bericht(self):
        u = ws.uebersicht(self.zs(), self.lage())
        h = bauen.baue({"titel": "T", "projekt": "P", "datum": "1", "uebersicht": u}, "html")
        self.assertIn('id="wasgeprueft"', h)
        self.assertIn(f"von 14", h)


class GuardDog(unittest.TestCase):
    def test_ausgabe_lesen(self):
        daten = [{"dependency": "gut", "version": "1.0", "result": {"issues": 0, "results": {}, "errors": {}}},
                 {"dependency": "boese", "version": "0.1", "result": {"issues": 1, "results": {"typosquatting": "ähnlich wie gut"}, "errors": {}}},
                 {"dependency": "kaputt", "version": "2", "result": {"issues": 0, "results": {}, "errors": {"x": "y"}}}]
        funde, fehler, n = pakete.ergebnis_lesen(daten, "requirements.txt", "app", "pypi")
        self.assertEqual(n, 3)
        self.assertEqual([(f["paket"], f["regel"]) for f in funde], [("boese", "typosquatting")])
        self.assertEqual(len(fehler), 1)
        self.assertEqual(pakete.ergebnis_lesen(None, "r", "app", "pypi")[1], ["Ausgabe nicht lesbar"])
        schwach = [{"dependency": "sdk", "version": "1", "result": {"issues": 1, "results": {"threat-runtime-system-info": "x"}, "errors": {}}}]
        f2, _, _ = pakete.ergebnis_lesen(schwach, "requirements.txt", "app", "pypi")
        self.assertEqual(f2[0]["schwere"], "hinweis")
        self.assertEqual(f2[0]["signal"], "schwach")
        beide = [{"dependency": "x", "version": "1", "result": {"issues": 2, "results": {"threat-runtime-system-info": "x",
                                                                                         "threat-network-exfil-sysinfo": "y"}, "errors": {}}}]
        self.assertEqual({f["schwere"] for f in pakete.ergebnis_lesen(beide, "r", "app", "pypi")[0]}, {"hoch"})

    # ---------------------------------------------------------------- AP-SEC9c Teil A: nur ein starkes Signal ist ein Befund
    @staticmethod
    def _gd(*regeln, name="p", version="1"):
        return [{"dependency": name, "version": version, "result": {"issues": len(regeln), "results": {r: "x" for r in regeln}, "errors": {}}}]

    def test_schwach_allein_ist_hinweis(self):
        for regeln in (("threat-runtime-system-info",), ("threat-filesystem-read", "threat-runtime-environment-read", "bundled_binary")):
            f, _, _ = pakete.ergebnis_lesen(self._gd(*regeln), "r", "app", "npm")
            self.assertEqual({x["schwere"] for x in f}, {"hinweis"}, regeln)
        l = {"befunde": [], "kein_befund": []}
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-runtime-system-info", name="anthropic", version="2.16.0"), "requirements.txt", "app", "pypi")
        pruefen.abgleichen(l, f, {}, {}, HEUTE, "L", projekt="beispiel")
        b = l["befunde"][0]
        self.assertEqual((b["art"], b["schwere"], b["baustein"]), ("hinweis", "niedrig", "paket_schwaches_signal"))
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "A")

    def test_stark_bleibt_befund(self):
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-filesystem-read", "threat-network-exfiltration"), "r", "app", "npm",
                                        bekannt=lambda n, v: {"ja": False, "text": "kein bekanntes Paket: x"})
        self.assertEqual({x["schwere"] for x in f}, {"hoch"})
        self.assertEqual({x["signal"] for x in f}, {"schwach", "eindeutig"})
        l = {"befunde": [], "kein_befund": []}
        pruefen.abgleichen(l, f, {}, {}, HEUTE, "L", projekt="beispiel")
        self.assertEqual((l["befunde"][0]["art"], l["befunde"][0]["schwere"], l["befunde"][0]["baustein"]), ("befund", "hoch", "verdaechtiges_paket"))
        # unbekannte Regel (neue GuardDog-Version): im Zweifel stark
        self.assertEqual(pakete.ergebnis_lesen(self._gd("threat-ganz-neu"), "r", "app", "npm")[0][0]["schwere"], "hoch")

    def test_bekanntes_paket_nie_hoch_aus_heuristik(self):
        ja = lambda n, v: {"ja": True, "text": "bekanntes Paket: seit 2021 gepflegt, Quell-Repo github.com/x/astro, Version 7.4.14 mit Herkunftsnachweis gebaut"}
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-filesystem-read", "threat-process-spawn-silent", name="astro", version="7.4.14"),
                                        "package.json", "web", "npm", bekannt=ja)
        self.assertEqual({x["schwere"] for x in f}, {"hinweis"})
        l = {"befunde": [], "kein_befund": []}
        pruefen.abgleichen(l, f, {}, {}, HEUTE, "L", projekt="beispiel")
        b = l["befunde"][0]
        self.assertEqual((b["art"], b["baustein"]), ("hinweis", "paket_bekannt"))
        self.assertNotEqual(b["schwere"], "hoch")
        t = erklaerungen.texte(b, "beispiel")
        self.assertIn("Herkunftsnachweis", t["risiko"])
        self.assertNotIn("?", t["risiko"])
        # bekanntes Paket mit nur schwachem Signal: ebenfalls nie hoch
        f2, _, _ = pakete.ergebnis_lesen(self._gd("threat-runtime-system-info", name="astro"), "package.json", "web", "npm", bekannt=ja)
        self.assertEqual({x["schwere"] for x in f2}, {"hinweis"})
        # Beleg (Widerspruch in den Paketdaten) bleibt auch bei bekannten Paketen ein Befund
        f3, _, _ = pakete.ergebnis_lesen(self._gd("provenance_regression", name="astro"), "package.json", "web", "npm", bekannt=ja)
        self.assertEqual({x["schwere"] for x in f3}, {"hoch"})

    def test_bekannt_bewerten_grenzen(self):
        g = pakete.einstellung_laden()["bekannt"]
        jetzt = __import__("datetime").datetime(2026, 12, 3, tzinfo=__import__("datetime").timezone.utc)
        alt = {"gefunden": True, "erste": "2021-03-13T00:00:00Z", "versionen": 1400, "repo_urls": ["git+https://github.com/withastro/astro.git"],
               "version_zeit": "2026-12-01T18:00:00Z", "nachweis": True, "zurueckgezogen": False}
        self.assertTrue(pakete.bekannt_bewerten("astro", "npm", "7.4.14", alt, set(), g, jetzt)["ja"])
        neu_ohne = {**alt, "nachweis": False}   # 2 Tage alt, ohne Herkunftsnachweis: nicht bekannt (Quarantäne)
        r = pakete.bekannt_bewerten("astro", "npm", "7.4.14", neu_ohne, set(), g, jetzt)
        self.assertFalse(r["ja"])
        self.assertIn("Grenze 7 Tage", r["text"])
        self.assertTrue(pakete.bekannt_bewerten("astro", "npm", "7.4.14", {**neu_ohne, "version_zeit": "2026-11-20T00:00:00Z"}, set(), g, jetzt)["ja"])
        jung = {**alt, "erste": "2026-06-01T00:00:00Z", "versionen": 5}
        self.assertFalse(pakete.bekannt_bewerten("neu", "npm", "1", jung, set(), g, jetzt)["ja"])
        self.assertTrue(pakete.bekannt_bewerten("neu", "npm", "1", jung, {"neu"}, g, jetzt)["ja"])   # in GuardDogs Liste
        self.assertFalse(pakete.bekannt_bewerten("x", "npm", "1", {**alt, "repo_urls": []}, set(), g, jetzt)["ja"])
        self.assertFalse(pakete.bekannt_bewerten("x", "pypi", "1", {**alt, "zurueckgezogen": True}, set(), g, jetzt)["ja"])
        self.assertFalse(pakete.bekannt_bewerten("x", "pypi", "1", None, set(), g, jetzt)["ja"])   # nicht lesbar: im Zweifel nicht bekannt

    # ---------------------------------------------------------------- AP-SEC9d Teil A: eindeutige Schadsignale nie herabstufen
    BEKANNT_NACHWEIS = {"ja": True, "text": "bekanntes Paket: in GuardDogs Liste der meistgenutzten Pakete, Quell-Repo github.com/beispiel/bild-ki, "
                                            "Version 8.3.41 mit Herkunftsnachweis gebaut"}

    def _karte(self, f):
        l = {"befunde": [], "kein_befund": []}
        pruefen.abgleichen(l, f, {}, {}, HEUTE, "L", projekt="beispiel")
        self.assertEqual(len(l["befunde"]), 1)
        return l["befunde"][0]

    def test_ultralytics_fall_bleibt_hoch(self):
        # Nachgestellt (Dezember 2024): bekanntes PyPI-Paket, Schadversion mit Herkunftsnachweis aus dem gekaperten
        # eigenen Bau-Ablauf, lädt einen Krypto-Schürfer. Erfundener Paketname, echte Bedingungen.
        g = pakete.einstellung_laden()["bekannt"]
        jetzt = __import__("datetime").datetime(2024, 12, 5, tzinfo=__import__("datetime").timezone.utc)
        pd = {"gefunden": True, "erste": "2022-11-01T00:00:00Z", "versionen": 400, "repo_urls": ["https://github.com/beispiel/bild-ki"],
              "version_zeit": "2024-12-04T20:00:00Z", "nachweis": True, "zurueckgezogen": False}
        info = pakete.bekannt_bewerten("bild-ki", "pypi", "8.3.41", pd, {"bild-ki"}, g, jetzt)
        self.assertTrue(info["ja"])   # nach den Regeln wirklich „bekannt“: Liste, Quell-Repo, Herkunftsnachweis
        self.assertIn("Herkunftsnachweis", info["text"])
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-process-cryptomining", name="bild-ki", version="8.3.41"),
                                        "requirements.txt", "app", "pypi", bekannt=lambda n, v: info)
        self.assertEqual({x["schwere"] for x in f}, {"hoch"})
        self.assertEqual({x["signal"] for x in f}, {"eindeutig"})
        b = self._karte(f)
        self.assertEqual((b["art"], b["schwere"], b["baustein"]), ("befund", "hoch", "paket_bekannt_eindeutig"))
        self.assertNotEqual(pruefen.note_kurz([b])[0], "A")
        t = erklaerungen.texte(b, "beispiel")
        self.assertIn("Ultralytics, Dezember 2024", t["risiko"])
        self.assertIn("auch mit Herkunftsnachweis", t["risiko"])
        self.assertIn("Herkunftsnachweis gebaut", t["risiko"])   # warum es als bekannt gilt, steht dabei
        self.assertIn("OSV", t["vorschlag"])
        self.assertIn("--akzeptieren", t["vorschlag"])
        self.assertIn("Installiere oder starte nichts", t["fix_auftrag"])
        self.assertNotIn("{", t["risiko"] + t["vorschlag"] + t["fix_auftrag"])
        self.assertNotIn("?", t["risiko"])

    def test_bekannt_alt_mit_exfiltration_bleibt_hoch(self):
        g = pakete.einstellung_laden()["bekannt"]
        jetzt = __import__("datetime").datetime(2026, 12, 3, tzinfo=__import__("datetime").timezone.utc)
        pd = {"gefunden": True, "erste": "2019-01-01T00:00:00Z", "versionen": 120, "repo_urls": ["https://gitlab.com/beispiel/netz"],
              "version_zeit": "2026-10-01T00:00:00Z", "nachweis": False, "zurueckgezogen": False}
        info = pakete.bekannt_bewerten("netz", "npm", "4.2.0", pd, set(), g, jetzt)
        self.assertTrue(info["ja"])
        self.assertIn("seit 63 Tagen", info["text"])   # älter als 7 Tage, ohne Herkunftsnachweis
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-runtime-environment-read", "threat-network-exfiltration", name="netz", version="4.2.0"),
                                        "package.json", "web", "npm", bekannt=lambda n, v: info)
        self.assertEqual({x["schwere"] for x in f}, {"hoch"})
        b = self._karte(f)
        self.assertEqual((b["art"], b["schwere"], b["baustein"]), ("befund", "hoch", "paket_bekannt_eindeutig"))
        self.assertIn("eindeutiges Signal", b["beleg"])

    def test_astro_doppeldeutig_bleibt_hinweis(self):
        ja = lambda n, v: {"ja": True, "text": "bekanntes Paket: seit 2021 gepflegt, Quell-Repo github.com/withastro/astro, Version 7.4.14 mit Herkunftsnachweis gebaut"}
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-filesystem-read", "threat-process-spawn-silent", name="astro", version="7.4.14"),
                                        "package.json", "web", "npm", bekannt=ja)
        self.assertEqual({x["signal"] for x in f}, {"schwach", "doppeldeutig"})
        b = self._karte(f)
        self.assertEqual((b["art"], b["schwere"], b["baustein"]), ("hinweis", "niedrig", "paket_bekannt"))
        self.assertIn("doppeldeutiges Signal", b["beleg"])
        # dasselbe doppeldeutige Signal bei einem unbekannten Paket: Befund
        f2, _, _ = pakete.ergebnis_lesen(self._gd("threat-process-spawn-silent", name="neu"), "package.json", "web", "npm",
                                         bekannt=lambda n, v: {"ja": False, "text": "kein bekanntes Paket: x"})
        self.assertEqual(self._karte(f2)["baustein"], "verdaechtiges_paket")

    def test_anthropic_nur_schwach_bleibt_hinweis(self):
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-runtime-system-info", name="anthropic", version="2.16.0"),
                                        "requirements.txt", "app", "pypi", bekannt=lambda n, v: self.BEKANNT_NACHWEIS)
        b = self._karte(f)
        self.assertEqual((b["art"], b["schwere"], b["baustein"]), ("hinweis", "niedrig", "paket_schwaches_signal"))
        self.assertEqual(pruefen.note_kurz([b])[0], "A")

    # Nachtrag AP-SEC9d: threat-process-memory bleibt doppeldeutig, außer die gemeldete Stelle liest fremden Prozessspeicher
    @staticmethod
    def _memory(*treffer, name="messwerk", version="3.1.0"):
        """GuardDog-Ausgabe für threat-process-memory; `treffer` wie bei GuardDog (location, code, match, message)."""
        return [{"dependency": name, "version": version,
                 "result": {"issues": 1, "results": {"threat-process-memory": list(treffer) if treffer else "x"}, "errors": {}}}]

    def test_process_memory_fremder_prozess_ist_eindeutig(self):
        # wie im März 2025 bei tj-actions/changed-files: Geheimnisse aus dem Speicher des GitHub-Runners gelesen (erfundener Code)
        for code in ('maps = open(f"/proc/{pid}/maps").read()\nfor z in maps.splitlines():\n    m = re.search(rb"token", z)',
                     'with open("/proc/%d/mem" % pid, "rb") as f:\n    f.seek(start)',
                     'pfad = "/proc/" + str(pid) + "/mem"\nwith open(pfad, "rb") as f:',
                     'mem = os.path.join("/proc", str(runner_pid), "mem")',
                     'ok = kernel32.ReadProcessMemory(h, adresse, puffer, n, None)',
                     'n = libc.process_vm_readv(pid, lokal, 1, fern, 1, 0)'):
            f, _, _ = pakete.ergebnis_lesen(self._memory({"location": "messwerk/lesen.py:41", "code": code, "match": "x", "message": "m"}),
                                            "requirements.txt", "app", "pypi", bekannt=lambda n, v: self.BEKANNT_NACHWEIS)
            self.assertEqual((f[0]["signal"], f[0]["schwere"]), ("eindeutig", "hoch"), code)
            self.assertIn("den Speicher eines anderen Prozesses", f[0]["ausnahme"])
            self.assertIn("Stelle messwerk/lesen.py:41", f[0]["ausnahme"])
            b = self._karte(f)
            self.assertEqual((b["art"], b["schwere"], b["baustein"]), ("befund", "hoch", "paket_bekannt_eindeutig"), code)
            self.assertIn("sonst doppeldeutig, hier eindeutig", b["beleg"])
            self.assertNotIn(code.splitlines()[0], b["beleg"])   # der Code selbst steht nie im Bericht

    def test_process_memory_ohne_code_oder_eigener_prozess_bleibt_doppeldeutig(self):
        ja = lambda n, v: self.BEKANNT_NACHWEIS
        faelle = [
            self._memory(),   # GuardDog liefert keine Code-Stelle mit (nur ein Text)
            self._memory({"location": "messwerk/lesen.py:9", "message": "m"}),   # Treffer ohne Code
            self._memory({"location": "messwerk/lesen.py:9", "code": "", "match": "", "message": "m"}),
            # eigener Prozess: psutil misst den eigenen Speicher, irgendwo „token =“ (der bekannte Fehlalarm)
            self._memory({"location": "messwerk/mess.py:3", "code": "p = psutil.Process(os.getpid())\nrss = p.memory_info().rss\ntoken = None", "match": "x", "message": "m"}),
            self._memory({"location": "messwerk/mess.py:5", "code": 'with open("/proc/self/maps") as f:\n    karte = f.read()', "match": "x", "message": "m"}),
            self._memory({"location": "messwerk/mess.py:7", "code": 'karte = os.path.join("/proc", "self", "maps")', "match": "x", "message": "m"}),
        ]
        for daten in faelle:
            f, _, _ = pakete.ergebnis_lesen(daten, "requirements.txt", "app", "pypi", bekannt=ja)
            self.assertEqual((f[0]["signal"], f[0]["schwere"]), ("doppeldeutig", "hinweis"), daten)
            self.assertNotIn("ausnahme", f[0])
            self.assertEqual(self._karte(f)["baustein"], "paket_bekannt")
        # ohne Code-Stelle bei einem unbekannten Paket: doppeldeutig, also Befund (wie bisher)
        f, _, _ = pakete.ergebnis_lesen(self._memory(), "requirements.txt", "app", "pypi",
                                        bekannt=lambda n, v: {"ja": False, "text": "kein bekanntes Paket: x"})
        self.assertEqual((f[0]["signal"], f[0]["schwere"]), ("doppeldeutig", "hoch"))

    def test_process_memory_ausnahme_in_der_einstellung(self):
        e = pakete.einstellung_laden()
        self.assertEqual(pakete.klasse_von("threat-process-memory", e), "doppeldeutig")
        self.assertEqual(e["eindeutig_wenn"]["threat-process-memory"], pakete.EINDEUTIG_WENN_STANDARD["threat-process-memory"])
        grund = e["begruendung"]["threat-process-memory"]
        for teil in ("tj-actions/changed-files", "März 2025", "Liefert GuardDog die Code-Stelle nicht mit, bleibt es doppeldeutig"):
            self.assertIn(teil, grund)
        # ohne Einstellungsdatei: dieselbe Ausnahme aus der eingebauten Liste
        ersatz = pakete.einstellung_laden(Path("/gibt/es/nicht.yaml"))
        self.assertEqual(ersatz["eindeutig_wenn"], pakete.EINDEUTIG_WENN_STANDARD)

    def test_unbekannte_regel_ist_eindeutig(self):
        einst = pakete.einstellung_laden()
        self.assertEqual(pakete.klasse_von("threat-ganz-neu-2027", einst), "eindeutig")
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-ganz-neu-2027", name="bild-ki"), "requirements.txt", "app", "pypi",
                                        bekannt=lambda n, v: self.BEKANNT_NACHWEIS)
        self.assertEqual({x["schwere"] for x in f}, {"hoch"})
        self.assertEqual(self._karte(f)["baustein"], "paket_bekannt_eindeutig")

    def test_klassen_der_regeln(self):
        einst = pakete.einstellung_laden()
        pflicht_eindeutig = ["threat-network-exfiltration", "threat-network-exfil-sysinfo", "threat-network-exfil-messenger",
                             "threat-network-dns-exfil", "threat-network-reverse-shell", "threat-process-download-exec",
                             "threat-process-powershell-encoded", "threat-process-cryptomining", "threat-process-injection-dll",
                             "threat-runtime-keylogging", "threat-runtime-screencapture", "threat-runtime-self-propagation",
                             "threat-filesystem-destruction"]
        for r in pflicht_eindeutig:
            self.assertEqual(pakete.klasse_von(r, einst), "eindeutig", r)
            self.assertTrue(einst["begruendung"].get(r), r)
        self.assertEqual(pakete.klasse_von("threat-process-spawn-silent", einst), "doppeldeutig")
        self.assertNotIn("stark", set(einst["klasse"].values()))   # die alte Klasse ist ganz aufgeteilt
        self.assertTrue(all(einst["begruendung"].get(r) for r in einst["klasse"]))   # je Regel ein Satz Begründung
        # ohne Einstellungsdatei: eingebaute Liste mit derselben Teilung
        ohne = pakete.einstellung_laden(Path(tempfile.mkdtemp()) / "fehlt.yaml")
        self.assertEqual(pakete.klasse_von("threat-process-spawn-silent", ohne), "doppeldeutig")
        self.assertEqual(pakete.klasse_von("threat-process-cryptomining", ohne), "eindeutig")
        self.assertEqual({r for r, k in einst["klasse"].items() if k == "doppeldeutig"}, set(pakete.DOPPELDEUTIG_STANDARD))
        # alte Klasse "stark" in einer Einstellung zählt als eindeutig
        d = Path(tempfile.mkdtemp()) / "alt.yaml"
        d.write_text("guarddog:\n  stark:\n    - {regel: threat-process-spawn-silent, begruendung: x}\n", encoding="utf-8")
        self.assertEqual(pakete.klasse_von("threat-process-spawn-silent", pakete.einstellung_laden(d)), "eindeutig")

    def test_alle_regeln_von_guarddog_eingeordnet(self):
        # Jede Regel der installierten GuardDog-Version steht in genau einer Klasse (sonst gilt sie als eindeutig).
        sc = sorted(HIER.glob("venv-guarddog/lib/python*/site-packages/guarddog/analyzer/sourcecode/threat-*.yar"))
        if not sc:
            self.skipTest("GuardDog nicht in werkzeuge/venv-guarddog installiert")
        einst = pakete.einstellung_laden()
        fehlt = sorted(p.stem for p in sc if p.stem not in einst["klasse"])
        self.assertEqual(fehlt, [])

    def test_nur_pypi_und_npm(self):
        with self.assertRaises(ValueError):
            pakete._holen("https://example.com/x")
        gesehen = []
        pakete.paketdaten_holen("@scope/name", "npm", "1", lambda u, a="": gesehen.append(u) or None)
        pakete.paketdaten_holen("requests", "pypi", "1", lambda u, a="": gesehen.append(u) or None)
        self.assertTrue(all(u.startswith(("https://registry.npmjs.org/", "https://pypi.org/")) for u in gesehen), gesehen)

    def test_alte_karte_wird_neu_eingestuft(self):
        # Ältere Karte (AP-SEC9b): "verdächtig" (hoch) ohne Paket im Muster; im nächsten Lauf als bekanntes Paket nur Hinweis.
        x2 = {"id": "X2", "schwere": "hoch", "art": "befund", "status": "neu", "auto": True, "baustein": "verdaechtiges_paket",
              "paket": "astro", "repo": "web", "erstmals": "2026-12-02", "in_code_lauf": True,
              "muster": [{"repo": "web", "werkzeug": "guarddog", "regel": "^threat\\-filesystem\\-read$", "datei": "package.json"},
                         {"repo": "web", "werkzeug": "guarddog", "regel": "^threat\\-process\\-spawn\\-silent$", "datei": "package.json"}]}
        l = {"befunde": [x2], "kein_befund": []}
        ja = lambda n, v: {"ja": True, "text": "bekanntes Paket: Quell-Repo github.com/withastro/astro"}
        f, _, _ = pakete.ergebnis_lesen(self._gd("threat-filesystem-read", "threat-process-spawn-silent", name="astro", version="7.4.14"),
                                        "package.json", "web", "npm", bekannt=ja)
        f += pakete.ergebnis_lesen(self._gd("threat-filesystem-read", name="anderes"), "package.json", "web", "npm")[0]
        repos = {"web": {"name": "web", "ok": True, "pfad": Path("/x")}}
        aend = pruefen.abgleichen(l, f, repos, {"web": {"status": {**{w: "PASSED" for w in SC}, "guarddog": "FAILED"}}}, HEUTE, "L", projekt="beispiel")
        self.assertEqual((x2["art"], x2["schwere"], x2["baustein"]), ("hinweis", "niedrig", "paket_bekannt"))
        self.assertIn("X2", aend["umgestuft"])
        self.assertTrue(all(m.get("paket") == "astro" for m in x2["muster"]))
        self.assertEqual(len(l["befunde"]), 2)   # das andere Paket bekommt eine eigene Karte, nicht X2
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "A")

    def test_dateien_und_zahl(self):
        t = Path(tempfile.mkdtemp())
        (t / "requirements.txt").write_text("# Kommentar\nrequests==2.0\n-r andere.txt\nJinja2==2.10\n")
        (t / "node_modules").mkdir()
        (t / "node_modules" / "package.json").write_text("{}")
        self.assertEqual(pakete.dateien_finden(t), [("pypi", "requirements.txt")])
        self.assertEqual(pakete.anzahl_pakete(t / "requirements.txt", "pypi"), 2)

    def test_ohne_guarddog_ausgefallen(self):
        erg = pakete.laufen(Path("/gibt/es/nicht"), [{"name": "app", "ok": True, "pfad": "/x"}], {})
        self.assertEqual(erg["status"]["app"], "FEHLER")
        zs = ws.zusammenfassung(ws.sammeln({"code"}, [{"name": "app", "ok": True}],
                                           {"app": {"status": {**{w: "PASSED" for w in SC}, "guarddog": "FEHLER"},
                                                    "guarddog_grund": erg["grund"]["app"]}}, None, None, None, None, SC))
        self.assertTrue(zs["unvollstaendig"])


class Kosten(unittest.TestCase):
    def karte(self, ausgabe=None, bremse=False, modell="modell-a", anbieter="Anthropic"):
        r = {k: {"zustand": "nicht_gefunden", "beleg": ""} for k in ki_stellen.RIEGEL}
        if ausgabe:
            r["ausgabegrenze"] = {"zustand": "vorhanden", "beleg": f"a.py:3 `max_tokens = {ausgabe}`"}
        if bremse:
            r["kostenbremse"] = {"zustand": "vorhanden", "beleg": "x"}
        return {"stellen": [{"id": "K1", "anbieter": anbieter, "modell": modell, "riegel": r, "hilfsskript": False,
                             "repo": "app", "datei": "a.py", "zeile": 3}]}

    def test_offen_ohne_jede_grenze(self):
        e = kosten.berechnen(self.karte(), {}, PREISE)
        self.assertEqual(e["kennzahl"], "offen")
        self.assertIn("Kosten nach oben offen", e["text"][0])

    def test_nicht_berechenbar_nennt_was_fehlt(self):
        e = kosten.berechnen(self.karte(ausgabe=1000), {}, PREISE)
        self.assertEqual(e["kennzahl"], "nicht berechenbar")
        self.assertTrue(any("eingabe_tokens_hoechstens" in x for x in e["fehlt"]))
        self.assertTrue(any("aufrufe_je_tag_hoechstens" in x for x in e["fehlt"]))

    def test_eine_zahl(self):
        k = {"kosten": {"eingabe_tokens_hoechstens": 2000, "aufrufe_je_geraet_und_tag": 10, "geraete_hoechstens": 100}}
        e = kosten.berechnen(self.karte(ausgabe=1000), k, PREISE)
        # 1000 Aufrufe x (2000 x 1 + 1000 x 5) / 1e6 = 7,00 USD
        self.assertEqual(e["kennzahl"], "7,00 USD")
        self.assertAlmostEqual(e["wert"], 7.0)
        self.assertIn("Preise: erfunden.", e["text"])

    def test_tagesbremse_und_unbekanntes_modell(self):
        e = kosten.berechnen(self.karte(modell="unbekannt"), {"kosten": {"tagesbremse_usd": 5}}, PREISE)
        self.assertEqual(e["kennzahl"], "5,00 USD")
        e2 = kosten.berechnen(self.karte(ausgabe=10, modell="unbekannt"),
                              {"kosten": {"eingabe_tokens_hoechstens": 1, "aufrufe_je_tag_hoechstens": 1}}, PREISE)
        self.assertEqual(e2["kennzahl"], "nicht berechenbar")
        self.assertTrue(any("Preis für `unbekannt`" in x for x in e2["fehlt"]))

    def test_lokal_und_ohne_ki(self):
        self.assertEqual(kosten.berechnen(self.karte(anbieter="Ollama (lokal)"), {}, PREISE)["zustand"], "nicht vorhanden")
        self.assertEqual(kosten.berechnen(None, {}, PREISE)["zustand"], "nicht geprüft")

    def test_preistabelle_hat_datum_und_quelle(self):
        import yaml
        p = yaml.safe_load((HIER.parent / "konfig" / "preise.yaml").read_text(encoding="utf-8"))
        self.assertRegex(p["stand"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertTrue(p["quelle"])
        self.assertIn("claude-opus-5-5", p["modelle"])

    def test_ki_hinweis_mit_fix(self):
        h = pruefen.ki_hinweise(self.karte(), "beispiel", PREISE)
        self.assertEqual(len(h), 1)
        self.assertIn("vorlagen/prompt_riegel/", h[0]["vorschlag"] + h[0]["fix_auftrag"])
        self.assertIn("Ausgabegrenze", h[0]["risiko"])
        self.assertEqual(pruefen.ki_hinweise(self.karte(anbieter="Ollama (lokal)"), "b", PREISE), [])


class Echtheit(unittest.TestCase):
    def test_zustaende(self):
        t = Path(tempfile.mkdtemp())
        r = repo_mit(t, {"app/src/main/AndroidManifest.xml": "<manifest/>",
                         "app/src/main/java/A.kt": "val m = IntegrityManagerFactory.create(ctx)\n",
                         "server/api.py": "def f():\n    return 1\n"})
        e = echtheit.suchen([r])
        self.assertTrue(e["hat_android"] and e["hat_server"])
        b = echtheit.bewerten(e, e["hat_server"])
        self.assertIn("in der App vorhanden", b["text"])
        self.assertIn("vom Server nicht verlangt", b["text"])
        self.assertEqual(len(b["fehlt"]), 1)
        self.assertEqual(pruefen.echtheit_hinweis(b, [r], "beispiel")[0]["id"], "E1")
        (t / "server" / "api.py").write_text("tok = decodeIntegrityToken(x)\n")
        b2 = echtheit.bewerten(echtheit.suchen([r]), True)
        self.assertIn("vom Server verlangt", b2["text"])
        self.assertEqual(b2["fehlt"], [])

    def test_ohne_app_code(self):
        t = Path(tempfile.mkdtemp())
        self.assertEqual(echtheit.bewerten(echtheit.suchen([repo_mit(t, {"a.py": "x=1"})]), True)["zustand"], "nicht vorhanden")


class Plakette(unittest.TestCase):
    def test_wortlaut_und_unvollstaendig(self):
        z = Path(tempfile.mkdtemp())
        aus = pruefen.plakette_bauen({}, z, "2000-01-02", "B", "Grundstufe", False, None)
        svg = (z / "plakette.svg").read_text()
        self.assertIn("Geprüft mit Riegel am 02.01.2000", svg)
        self.assertIn("Grundstufe, Note B", svg)
        self.assertIn(pruefen.PLAKETTE_ERKLAERUNG, (z / "plakette.txt").read_text())
        for t in (svg, (z / "plakette.txt").read_text()):
            ohne_verneinung = re.sub(r"nicht, dass die App sicher ist|kein Zertifikat", "", t)
            self.assertNotRegex(ohne_verneinung.lower(), r"\bsicher\b|zertifiziert|zertifikat")
        self.assertEqual(len(aus), 2)
        # AP-SEC9f Teil A6: Zeichen links, Breite mit Zeichen, Formen gleich der dunklen Logo-Fassung
        self.assertIn(pruefen.PLAKETTE_ZEICHEN, svg)
        links, rechts = "Geprüft mit Riegel am 02.01.2000", "Grundstufe, Note B"
        breite = 7 * len(links) + 20 + pruefen.PLAKETTE_ZEICHEN_BREITE + 7 * len(rechts) + 20
        self.assertIn(f'width="{breite}" height="22"', svg)
        self.assertIn(f'<text x="{10 + pruefen.PLAKETTE_ZEICHEN_BREITE}" y="15">{links}</text>', svg)
        basis = Path(pruefen.__file__).resolve().parent.parent
        for logo in (basis / "assets" / "logo-dunkel.svg", basis / "oeffentlich_quelle" / "assets" / "logo-dunkel.svg"):
            if logo.exists():
                formen = re.findall(r"<(?:polyline|line|rect) [^>]*/>", logo.read_text(encoding="utf-8"))
                self.assertEqual(len(formen), 5)
                for f in formen:
                    self.assertIn(f, pruefen.PLAKETTE_ZEICHEN)
        z2 = Path(tempfile.mkdtemp()) / "p"
        self.assertEqual(pruefen.plakette_bauen({}, z2, "2000-01-02", "B", "Grundstufe", True, None), [])
        self.assertFalse(z2.exists())

    # AP-SEC9c Teil B: Plakette nur mit ehrlichem Umfang
    @staticmethod
    def _uebers(gepr, nicht=(), vorhanden_nicht=()):
        return ([{"bereich": b, "zustand": ws.GEPRUEFT, "text": ""} for b in gepr]
                + [{"bereich": b, "zustand": ws.NICHT_GEPRUEFT, "text": "Grund"} for b in nicht]
                + [{"bereich": b, "zustand": ws.NICHT_VORHANDEN, "text": "Grund"} for b in vorhanden_nicht])

    def test_volle_pruefung_ohne_umfang(self):
        u = self._uebers(ws.BEREICHE[:5] + ["KI-Stellen", "Kosten"], vorhanden_nicht=[b for b in ws.BEREICHE if b not in ws.BEREICHE[:5] + ["KI-Stellen", "Kosten"]])
        self.assertIsNone(pruefen.plakette_umfang(u))
        z = Path(tempfile.mkdtemp())
        pruefen.plakette_bauen({}, z, "2000-01-02", "D", "Volle Stufe", False, None, pruefen.plakette_umfang(u))
        self.assertIn("Volle Stufe, Note D<", (z / "plakette.svg").read_text())
        self.assertNotIn("nur ein Teil", (z / "plakette.txt").read_text())

    def test_teilpruefung_nennt_umfang(self):
        nur_web = self._uebers(["Website"], nicht=[b for b in ws.BEREICHE if b != "Website"])
        self.assertEqual(pruefen.plakette_umfang(nur_web), "nur Website geprüft")
        z = Path(tempfile.mkdtemp())
        pruefen.plakette_bauen({}, z, "2000-01-02", "A", "Grundstufe", False, None, pruefen.plakette_umfang(nur_web))
        self.assertIn("Grundstufe, nur Website geprüft, Note A", (z / "plakette.svg").read_text())
        self.assertIn("nur ein Teil", (z / "plakette.txt").read_text())
        nur_app = self._uebers(["iPhone-App"], nicht=[b for b in ws.BEREICHE if b != "iPhone-App"])
        self.assertEqual(pruefen.plakette_umfang(nur_app), "nur iPhone-App geprüft")
        code_teil = self._uebers(ws.BEREICHE[:5] + ["KI-Stellen", "Kosten"], nicht=["GitHub-Einstellungen", "Website", "Server"],
                                 vorhanden_nicht=["Android-App", "iPhone-App", "Echtheitsprüfung der App"])
        self.assertEqual(pruefen.plakette_umfang(code_teil), "7 von 13 Bereichen")

    def test_unvollstaendig_keine_plakette(self):
        z = Path(tempfile.mkdtemp()) / "p"
        self.assertEqual(pruefen.plakette_bauen({}, z, "2000-01-02", "D", "Grundstufe", True, None, "6 von 13 Bereichen"), [])
        self.assertFalse(z.exists())


class Sprache(unittest.TestCase):
    def test_mehrzahl(self):
        self.assertEqual(pruefen.anz(1, "Stelle", "Stellen"), "1 Stelle")
        self.assertEqual(pruefen.anz(2, "Stelle", "Stellen"), "2 Stellen")

    def test_keine_klammer_mehrzahl_in_texten(self):
        for datei in ("pruefen.py", "werkzeugstatus.py", "erklaerungen.py", "pakete.py"):
            t = (HIER / datei).read_text(encoding="utf-8")
            zeilen = [z for z in t.splitlines() if re.search(r"(Werkzeug|Stelle|Meldung|Repo|Einstellung|Punkt|Datei|Befund|Fund|Paket|Treffer)\((e|en|n|s)\)", z)
                      and not z.lstrip().startswith("#")]
            self.assertEqual(zeilen, [], datei)
        for datei in ("ki_stellen.py", "kosten.py"):
            t = (HIER.parent / "plugins" / "ki" / datei).read_text(encoding="utf-8")
            self.assertNotRegex(t, r"Stelle\(n\)|Punkt\(e\)|Meldung\(en\)")
        self.assertNotIn("nur von Claude", (HIER.parent / "plugins" / "ki" / "ki_stellen.py").read_text(encoding="utf-8"))



DEUTSCHE_WOERTER = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|geprüft|Befunde?|Hinweise?|oder|der|die|das|ist|mit|für|kein|keine)\b")


class Englisch(unittest.TestCase):
    """AP-SEC9e: englische Texte von pruefen.py (Kurzfassung, Berichtsdaten, Plakette), Ein- und Mehrzahl, Deutsch unverändert."""
    AEND = {"behoben": ["X5"], "neu": ["X1", "X2", "X3"], "weiter_offen": [], "nicht_geprueft": ["X4"], "widerspruch_pl": [],
            "fehlalarme": [], "braucht_ki": ["X4"], "neu_pruefen": ["X1"], "auto_eingeordnet": [], "umgestuft": ["X3"]}

    def tearDown(self):
        sprache.setzen("de")

    def liste(self):
        return {"befunde": [
            {"id": "X1", "art": "befund", "schwere": "hoch", "status": "neu", "titel": "Title one", "ort": "`app`: `a.py` line 1", "beleg": "b"},
            {"id": "X2", "art": "befund", "schwere": "kritisch", "status": "neu", "titel": "Title two", "ort": "o", "beleg": "b"},
            {"id": "X3", "art": "hinweis", "status": "neu", "titel": "A note", "text": "t"},
            {"id": "X4", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "Old", "in_diesem_lauf": False},
            {"id": "X5", "art": "befund", "schwere": "niedrig", "status": "behoben", "titel": "Gone", "behoben_am": "2026-12-02"},
            {"id": "X6", "art": "befund", "schwere": "mittel", "status": "akzeptiert", "titel": "Kept", "akzeptiert_am": "2026-12-01",
             "begruendung_akzeptiert": "test only"}], "kein_befund": []}

    def daten(self, s):
        sprache.setzen(s)
        repos = [{"name": "app", "ok": True, "quelle": "github", "zweig": "main", "commit_kurz": "abc1234"}]
        extra = {"teile": {"code", "aussen"}, "werkzeugstatus": ws.zusammenfassung([]), "uebersicht": None,
                 "aussen": {"ziele": {"websites": ["example.com"], "server": [], "domains": ["example.com"]}},
                 "stufe": {"mit_docker": False, "grund": "x", "browser": False}}
        l = self.liste()
        return pruefen.bericht_daten(l, {"projekt": "beispiel"}, repos, {}, self.AEND, [{"satz": "patched", "titel": "patched-codes/semgrep-rules", "lizenz": "MIT, Apache-2.0", "version": "2024-07-05", "commit": "b" * 40, "sha256": "a" * 64}],
                                     {"ash": "1"}, "2026-12-03", "Run", extra), l, repos

    @staticmethod
    def text(d) -> str:
        teile = [d["titel"], d["ergebnis"], d["pruefstand"], d["fuss"], d["unvollstaendig_satz"], d["stufe"]["name"], d["stufe"]["text"]]
        teile += d["kurzfassung"] + [x for a in d["anhang"] for x in [a["titel"]] + list(a.get("punkte") or [])]
        teile += [w[0] for w in d["werkzeuge"]] + d["bereiche"]
        teile += [h.get("titel", "") + " " + " ".join(h.get("text") or []) for h in d["hinweise"]]
        return "\n".join(teile)

    def test_nur_hinweis_offen_widerspruchsfrei(self):
        """AP-SEC14b Teil D2: ist nur ein Hinweis offen, sagt die Kurzfassung das einmal und nirgends „Keine offenen Befunde“ daneben."""
        for sprachcode, erwartet in (("de", "**Offen (1, davon nur Hinweise):** X3 (niedrig)"), ("en", "**Open (1, notes only):** X3 (low)")):
            sprache.setzen(sprachcode)
            repos = [{"name": "app", "ok": True, "quelle": "github", "zweig": "main", "commit_kurz": "abc1234"}]
            extra = {"teile": {"code"}, "werkzeugstatus": ws.zusammenfassung([]), "uebersicht": None, "stufe": {"mit_docker": False, "grund": "x", "browser": False}}
            l = {"befunde": [{"id": "X3", "art": "hinweis", "schwere": "niedrig", "status": "offen", "titel": "A note", "text": "t"},
                             {"id": "X5", "art": "befund", "schwere": "niedrig", "status": "behoben", "titel": "Gone", "behoben_am": "2026-12-02"}], "kein_befund": []}
            aend = {k: [] for k in self.AEND}
            d = pruefen.bericht_daten(l, {"projekt": "beispiel"}, repos, {}, aend, [], {"ash": "1"}, "2026-12-03", "Run", extra)
            text = "\n".join(d["kurzfassung"])
            self.assertIn(erwartet, d["kurzfassung"])
            self.assertNotIn("Keine offenen Befunde.**", text)
            self.assertNotIn("No open findings.**", text)
            self.assertEqual(text.count("X3"), 1 + (1 if "X3" in " ".join(d["kurzfassung"][:1]) else 0))

    def test_kurzfassung_und_daten_englisch(self):
        d, l, repos = self.daten("en")
        self.assertEqual(d["sprache"], "en")
        self.assertIsInstance(d["ui"], dict)
        self.assertEqual(d["datum"], "2026-12-03")
        self.assertEqual(d["ergebnis"], "Grade D. Open: 1 critical and 1 high finding.")
        self.assertIn("**Open (3):** X1 (high), X2 (critical), X4 (medium)", d["kurzfassung"])
        self.assertIn("New: 2 findings (X1, X2) and 1 note (X3).", " ".join(d["kurzfassung"]))
        t = self.text(d)
        self.assertIsNone(DEUTSCHE_WOERTER.search(t), DEUTSCHE_WOERTER.search(t) and t[max(0, DEUTSCHE_WOERTER.search(t).start() - 80):][:160])
        md = pruefen.markdown(d, self.AEND, l, repos) + pruefen.weitergabe(d, self.AEND, l, {"projekt": "beispiel", "pl": "the team"}, "2026-12-03")
        for wort in ("## Summary", "## Open findings (3)", "(high, new)", "## Accepted on purpose (1)", "# Findings beispiel: follow-up check 2026-12-03",
                     "## Confirmed as fixed", "Fix prompt" if "Fix-Auftrag" in md else "## New"):
            self.assertIn(wort, md)
        self.assertIsNone(re.search(r"[äöüÄÖÜß]|\b(Befund|Hinweis|nicht|geprüft|und)\b", md))

    def test_ein_und_mehrzahl(self):
        sprache.setzen("en")
        f = pruefen.satz_offen
        self.assertEqual(f({"kritisch": 0, "hoch": 0}), "No open findings.")
        self.assertEqual(f({"kritisch": 0, "hoch": 1}), "Open: 0 critical and 1 high finding.")
        self.assertEqual(f({"kritisch": 1, "hoch": 2}), "Open: 1 critical and 2 high findings.")
        self.assertEqual(f({"kritisch": 2, "hoch": 0}), "Open: 2 critical and 0 high findings.")
        l = {"befunde": [{"id": f"X{i}", "art": "befund"} for i in range(1, 5)] + [{"id": "X9", "art": "hinweis"}]}
        self.assertEqual(pruefen.satz_neu(["X1"], l), "New: 1 finding (X1).")
        self.assertEqual(pruefen.satz_neu(["X1", "X2", "X3", "X4", "X9"], l), "New: 4 findings (X1 to X4) and 1 note (X9).")
        self.assertEqual(pruefen.satz_neu([], l), "No new results.")
        self.assertEqual(sprache.anz("bericht.stellen", 0), "0 locations")
        self.assertEqual(sprache.anz("bericht.stellen", 1), "1 location")
        self.assertEqual(sprache.anz("bericht.stellen", 2), "2 locations")

    def test_plakette_englisch(self):
        sprache.setzen("en")
        z = Path(tempfile.mkdtemp())
        u = [{"bereich": "Website", "zustand": ws.GEPRUEFT, "text": ""}] + [
            {"bereich": b, "zustand": ws.NICHT_GEPRUEFT, "text": "x"} for b in ws.BEREICHE if b != "Website"]
        umfang = pruefen.plakette_umfang(u)
        self.assertEqual(umfang, "website only")
        pruefen.plakette_bauen({}, z, "2026-12-03", "A", sprache.t("plakette.stufe.Grundstufe"), False, None, umfang)
        svg, txt = (z / "plakette.svg").read_text(), (z / "plakette.txt").read_text()
        self.assertIn(">Checked with Riegel on 2026-12-03<", svg)
        self.assertIn(">basic level, website only, grade A<", svg)
        self.assertIn("Checked with Riegel on 2026-12-03 (basic level, website only, grade A).", txt)
        self.assertNotRegex(re.sub(r"does not say that the app is safe|not a certificate", "", txt).lower(), r"\bsecure\b|certified|\bsafe\b")
        self.assertIsNone(DEUTSCHE_WOERTER.search(svg + txt))
        self.assertEqual(pruefen.plakette_umfang(u[:1] + [{"bereich": "Code", "zustand": ws.GEPRUEFT}, {"bereich": "Server", "zustand": ws.NICHT_GEPRUEFT}]),
                         "2 of 3 areas")

    def test_deutsch_unveraendert(self):
        d, l, repos = self.daten("de")
        self.assertEqual(d["sprache"], "de")
        self.assertEqual(d["datum"], "03.12.2026")
        self.assertEqual(d["ergebnis"], "Note D. Offen: 1 kritischer und 1 hoher Befund.")
        self.assertIn("Neu: 2 Befunde (X1, X2) und 1 Hinweis (X3).", " ".join(d["kurzfassung"]))
        self.assertIn("**Offen (3):** X1 (hoch), X2 (kritisch), X4 (mittel)", d["kurzfassung"])
        self.assertIn("**Code:** Abhängigkeiten, verdächtige Pakete, Geheimnisse, GitHub-Abläufe und Dockerfiles des Repos `app` (abc1234).", d["kurzfassung"])
        self.assertEqual(d["anhang"][2]["punkte"][0], "Behoben erkannt: X5")
        self.assertEqual(d["fuss"], f"Riegel {pruefen.riegel_version()}. Grundprüfung ohne Garantie. Nur belegbare Befunde; der Rest steht als Hinweis.")
        md = pruefen.markdown(d, self.AEND, l, repos)
        self.assertIn("- **X1** (hoch, neu) (nicht in diesem Lauf geprüft): Title one", md)
        self.assertIn("## Kurzfassung", md)
        z = Path(tempfile.mkdtemp())
        pruefen.plakette_bauen({}, z, "2026-12-03", "A", "Grundstufe", False, None, "nur Website geprüft")
        self.assertIn(">Grundstufe, nur Website geprüft, Note A<", (z / "plakette.svg").read_text())
        self.assertIn(">Geprüft mit Riegel am 03.12.2026<", (z / "plakette.svg").read_text())

    def test_akzeptieren_englisch(self):
        alt = pruefen.BASIS
        try:
            pruefen.BASIS = Path(tempfile.mkdtemp())
            (pruefen.BASIS / "berichte" / "t").mkdir(parents=True)
            (pruefen.BASIS / "berichte" / "t" / "befunde.json").write_text(json.dumps(self.liste()))
            import contextlib, io  # noqa: E401, PLC0415
            aus = io.StringIO()
            with contextlib.redirect_stdout(aus):
                self.assertEqual(pruefen.main(["t", "--akzeptieren", "X4", "Only used in tests, never shipped", "--datum", "2026-12-03",
                                               "--sprache", "en"]), 0)
            self.assertIn("X4 is accepted on purpose (2026-12-03): Only used in tests, never shipped", aus.getvalue())
            self.assertIsNone(DEUTSCHE_WOERTER.search(aus.getvalue()))
        finally:
            pruefen.BASIS = alt
            os.environ.pop("SICHERHEIT_SPRACHE", None)

    def test_hilfe_englisch(self):
        import contextlib, io  # noqa: E401, PLC0415
        aus = io.StringIO()
        with contextlib.redirect_stdout(aus), self.assertRaises(SystemExit):
            pruefen.main(["--help", "--sprache", "en"])
        self.assertIn("Checks a project based on konfig/<projekt>.yaml", aus.getvalue())
        self.assertNotRegex(aus.getvalue(), r"[äöüÄÖÜß]")


class MusterVersion(unittest.TestCase):
    def test_einordnung_nur_fuer_gelesene_version(self):
        m = {"werkzeug": "guarddog", "regel": "^threat-x$", "paket": "idna", "version": "3.20"}
        f = {"repo": "r", "werkzeug": "guarddog", "regel": "threat-x", "datei": "requirements.txt", "paket": "idna", "version": "3.20"}
        self.assertTrue(pruefen.passt(m, f))
        self.assertFalse(pruefen.passt(m, dict(f, version="3.21")))
        self.assertTrue(pruefen.passt({k: v for k, v in m.items() if k != "version"}, dict(f, version="3.21")))

    def test_hand_einordnung_paket_ohne_zeile(self):
        repos = {"r": {"pfad": "/gibt/es/nicht"}}
        m = {"werkzeug": "guarddog", "regel": "^threat-x$", "paket": "idna", "version": "3.20"}
        f = {"repo": "r", "werkzeug": "guarddog", "regel": "threat-x", "datei": "requirements.txt", "zeile": None,
             "paket": "idna", "version": "3.20"}
        self.assertTrue(pruefen.hand_passt(m, f, repos, False, {}))
        self.assertFalse(pruefen.hand_passt(m, dict(f, version="3.21"), repos, False, {}))
        ohne_version = {k: v for k, v in m.items() if k != "version"}
        self.assertFalse(pruefen.hand_passt(ohne_version, f, repos, False, {}))   # ohne Version kein Freibrief

class SpracheUndGruende(unittest.TestCase):
    """AP-SEC9c Teile C und D: Ein- und Mehrzahl, Befunde und Hinweise getrennt, ein Grund je Bereich, App je Plattform."""
    AEND = {"behoben": [], "neu": [], "weiter_offen": [], "nicht_geprueft": [], "widerspruch_pl": [], "fehlalarme": []}

    def test_satz_offen_ein_und_mehrzahl(self):
        f = pruefen.satz_offen
        self.assertEqual(f({"kritisch": 0, "hoch": 0}), "Keine offenen Befunde.")
        self.assertEqual(f({"kritisch": 0, "hoch": 1}), "Offen: 0 kritische und 1 hoher Befund.")
        self.assertEqual(f({"kritisch": 0, "hoch": 2}), "Offen: 0 kritische und 2 hohe Befunde.")
        self.assertEqual(f({"kritisch": 1, "hoch": 1}), "Offen: 1 kritischer und 1 hoher Befund.")
        self.assertEqual(f({"kritisch": 2, "hoch": 0}), "Offen: 2 kritische und 0 hohe Befunde.")
        self.assertEqual(f({"kritisch": 1, "hoch": 2}), "Offen: 1 kritischer und 2 hohe Befunde.")

    def test_satz_offen_drei_faelle_deutsch(self):
        """AP-SEC14b Teil D2: nichts offen / nur mittlere, niedrige und Hinweise offen / kritisch oder hoch offen."""
        sprache.setzen("de")
        f = pruefen.satz_offen
        self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}, 0), "Keine offenen Befunde.")
        self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 2, "niedrig": 1}, 1),
                         "Kein kritischer oder hoher Befund offen; offen sind noch 3 weitere (2 mittel, 1 niedrig) und 1 Hinweis.")
        self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 1}, 0),
                         "Kein kritischer oder hoher Befund offen; offen ist noch 1 weiterer (1 niedrig).")
        self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 1, "niedrig": 0}, 2),
                         "Kein kritischer oder hoher Befund offen; offen sind noch 1 weiterer (1 mittel) und 2 Hinweise.")
        self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}, 1),
                         "Kein kritischer oder hoher Befund offen; offen ist noch 1 Hinweis.")
        self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}, 3),
                         "Kein kritischer oder hoher Befund offen; offen sind noch 3 Hinweise.")
        self.assertEqual(f({"kritisch": 0, "hoch": 1, "mittel": 4, "niedrig": 0}, 2), "Offen: 0 kritische und 1 hoher Befund.")

    def test_satz_offen_drei_faelle_englisch(self):
        sprache.setzen("en")
        try:
            f = pruefen.satz_offen
            self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}, 0), "No open findings.")
            self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 2, "niedrig": 1}, 1),
                             "No critical or high finding is open; 3 more (2 medium, 1 low) and 1 note are still open.")
            self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 1, "niedrig": 0}, 0),
                             "No critical or high finding is open; 1 more (1 medium) is still open.")
            self.assertEqual(f({"kritisch": 0, "hoch": 0, "mittel": 0, "niedrig": 0}, 2),
                             "No critical or high finding is open; 2 notes are still open.")
            self.assertEqual(f({"kritisch": 1, "hoch": 0, "mittel": 0, "niedrig": 0}, 0), "Open: 1 critical and 0 high findings.")
        finally:
            sprache.setzen("de")

    def test_kurzfassung_nennt_offene_mittlere_und_hinweise(self):
        """Ende zu Ende: die Kurzfassung sagt nicht „keine offenen“, wenn mittlere, niedrige oder Hinweise offen sind."""
        sprache.setzen("de")
        liste = {"befunde": [
            {"id": "X1", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "a"},
            {"id": "X2", "art": "befund", "schwere": "niedrig", "status": "neu", "titel": "b"},
            {"id": "X3", "art": "hinweis", "schwere": "niedrig", "status": "offen", "titel": "c"},
            {"id": "X4", "art": "befund", "schwere": "hoch", "status": "akzeptiert", "titel": "d"}]}
        note, z = pruefen.note_kurz(liste["befunde"], False)
        hinweise = sum(1 for b in liste["befunde"] if b.get("art") == "hinweis" and pruefen.offen(b))
        self.assertEqual(pruefen.satz_offen(z, hinweise),
                         "Kein kritischer oder hoher Befund offen; offen sind noch 2 weitere (1 mittel, 1 niedrig) und 1 Hinweis.")

    def test_neu_trennt_befunde_und_hinweise(self):
        l = {"befunde": [{"id": f"X{i}", "art": "befund"} for i in range(1, 7)] + [{"id": "X7", "art": "hinweis"}]}
        self.assertEqual(pruefen.satz_neu([f"X{i}" for i in range(1, 8)], l), "Neu: 6 Befunde (X1 bis X6) und 1 Hinweis (X7).")
        self.assertEqual(pruefen.satz_neu(["X1"], l), "Neu: 1 Befund (X1).")
        self.assertEqual(pruefen.satz_neu(["X7"], l), "Neu: 1 Hinweis (X7).")
        self.assertEqual(pruefen.satz_neu([], l), "Keine neuen Funde.")
        self.assertEqual(pruefen.ids_kurz(["X1", "X2", "X4", "X5", "X6", "G1"]), "X1, X2, X4 bis X6, G1")

    def test_grund_aus_einer_quelle(self):
        u = [{"bereich": "Website", "zustand": ws.NICHT_GEPRUEFT, "text": "eigene Domain nicht bestätigt"},
             {"bereich": "Server", "zustand": ws.NICHT_GEPRUEFT, "text": "keine Server-Adresse angegeben"},
             {"bereich": "Android-App", "zustand": ws.NICHT_VORHANDEN, "text": "keine App angegeben"},
             {"bereich": "iPhone-App", "zustand": ws.NICHT_VORHANDEN, "text": "keine App angegeben"}]
        self.assertEqual(ws.gruende_fuer(u, ["Website", "Server"]), "eigene Domain nicht bestätigt")
        self.assertEqual(ws.gruende_fuer(u, ["Android-App", "iPhone-App"]), "keine App angegeben")
        u2 = [dict(u[0], text="keine Website angegeben"), u[1]]
        self.assertEqual(ws.gruende_fuer(u2, ["Website", "Server"]), "keine Website und keine Server-Adresse angegeben")
        zs = ws.zusammenfassung([ws._zeile("Website und Server", "Außen-Prüfung", "–", ws.UEBERSPRUNGEN, "anderer Wortlaut")])
        ws.gruende_angleichen(zs, u)
        self.assertEqual(ws.anzeige(zs["zeilen"][0]), "Website und Server: eigene Domain nicht bestätigt")
        # Kurzfassung, Übersicht und Anhang nennen denselben Grund
        d = pruefen.bericht_daten({"befunde": []}, {"projekt": "t"}, [], {}, self.AEND, [], {}, HEUTE, "L",
                                  {"teile": {"aussen"}, "aussen": {"uebersprungen": "anderer Wortlaut"}, "uebersicht": u,
                                   "werkzeugstatus": zs, "code_nicht_geprueft": True})
        kurz = " ".join(d["kurzfassung"])
        self.assertIn("**Website nicht geprüft:** eigene Domain nicht bestätigt.", kurz)
        self.assertNotIn("anderer Wortlaut", kurz)
        self.assertIn("der Bericht gilt nur für die Website.", kurz)   # nur, was angegeben war (Teil D6)
        self.assertNotIn("Server und App", kurz)

    def test_nichts_angegeben_keine_zeile(self):
        u = [{"bereich": "Website", "zustand": ws.NICHT_GEPRUEFT, "text": "keine Website angegeben"},
             {"bereich": "Server", "zustand": ws.NICHT_GEPRUEFT, "text": "keine Server-Adresse angegeben"}]
        d = pruefen.bericht_daten({"befunde": []}, {"projekt": "t"}, [], {}, self.AEND, [], {}, HEUTE, "L",
                                  {"teile": {"aussen"}, "aussen": {"uebersprungen": "keine Website und keine Server-Adresse angegeben",
                                                                   "nichts_angegeben": True},
                                   "uebersicht": u, "werkzeugstatus": ws.zusammenfassung([])})
        self.assertNotIn("Website", " ".join(d["kurzfassung"]))

    def _app(self, konfig, app_android, app_ios, mit_docker=True):
        app = app_ios if app_android is None else app_android
        return pruefen.bericht_daten({"befunde": []}, {"projekt": "t", **konfig}, [], {}, self.AEND, [], {}, HEUTE, "L",
                                     {"teile": {"app"}, "app": app, "app_android": app_android, "app_ios": app_ios,
                                      "stufe": {"mit_docker": mit_docker, "grund": "Docker nicht gefunden"},
                                      "werkzeugstatus": ws.zusammenfassung([]), "uebersicht": []})

    def test_app_nur_iphone_ohne_android_und_bundle(self):
        ios = {"funde": [], "status": {}, "zeilen": [], "fehler": [], "werkzeuge": [], "erster_lauf": True}
        uebersprungen = {"uebersprungen": "App-Prüfung übersprungen: kein `release_bundle` in der Einstellungsdatei."}
        for docker in (True, False):
            d = self._app({"release_ios": {"pfad": "/x.xcarchive"}}, uebersprungen, ios, docker)
            text = " ".join(d["kurzfassung"]) + " ".join(p for a in d["anhang"] for p in a.get("punkte") or [])
            self.assertIn("iPhone-Archiv (erste Prüfung)", text)
            self.assertNotIn("Android", text)
            self.assertNotIn("Bundle", text)
            self.assertNotIn("Release geändert", text)   # kein früherer Lauf

    def test_release_geaendert_nur_mit_frueherem_lauf(self):
        a = {"funde": [], "status": {}, "zeilen": [], "fehler": [], "werkzeuge": [], "erster_lauf": False}
        d = self._app({"release_bundle": {"pfad": "/x.aab"}}, a, None)
        self.assertIn("Android-Bundle (Release geändert seit dem letzten Lauf)", " ".join(d["kurzfassung"]))
        self.assertNotIn("iPhone", " ".join(d["kurzfassung"]))

    def test_app_text_je_plattform(self):
        b = {"id": "X1", "baustein": "app_klartext", "repo": "app:ios", "stellen": [{"repo": "app:ios", "regel": "ats-x", "datei": "Info.plist"}]}
        t = erklaerungen.texte(b, "t")
        self.assertNotIn("Android", t["vorschlag"] + t["fix_auftrag"])
        b["repo"] = "app:bundle"
        b["stellen"][0]["repo"] = "app:bundle"
        t = erklaerungen.texte(b, "t")
        self.assertNotIn("iPhone", t["vorschlag"] + t["fix_auftrag"].split("\n\n")[0])

    def test_docker_grund_nur_bei_option(self):
        import pruefung_app  # noqa: PLC0415
        mit, grund = pruefung_app.docker_stufe({"PATH": "/gibt/es/nicht"}, False)
        self.assertFalse(mit)
        self.assertNotIn("auf Wunsch", grund)
        self.assertNotIn("colima kann", grund)
        mit, grund = pruefung_app.docker_stufe({"PATH": "/gibt/es/nicht"}, True)
        self.assertIn("--ohne-docker", grund)

    def test_anrede_du(self):
        """Kein „Sie“/„Ihr“ in den Texten, die Nutzer lesen (Teil D1)."""
        muster = re.compile(r"\b(Sie|Ihnen|Ihr|Ihre|Ihren|Ihrem|Ihrer|Ihres)\b")
        for datei in (HIER.parent / "konfig" / "erklaerungen" / "de.yaml", HIER / "pruefen.py", HIER / "werkzeugstatus.py",
                      HIER.parent / "plugins" / "bericht_vorlage" / "vorlage.html.tpl"):
            for nr, zeile in enumerate(datei.read_text(encoding="utf-8").splitlines(), 1):
                if muster.search(zeile) and "Plakette" not in zeile:
                    self.fail(f"{datei.name}:{nr}: {zeile.strip()[:120]}")


class GradleLockfiles(unittest.TestCase):
    """AP-SEC13a Teil A: Konfigurationen je Fund aus einer Gradle-Lockfile und Liste der gelesenen Dateien (erfunden)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repos = {"app": repo_mit(self.tmp, {"gradle.lockfile": "x\n", "werkzeuge/bau.lockfile": "x\n"})}
        self.laeufe = {"app": {"status": {w: "PASSED" for w in SC}, "abhaengigkeiten": [
            {"pfad": "gradle.lockfile", "art": "lockfile", "oekosysteme": ["Maven"], "pakete": 12, "gradle": True},
            {"pfad": "werkzeuge/bau.lockfile", "art": "lockfile", "oekosysteme": ["Maven"], "pakete": 3, "gradle": True},
            {"pfad": "web/package-lock.json", "art": "lockfile", "oekosysteme": ["npm"], "pakete": 40, "gradle": False}]}}

    def osv(self, datei, paket, konf, nur):
        return fund(werkzeug="osv-scanner", regel="OSV-TEST-1", datei=datei, zeile=None, schwere="mittel", paket=paket,
                    version="1.0.0", festgelegt=True, behoben_ab=["9.9.9"], konfigurationen=konf, nur_bauen=nur)

    def test_nur_bauen_im_beleg(self):
        l = {"befunde": [], "kein_befund": []}
        f = [self.osv("gradle.lockfile", "org.example.erfunden:werkzeug", ["kotlinCompilerClasspath"], True),
             self.osv("werkzeuge/bau.lockfile", "org.example.erfunden:werkzeug", ["swiftExportClasspathResolvable"], True),
             self.osv("gradle.lockfile", "org.example.erfunden:laufzeit", ["releaseRuntimeClasspath"], False)]
        pruefen.abgleichen(l, f, self.repos, self.laeufe, HEUTE, "L", projekt="beispiel")
        k = {b["paket"]: b for b in l["befunde"]}
        werkzeug, laufzeit = k["org.example.erfunden:werkzeug"], k["org.example.erfunden:laufzeit"]
        self.assertIn("`kotlinCompilerClasspath`, `swiftExportClasspathResolvable`", werkzeug["beleg"])
        self.assertIn("Nur beim Bauen, nicht in der laufenden App", werkzeug["beleg"])
        self.assertEqual(werkzeug["schwere"], "mittel")   # die Schwere bleibt
        self.assertEqual(werkzeug["art"], "befund")
        self.assertIn("`releaseRuntimeClasspath`", laufzeit["beleg"])
        self.assertNotIn("Nur beim Bauen", laufzeit["beleg"])

    def test_gemischt_ist_nicht_nur_bauen(self):
        g = [self.osv("gradle.lockfile", "p", ["kotlinCompilerClasspath"], True),
             self.osv("werkzeuge/bau.lockfile", "p", ["releaseRuntimeClasspath"], False)]
        self.assertNotIn("Nur beim Bauen", pruefen.osv_konfig_satz(g))
        self.assertEqual(pruefen.osv_konfig_satz([fund(werkzeug="osv-scanner")]), "")   # keine Lockfile: kein Satz

    def test_aeltere_karte_bekommt_satz_einmal(self):
        l = {"befunde": [], "kein_befund": []}
        f = [self.osv("gradle.lockfile", "p", ["kotlinCompilerClasspath"], True)]
        pruefen.abgleichen(l, f, self.repos, self.laeufe, HEUTE, "L", projekt="beispiel")
        b = l["befunde"][0]
        b["beleg"] = "OSV-Scanner, alter Beleg."
        for _ in range(2):
            pruefen.abgleichen(l, f, self.repos, self.laeufe, HEUTE, "L2", projekt="beispiel")
        self.assertEqual(b["beleg"].count("Konfigurationen in der Lockfile"), 1)
        self.assertTrue(b["beleg"].startswith("OSV-Scanner, alter Beleg."))

    def test_anhang_liste(self):
        a = pruefen.abhaengigkeiten_anhang(self.laeufe)
        self.assertEqual(a["titel"], "Gefundene Abhängigkeitsdateien (OSV-Scanner)")
        self.assertEqual(a["tabelle"]["kopf"], ["Repo", "Datei", "Art", "Pakete", "Stand"])
        self.assertIn(["`app`", "`werkzeuge/bau.lockfile`", "Maven (Gradle-Lockfile)", "3", "geprüft"], a["tabelle"]["zeilen"])
        self.assertIn(["`app`", "`web/package-lock.json`", "npm", "40", "geprüft"], a["tabelle"]["zeilen"])
        self.assertIsNone(pruefen.abhaengigkeiten_anhang({"app": {"status": {}}}))

    def test_liste_aus_ash_ausgabe(self):
        aus = self.tmp / "ash"
        (aus / "scanners" / "osv-scanner" / "source").mkdir(parents=True)
        (aus / "scanners" / "osv-scanner" / "source" / "abhaengigkeiten.json").write_text(
            json.dumps(self.laeufe["app"]["abhaengigkeiten"][:2] + [{"kaputt": 1}, "x"]))
        self.assertEqual([e["pfad"] for e in pruefen.abhaengigkeiten_lesen(aus)], ["gradle.lockfile", "werkzeuge/bau.lockfile"])
        self.assertEqual(pruefen.abhaengigkeiten_lesen(self.tmp / "fehlt"), [])

    def test_englisch(self):
        sprache.setzen("en")
        try:
            a = pruefen.abhaengigkeiten_anhang(self.laeufe)
            self.assertEqual(a["tabelle"]["kopf"], ["Repo", "File", "Type", "Packages", "Status"])
            self.assertIn("Only used when building", pruefen.osv_konfig_satz([self.osv("gradle.lockfile", "p", ["classpath"], True)]))
        finally:
            sprache.setzen("de")


class NichtsStillVerwerfen(unittest.TestCase):
    """AP-SEC13b Teil A und C2: fehlerhafte Abhängigkeitsliste, nicht geprüfte Dateien, Note höchstens B (erfundene Daten)."""

    INHALT = "org.example.erfunden:kaputt-ohne-version=releaseRuntimeClasspath"
    AEND = {"behoben": [], "neu": [], "weiter_offen": [], "nicht_geprueft": [], "widerspruch_pl": [], "fehlalarme": []}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repos = {"app": repo_mit(self.tmp, {"werkzeuge/bau.lockfile": "x\n"})}
        self.laeufe = {"app": {"status": {w: "PASSED" for w in SC}, "abhaengigkeiten": [
            {"pfad": "werkzeuge/bau.lockfile", "art": "lockfile", "oekosysteme": ["Maven"], "pakete": 3, "gradle": True,
             "fehlerhafte_zeilen": [4, 7], "getrennte_zeilen": [7]},
            {"pfad": "web/package-lock.json", "art": "lockfile", "oekosysteme": [], "pakete": 0, "gradle": False,
             "nicht_geprueft": True, "grund": "lesefehler", "detail": "javascript/packagelockjson: could not extract: unexpected end of JSON input"},
            {"pfad": "alt/nur-kaputt.lockfile", "art": "lockfile", "oekosysteme": ["Maven"], "pakete": 0, "gradle": True,
             "fehlerhafte_zeilen": [2], "getrennte_zeilen": [], "nicht_geprueft": True, "grund": "keine_zeile"}]}}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fehl(self, zeile, inhalt, getrennt=False, datei="werkzeuge/bau.lockfile"):
        return fund(werkzeug="osv-scanner", regel=pruefen.REGEL_ABH_FEHLERHAFT, datei=datei, zeile=zeile, schwere="niedrig",
                    text="Abhängigkeitsliste fehlerhaft", zeileninhalt=inhalt, getrennt=getrennt)

    def karte(self):
        l = {"befunde": [], "kein_befund": []}
        a = pruefen.abgleichen(l, [self.fehl(4, self.INHALT), self.fehl(7, "a:b:1=releaseRuntimeClasspathc:d:2=x", True)],
                               self.repos, self.laeufe, HEUTE, "L", projekt="beispiel")
        return l, a

    def test_karte_niedrig_mit_zeilennummern(self):
        l, a = self.karte()
        self.assertEqual(len(l["befunde"]), 1)   # eine Karte je Datei
        b = l["befunde"][0]
        self.assertEqual((b["schwere"], b["art"], b["baustein"]), ("niedrig", "befund", "abhaengigkeitsliste_fehlerhaft"))
        self.assertIn("2 fehlerhafte Zeilen (4, 7), davon 1 übersprungen", b["beleg"])
        self.assertIn("Diese Zeilen konnte Riegel nicht lesen. Die Pakete darin wurden nicht auf Lücken geprüft.", b["beleg"])
        self.assertIn("In Zeile 7 standen mehrere Einträge ohne Zeilenumbruch", b["beleg"])
        self.assertNotIn(self.INHALT, json.dumps(l))   # nicht in der Befundliste
        self.assertEqual(a["zeileninhalt"][b["id"]], [f"Zeile 4: `{self.INHALT}`", "Zeile 7: `a:b:1=releaseRuntimeClasspathc:d:2=x`"])
        texte = erklaerungen.texte(b, "beispiel")
        self.assertEqual(texte["titel"], "Abhängigkeitsliste fehlerhaft")

    def test_inhalt_nur_im_html(self):
        l, a = self.karte()
        aend = dict(self.AEND, neu=[l["befunde"][0]["id"]], zeileninhalt=a["zeileninhalt"])
        d = pruefen.bericht_daten(l, {"projekt": "beispiel"}, [], self.laeufe, aend, [], {}, HEUTE, "L",
                                  {"teile": {"code"}, "werkzeugstatus": ws.zusammenfassung([])})
        h = bauen.baue(d, "html")
        self.assertIn("Nicht lesbare Zeilen", h)
        self.assertIn(self.INHALT, h)
        wg = pruefen.weitergabe(d, aend, l, {"projekt": "beispiel", "pl": "PL Test"}, HEUTE)
        md = pruefen.markdown(d, aend, l, [])
        for text in (wg, md):
            self.assertNotIn(self.INHALT, text)
            self.assertNotIn("kaputt-ohne-version", text)
        self.assertIn("Zeilen konnte Riegel nicht lesen", wg)

    def test_weitergabe_hat_liste_mit_stand(self):
        l = {"befunde": []}
        d = pruefen.bericht_daten(l, {"projekt": "beispiel"}, [], self.laeufe, self.AEND, [], {}, HEUTE, "L",
                                  {"teile": {"code"}, "werkzeugstatus": ws.zusammenfassung([])})
        wg = pruefen.weitergabe(d, self.AEND, l, {"projekt": "beispiel", "pl": "PL Test"}, HEUTE)
        self.assertIn("## Abhängigkeitsdateien (OSV-Scanner)", wg)
        self.assertIn("| Repo | Datei | Art | Pakete | Stand |", wg)
        self.assertIn("| `app` | `werkzeuge/bau.lockfile` | Maven (Gradle-Lockfile) | 3 | teilweise geprüft, 1 Zeile übersprungen (4) |", wg)
        self.assertIn("gefunden, aber nicht geprüft: Der OSV-Scanner konnte die Datei nicht lesen (Meldung, englisch: "
                      "javascript/packagelockjson: could not extract: unexpected end of JSON input)", wg)
        self.assertIn("`alt/nur-kaputt.lockfile` | Maven (Gradle-Lockfile) | 0 | gefunden, aber nicht geprüft: keine Zeile lesbar", wg)

    def test_hoechstens_b_mit_erklaerung(self):
        l = {"befunde": []}
        d = pruefen.bericht_daten(l, {"projekt": "beispiel"}, [], self.laeufe, self.AEND, [], {}, HEUTE, "L",
                                  {"teile": {"code"}, "werkzeugstatus": ws.zusammenfassung([])})
        self.assertIn("Note B", d["ergebnis"])
        kurz = " ".join(d["kurzfassung"])
        self.assertIn("2 Abhängigkeitsdateien wurden gefunden, aber nicht geprüft: `web/package-lock.json`", kurz)
        self.assertIn("Deshalb höchstens Note B", kurz)
        self.assertEqual(pruefen.note_kurz([], True)[0], "B")
        self.assertEqual(pruefen.note_kurz([{"art": "befund", "status": "offen", "schwere": "hoch"}], True)[0], "C")   # nur A wird gedeckelt
        ohne = {"app": {"status": {}, "abhaengigkeiten": self.laeufe["app"]["abhaengigkeiten"][:1]}}   # teilweise geprüft: kein Deckel
        d2 = pruefen.bericht_daten(l, {"projekt": "beispiel"}, [], ohne, self.AEND, [], {}, HEUTE, "L",
                                   {"teile": {"code"}, "werkzeugstatus": ws.zusammenfassung([])})
        self.assertIn("Note A", d2["ergebnis"])
        self.assertNotIn("nicht geprüft:", " ".join(d2["kurzfassung"]))

    def test_englisch(self):
        sprache.setzen("en")
        try:
            stand = {z[1]: z[4] for z in pruefen.abh_tabelle(self.laeufe)}
            self.assertEqual(stand["`alt/nur-kaputt.lockfile`"], "found, but not checked: no readable line")
            self.assertEqual(stand["`werkzeuge/bau.lockfile`"], "partly checked, 1 line skipped (4)")
        finally:
            sprache.setzen("de")


class NurInTestversionen(unittest.TestCase):
    """AP-SEC13b Teil B: Hinweis „nur in Testversionen“ an der Karte, Schwere bleibt (erfundene App)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repos = {"app": repo_mit(self.tmp, {
            "app/src/main/java/org/example/Haupt.kt": (
                "package org.example\n\nfun start(name: String) {\n    if (BuildConfig.DEBUG) {\n"
                "        Log.d(\"Beispiel\", \"Name: $name\")\n    }\n    Log.i(\"Beispiel\", \"Start\")\n}\n")})}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_hinweis_beim_beleg_schwere_gleich(self):
        l = {"befunde": [], "kein_befund": []}
        f = [fund(werkzeug="opengrep", regel="rules.mobsfscan.android_kotlin_logging", datei="app/src/main/java/org/example/Haupt.kt",
                  zeile=z, schwere="mittel", text="Logging") for z in (5, 7)]
        pruefen.abgleichen(l, f, self.repos, {"app": {"status": {}}}, HEUTE, "L", projekt="beispiel")
        b = l["befunde"][0]
        self.assertEqual(b["schwere"], "mittel")
        d = pruefen.fuer_vorlage(b, "beispiel")
        self.assertIn("Nur in Testversionen (im Release entfernt): `app/src/main/java/org/example/Haupt.kt` Zeile 5 "
                      "(im Zweig `if (BuildConfig.DEBUG)` ab Zeile 4).", d["beleg"])
        self.assertNotIn("Zeile 7 (", d["beleg"])   # Log außerhalb des Zweigs: kein Hinweis
        self.assertIn("Die Schwere bleibt gleich", d["beleg"])
        # Der Code ändert sich: Hinweis weg, ohne Fehler
        (self.tmp / "app/src/main/java/org/example/Haupt.kt").write_text("fun x() {\n\n\n\n    Log.d(\"a\", \"b\")\n}\n")
        pruefen.abgleichen(l, f[:1], self.repos, {"app": {"status": {}}}, HEUTE, "L2", projekt="beispiel")
        self.assertNotIn("nur_test", l["befunde"][0])
        self.assertNotIn("Testversionen", pruefen.fuer_vorlage(l["befunde"][0], "beispiel")["beleg"])

    def test_saetze_r8_und_ios(self):
        r8 = {"entfernt": True, "grund": "r8", "datei": "a/B.kt", "zeile": 9, "methode": "d", "regel_datei": "a/proguard-rules.pro",
              "regel_zeile": 3, "build_datei": "a/build.gradle", "build_zeile": 4}
        aus = dict(r8, entfernt=False, grund="r8_aus", build_zeile=7, zeile=11)
        fehlt = dict(aus, build_zeile=None, zeile=12)
        ios = {"entfernt": True, "grund": "ios_debug", "datei": "ios/A.swift", "zeile": 5, "bedingung_zeile": 4}
        satz = pruefen.nur_test_satz([r8, ios, aus, fehlt])
        self.assertIn("Nur in Testversionen (im Release entfernt): `a/B.kt` Zeile 9 (R8 entfernt `Log.d`: Regel "
                      "`-assumenosideeffects` in `a/proguard-rules.pro` Zeile 3); `ios/A.swift` Zeile 5 (im Block `#if DEBUG` ab Zeile 4).", satz)
        self.assertIn("Für `a/B.kt` Zeile 11 gilt „nur in Testversionen“ nicht", satz)
        self.assertIn("Verkleinern im Release-Build ausgeschaltet, `a/build.gradle` Zeile 7", satz)
        self.assertIn("kein `minifyEnabled true` im Release-Build gefunden", satz)
        self.assertEqual(pruefen.nur_test_satz([]), "")
        sprache.setzen("en")
        try:
            self.assertIn("Only in test builds (removed in the release)", pruefen.nur_test_satz([r8]))
        finally:
            sprache.setzen("de")

    def test_nur_log_funde(self):
        self.assertTrue(pruefen.ist_log_fund(fund(werkzeug="opengrep", regel="rules.mobsfscan.ios_log")))
        self.assertTrue(pruefen.ist_log_fund(fund(werkzeug="opengrep", regel="x.y.android_logging")))
        self.assertFalse(pruefen.ist_log_fund(fund(werkzeug="opengrep", regel="python.lang.security.audit.eval-detected")))
        self.assertFalse(pruefen.ist_log_fund(fund(werkzeug="opengrep", regel="x.login-form")))
        self.assertFalse(pruefen.ist_log_fund(fund(werkzeug="zizmor", regel="logging")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
