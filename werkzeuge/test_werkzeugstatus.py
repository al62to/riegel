# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer AP-SEC8b Teil A und B: kein stiller Ausfall, Kennzeichen der Stufe (nur erfundene Daten).

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_werkzeugstatus.py
"""

import os
import re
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
import bauen  # noqa: E402
import sprache  # noqa: E402

SC = pruefen.SCANNER
# Englische Ausgabe: keine Umlaute, kein ß, keine häufigen deutschen Wörter (AP-SEC9e)
DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|geprüft|Befund|Hinweis|oder|der|die|das|ist|mit|für|kein|keine|angegeben)\b", re.I)


def setUpModule():
    sprache.setzen("de")   # LANG ist hier leer (= Englisch); die Tests prüfen deutsche Sätze
HEUTE = "2000-01-02"


def repo(ok=True):
    return {"name": "app", "ok": ok, "pfad": Path("/nicht/da"), "quelle": "ordner", "commit_kurz": "abc"}


def lauf(**ueber):
    st = {w: "PASSED" for w in SC}
    st.update(ueber)
    return {"app": {"status": st, "exit": 0}}


def sammle(laeufe, repos=None, **kw):
    return ws.zusammenfassung(ws.sammeln(kw.pop("teile", {"code"}), repos if repos is not None else [repo()], laeufe,
                                          kw.get("aussen"), kw.get("app"), kw.get("github"), kw.get("ki"), SC,
                                          kw.get("mit_docker", True), kw.get("grund", "")))


class Sammeln(unittest.TestCase):
    def test_alles_gelaufen(self):
        z = sammle(lauf())
        self.assertFalse(z["unvollstaendig"])
        self.assertEqual(len(z["zeilen"]), 4)

    def test_fehlendes_werkzeug_ist_ausgefallen(self):
        for w in SC:
            for s in ("MISSING", "ERROR", "FEHLT", None):
                laeufe = lauf()
                if s is None:
                    laeufe["app"]["status"].pop(w)
                else:
                    laeufe["app"]["status"][w] = s
                if w == "zizmor" and s == "SKIPPED":
                    continue
                z = sammle(laeufe)
                self.assertTrue(z["unvollstaendig"], (w, s))
                self.assertEqual([x["werkzeug"] for x in z["ausgefallen"]], [w])

    def test_status_woerter_deutsch(self):
        """AP-SEC9d Teil C1: In Nutzertexten (roter Kasten, Übersicht) nur deutsche Status-Wörter; das Original nur im Anhang."""
        for s, deutsch in (("MISSING", "Werkzeug fehlt"), ("ERROR", "Fehler beim Lauf"), ("TIMEOUT", "Zeit überschritten"),
                           ("IRGENDWAS", "nicht gelaufen (unbekannter Zustand)"), (None, "nicht gelaufen")):
            laeufe = lauf()
            if s is None:
                laeufe["app"]["status"].pop("betterleaks")
            else:
                laeufe["app"]["status"]["betterleaks"] = s
            z = sammle(laeufe)
            kasten = ws.anzeige(z["ausgefallen"][0])
            self.assertEqual(kasten, f"Code: Betterleaks (app), {deutsch}")
            self.assertNotRegex(kasten, r"\b[A-Z]{4,}\b")
            ueb = {x["bereich"]: x for x in ws.uebersicht(z, {"teile": {"code"}, "quelle": "ordner", "hat_code": True})}
            self.assertNotRegex(ueb["Geheimnisse"]["text"], r"\b[A-Z]{4,}\b")
            anhang = " ".join(ws.zeilen_fuer_bericht(z))
            if s:
                self.assertIn(f"(Status des Werkzeugs: {s})", anhang)   # englisches Original nur hier
        self.assertEqual(ws.status_deutsch("missing"), "Werkzeug fehlt")

    def test_zizmor_ohne_ablaeufe_ist_nur_uebersprungen(self):
        z = sammle(lauf(zizmor="SKIPPED"))
        self.assertFalse(z["unvollstaendig"])
        self.assertEqual(z["uebersprungen"][0]["werkzeug"], "zizmor")

    def test_opengrep_teilweise_ist_ausgefallen(self):
        l = lauf(opengrep="TEILWEISE")
        l["app"]["opengrep_fatal"] = "2 Fehler (timeout)"
        z = sammle(l)
        self.assertTrue(z["unvollstaendig"])
        self.assertIn("teilweise", z["ausgefallen"][0]["grund"])

    def test_kopie_fehlgeschlagen(self):
        self.assertTrue(sammle({}, [repo(False)])["unvollstaendig"])

    def test_aussen_app_github(self):
        aussen = {"uebersprungen": None, "status": {"aussen:x.de": {"header": "PASSED"}}, "fehler": ["`dig` ist nicht installiert"]}
        self.assertTrue(sammle(lauf(), teile={"aussen"}, aussen=aussen)["unvollstaendig"])
        aussen["fehler"] = []
        self.assertFalse(sammle(lauf(), teile={"aussen"}, aussen=aussen)["unvollstaendig"])
        # nicht bestaetigte Domains: bewusst uebersprungen, kein Ausfall
        z = sammle(lauf(), teile={"aussen"}, aussen={"uebersprungen": "fehlt eigene_domains_bestaetigt", "status": {}, "fehler": []})
        self.assertFalse(z["unvollstaendig"])
        app = {"uebersprungen": None, "status": {"app:b": {"manifest-pruefung": "PASSED"}}, "fehler": []}
        z = sammle(lauf(), teile={"app"}, app=app, mit_docker=False, grund="kein Docker")
        self.assertFalse(z["unvollstaendig"])   # MobSF fehlt in der Grundstufe aus Absicht
        self.assertEqual([x["werkzeug"] for x in z["uebersprungen"]], ["mobsf"])
        app["fehler"] = ["MobSF-Analyse fehlgeschlagen"]
        self.assertTrue(sammle(lauf(), teile={"app"}, app=app, mit_docker=True)["unvollstaendig"])
        self.assertTrue(sammle(lauf(), teile={"github"}, github={"fehler": ["al/x: nicht lesbar"]})["unvollstaendig"])

    def test_opengrep_fehler_lesen(self):
        e = ws.opengrep_fehler_lesen({"errors": [{"type": "Syntax error"}, {"type": ["PartialParsing", []]},
                                                 {"type": "Timeout"}, {"type": ["Fatal error", {}]}]})
        self.assertEqual(e["syntax"], 2)
        self.assertEqual(len(e["fatal"]), 2)
        self.assertEqual(ws.opengrep_fehler_lesen({}), {"fatal": [], "syntax": 0})


class NieBesserAlsDieWahrheit(unittest.TestCase):
    """Fehlt ein Werkzeug, darf die Note nie besser aussehen und kein Befund dieses Werkzeugs gilt als behoben."""

    def liste(self):
        return {"befunde": [
            {"id": "H1", "art": "befund", "schwere": "hoch", "status": "offen", "titel": "Geheimnis",
             "muster": [{"repo": "app", "werkzeug": "betterleaks", "regel": "x"}]}], "kein_befund": []}

    def test_befund_bleibt_offen_note_bleibt(self):
        repos = {"app": repo()}
        voll = self.liste()
        pruefen.abgleichen(voll, [], repos, lauf(), HEUTE, "L")    # alles gelaufen, nichts gefunden: behoben
        self.assertEqual(voll["befunde"][0]["status"], "behoben")
        kaputt = self.liste()
        aend = pruefen.abgleichen(kaputt, [], repos, lauf(betterleaks="MISSING"), HEUTE, "L")
        self.assertEqual(kaputt["befunde"][0]["status"], "offen")
        self.assertIn("H1", aend["nicht_geprueft"])
        self.assertEqual(pruefen.note_kurz(kaputt["befunde"])[0], "C")

    def test_bericht_zeigt_unvollstaendig(self):
        repos = [repo()]
        l = self.liste()
        laeufe = lauf(betterleaks="MISSING")
        aend = pruefen.abgleichen(l, [], {"app": repos[0]}, laeufe, HEUTE, "L")
        zs = ws.zusammenfassung(ws.sammeln({"code"}, repos, laeufe, None, None, None, None, SC))
        d = pruefen.bericht_daten(l, {"projekt": "t"}, repos, laeufe, aend, [], {}, HEUTE, "L",
                                  {"teile": {"code"}, "stufe": {"mit_docker": False, "grund": "kein Docker"}, "werkzeugstatus": zs})
        self.assertIn("unvollständig", d["ergebnis"])
        self.assertTrue(d["kurzfassung"][0].startswith("**Unvollständig:**"))
        self.assertTrue(any("Betterleaks" in x for x in d["unvollstaendig"]))
        for modus in ("html", "pdf"):
            h = bauen.baue(d, modus)
            self.assertIn('class="unvoll"', h)
            self.assertIn("Betterleaks", h)
        # vollstaendiger Lauf: kein Zusatz
        zs2 = ws.zusammenfassung(ws.sammeln({"code"}, repos, lauf(), None, None, None, None, SC))
        d2 = pruefen.bericht_daten(self.liste(), {"projekt": "t"}, repos, lauf(), aend, [], {}, HEUTE, "L",
                                   {"teile": {"code"}, "stufe": {"mit_docker": False, "grund": "x"}, "werkzeugstatus": zs2})
        self.assertNotIn("unvollständig", d2["ergebnis"])
        self.assertNotIn('class="unvoll"', bauen.baue(d2, "html"))


class AusgefallenNirgendsGeprueft(unittest.TestCase):
    """Nachtrag AP-SEC9d: Ein ausgefallenes Werkzeug erscheint nirgends als geprüft. Kurzfassung, Stufen-Kasten, Kennzahl,
    Plakette und Galerie lesen alle aus der Übersicht „Was geprüft wurde“ (eine Quelle)."""

    def lauf_daten(self, laeufe):
        repos = [repo()]
        l = {"befunde": [], "kein_befund": []}
        aend = pruefen.abgleichen(l, [], {"app": repos[0]}, laeufe, HEUTE, "L")
        zs = ws.zusammenfassung(ws.sammeln({"code"}, repos, laeufe, None, None, None, None, SC, False, "x"))
        lage = {"teile": {"code"}, "quelle": "ordner", "hat_code": True, "websites": [], "server": [],
                "kosten": {"zustand": ws.NICHT_VORHANDEN, "text": "keine KI-Stelle"},
                "echtheit": {"zustand": ws.NICHT_VORHANDEN, "text": "kein App-Code gefunden"},
                "mit_docker": False, "docker_grund": "auf Wunsch abgeschaltet mit --ohne-docker"}
        uebers = ws.uebersicht(zs, lage)
        ws.gruende_angleichen(zs, uebers)
        stufe = ws.stufe_text(lage, uebers)
        d = pruefen.bericht_daten(l, {"projekt": "t"}, repos, laeufe, aend, [], {}, HEUTE, "L",
                                  {"teile": {"code"}, "werkzeugstatus": zs, "uebersicht": uebers, "stufe_text": stufe,
                                   "stufe": {"mit_docker": False, "grund": "x"}})
        return d, uebers, stufe

    @staticmethod
    def code_zeile(d):
        return [x for x in d["kurzfassung"] if x.startswith("**Code:**")]

    def test_ausgefallenes_werkzeug_nirgends_als_geprueft(self):
        d, uebers, stufe = self.lauf_daten(lauf(betterleaks="MISSING", guarddog="PASSED"))
        je = {x["bereich"]: x for x in uebers}
        self.assertEqual(je["Geheimnisse"]["zustand"], ws.NICHT_GEPRUEFT)
        self.assertIn("Werkzeug fehlt", je["Geheimnisse"]["text"])
        # Kurzfassung: nur die gelaufenen Code-Bereiche
        code = self.code_zeile(d)
        self.assertEqual(len(code), 1)
        self.assertNotIn("Geheimnisse", code[0])
        self.assertIn("Abhängigkeiten, verdächtige Pakete und GitHub-Abläufe", code[0])
        self.assertIn("GitHub-Abläufe", code[0])
        # Stufen-Kasten: „Geprüft: …“ ohne Geheimnisse
        geprueft_satz = stufe["text"].split("Geprüft: ", 1)[1].split(".", 1)[0]
        self.assertNotIn("Geheimnisse", geprueft_satz)
        # Kennzahl und Plakette zählen denselben Stand; bei „unvollständig“ gibt es gar keine Plakette
        n = sum(1 for x in uebers if x["zustand"] == ws.GEPRUEFT)
        self.assertEqual(pruefen.plakette_umfang(uebers), f"{n} von {len(uebers)} Bereichen")
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(pruefen.plakette_bauen(d, Path(t), HEUTE, "D", "Grundstufe", True, None,
                                                    pruefen.plakette_umfang(uebers)), [])
        # HTML und PDF: in der Kurzfassung steht Geheimnisse nicht als geprüft
        for modus in ("html", "pdf"):
            self.assertNotIn("Geheimnisse und GitHub-Abläufe", bauen.baue(d, modus))
        # Galerie (nur privat; die öffentliche Kopie hat kein Galerie-Skript)
        try:
            import galerie_bauen
        except ImportError:
            return
        gepr, nicht = galerie_bauen.geprueft_und_nicht(d)
        self.assertNotIn("Geheimnisse", gepr)
        self.assertTrue(any(x.startswith("Geheimnisse") and "Werkzeug fehlt" in x for x in nicht))

    def test_alles_gelaufen_nennt_alle_code_bereiche(self):
        d, uebers, stufe = self.lauf_daten(lauf(guarddog="PASSED"))
        self.assertEqual(self.code_zeile(d)[0].split(" des Repos")[0],
                         "**Code:** Abhängigkeiten, verdächtige Pakete, Geheimnisse und GitHub-Abläufe")
        self.assertIn("Geheimnisse", stufe["text"].split("Geprüft: ", 1)[1].split(".", 1)[0])


class StufeImBericht(unittest.TestCase):
    def daten(self, mit_docker, mit_app=True):
        zs = ws.zusammenfassung([])
        repos = [repo()]
        l = {"befunde": [], "kein_befund": []}
        aend = pruefen.abgleichen(l, [], {"app": repos[0]}, lauf(), HEUTE, "L")
        app = {"uebersprungen": "kein Release", "werkzeuge": [], "status": {}, "fehler": []} if mit_app else None
        return pruefen.bericht_daten(l, {"projekt": "t"}, repos, lauf(), aend, [], {}, HEUTE, "L",
                                     {"teile": {"code"}, "app": app, "werkzeugstatus": zs,
                                      "stufe": {"mit_docker": mit_docker, "grund": "kein Docker gefunden"}})

    def test_grundstufe_und_volle_stufe(self):
        for modus in ("html", "pdf"):
            g = bauen.baue(self.daten(False), modus)
            self.assertIn('class="plak stufe-grund"', g)
            self.assertIn("Grundstufe", g)
            self.assertIn("Docker (am Mac auch colima) installieren", g)
            self.assertNotIn('class="plak stufe-voll"', g)
            v = bauen.baue(self.daten(True), modus)
            self.assertIn('class="plak stufe-voll"', v)
            self.assertIn("volle Stufe", v)
            self.assertNotIn('class="plak stufe-grund"', v)
            self.assertNotIn("Docker (am Mac auch colima) installieren", v)

    def test_ohne_app_sagt_der_text_es(self):
        self.assertIn("keine App", self.daten(False, mit_app=False)["stufe"]["text"])


class Englisch(unittest.TestCase):
    """AP-SEC9e: Übersicht, Anhang, Stufe und Status-Wörter in der gewählten Sprache; Kennwerte bleiben deutsch."""

    def tearDown(self):
        sprache.setzen("de")

    def daten(self, s, ki=2):
        sprache.setzen(s)
        laeufe = {"app": {"status": {**{w: "PASSED" for w in SC}, "betterleaks": "MISSING", "zizmor": "SKIPPED", "guarddog": "PASSED"}, "exit": 0,
                          "opengrep_syntax": 1}}
        zs = sammle(laeufe, teile={"code", "aussen", "app", "ki", "github"}, aussen={"uebersprungen": None, "status": {}},
                    app=None, github={"fehler": []}, ki=ki, mit_docker=False)
        lage = {"teile": {"code", "aussen", "app", "ki", "github"}, "quelle": "github", "hat_code": True, "hat_android": True,
                "websites": [], "server": [], "github": {"fehler": []}, "ki": ki, "mit_docker": False}
        u = ws.uebersicht(zs, lage)
        ws.gruende_angleichen(zs, u)
        return zs, lage, u

    def pruefe_englisch(self, texte):
        for t in texte:
            self.assertIsNone(DEUTSCH.search(t), t)

    def test_uebersicht_englisch_vierzehn_bereiche_mit_anzeige(self):
        zs, lage, u = self.daten("en")
        self.assertEqual([x["bereich"] for x in u], ws.BEREICHE)          # Kennwerte bleiben deutsch
        self.assertEqual(len(u), 14)   # AP-SEC9h: Dockerfiles dazu
        self.assertTrue({x["zustand"] for x in u} <= {ws.GEPRUEFT, ws.NICHT_GEPRUEFT, ws.NICHT_VORHANDEN})
        self.assertEqual(u[1]["bereich_text"], "Secrets")
        self.assertEqual(u[3]["bereich_text"], "Suspicious packages")
        self.assertEqual({x["zustand_text"] for x in u} - {"checked", "not checked", "not present"}, set())
        self.pruefe_englisch([x["bereich_text"] for x in u] + [x["zustand_text"] for x in u] + [x["text"] for x in u])
        je = {x["bereich"]: x for x in u}
        self.assertEqual(je["Geheimnisse"]["text"], "failed: tool missing")
        self.assertEqual(je["KI-Stellen"]["text"], "2 call sites found")
        self.assertEqual(je["Website"]["text"], "no website specified")
        self.assertEqual(ws.bereich_anzeige("Echtheitsprüfung der App"), "App attestation check")
        self.assertEqual(ws.zustand_anzeige(ws.NICHT_VORHANDEN), "not present")

    def test_deutsch_anzeige_gleich_kennwert(self):
        zs, lage, u = self.daten("de")
        for x in u:
            self.assertEqual(x["bereich_text"], x["bereich"])
            self.assertEqual(x["zustand_text"], x["zustand"])
        je = {x["bereich"]: x for x in u}
        self.assertEqual(je["Geheimnisse"]["text"], "ausgefallen: Werkzeug fehlt")
        self.assertEqual(je["Website"]["text"], "keine Website angegeben")

    def test_ki_stellen_null_eins_zwei(self):
        for s, erwartet in (("de", ["keine Stelle gefunden", "1 Stelle gefunden", "2 Stellen gefunden"]),
                            ("en", ["no call site found", "1 call site found", "2 call sites found"])):
            texte = [{x["bereich"]: x for x in self.daten(s, ki=n)[2]}["KI-Stellen"]["text"] for n in (0, 1, 2)]
            self.assertEqual(texte, erwartet)

    def test_opengrep_syntax_ein_und_mehrzahl(self):
        for s, erwartet in (("de", ["1 Datei für Opengrep nicht lesbar (Syntaxfehler)", "2 Dateien für Opengrep nicht lesbar (Syntaxfehler)"]),
                            ("en", ["1 file Opengrep could not read (syntax error)", "2 files Opengrep could not read (syntax errors)"])):
            sprache.setzen(s)
            for n, e in zip((1, 2), erwartet):
                zs = sammle({"app": {"status": {w: "PASSED" for w in SC}, "exit": 0, "opengrep_syntax": n}})
                self.assertEqual(next(x["grund"] for x in zs["zeilen"] if x["werkzeug"] == "opengrep"), e)

    def test_anhang_und_status(self):
        zs, lage, u = self.daten("en")
        z = ws.zeilen_fuer_bericht(zs)
        self.assertIn("Failed: Code: Betterleaks (app), tool missing (Tool status: MISSING)", z)
        self.assertTrue(any(x.startswith("Ran: ") for x in z))
        self.pruefe_englisch([x.replace("(app)", "") for x in z])
        self.assertEqual(ws.status_anzeige("ERROR"), "error while running")
        self.assertEqual(ws.status_anzeige("TIMEOUT"), "timed out")
        self.assertEqual(ws.status_deutsch("MISSING"), "tool missing")   # alter Name, Sprache des Laufs
        self.assertEqual(ws.status_anzeige("XYZ"), "did not run (unknown state)")
        self.assertEqual(ws.note_mit_zusatz("B", True), "B, incomplete")
        self.assertEqual(ws.zeilen_fuer_bericht(ws.zusammenfassung([])), ["No tool lines in this run."])
        zs, lage, u = self.daten("de")
        self.assertIn("Ausgefallen: Code: Betterleaks (app), Werkzeug fehlt (Status des Werkzeugs: MISSING)", ws.zeilen_fuer_bericht(zs))
        self.assertEqual(ws.status_deutsch("MISSING"), "Werkzeug fehlt")
        self.assertEqual(ws.note_mit_zusatz("B", True), "B, unvollständig")

    def test_stufe_und_code_satz(self):
        zs, lage, u = self.daten("en")
        st = ws.stufe_text(lage, u)
        self.assertEqual(st["name"], "basic level")
        self.assertTrue(st["text"].startswith("Without Docker. Source: GitHub. Checked: "), st["text"])
        self.pruefe_englisch([st["text"]])
        self.assertEqual(ws.code_bereiche_geprueft(u), ["dependencies", "suspicious packages"])
        self.assertEqual([w for _, w in ws.CODE_SATZ], ["dependencies", "suspicious packages", "secrets", "GitHub workflows", "Dockerfiles"])
        sprache.setzen("de")
        self.assertEqual([w for _, w in ws.CODE_SATZ], ["Abhängigkeiten", "verdächtige Pakete", "Geheimnisse", "GitHub-Abläufe", "Dockerfiles"])

    def test_nicht_angegeben_beide_sprachen(self):
        for t in ("keine Website angegeben", "keine App angegeben und kein App-Code gefunden", "no website specified",
                  "no app specified and no app code found"):
            self.assertTrue(ws.NICHT_ANGEGEBEN.match(t), t)
        self.assertIsNone(ws.NICHT_ANGEGEBEN.match("kein Code angegeben (nur Website)"))
        sprache.setzen("en")
        u = [{"bereich": "Website", "zustand": ws.NICHT_GEPRUEFT, "text": "no website specified"},
             {"bereich": "Server", "zustand": ws.NICHT_GEPRUEFT, "text": "no server address specified"},
             {"bereich": "Android-App", "zustand": ws.NICHT_GEPRUEFT, "text": "x"},
             {"bereich": "iPhone-App", "zustand": ws.NICHT_GEPRUEFT, "text": "y"}]
        self.assertEqual(ws.gruende_fuer(u, ["Website", "Server"]), "no website and no server address specified")
        self.assertEqual(ws.gruende_fuer(u, ["Android-App", "iPhone-App"]), "Android app: x; iPhone app: y")
        # AP-SEC9f Teil D2: im englischen Satz klein und mit Artikel („only the website“), Deutsch unverändert
        self.assertEqual(ws.ziele_ohne_code({"websites": ["a"], "server": ["b"], "app_ios": {}}), "the website, the server and the iPhone app")
        self.assertEqual(sprache.t("uebersicht.kein_code_nur", ziele=ws.ziele_ohne_code({"websites": ["a"]})),
                         "no code specified (only the website)")
        sprache.setzen("de")
        self.assertEqual(ws.ziele_ohne_code({"websites": ["a"], "server": ["b"], "app_ios": {}}), "Website, Server und iPhone-App")
        self.assertEqual(sprache.t("uebersicht.kein_code_nur", ziele=ws.ziele_ohne_code({"websites": ["a"]})),
                         "kein Code angegeben (nur Website)")


class AusfallGrund(unittest.TestCase):
    """AP-SEC14b Teil B: Grund jedes Ausfalls in einer Zeile, bereinigt (erfundene Fehlerprotokolle)."""

    # Erfundener Schluessel (Google-artig), erst zur Laufzeit zusammengesetzt
    SCHLUESSEL = "AI" + "za" + "Sy" + "X" * 33

    def test_letzte_aussagekraeftige_zeile(self):
        proto = "Starting up\nError: database not reachable\nCleaning up\nDone\n"
        self.assertEqual(ws.letzte_zeile(proto), "Error: database not reachable")
        self.assertEqual(ws.letzte_zeile("eins\nzwei\n\n"), "zwei")   # ohne Fehlerwort: die letzte nicht leere
        self.assertEqual(ws.letzte_zeile(""), "")

    def test_ohne_protokoll_der_rueckgabewert_mit_erklaerung(self):
        self.assertEqual(ws.ausfallgrund("", 127), "Rückgabewert 127 (Werkzeug nicht gefunden oder nicht gestartet)")
        self.assertEqual(ws.ausfallgrund("", 3), "Rückgabewert 3")
        self.assertEqual(ws.ausfallgrund("", None), "ohne Angabe des Werkzeugs")

    def test_schluessel_im_protokoll_ist_maskiert(self):
        t = ws.ausfallgrund(f"Error: Anfrage mit Schluessel {self.SCHLUESSEL} abgelehnt", 1)
        self.assertNotIn(self.SCHLUESSEL, t)
        self.assertNotIn("X" * 10, t)
        self.assertIn("geschwärzt", t)
        t2 = ws.ausfallgrund("Fehler: Anmeldung mit token=geheimwert123 abgelehnt", 1)
        self.assertNotIn("geheimwert123", t2)

    def test_pfade_und_heimordner(self):
        baum = os.path.join(tempfile.gettempdir(), "riegel_test_baum", "repos", "demo")   # nur ein Name, es wird nichts angelegt
        home = "/home/beispiel"
        t = ws.bereinigen(f"Fehler in {baum}/src/a.py und {home}/.cache/x/db.json und /usr/bin/python und {home}", [baum], home)
        self.assertIn("src/a.py", t)
        self.assertNotIn(baum, t)
        self.assertNotIn(home + "/", t)
        self.assertNotIn("/usr/bin", t)
        self.assertNotIn(".cache", t)
        self.assertIn("~", t)
        self.assertEqual(ws.bereinigen("Fehler beim Abruf von https://example.invalid/v1/x", [], home),
                         "Fehler beim Abruf von https://example.invalid/v1/x")   # Adresse ist kein Pfad

    def test_hoechstens_200_zeichen_in_einer_zeile(self):
        t = ws.ausfallgrund("Error: " + "lang " * 200 + "\nnoch eine Zeile", 1)
        self.assertLessEqual(len(t), 200)
        self.assertNotIn("\n", t)

    def test_zeile_im_bericht_nennt_den_grund(self):
        laeufe = lauf(**{"osv-scanner": "ERROR"})
        laeufe["app"]["ausfall"] = {"osv-scanner": ws.ausfallgrund("Error: Datei nicht lesbar", 2)}
        z = sammle(laeufe)
        aus = [x for x in z["ausgefallen"] if x["werkzeug"] == "osv-scanner"]
        self.assertEqual(len(aus), 1)
        self.assertIn("Error: Datei nicht lesbar", aus[0]["grund"])
        self.assertIn("Fehler beim Lauf", aus[0]["grund"])
        self.assertIn("Error: Datei nicht lesbar", ws.anzeige(aus[0]))
        self.assertTrue(any("Error: Datei nicht lesbar" in x for x in ws.zeilen_fuer_bericht(z)))

    def test_fehlendes_werkzeug_ohne_leere_angabe(self):
        laeufe = lauf(**{"betterleaks": "MISSING"})
        laeufe["app"]["ausfall"] = {"betterleaks": ws.ausfallgrund("", None)}
        z = sammle(laeufe)
        aus = [x for x in z["ausgefallen"] if x["werkzeug"] == "betterleaks"][0]
        self.assertNotIn("ohne Angabe", aus["grund"])
        laeufe["app"]["ausfall"] = {"betterleaks": ws.ausfallgrund("", 4)}
        aus = [x for x in sammle(laeufe)["ausgefallen"] if x["werkzeug"] == "betterleaks"][0]
        self.assertIn("Rückgabewert 4", aus["grund"])

    def test_jeder_grund_im_bericht_ist_bereinigt(self):
        # auch ein Grund, der nicht aus ASH kommt (hier: GuardDog), geht durch die Bereinigung
        laeufe = lauf()
        laeufe["app"]["status"]["guarddog"] = "FEHLER"
        laeufe["app"]["guarddog_grund"] = f"kein Antwort mit {self.SCHLUESSEL} aus /home/beispiel/geheim/ordner/x"
        z = sammle(laeufe)
        gd = [x for x in z["ausgefallen"] if x["werkzeug"] == "guarddog"][0]
        self.assertNotIn(self.SCHLUESSEL, gd["grund"])
        self.assertNotIn("/home/beispiel/geheim", gd["grund"])

    def test_ausfallgruende_aus_ausgabeordner(self):
        """pruefen.ausfallgruende_lesen: Protokoll und Rückgabewert aus der Ausgabe von ASH."""
        with tempfile.TemporaryDirectory() as t:
            aus = Path(t)
            log = aus / "scanners" / "osv-scanner" / "source"
            log.mkdir(parents=True)
            (log / "OsvScanner.stderr.log").write_text("Scanning\nError: " + f"Zugriff mit {self.SCHLUESSEL} verweigert\n", encoding="utf-8")
            agg = aus / "ash_aggregated_results.json"
            agg.write_text('{"scanner_results": {"osv-scanner": {"status": "ERROR", "exit_code": 4}, "opengrep": {"status": "ERROR", "exit_code": 2}}}')
            class L:   # noqa: E301
                returncode = 0
                stderr = ""
            gr, ash = pruefen.ausfallgruende_lesen(aus, agg, {"osv-scanner": "ERROR", "opengrep": "ERROR", "zizmor": "PASSED"}, L(), [])
            self.assertEqual(sorted(gr), ["opengrep", "osv-scanner"])
            self.assertIn("verweigert", gr["osv-scanner"])
            self.assertNotIn(self.SCHLUESSEL, gr["osv-scanner"])
            self.assertEqual(gr["opengrep"], "Rückgabewert 2")   # kein Protokoll: Rückgabewert
            self.assertEqual(ash, "")
            # ohne Ergebnisdatei von ASH: der Grund steht im Aufruf von ASH
            class M:   # noqa: E301
                returncode = 5
                stderr = "Fatal: Konfiguration nicht lesbar"
            gr2, ash2 = pruefen.ausfallgruende_lesen(aus, aus / "gibt-es-nicht.json", {}, M(), [])
            self.assertEqual(gr2, {})
            self.assertEqual(ash2, "Fatal: Konfiguration nicht lesbar")



if __name__ == "__main__":
    unittest.main(verbosity=2)
