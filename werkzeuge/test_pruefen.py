# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer den Abgleich der Befundliste in pruefen.py (nur erfundene Daten).

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_pruefen.py
"""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["SICHERHEIT_SALZ_DATEI"] = str(Path(tempfile.mkdtemp()) / "salz")   # eigenes Salz fuer die Tests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import einordnung  # noqa: E402
import pruefen  # noqa: E402
import sprache  # noqa: E402

# AP-SEC13a Teil B: Tests lesen nie die lokale Einstellung des Rechners (Belegt-Zettel, Warteliste);
# ohne --belegt-ordner ist der Zettel damit aus, mit --belegt-ordner gilt nur der eigene Temp-Ordner.
pruefen.LOKAL_EINSTELLUNG = Path(tempfile.mkdtemp(prefix="riegel_test_lokal_")) / "lokal.yaml"


def tearDownModule():
    """AP-SEC13b Teil C1: den Temp-Ordner der lokalen Einstellung nach dem Lauf löschen."""
    shutil.rmtree(pruefen.LOKAL_EINSTELLUNG.parent, ignore_errors=True)


sprache.setzen("de")   # LANG ist hier leer (leer = Englisch); die Tests prüfen deutsche Texte

HEUTE = "2000-01-02"


def fund(**kw):
    f = {"repo": "app", "werkzeug": "zizmor", "regel": "zizmor/unpinned-uses", "datei": ".github/workflows/a.yml",
         "zeile": 5, "schwere": "hoch", "text": "x", "paket": None, "version": None, "festgelegt": None, "behoben_ab": None}
    f.update(kw)
    return f


class Abgleich(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / ".github").mkdir()
        (self.tmp / "tests").mkdir()
        (self.tmp / "tests" / "t.py").write_text("a = 1\nb = 2\nc = 3\n")
        self.repos = {"app": {"name": "app", "ok": True, "pfad": self.tmp}}
        self.laeufe = {"app": {"status": {w: "PASSED" for w in pruefen.SCANNER}}}

    def liste(self):
        return {"befunde": [
            {"id": "M1", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "Actions",
             "muster": [{"repo": "app", "werkzeug": "zizmor", "regel": "unpinned-uses"}]},
            {"id": "N1", "art": "befund", "schwere": "niedrig", "status": "offen", "titel": "Paket",
             "muster": [{"repo": "app", "werkzeug": "osv-scanner", "paket": "beispiel"}]},
            {"id": "N3", "art": "befund", "schwere": "niedrig", "status": "offen", "titel": "Dependabot",
             "muster": [{"typ": "datei_fehlt", "repo": "app", "datei": ".github/dependabot.yml"}]},
            {"id": "W1", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "Website", "in_code_lauf": False},
            {"id": "A1", "art": "befund", "schwere": "hoch", "status": "akzeptiert", "titel": "akz",
             "begruendung_akzeptiert": "erfunden", "muster": [{"repo": "app", "werkzeug": "opengrep", "regel": "nie"}]},
        ], "kein_befund": [
            {"ort": "Test", "werkzeug": "Betterleaks", "begruendung": "erfunden",
             "muster": [{"repo": "app", "werkzeug": "betterleaks", "datei": "tests/*",
                         "fingerabdruck": [einordnung.fingerabdruck(fund(werkzeug="betterleaks", regel="generic-api-key",
                                                                         datei="tests/t.py", zeile=2), self.repos)]}]},
        ]}

    def test_gefunden_bleibt_offen_und_rest_behoben(self):
        l = self.liste()
        a = pruefen.abgleichen(l, [fund()], self.repos, self.laeufe, HEUTE, "Lauf")
        st = {b["id"]: b["status"] for b in l["befunde"]}
        self.assertEqual(st["M1"], "offen")
        self.assertEqual(st["N1"], "behoben")
        self.assertEqual(st["N3"], "offen")  # dependabot.yml fehlt
        self.assertEqual(st["W1"], "offen")
        self.assertEqual(st["A1"], "akzeptiert")
        self.assertIn("N1", a["behoben"])
        self.assertIn("W1", a["nicht_geprueft"])
        self.assertEqual(a["neu"], [])

    def test_datei_vorhanden_behoben(self):
        (self.tmp / ".github" / "dependabot.yml").write_text("version: 2\n")
        l = self.liste()
        pruefen.abgleichen(l, [], self.repos, self.laeufe, HEUTE, "Lauf")
        self.assertEqual({b["id"]: b["status"] for b in l["befunde"]}["N3"], "behoben")

    def test_nicht_gelaufen_heisst_nicht_behoben(self):
        self.laeufe["app"]["status"]["zizmor"] = "ERROR"
        l = self.liste()
        a = pruefen.abgleichen(l, [], self.repos, self.laeufe, HEUTE, "Lauf")
        self.assertEqual({b["id"]: b["status"] for b in l["befunde"]}["M1"], "offen")
        self.assertIn("M1", a["nicht_geprueft"])

    def test_neu_und_fehlalarm(self):
        l = self.liste()
        f_neu1 = fund(werkzeug="zizmor", regel="zizmor/template-injection", zeile=9)
        f_neu2 = fund(werkzeug="opengrep", regel="yaml.github-actions.security.template-injection", zeile=9)
        f_fa = fund(werkzeug="betterleaks", regel="generic-api-key", datei="tests/t.py", zeile=2)
        a = pruefen.abgleichen(l, [f_neu1, f_neu2, f_fa], self.repos, self.laeufe, HEUTE, "Lauf")
        neu = [b for b in l["befunde"] if b["status"] == "neu"]
        self.assertEqual(len(neu), 1)  # zwei Werkzeuge, gleiche Stelle -> ein Eintrag
        self.assertEqual(neu[0]["id"], "X1")
        self.assertEqual(neu[0]["schwere"], "hoch")
        self.assertEqual(a["fehlalarme"], [("Test", 1)])

    def test_osv_angenommen_ist_hinweis(self):
        l = self.liste()
        f = fund(werkzeug="osv-scanner", regel="GHSA-x", datei="req.txt", paket="anders", version="1.0",
                 festgelegt=False, schwere="hinweis")
        pruefen.abgleichen(l, [f], self.repos, self.laeufe, HEUTE, "Lauf")
        neu = [b for b in l["befunde"] if b["status"] == "neu"][0]
        self.assertEqual(neu["art"], "hinweis")
        self.assertIn("Version nicht festgelegt", neu["titel"])
        self.assertEqual(neu["baustein"], "abhaengigkeit_angenommen")

    def test_wieder_aufgetaucht(self):
        l = self.liste()
        l["befunde"][0]["status"] = "behoben"
        a = pruefen.abgleichen(l, [fund()], self.repos, self.laeufe, HEUTE, "Lauf")
        self.assertEqual(l["befunde"][0]["status"], "offen")
        self.assertIn("M1", a["neu"])

    def test_extern_bestaetigt_bleibt_behoben(self):
        """AP-SEC12b Teil F3: extern bestätigt (Konsole) zählt wie behoben, auch wenn das Werkzeug die Stelle weiter sieht."""
        l = self.liste()
        l["befunde"][0].update(status="behoben", behoben_am="1999-12-30",
                               extern_bestaetigt={"beleg": "Einschränkung in der Konsole des Anbieters (erfunden)", "datum": "1999-12-30"})
        a = pruefen.abgleichen(l, [fund()], self.repos, self.laeufe, HEUTE, "Lauf")
        self.assertEqual(l["befunde"][0]["status"], "behoben")
        self.assertEqual(a["extern_bestaetigt"], ["M1"])
        self.assertNotIn("M1", a["neu"])
        self.assertEqual(pruefen.note_kurz([l["befunde"][0]])[0], "A")
        d = pruefen.fuer_vorlage(l["befunde"][0])
        self.assertIn("(extern bestätigt)", d["titel"])
        self.assertIn("Extern bestätigt am 30.12.1999", d["wie_behoben"])
        # Pflichtfelder: ohne Beleg oder Datum gilt es nicht, der Befund wird wieder offen
        for kaputt in ({"beleg": "", "datum": "1999-12-30"}, {"beleg": "Konsole des Anbieters, erfunden", "datum": "gestern"}):
            l = self.liste()
            l["befunde"][0].update(status="behoben", extern_bestaetigt=kaputt)
            pruefen.abgleichen(l, [fund()], self.repos, self.laeufe, HEUTE, "Lauf")
            self.assertEqual(l["befunde"][0]["status"], "offen", kaputt)

    def test_extern_bestaetigt_aufruf(self):
        import io
        import json
        import shutil
        from contextlib import redirect_stderr, redirect_stdout
        name = "probe-extern"
        ordner = pruefen.BASIS / "berichte" / name
        ordner.mkdir(parents=True, exist_ok=True)
        try:
            (ordner / "befunde.json").write_text(json.dumps(self.liste()))
            o = io.StringIO()
            with redirect_stdout(o), redirect_stderr(o):
                rc_ohne = pruefen.main([name, "--extern-bestaetigt", "M1", "kurz", "04.12.2026", "--sprache", "de"])
                rc_datum = pruefen.main([name, "--extern-bestaetigt", "M1", "Konsole des Anbieters (erfunden)", "morgen", "--sprache", "de"])
                rc = pruefen.main([name, "--extern-bestaetigt", "M1", "Konsole des Anbieters (erfunden)", "04.12.2026", "--sprache", "de"])
            self.assertEqual((rc_ohne, rc_datum, rc), (5, 5, 0), o.getvalue())
            b = json.loads((ordner / "befunde.json").read_text())["befunde"][0]
            self.assertEqual((b["status"], b["behoben_am"]), ("behoben", "2026-12-04"))
            self.assertEqual(b["extern_bestaetigt"], {"beleg": "Konsole des Anbieters (erfunden)", "datum": "2026-12-04"})
        finally:
            shutil.rmtree(ordner, ignore_errors=True)

    def test_note(self):
        bs = [{"art": "befund", "status": "offen", "schwere": "mittel"}] * 3
        self.assertEqual(pruefen.note_kurz(bs)[0], "B")
        self.assertEqual(pruefen.note_kurz(bs[:2])[0], "A")
        self.assertEqual(pruefen.note_kurz([{"art": "befund", "status": "offen", "schwere": "kritisch"}])[0], "D")
        self.assertEqual(pruefen.note_kurz([{"art": "befund", "status": "akzeptiert", "schwere": "kritisch"}])[0], "A")


class AussenUndApp(unittest.TestCase):
    """AP-SEC4b: Abgleich fuer Websites, Server und App (nur erfundene Ziele, RFC 2606)."""

    def liste(self):
        return {"befunde": [
            {"id": "M3", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "Mail",
             "muster": [{"repo": "aussen:example.com", "werkzeug": "dns-dmarc"},
                        {"repo": "aussen:example.org", "werkzeug": "dns-dmarc"}]},
            {"id": "N5", "art": "befund", "schwere": "niedrig", "status": "offen", "titel": "CAA",
             "muster": [{"repo": "aussen:example.com", "werkzeug": "dns-caa"}]},
            {"id": "N7", "art": "befund", "schwere": "niedrig", "status": "offen", "titel": "Empfaenger",
             "muster": [{"repo": "app:bundle", "werkzeug": "mobsf", "regel": "^manifest-", "datei": "*Empfaenger*"}]},
            {"id": "M4", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "Logik", "pruefung": "code-ki"},
            {"id": "N6", "art": "befund", "schwere": "niedrig", "status": "offen", "titel": "Konto", "pruefung": "konto"},
        ], "kein_befund": [
            {"ort": "BREACH", "werkzeug": "testssl", "begruendung": "erfunden",
             "muster": [{"repo": "aussen:example.com", "werkzeug": "testssl", "regel": "^tls-BREACH$"}]},
        ]}

    def af(self, ziel, werkzeug, regel, schwere="mittel"):
        return fund(repo=f"aussen:{ziel}", werkzeug=werkzeug, regel=regel, datei=ziel, zeile=None, schwere=schwere, text="t")

    def test_teilweise_behoben_bleibt_offen(self):
        l = self.liste()
        laeufe = {"aussen:example.com": {"status": {"dns-dmarc": "PASSED", "dns-caa": "PASSED", "testssl": "FAILED"}},
                  "aussen:example.org": {"status": {"dns-dmarc": "FAILED"}}}
        funde = [self.af("example.org", "dns-dmarc", "dmarc-p-none"), self.af("example.com", "testssl", "tls-BREACH")]
        a = pruefen.abgleichen(l, funde, {}, laeufe, HEUTE, "Lauf")
        st = {b["id"]: b["status"] for b in l["befunde"]}
        self.assertEqual(st["M3"], "offen")
        self.assertEqual(st["N5"], "behoben")
        self.assertEqual(a["neu"], [])           # BREACH ist bekannter Fehlalarm
        self.assertEqual(a["braucht_ki"], ["M4"])
        self.assertEqual(a["braucht_konto"], ["N6"])
        self.assertIn("N7", a["nicht_geprueft"])  # App nicht gelaufen

    def test_fehler_heisst_nicht_behoben(self):
        l = self.liste()
        laeufe = {"aussen:example.com": {"status": {"dns-dmarc": "FEHLER", "dns-caa": "FEHLER"}},
                  "aussen:example.org": {"status": {"dns-dmarc": "PASSED"}}}
        a = pruefen.abgleichen(l, [], {}, laeufe, HEUTE, "Lauf")
        st = {b["id"]: b["status"] for b in l["befunde"]}
        self.assertEqual(st["M3"], "offen")
        self.assertEqual(st["N5"], "offen")
        self.assertEqual(a["behoben"], [])

    def test_app_behoben_und_neu(self):
        l = self.liste()
        laeufe = {"app:bundle": {"status": {"mobsf": "FAILED", "betterleaks-bundle": "PASSED"}}}
        funde = [fund(repo="app:bundle", werkzeug="mobsf", regel="manifest-app_is_debuggable", datei="AndroidManifest.xml",
                      zeile=None, schwere="mittel", text="Debug an")]
        a = pruefen.abgleichen(l, funde, {}, laeufe, HEUTE, "Lauf")
        st = {b["id"]: b["status"] for b in l["befunde"]}
        self.assertEqual(st["N7"], "behoben")
        self.assertEqual(len(a["neu"]), 1)
        neu = l["befunde"][-1]
        self.assertTrue(neu["titel"].startswith("Android-App: "))
        self.assertTrue(neu["ort"].startswith("Android-App (Release-Datei)"))

    def test_gleicher_tag_heisst_weiter_offen(self):
        l = {"befunde": [{"id": "M1", "status": "neu", "erstmals": HEUTE, "schwere": "mittel", "art": "befund",
                          "muster": [{"repo": "app:bundle", "werkzeug": "mobsf", "regel": "^x$"}]},
                         {"id": "M2", "status": "neu", "erstmals": "2000-01-01", "schwere": "mittel", "art": "befund",
                          "muster": [{"repo": "app:bundle", "werkzeug": "mobsf", "regel": "^x$"}]}], "kein_befund": []}
        laeufe = {"app:bundle": {"status": {"mobsf": "FAILED"}}}
        funde = [fund(repo="app:bundle", werkzeug="mobsf", regel="x", datei="a", zeile=None, schwere="mittel", text="t")]
        a = pruefen.abgleichen(l, funde, {}, laeufe, HEUTE, "Lauf")
        st = {b["id"]: b["status"] for b in l["befunde"]}
        self.assertEqual((st["M1"], st["M2"]), ("offen", "offen"))   # AP-SEC10a A1
        self.assertEqual((a["neu"], a["weiter_offen"]), ([], ["M1", "M2"]))
        self.assertIn("heute", pruefen.status_text("offen", HEUTE, HEUTE))
        self.assertNotIn("heute", pruefen.status_text("offen", "2000-01-01", HEUTE))

    def test_ios_funde_heissen_iphone(self):
        l = self.liste()
        laeufe = {"app:ios": {"status": {"mobsf-ios": "FAILED"}}}
        funde = [fund(repo="app:ios", werkzeug="mobsf-ios", regel="ats-alles-erlaubt", datei="Info.plist",
                      zeile=None, schwere="mittel", text="ATS aus")]
        pruefen.abgleichen(l, funde, {}, laeufe, HEUTE, "Lauf")
        neu = l["befunde"][-1]
        self.assertTrue(neu["titel"].startswith("iPhone-App: "))
        self.assertTrue(neu["ort"].startswith("iPhone-App (Release-Datei)"))
        self.assertTrue(pruefen.abgedeckt(neu["muster"][0], {}, laeufe))

    def test_code_repo_namens_app_bleibt_code(self):
        repos = {"app": {"name": "app", "ok": True, "pfad": Path("/nicht/da")}}
        laeufe = {"app": {"status": {w: "PASSED" for w in pruefen.SCANNER}}}
        self.assertTrue(pruefen.abgedeckt({"repo": "app", "werkzeug": "zizmor"}, repos, laeufe))
        self.assertFalse(pruefen.abgedeckt({"repo": "app:bundle", "werkzeug": "mobsf"}, repos, laeufe))


class AussenJeDomain(unittest.TestCase):
    """AP-SEC12b F2: Außen-Befunde werden je Domain geführt (Domain im Fingerabdruck und im Stand je Ziel).
    Nur erfundene Domains."""

    D1, D2 = "beispiel-eins.example", "beispiel-zwei.example"

    def af(self, ziel, regel="dmarc-p-none", werkzeug="dns-dmarc"):
        return fund(repo=f"aussen:{ziel}", werkzeug=werkzeug, regel=regel, datei=ziel, zeile=None, schwere="mittel", text="t")

    def laeufe(self, **st):
        return {f"aussen:{z}": {"status": {"dns-dmarc": s}} for z, s in ((self.D1, st.get("d1", "PASSED")), (self.D2, st.get("d2", "PASSED")))}

    def tearDown(self):
        sprache.setzen("de")

    def test_neue_karten_je_domain_und_nachkontrolle(self):
        l = {"befunde": [], "kein_befund": []}
        a = pruefen.abgleichen(l, [self.af(self.D1), self.af(self.D2)], {}, self.laeufe(d1="FAILED", d2="FAILED"), HEUTE, "Lauf 1")
        self.assertEqual(len(a["neu"]), 2)
        karte = {b["ziel"]: b for b in l["befunde"]}
        self.assertEqual(karte[self.D1]["stellen_fp"], [f"aussen|{self.D1}|dns-dmarc|dmarc-p-none"])
        self.assertEqual(karte[self.D2]["stellen_fp"], [f"aussen|{self.D2}|dns-dmarc|dmarc-p-none"])
        # Lauf 2: nur noch die zweite Domain hat den Befund
        a = pruefen.abgleichen(l, [self.af(self.D2)], {}, self.laeufe(d1="PASSED", d2="FAILED"), HEUTE, "Lauf 2")
        self.assertEqual(a["behoben"], [karte[self.D1]["id"]])
        self.assertEqual(a["weiter_offen"], [karte[self.D2]["id"]])
        self.assertEqual(a["neu"], [])
        self.assertEqual((karte[self.D1]["status"], karte[self.D2]["status"]), ("behoben", "offen"))

    def hand_karte(self, muster=None):
        return {"befunde": [{"id": "M3", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "Mail",
                             "muster": muster or [{"repo": f"aussen:{self.D1}", "werkzeug": "dns-dmarc"},
                                                  {"repo": f"aussen:{self.D2}", "werkzeug": "dns-dmarc"}]}], "kein_befund": []}

    def test_alte_karte_fuer_zwei_domains(self):
        """Ältere Hand-Karte (ohne Stand je Ziel) für zwei Domains: eine behoben, eine offen."""
        l = self.hand_karte()
        b = l["befunde"][0]
        a = pruefen.abgleichen(l, [self.af(self.D2)], {}, self.laeufe(d1="PASSED", d2="FAILED"), HEUTE, "Lauf 2")
        self.assertEqual(b["status"], "offen")
        self.assertEqual(a["weiter_offen"], ["M3"])
        self.assertEqual(a["behoben"], [])
        self.assertEqual(a["stellen_behoben"], [("M3", self.D1)])
        self.assertEqual(a["stellen_offen"], [("M3", self.D2)])
        self.assertEqual(b["stellen_stand"], {self.D1: "behoben", self.D2: "offen"})
        self.assertEqual(b["stellen_fp"], [f"aussen|{self.D2}|dns-dmarc|dmarc-p-none"])
        self.assertIn(f"behoben erkannt für `{self.D1}`", b["verlauf"][-1]["ereignis"])
        self.assertEqual(pruefen.behoben_ids(a), [f"M3 ({self.D1})"])
        self.assertEqual(pruefen.T("bericht.anhang.stelle_behoben", id="M3", behoben=f"`{self.D1}`", offen=f"`{self.D2}`"),
                         f"M3 behoben für `{self.D1}`, weiter offen für `{self.D2}`")
        sprache.setzen("en")
        self.assertEqual(pruefen.T("weitergabe.stelle_behoben", id="M3", titel="Mail", behoben="a", offen="b"),
                         "- **M3** Mail: fixed for a; still open for b")
        sprache.setzen("de")
        # Lauf 3: gleicher Stand, nichts Neues je Domain
        a = pruefen.abgleichen(l, [self.af(self.D2)], {}, self.laeufe(d1="PASSED", d2="FAILED"), HEUTE, "Lauf 3")
        self.assertNotIn("stellen_behoben", a)
        # Lauf 4: auch die zweite Domain behoben, ganze Karte behoben
        a = pruefen.abgleichen(l, [], {}, self.laeufe(), HEUTE, "Lauf 4")
        self.assertEqual((a["behoben"], b["status"]), (["M3"], "behoben"))
        self.assertNotIn("stellen_behoben", a)

    def test_ausfall_heisst_nicht_behoben_je_domain(self):
        l = self.hand_karte()
        a = pruefen.abgleichen(l, [self.af(self.D2)], {}, self.laeufe(d1="FEHLER", d2="FAILED"), HEUTE, "Lauf")
        self.assertNotIn("stellen_behoben", a)
        self.assertEqual(l["befunde"][0]["stellen_stand"], {self.D2: "offen"})

    def test_muster_ohne_domain(self):
        """Hand-Muster ohne repo (gilt für alle Ziele): Stand je Domain aus den Funden."""
        l = self.hand_karte([{"werkzeug": "dns-dmarc", "regel": "^dmarc-"}])
        pruefen.abgleichen(l, [self.af(self.D1), self.af(self.D2)], {}, self.laeufe(d1="FAILED", d2="FAILED"), HEUTE, "Lauf 1")
        self.assertEqual(l["befunde"][0]["stellen_stand"], {self.D1: "offen", self.D2: "offen"})
        a = pruefen.abgleichen(l, [self.af(self.D2)], {}, self.laeufe(d1="PASSED", d2="FAILED"), HEUTE, "Lauf 2")
        self.assertEqual((a["stellen_behoben"], a["weiter_offen"]), ([("M3", self.D1)], ["M3"]))

    def test_akzeptiert_alt_bleibt_neue_domain_neu_pruefen(self):
        l = self.hand_karte([{"werkzeug": "dns-dmarc"}])
        b = l["befunde"][0]
        b.update(status="akzeptiert", akzeptiert_fp=[])   # akzeptiert vor AP-SEC12b: ohne Ziel im Fingerabdruck
        a = pruefen.abgleichen(l, [self.af(self.D1)], {}, self.laeufe(d1="FAILED"), HEUTE, "Lauf 1")
        self.assertEqual((b["status"], a["neu_pruefen"]), ("akzeptiert", []))
        self.assertEqual(b["akzeptiert_fp"], [f"aussen|{self.D1}|dns-dmarc|dmarc-p-none"])
        a = pruefen.abgleichen(l, [self.af(self.D1), self.af(self.D2)], {}, self.laeufe(d1="FAILED", d2="FAILED"), HEUTE, "Lauf 2")
        self.assertEqual((b["status"], a["neu_pruefen"]), ("offen", ["M3"]))   # neue Domain: Begründung gilt dafür nicht


class Dependabot(unittest.TestCase):
    """AP-SEC9g2 Teil D1: zizmor zusätzlich auf .github/dependabot.yml (Wartezeit vor neuen Versionen)."""

    OHNE_WARTEZEIT = "version: 2\nupdates:\n  - package-ecosystem: \"pip\"\n    directory: \"/\"\n    schedule:\n      interval: \"weekly\"\n"
    MIT_WARTEZEIT = OHNE_WARTEZEIT + "    cooldown:\n      default-days: 7\n"

    def ordner(self, inhalt):
        tmp = Path(tempfile.mkdtemp())
        if inhalt is not None:
            (tmp / ".github").mkdir()
            (tmp / ".github" / "dependabot.yml").write_text(inhalt, encoding="utf-8")
        return {"name": "app", "ok": True, "pfad": tmp}

    def test_ohne_datei_kein_lauf(self):
        self.assertEqual(pruefen.dependabot_laufen(self.ordner(None), dict(os.environ)), (None, []))

    @unittest.skipUnless((pruefen.BIN / "zizmor").exists(), "zizmor nicht eingerichtet")
    def test_fehlende_wartezeit_wird_gemeldet(self):
        st, funde = pruefen.dependabot_laufen(self.ordner(self.OHNE_WARTEZEIT), pruefen.umgebung())
        self.assertEqual(st, "FAILED")
        f = [x for x in funde if x["regel"] == "zizmor/dependabot-cooldown"]
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["werkzeug"], f[0]["datei"], f[0]["schwere"]), ("zizmor", ".github/dependabot.yml", "mittel"))
        self.assertEqual(f[0]["zeile"], 3)

    @unittest.skipUnless((pruefen.BIN / "zizmor").exists(), "zizmor nicht eingerichtet")
    def test_mit_wartezeit_ohne_fund(self):
        st, funde = pruefen.dependabot_laufen(self.ordner(self.MIT_WARTEZEIT), pruefen.umgebung())
        self.assertEqual([x for x in funde if x["regel"] == "zizmor/dependabot-cooldown"], [])
        self.assertIn(st, ("PASSED", "FAILED"))

    def test_ausfall_ist_fehler(self):
        prog = Path(tempfile.mkdtemp()) / "zizmor"
        prog.write_text("#!/bin/sh\necho kaputt >&2\nexit 2\n")
        prog.chmod(0o700)
        st, _ = pruefen.dependabot_laufen(self.ordner(self.OHNE_WARTEZEIT), dict(os.environ), programm=prog)
        self.assertEqual(st, "FEHLER")

    def test_alter_befund_kommt_wieder(self):
        """Alter Befund (früher Opengrep, Semgrep-Regel) passt jetzt auch auf den zizmor-Fund."""
        repo = self.ordner(self.OHNE_WARTEZEIT)
        f = fund(regel="zizmor/dependabot-cooldown", datei=".github/dependabot.yml", zeile=3, schwere="mittel")
        l = {"befunde": [{"id": "X1", "status": "offen", "schwere": "mittel", "art": "befund", "erstmals": "2000-01-01",
                          "muster": [{"repo": "app", "werkzeug": "opengrep", "regel": "dependabot-missing-cooldown", "datei": ".github/dependabot.yml"},
                                     {"repo": "app", "werkzeug": "zizmor", "regel": "^zizmor/dependabot-cooldown$", "datei": ".github/dependabot.yml"}]}],
             "kein_befund": []}
        laeufe = {"app": {"status": {w: "PASSED" for w in pruefen.SCANNER} | {"zizmor": "FAILED"}}}
        a = pruefen.abgleichen(l, [f], {"app": repo}, laeufe, HEUTE, "Lauf")
        self.assertEqual(l["befunde"][0]["status"], "offen")
        self.assertEqual(a["weiter_offen"], ["X1"])
        self.assertEqual(a["neu"], [])

    def test_zizmor_ausgabe_lesen(self):
        daten = [{"ident": "dependabot-cooldown", "desc": "insufficient cooldown", "determinations": {"severity": "Medium"},
                  "locations": [{"symbolic": {"kind": "Primary"}, "concrete": {"location": {"start_point": {"row": 2}, "end_point": {"row": 5}}}}]}]
        f = pruefen.zizmor_funde_lesen(daten, "app", ".github/dependabot.yml")[0]
        self.assertEqual((f["regel"], f["zeile"], f["zeile_ende"], f["schwere"]), ("zizmor/dependabot-cooldown", 3, 6, "mittel"))


class BelegtZettel(unittest.TestCase):
    """AP-SEC12a Teil A: Belegt-Zettel nur mit ausdrücklicher Einstellung, sonst keine Datei und keine Meldung."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.meldungen = []
        self._alt = pruefen.meldung, pruefen.time.sleep
        pruefen.meldung = self.meldungen.append
        pruefen.time.sleep = lambda s: None

    def tearDown(self):
        pruefen.meldung, pruefen.time.sleep = self._alt

    def test_ohne_einstellung_nichts(self):
        self.assertIsNone(pruefen.belegt_ordner_waehlen(None, {}))
        b = pruefen.Belegt(pruefen.belegt_ordner_waehlen(None, {}), "riegel", "pruefen x", 30)
        b.belegen()
        b.freigeben()
        self.assertEqual(self.meldungen, [])
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_kein_standardpfad_im_code(self):
        for datei in (Path(pruefen.__file__), pruefen.BASIS / "plugins" / "app" / "lauftest_mobsf.py"):
            text = datei.read_text(encoding="utf-8")
            self.assertNotIn('"Projekte"', text, datei)
            self.assertNotIn("'Projekte'", text, datei)

    def test_lokale_einstellung(self):
        lokal = self.tmp / "lokal.yaml"
        self.assertEqual(pruefen.lokale_einstellung(lokal), {})            # fehlt: leer
        lokal.write_text(f"belegt_ordner: {self.tmp}\n")
        self.assertEqual(pruefen.belegt_ordner_waehlen(None, pruefen.lokale_einstellung(lokal)), self.tmp)
        self.assertEqual(pruefen.belegt_ordner_waehlen(self.tmp / "b", {"belegt_ordner": "/x"}), self.tmp / "b")   # Option zuerst
        lokal.write_text("belegt_ordner: [\n")
        with self.assertRaises(SystemExit):
            pruefen.lokale_einstellung(lokal)

    def test_kommentarzeilen_sind_kein_eintrag(self):
        # AP-SEC13a: ein Kopf mit Kommentaren in Zettel oder Warteliste blockiert nicht (erfundene Zeilen)
        (self.tmp / "mac_belegt.txt").write_text("# Belegt-Zettel. Eine Zeile je Lauf:\n")
        (self.tmp / "mac_warteliste.txt").write_text("# Warteliste. Nur eigene Zeilen aendern.\n  # eingerueckt\n\n")
        b = pruefen.Belegt(self.tmp, "riegel", "pruefen x", 30)
        alt = pruefen.time.sleep
        pruefen.time.sleep = lambda s: None
        try:
            b.belegen()
        finally:
            pruefen.time.sleep = alt
        zeilen = (self.tmp / "mac_belegt.txt").read_text().splitlines()
        self.assertEqual(len(zeilen), 2)
        self.assertTrue(zeilen[1].startswith("riegel | pruefen x | Code-Prüfung"), zeilen)
        self.assertEqual(len((self.tmp / "mac_warteliste.txt").read_text().splitlines()), 3)   # nichts angehängt
        b.freigeben()
        self.assertEqual((self.tmp / "mac_belegt.txt").read_text(), "# Belegt-Zettel. Eine Zeile je Lauf:\n")

    def test_mit_einstellung_wie_bisher(self):
        b = pruefen.Belegt(self.tmp, "riegel", "pruefen x", 30)
        b.belegen()                                                         # Datei fehlt: Meldung, kein Eintrag, keine Datei
        self.assertTrue(any("nicht gefunden" in m for m in self.meldungen), self.meldungen)
        self.assertFalse((self.tmp / "mac_belegt.txt").exists())
        (self.tmp / "mac_belegt.txt").write_text("")
        b.belegen()
        zeilen = (self.tmp / "mac_belegt.txt").read_text().splitlines()
        self.assertEqual(len(zeilen), 1)
        self.assertTrue(zeilen[0].startswith("riegel | pruefen x | Code-Prüfung"), zeilen)
        b.freigeben()
        self.assertEqual((self.tmp / "mac_belegt.txt").read_text(), "")



class BelegtEigeneSitzung(unittest.TestCase):
    """AP-SEC14e Teil B: Eintrag eines Vorfahren gilt als eigen. Nur erfundene PIDs, nie der echte Zettel."""

    EIGEN, VATER, OPA, FREMD, TOT = 50001, 50002, 50003, 60001, 70001

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="riegel_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        alt = pruefen.meldung, pruefen.time.sleep, pruefen.os.getpid, pruefen.Belegt.__dict__["_eltern"], pruefen.Belegt.__dict__["_lebt"]
        self.addCleanup(self._zurueck, alt)
        pruefen.meldung = lambda m: None
        pruefen.time.sleep = lambda s: None
        pruefen.os.getpid = lambda: self.EIGEN
        kette = {self.EIGEN: self.VATER, self.VATER: self.OPA, self.OPA: 1, self.FREMD: 1}
        pruefen.Belegt._eltern = staticmethod(lambda pid: kette.get(pid))
        pruefen.Belegt._lebt = staticmethod(lambda pid: pid != self.TOT)
        (self.tmp / "mac_warteliste.txt").write_text("")

    @staticmethod
    def _zurueck(alt):
        pruefen.meldung, pruefen.time.sleep, pruefen.os.getpid, pruefen.Belegt._eltern, pruefen.Belegt._lebt = alt

    def _zettel(self, pid, projekt="demo"):
        z = f"{projekt} | AP-X | Lauf (Ende ca. 23:59) | Start 2000-01-01 00:00 | PID {pid}"
        (self.tmp / "mac_belegt.txt").write_text(z + "\n")
        return z

    def test_vorfahre_ist_eigen(self):
        z = self._zettel(self.OPA)
        b = pruefen.Belegt(self.tmp, "demo", "pruefen x", 30)
        b.belegen()
        zeilen = (self.tmp / "mac_belegt.txt").read_text().splitlines()
        self.assertEqual(zeilen[0], z)                                    # fremder Eintrag bleibt stehen
        self.assertEqual(len(zeilen), 2)
        self.assertEqual((self.tmp / "mac_warteliste.txt").read_text(), "")   # keine Warteliste
        b.freigeben()
        self.assertEqual((self.tmp / "mac_belegt.txt").read_text().splitlines(), [z])

    def test_vorfahre_mit_wer(self):
        self._zettel(self.VATER, "demo")
        pruefen.Belegt(self.tmp, "demo", "pruefen x", 30, wer="demo").belegen()
        self._zettel(self.VATER, "anders")
        with self.assertRaises(SystemExit):
            pruefen.Belegt(self.tmp, "demo", "pruefen x", 30, wer="demo").belegen()
        self.assertEqual(len((self.tmp / "mac_warteliste.txt").read_text().splitlines()), 1)

    def test_nicht_verwandt_lebt(self):
        z = self._zettel(self.FREMD)
        with self.assertRaises(SystemExit):
            pruefen.Belegt(self.tmp, "demo", "pruefen x", 30).belegen()
        self.assertEqual((self.tmp / "mac_belegt.txt").read_text().splitlines(), [z])
        self.assertEqual(len((self.tmp / "mac_warteliste.txt").read_text().splitlines()), 1)

    def test_toter_prozess(self):
        self._zettel(self.TOT)
        b = pruefen.Belegt(self.tmp, "demo", "pruefen x", 30)
        b.belegen()
        self.assertEqual(len((self.tmp / "mac_belegt.txt").read_text().splitlines()), 2)
        self.assertEqual((self.tmp / "mac_warteliste.txt").read_text(), "")
        b.freigeben()


def osv_fund(**kw):
    f = fund(repo="demo", werkzeug="osv-scanner", regel="OSV-2000-1", datei="proben/beispiele/requirements.txt", zeile=None,
             schwere="mittel", paket="erfunden-paket", version="1.0", festgelegt=True)
    f.update(kw)
    return f


class AuslassenUndZusammenlegen(unittest.TestCase):
    """AP-SEC14b Teil C (Ordner nur für die Abhängigkeitsprüfung ausgelassen) und Teil D3 (Repo-Name ohne Groß/Klein). Nur erfundene Daten."""

    AUSLASSEN = {"demo": [{"pfad": "proben/beispiele", "grund": "Beispiele, werden nie installiert"}]}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repos = {"demo": {"name": "demo", "ok": True, "pfad": self.tmp}}
        self.laeufe = {"demo": {"status": {w: "PASSED" for w in pruefen.SCANNER}}}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def karte(self, i, werkzeug="osv-scanner", datei="proben/beispiele/requirements.txt", status="offen", repo="demo", **kw):
        m = {"repo": repo, "werkzeug": werkzeug, "datei": datei}
        if werkzeug == "osv-scanner":
            m["paket"] = "erfunden-paket"
        k = {"id": i, "art": "befund", "schwere": "mittel", "status": status, "titel": "t", "repo": repo, "muster": [m]}
        k.update(kw)
        return k

    # ---- Konfiguration lesen
    def test_auslassen_lesen_ok_und_klein_geschrieben(self):
        a = pruefen.auslassen_lesen({"repos": [{"name": "Demo", "abhaengigkeiten_auslassen": [{"pfad": "proben/beispiele/", "grund": "weil"}]}, {"name": "x"}]})
        self.assertEqual(a, {"demo": [{"pfad": "proben/beispiele", "grund": "weil"}]})
        self.assertEqual(pruefen.auslassen_lesen({"repos": [{"name": "x"}]}), {})

    def test_auslassen_ohne_grund_bricht_ab(self):
        for e in ({"pfad": "a/b"}, {"pfad": "a/b", "grund": "  "}):
            with self.assertRaises(SystemExit) as c:
                pruefen.auslassen_lesen({"repos": [{"name": "demo", "abhaengigkeiten_auslassen": [e]}]})
            self.assertIn("a/b", str(c.exception))
            self.assertIn("demo", str(c.exception))

    def test_auslassen_pfad_muss_im_baum_liegen(self):
        for pfad in ("/etc", "../aussen", "a/../../b", ""):
            with self.assertRaises(SystemExit):
                pruefen.auslassen_lesen({"repos": [{"name": "demo", "abhaengigkeiten_auslassen": [{"pfad": pfad, "grund": "g"}]}]})
        with self.assertRaises(SystemExit):   # keine Liste
            pruefen.auslassen_lesen({"repos": [{"name": "demo", "abhaengigkeiten_auslassen": "a/b"}]})

    # ---- AP-SEC14c: Kommandozeile verliert die Regeln der Einstellungsdatei nicht
    def test_cli_repo_uebernimmt_auslassen_und_ausschluss(self):
        konf = [{"name": "demo-repo", "ordner": str(self.tmp), "ausschluss": ["probe/x"],
                 "abhaengigkeiten_auslassen": [{"pfad": "a/b", "grund": "g"}]}]
        # gleicher Ordner, anderer Name (Ordnername wie im echten Lauf)
        neu, felder = pruefen.cli_repo_ergaenzen({"name": "Anders", "ordner": str(self.tmp)}, konf)
        self.assertEqual(felder, ["abhaengigkeiten_auslassen", "ausschluss"])
        self.assertEqual(neu["name"], "Anders")
        self.assertEqual(neu["abhaengigkeiten_auslassen"], konf[0]["abhaengigkeiten_auslassen"])
        self.assertEqual(neu["ausschluss"], ["probe/x"])
        # gleicher Name ohne Groß- und Kleinschreibung, anderer Ordner; --ausschluss der Kommandozeile gewinnt
        neu, felder = pruefen.cli_repo_ergaenzen({"name": "Demo-Repo", "ordner": "/gibt/es/nicht", "ausschluss": ["eigen"]}, konf)
        self.assertEqual(felder, ["abhaengigkeiten_auslassen"])
        self.assertEqual(neu["ausschluss"], ["eigen"])

    def test_cli_repo_git_gleiche_adresse(self):
        konf = [{"name": "x", "git": "https://git.example.org/a/b.git", "abhaengigkeiten_auslassen": [{"pfad": "t", "grund": "g"}]}]
        neu, felder = pruefen.cli_repo_ergaenzen({"name": "b", "git": "https://git.example.org/a/b"}, konf)
        self.assertEqual(felder, ["abhaengigkeiten_auslassen"])
        self.assertIn("abhaengigkeiten_auslassen", neu)
        self.assertNotIn("ausschluss", neu)   # --git kennt keinen Ausschluss

    def test_cli_repo_anderes_repo_bleibt_unveraendert(self):
        konf = [{"name": "demo", "ordner": str(self.tmp), "abhaengigkeiten_auslassen": [{"pfad": "t", "grund": "g"}]}]
        cli = {"name": "ganz-anders", "ordner": "/gibt/es/nicht"}
        neu, felder = pruefen.cli_repo_ergaenzen(cli, konf)
        self.assertEqual((neu, felder), (cli, []))
        self.assertEqual(pruefen.cli_repo_ergaenzen(cli, None), (cli, []))

    # ---- AP-SEC14c: Selbstkontrolle „Ausschluss nicht wirksam“
    def test_unwirksam_wenn_osv_trotzdem_liest(self):
        laeufe = {"Demo": {"abhaengigkeiten": [{"pfad": "proben/beispiele/package-lock.json"}, {"pfad": "requirements.txt"}]}}
        self.assertEqual(pruefen.ausschluss_unwirksam(laeufe, [], self.AUSLASSEN), [("Demo", "proben/beispiele/package-lock.json")])

    def test_unwirksam_auch_bei_fund_von_guarddog(self):
        f = {"repo": "demo", "werkzeug": "guarddog", "datei": "proben/beispiele/requirements.txt"}
        self.assertEqual(pruefen.ausschluss_unwirksam({}, [f], self.AUSLASSEN), [("demo", "proben/beispiele/requirements.txt")])
        for anders in ({"werkzeug": "opengrep"}, {"datei": "src/app.py"}, {"repo": "anderes"}):   # Opengrep, andere Stelle, anderes Repo: kein Fall
            self.assertEqual(pruefen.ausschluss_unwirksam({}, [dict(f, **anders)], self.AUSLASSEN), [])

    def test_wirksam_ergibt_keinen_hinweis(self):
        laeufe = {"demo": {"abhaengigkeiten": [{"pfad": "requirements.txt"}, {"pfad": "proben/beispiele2/x.txt"}]}}
        self.assertEqual(pruefen.ausschluss_unwirksam(laeufe, [], self.AUSLASSEN), [])
        self.assertEqual(pruefen.ausschluss_hinweise([]), [])

    def test_hinweis_nennt_ausschluss_nicht_wirksam_und_bricht_nicht_ab(self):
        h = pruefen.ausschluss_hinweise([("demo", "proben/beispiele/package-lock.json")])
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["id"], "L2")
        self.assertIn("Ausschluss nicht wirksam: `demo`: `proben/beispiele/package-lock.json`", h[0]["text"][0])

    def test_ordner_grund_nur_ganze_ordnernamen(self):
        e = self.AUSLASSEN["demo"]
        self.assertEqual(pruefen.ordner_grund("proben/beispiele/requirements.txt", e), "Beispiele, werden nie installiert")
        self.assertEqual(pruefen.ordner_grund("proben/beispiele", e), "Beispiele, werden nie installiert")
        self.assertIsNone(pruefen.ordner_grund("proben/beispiele2/requirements.txt", e))
        self.assertIsNone(pruefen.ordner_grund("proben/requirements.txt", e))
        self.assertIsNone(pruefen.ordner_grund("proben/beispiele/x", []))

    # ---- Abgleich
    def test_osv_in_ausgelassenem_ordner_wird_akzeptiert_nicht_behoben(self):
        l = {"befunde": [self.karte("X6")]}
        a = pruefen.abgleichen(l, [], self.repos, self.laeufe, HEUTE, "Lauf", auslassen=self.AUSLASSEN)
        b = l["befunde"][0]
        self.assertEqual(b["status"], "akzeptiert")
        self.assertIn("Ordner für die Abhängigkeitsprüfung bewusst ausgelassen: Beispiele, werden nie installiert", b["begruendung_akzeptiert"])
        self.assertEqual(a["auslassen_akzeptiert"], ["X6"])
        self.assertNotIn("X6", a["behoben"])
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "A")   # zählt nicht zur Note
        # zweiter Lauf: bleibt akzeptiert, wird nicht doppelt gemeldet
        a2 = pruefen.abgleichen(l, [], self.repos, self.laeufe, HEUTE, "Lauf 2", auslassen=self.AUSLASSEN)
        self.assertEqual(l["befunde"][0]["status"], "akzeptiert")
        self.assertEqual(a2["auslassen_akzeptiert"], [])
        self.assertEqual(len([v for v in l["befunde"][0]["verlauf"]]), 1)

    def test_ohne_auslassen_wird_der_fund_ohne_treffer_behoben(self):
        l = {"befunde": [self.karte("X6")]}
        pruefen.abgleichen(l, [], self.repos, self.laeufe, HEUTE, "Lauf")
        self.assertEqual(l["befunde"][0]["status"], "behoben")

    def test_opengrep_im_ausgelassenen_ordner_bleibt_offen(self):
        """Wie X20: ein Fund eines anderen Werkzeugs gilt nicht als ausgelassen, auch nicht im Ordner."""
        l = {"befunde": [self.karte("X20", werkzeug="opengrep", datei="proben/beispiele/a.py")]}
        a = pruefen.abgleichen(l, [], self.repos, self.laeufe, HEUTE, "Lauf", auslassen=self.AUSLASSEN)
        self.assertEqual(a["auslassen_akzeptiert"], [])
        self.assertNotEqual(l["befunde"][0]["status"], "akzeptiert")
        f = fund(repo="demo", werkzeug="opengrep", regel="x", datei="proben/beispiele/a.py", zeile=3)
        l2 = {"befunde": [self.karte("X20", werkzeug="opengrep", datei="proben/beispiele/a.py")]}
        pruefen.abgleichen(l2, [f], self.repos, self.laeufe, HEUTE, "Lauf", auslassen=self.AUSLASSEN)
        self.assertEqual(l2["befunde"][0]["status"], "offen")

    def test_osv_ausserhalb_des_ordners_bleibt_offen(self):
        f = osv_fund(datei="requirements.txt")
        l = {"befunde": [self.karte("X5", datei="requirements.txt")]}
        pruefen.abgleichen(l, [f], self.repos, self.laeufe, HEUTE, "Lauf", auslassen=self.AUSLASSEN)
        self.assertEqual(l["befunde"][0]["status"], "offen")

    def test_karte_mit_einem_muster_ausserhalb_wird_nicht_akzeptiert(self):
        k = self.karte("X7")
        k["muster"].append({"repo": "demo", "werkzeug": "osv-scanner", "datei": "requirements.txt", "paket": "erfunden-paket"})
        self.assertIsNone(pruefen.muster_ausgelassen(k["muster"], self.AUSLASSEN))

    def test_funde_im_ordner_bleiben_sichtbar_wenn_das_werkzeug_sie_noch_meldet(self):
        """Meldet ein Werkzeug trotz Auslassen etwas (z. B. ein anderes), bleibt die Karte unter der normalen Regel."""
        f = osv_fund()
        l = {"befunde": [self.karte("X6")]}
        pruefen.abgleichen(l, [f], self.repos, self.laeufe, HEUTE, "Lauf", auslassen=self.AUSLASSEN)
        self.assertEqual(l["befunde"][0]["status"], "offen")

    # ---- D3: Groß- und Kleinschreibung
    def test_passt_ohne_gross_und_klein(self):
        self.assertTrue(pruefen.passt({"repo": "Demo", "werkzeug": "osv-scanner"}, osv_fund()))
        self.assertTrue(pruefen.passt({"repo": "demo", "werkzeug": "osv-scanner"}, osv_fund(repo="DEMO")))
        self.assertFalse(pruefen.passt({"repo": "demo2", "werkzeug": "osv-scanner"}, osv_fund()))

    def test_zusammenlegen_aeltere_kennung_bleibt(self):
        l = {"befunde": [self.karte("X2", repo="Demo", status="offen"), self.karte("X1", repo="demo", status="offen")]}
        paare = pruefen.kennungen_zusammenlegen(l, HEUTE, "Lauf")
        self.assertEqual(paare, [("X1", "X2")])
        st = {b["id"]: b for b in l["befunde"]}
        self.assertEqual(st["X1"]["status"], "offen")
        self.assertEqual(st["X2"]["status"], "zusammengelegt")
        self.assertEqual(st["X2"]["zusammengelegt_mit"], "X1")
        self.assertEqual(len(l["befunde"]), 2)   # nichts gelöscht
        self.assertIn("X1", st["X2"]["verlauf"][-1]["ereignis"])
        self.assertEqual(pruefen.kennungen_zusammenlegen(l, HEUTE, "Lauf"), [])   # ein zweiter Lauf ändert nichts

    def test_zusammenlegen_nicht_bei_verschiedenem_stand_oder_gleicher_schreibung(self):
        l = {"befunde": [self.karte("X1", repo="demo", status="akzeptiert"), self.karte("X2", repo="Demo", status="offen")]}
        self.assertEqual(pruefen.kennungen_zusammenlegen(l, HEUTE, "Lauf"), [])
        l = {"befunde": [self.karte("X1", repo="demo"), self.karte("X2", repo="demo")]}
        self.assertEqual(pruefen.kennungen_zusammenlegen(l, HEUTE, "Lauf"), [])

    def test_zusammengelegte_karte_nimmt_nicht_mehr_am_abgleich_teil(self):
        l = {"befunde": [self.karte("X1", repo="demo"), self.karte("X2", repo="Demo")]}
        pruefen.kennungen_zusammenlegen(l, HEUTE, "Lauf")
        a = pruefen.abgleichen(l, [osv_fund()], self.repos, self.laeufe, HEUTE, "Lauf")
        st = {b["id"]: b["status"] for b in l["befunde"]}
        self.assertEqual(st, {"X1": "offen", "X2": "zusammengelegt"})
        self.assertEqual(a["neu"], [])
        self.assertNotIn("X2", a["behoben"])

    def test_neuer_fund_in_anderer_schreibung_legt_keine_zweite_karte_an(self):
        l = {"befunde": [self.karte("X1", repo="Demo")]}
        a = pruefen.abgleichen(l, [osv_fund(repo="demo")], self.repos, self.laeufe, HEUTE, "Lauf")
        self.assertEqual(a["neu"], [])
        self.assertEqual(len(l["befunde"]), 1)

    def test_abh_stand_ohne_aufloesung_mit_und_ohne_paketname(self):
        """Der Satz nennt das Paket nur, wenn es bekannt ist; bei widersprüchlichen Versionen steht kein „Paket ?“ im Bericht."""
        mit = pruefen.abh_stand({"pfad": "r.txt", "ohne_aufloesung": True, "aufloesung_paket": "erfunden-paket"})
        ohne = pruefen.abh_stand({"pfad": "r.txt", "ohne_aufloesung": True, "aufloesung_paket": ""})
        self.assertIn("`erfunden-paket`", mit)
        self.assertNotIn("?", ohne)
        self.assertIn("nicht aufgelöst werden konnten", ohne)
        nicht = pruefen.abh_stand({"pfad": "r.txt", "nicht_geprueft": True, "grund": "aufloesung", "aufloesung_paket": ""})
        self.assertNotIn("?", nicht)
        self.assertIn("nicht aufgelöst werden", nicht)
        sprache.setzen("en")
        try:
            self.assertNotIn("?", pruefen.abh_stand({"pfad": "r.txt", "ohne_aufloesung": True}))
        finally:
            sprache.setzen("de")

    def test_repomap_ohne_gross_und_klein(self):
        r = pruefen.RepoMap({"Demo": 1})
        self.assertEqual((r["demo"], r.get("DEMO"), "dEmO" in r, r.get("anders")), (1, 1, True, None))

    def test_dateien_finden_laesst_ordner_aus(self):
        import pakete
        (self.tmp / "proben" / "vorlagen").mkdir(parents=True)
        (self.tmp / "proben" / "vorlagen" / "requirements.txt").write_text("a==1\n")
        (self.tmp / "proben" / "requirements.txt").write_text("b==1\n")
        alle = [d for _, d in pakete.dateien_finden(self.tmp)]
        self.assertEqual(sorted(alle), ["proben/requirements.txt", "proben/vorlagen/requirements.txt"])
        self.assertEqual([d for _, d in pakete.dateien_finden(self.tmp, ["proben/vorlagen"])], ["proben/requirements.txt"])



if __name__ == "__main__":
    unittest.main(verbosity=2)
