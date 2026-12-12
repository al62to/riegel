# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests für AP-SEC14a und AP-SEC14f (Teil A und B): Fundstellen bei GuardDog-Funden (Teil A) und Liste bekannter Fehlalarme (Teil B).
Nur erfundene Daten: erfundene Pakete, erfundene GuardDog-Ausgabe, erfundene Prüfsummen.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_fehlalarme.py
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["SICHERHEIT_SALZ_DATEI"] = str(Path(tempfile.mkdtemp(prefix="riegel_test_salz_")) / "salz")

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
sys.path.insert(0, str(HIER.parent / "plugins" / "bericht_vorlage"))
import bauen  # noqa: E402
import fehlalarme  # noqa: E402
import pakete  # noqa: E402
import pruefen  # noqa: E402
import regelsaetze  # noqa: E402
import sprache  # noqa: E402
import werkzeugstatus as ws  # noqa: E402

sprache.setzen("de")
HEUTE = "2000-01-02"
SUMME_A = "a" * 64
SUMME_B = "b" * 64
GEHEIM_CODE = "wert = 'ERFUNDENER-AUSSCHNITT-NUR-IM-HTML'"
LISTE = f"""
eintraege:
  - id: FA9
    oekosystem: pypi
    paket: beispielpaket
    version: "1.2.3"
    pruefsummen:
      - {{datei: beispielpaket-1.2.3-py3-none-any.whl, sha256: "{SUMME_A}"}}
    regeln:
      - regel: threat-network-exfiltration
        fundstellen: ["beispielpaket/lexer.py:45"]
      - regel: threat-runtime-obfuscation-unicode
        fundstellen: ["beispielpaket/zeichen.py:62"]
    begruendung: Erfundene Begründung, nur ein Testeintrag.
    geprueft: "2000-01-01"
    pruefer: Test-Prüfer
"""


def gd_ausgabe(name="beispielpaket", version="1.2.3", regeln=None):
    """Erfundene Ausgabe von `guarddog pypi verify` für ein Paket. regeln: {regel: [(Ort, Code, Treffer), ...]}"""
    regeln = regeln if regeln is not None else {
        "threat-network-exfiltration": [("beispielpaket/lexer.py:45", GEHEIM_CODE, "ERFUNDENER")],
        "threat-runtime-obfuscation-unicode": [("beispielpaket/zeichen.py:62", "x = 1", "x")]}
    res = {r: [{"location": o, "code": c, "match": m, "message": "erfunden"} for o, c, m in st] for r, st in regeln.items()}
    res.update({"typosquatting": None, "threat-filesystem-read": {}})   # leere Regeln wie in der echten Ausgabe
    return [{"dependency": name, "version": version, "result": {"issues": len(regeln), "results": res, "errors": {}}}]


class Basis(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="riegel_test_fa_"))
        (self.tmp / "liste.yaml").write_text(LISTE, encoding="utf-8")
        self.eintraege = fehlalarme.laden(self.tmp / "liste.yaml")
        self.laeufe = {"app": {"status": {"guarddog": "FAILED"}}}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def lesen(self, daten=None, summen=(f"sha256:{SUMME_A}",), liste=True):
        f, fehler, _ = pakete.ergebnis_lesen(daten or gd_ausgabe(), "requirements.txt", "app", "pypi",
                                             bekannt=lambda n, v: {"ja": False, "text": "kein bekanntes Paket"},
                                             fehlalarme=self.eintraege if liste else None, pruefsumme=lambda n, v: list(summen))
        self.assertEqual(fehler, [])
        return f

    def abgleich(self, funde, l=None):
        l = l if l is not None else {"befunde": [], "kein_befund": []}
        a = pruefen.abgleichen(l, funde, {}, self.laeufe, HEUTE, "L", projekt="beispiel")
        return l, a

    def daten(self, l, a):
        return pruefen.bericht_daten(l, {"projekt": "beispiel", "pl": "PL Test"}, [], self.laeufe, a, [], {}, HEUTE, "L",
                                     {"teile": {"code"}, "werkzeugstatus": ws.zusammenfassung([])})


class TeilA_Fundstellen(Basis):
    def test_stelle_und_ausschnitt_aus_der_ausgabe(self):
        lang = "zeile eins\n" + "x" * 300 + " TREFFER " + "y" * 300 + "\nzeile drei"
        f = self.lesen(gd_ausgabe(regeln={"threat-network-exfiltration": [("p/a.py:7", lang, "TREFFER")]}), liste=False)
        st = f[0]["stellen_im_paket"]
        self.assertEqual((st[0]["datei"], st[0]["zeile"]), ("p/a.py", 7))
        self.assertLessEqual(len(st[0]["ausschnitt"]), 120)
        self.assertNotIn("\n", st[0]["ausschnitt"])
        self.assertIn("TREFFER", st[0]["ausschnitt"])   # um den Treffer herum gekürzt
        kurz = pakete.ausschnitt_kurz("a\n   b\t\tc")
        self.assertEqual(kurz, "a b c")
        self.assertLessEqual(len(pakete.ausschnitt_kurz("q" * 500)), 120)

    def test_regel_ohne_datei_hat_keine_stelle(self):
        d = [{"dependency": "p", "version": "1", "result": {"issues": 1, "results": {"typosquatting": ["gut"]}, "errors": {}}}]
        f = self.lesen(d, liste=False)
        self.assertEqual(f[0]["stellen_im_paket"], [])

    def fuenf(self):
        orte = [(f"beispielpaket/m{i}.py:{i + 10}", f"zeile{i} = 'AUSSCHNITT{i}'", f"AUSSCHNITT{i}") for i in range(5)]
        return self.lesen(gd_ausgabe(regeln={"threat-network-exfiltration": orte}), liste=False)

    def test_mehr_als_drei_stellen_je_regel(self):
        l, a = self.abgleich(self.fuenf())
        b = l["befunde"][0]
        for i in range(3):
            self.assertIn(f"`beispielpaket/m{i}.py:{i + 10}`", b["beleg"])
        self.assertNotIn("m3.py", b["beleg"])
        self.assertIn("und 2 weitere", b["beleg"])
        self.assertEqual(len(a["ausschnitte"][b["id"]]), 4)   # 3 Stellen und „und 2 weitere Stellen“
        self.assertIn("und 2 weitere Stellen", a["ausschnitte"][b["id"]][-1])

    def test_ausschnitt_nur_im_html_und_pdf_datei_und_zeile_ueberall(self):
        l, a = self.abgleich(self.fuenf())
        a["neu"] = [l["befunde"][0]["id"]]
        d = self.daten(l, a)
        html = bauen.baue(d, "html")
        self.assertIn("AUSSCHNITT0", html)
        self.assertIn("beispielpaket/m0.py:10", html)
        wg = pruefen.weitergabe(d, a, l, {"projekt": "beispiel", "pl": "PL Test"}, HEUTE)
        md = pruefen.markdown(d, a, l, [])
        for text in (wg, md):
            self.assertNotIn("AUSSCHNITT", text)
        self.assertIn("beispielpaket/m0.py:10", wg)   # Weitergabe und Fix-Auftrag: Datei und Zeile
        fix = l["befunde"][0]
        t = pruefen.erklaerungen.texte(fix, "beispiel")["fix_auftrag"]
        self.assertIn("beispielpaket/m0.py:10", t)
        self.assertNotIn("AUSSCHNITT", t)
        self.assertNotIn("{", t)

    def test_ausschnitt_in_der_befundliste_nicht_gespeichert(self):
        l, _ = self.abgleich(self.fuenf())
        self.assertNotIn("AUSSCHNITT", json.dumps(l))

    def test_zweiter_lauf_gleiche_stellen(self):
        l, _ = self.abgleich(self.fuenf())
        _, a2 = self.abgleich(self.fuenf(), l)
        self.assertEqual(len(l["befunde"]), 1)
        self.assertIn(l["befunde"][0]["id"], a2["ausschnitte"])

    def test_englisch(self):
        sprache.setzen("en")
        try:
            l, a = self.abgleich(self.fuenf())
            self.assertIn("and 2 more", l["befunde"][0]["beleg"])
            self.assertIn("and 2 more locations", a["ausschnitte"][l["befunde"][0]["id"]][-1])
        finally:
            sprache.setzen("de")


class TeilB_Fehlalarme(Basis):
    def test_genauer_treffer_wird_akzeptiert(self):
        f = self.lesen()
        self.assertTrue(all(x.get("bekannter_fehlalarm", {}).get("id") == "FA9" for x in f))
        self.assertFalse(any(x.get("neu_pruefen_fertig") for x in f))
        l, a = self.abgleich(f)
        b = l["befunde"][0]
        self.assertEqual((b["status"], b["baustein"]), ("akzeptiert", "paket_fehlalarm_bekannt"))
        self.assertIn("Erfundene Begründung", b["begruendung_akzeptiert"])
        self.assertIn("Test-Prüfer", b["begruendung_akzeptiert"])
        self.assertEqual(a["bekannte_fehlalarme"], [b["id"]])
        self.assertEqual(a["neu"], [])
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "A")   # zählt nicht zur Note
        self.assertEqual(pruefen.erklaerungen.texte(b, "beispiel")["titel"], "Paket beispielpaket 1.2.3: bekannter Fehlalarm (geprüft)")

    def test_sichtbar_im_bericht_mit_begruendung(self):
        l, a = self.abgleich(self.lesen())
        d = self.daten(l, a)
        html = bauen.baue(d, "html")
        self.assertIn("Erfundene Begründung", html)
        self.assertIn("beispielpaket/lexer.py:45", html)
        self.assertIn("Bekannte Fehlalarme", "\n".join(d["kurzfassung"]))
        md = pruefen.markdown(d, a, l, [])
        self.assertIn("Erfundene Begründung", pruefen.weitergabe(d, a, l, {"projekt": "beispiel", "pl": "PL"}, HEUTE))
        self.assertIn("beispielpaket", md)

    def nicht_akzeptiert(self, funde, grund):
        self.assertFalse(any(x.get("bekannter_fehlalarm") for x in funde))
        hinweise = {x["neu_pruefen_fertig"] for x in funde}
        self.assertEqual(len(hinweise), 1)
        h = hinweise.pop()
        self.assertIn("Früher als Fehlalarm bekannt, jetzt abweichend: bitte neu prüfen", h)
        self.assertIn(grund, h)
        l, a = self.abgleich(funde)
        b = l["befunde"][0]
        self.assertEqual((b["status"], b["schwere"]), ("neu", "hoch"))
        self.assertIn("bitte neu prüfen", b["neu_pruefen"])
        self.assertEqual(a["bekannte_fehlalarme"], [])
        self.assertEqual(a["neu_pruefen"], [b["id"]])
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "C")   # zählt normal zur Note
        return l, a

    def test_andere_version_nicht_akzeptiert(self):
        self.nicht_akzeptiert(self.lesen(gd_ausgabe(version="1.2.4")), "andere Version")

    def test_andere_pruefsumme_nicht_akzeptiert(self):
        self.nicht_akzeptiert(self.lesen(summen=(f"sha256:{SUMME_B}",)), "andere Prüfsumme")

    def test_pruefsumme_nicht_ermittelbar_nicht_akzeptiert(self):
        self.nicht_akzeptiert(self.lesen(summen=()), "nicht ermittelbar")

    def test_zusaetzliche_fundstelle_nicht_akzeptiert_mit_hinweis(self):
        regeln = {"threat-network-exfiltration": [("beispielpaket/lexer.py:45", "a", "a"), ("beispielpaket/neu.py:3", "b", "b")],
                  "threat-runtime-obfuscation-unicode": [("beispielpaket/zeichen.py:62", "x", "x")]}
        self.nicht_akzeptiert(self.lesen(gd_ausgabe(regeln=regeln)), "zusätzliche Stelle bei `threat-network-exfiltration`: `beispielpaket/neu.py:3`")

    def test_andere_stelle_nicht_akzeptiert(self):
        regeln = {"threat-network-exfiltration": [("beispielpaket/lexer.py:46", "a", "a")],
                  "threat-runtime-obfuscation-unicode": [("beispielpaket/zeichen.py:62", "x", "x")]}
        self.nicht_akzeptiert(self.lesen(gd_ausgabe(regeln=regeln)), "zusätzliche Stelle")

    def test_weitere_regel_nicht_akzeptiert(self):
        regeln = {"threat-network-exfiltration": [("beispielpaket/lexer.py:45", "a", "a")],
                  "threat-runtime-obfuscation-unicode": [("beispielpaket/zeichen.py:62", "x", "x")],
                  "threat-process-download-exec": [("beispielpaket/x.py:1", "c", "c")]}
        self.nicht_akzeptiert(self.lesen(gd_ausgabe(regeln=regeln)), "weitere Regel `threat-process-download-exec`")

    def test_regel_nicht_mehr_gemeldet_nicht_akzeptiert(self):
        regeln = {"threat-network-exfiltration": [("beispielpaket/lexer.py:45", "a", "a")]}
        self.nicht_akzeptiert(self.lesen(gd_ausgabe(regeln=regeln)), "nicht mehr gemeldet")

    def test_anderes_paket_oder_okosystem_kein_eintrag(self):
        f = self.lesen(gd_ausgabe(name="anderes-paket"))
        self.assertFalse(any(x.get("bekannter_fehlalarm") or x.get("neu_pruefen_fertig") for x in f))
        f2, _, _ = pakete.ergebnis_lesen(gd_ausgabe(), "package.json", "app", "npm", fehlalarme=self.eintraege, pruefsumme=lambda n, v: [f"sha256:{SUMME_A}"])
        self.assertFalse(any(x.get("bekannter_fehlalarm") or x.get("neu_pruefen_fertig") for x in f2))

    def test_ohne_liste_gilt_jeder_fund_normal(self):
        f = self.lesen(liste=False)
        self.assertFalse(any(x.get("bekannter_fehlalarm") for x in f))
        l, _ = self.abgleich(f)
        self.assertEqual(l["befunde"][0]["status"], "neu")

    def test_pruefsumme_wird_nur_bei_passendem_eintrag_geholt(self):
        gefragt = []
        pakete.ergebnis_lesen(gd_ausgabe(name="anderes-paket"), "r", "app", "pypi", fehlalarme=self.eintraege,
                              pruefsumme=lambda n, v: gefragt.append(n) or [])
        self.assertEqual(gefragt, [])

    def test_name_pypi_gleichwertig(self):
        e = fehlalarme.bewerten(self.eintraege, "pypi", "Beispiel_Paket", "1.2.3", [f"sha256:{SUMME_A}"], {})
        self.assertEqual(e["art"], "keiner")
        self.assertEqual(fehlalarme.paket_name("Beispiel.Paket_x", "pypi"), "beispiel-paket-x")

    # --- bestehende Karten
    def test_offene_karte_wird_zum_bekannten_fehlalarm(self):
        l, _ = self.abgleich(self.lesen(summen=()))   # erst ohne Prüfsumme: offener Befund (wie ein alter Lauf)
        b = l["befunde"][0]
        self.assertEqual(b["status"], "neu")
        _, a = self.abgleich(self.lesen(), l)
        self.assertEqual(len(l["befunde"]), 1)
        self.assertEqual((b["status"], b["baustein"]), ("akzeptiert", "paket_fehlalarm_bekannt"))
        self.assertNotIn("neu_pruefen", b)
        self.assertEqual(a["bekannte_fehlalarme"], [b["id"]])
        self.assertEqual(a["behoben"], [])
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "A")

    def test_akzeptierter_fehlalarm_wird_wieder_offen_bei_abweichung(self):
        l, _ = self.abgleich(self.lesen())
        b = l["befunde"][0]
        self.assertEqual(b["status"], "akzeptiert")
        _, a = self.abgleich(self.lesen(gd_ausgabe(version="1.2.4")), l)   # neue Version, gleiche Regeln und Stellen
        self.assertEqual(len(l["befunde"]), 1)
        self.assertEqual(b["status"], "offen")
        self.assertIn("bitte neu prüfen", b["neu_pruefen"])
        self.assertNotIn("fehlalarm_bekannt", b)
        self.assertEqual(a["neu_pruefen"], [b["id"]])
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "C")
        self.assertEqual(b["baustein"], "verdaechtiges_paket")
        self.assertEqual(a["umgestuft"], [])   # Schwere gleich geblieben: keine Umstufung

    def test_zweiter_lauf_bleibt_akzeptiert(self):
        l, _ = self.abgleich(self.lesen())
        _, a = self.abgleich(self.lesen(), l)
        self.assertEqual(l["befunde"][0]["status"], "akzeptiert")
        self.assertEqual(a["bekannte_fehlalarme"], [l["befunde"][0]["id"]])
        self.assertEqual(len(l["befunde"][0]["verlauf"]), 1)

    def test_von_hand_akzeptiert_bleibt_wie_bisher(self):
        l, _ = self.abgleich(self.lesen(summen=()))
        b = l["befunde"][0]
        b.update(status="akzeptiert", begruendung_akzeptiert="von Hand", akzeptiert_am="1999-01-01", akzeptiert_fp=[])
        self.abgleich(self.lesen(summen=()), l)
        self.assertEqual(b["status"], "akzeptiert")
        self.assertNotIn("fehlalarm_bekannt", b)

    def test_englisch(self):
        sprache.setzen("en")
        try:
            l, a = self.abgleich(self.lesen())
            self.assertIn("Known false alarm", l["befunde"][0]["begruendung_akzeptiert"])
            f = self.lesen(gd_ausgabe(version="9"))
            self.assertIn("Known as a false alarm before, now different: please check again", f[0]["neu_pruefen_fertig"])
            self.assertEqual(pruefen.erklaerungen.texte(l["befunde"][0], "beispiel")["titel"], "Package beispielpaket 1.2.3: known false alarm (checked)")
        finally:
            sprache.setzen("de")


class ListeUndPruefsummen(Basis):
    def schreiben(self, text):
        p = self.tmp / "x.yaml"
        p.write_text(text, encoding="utf-8")
        return p

    def test_pflichtfeld_fehlt(self):
        with self.assertRaises(fehlalarme.ListenFehler) as e:
            fehlalarme.laden(self.schreiben(LISTE.replace("pruefer: Test-Prüfer", "")))
        self.assertIn("pruefer", str(e.exception))
        with self.assertRaises(fehlalarme.ListenFehler):
            fehlalarme.laden(self.schreiben(LISTE.replace('sha256: "' + SUMME_A + '"', 'sha256: ""')))
        with self.assertRaises(fehlalarme.ListenFehler):
            fehlalarme.laden(self.schreiben(LISTE.replace("oekosystem: pypi", "oekosystem: cargo")))
        with self.assertRaises(fehlalarme.ListenFehler):
            fehlalarme.laden(self.schreiben(LISTE + LISTE.split("eintraege:")[1]))   # Kennung doppelt

    def test_fehlende_datei_und_leere_liste(self):
        self.assertEqual(fehlalarme.laden(self.tmp / "gibt-es-nicht.yaml"), [])
        self.assertEqual(fehlalarme.laden(self.schreiben("eintraege: []\n")), [])

    def test_die_mitgelieferte_liste(self):
        e = fehlalarme.laden()
        pyg = [x for x in e if x["paket"] == "pygments"]
        self.assertEqual(len(pyg), 1)
        self.assertEqual(pyg[0]["version"], "2.21.0")
        self.assertEqual(pyg[0]["pruefsummen"], ["sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9"])
        self.assertEqual(pyg[0]["regeln"], {"threat-network-exfiltration": {"pygments/lexers/tcl.py:45"},
                                            "threat-runtime-obfuscation-unicode": {"pygments/lexers/apl.py:62"}})
        pyg_regeln = {"threat-network-exfiltration": ["pygments/lexers/tcl.py:45"], "threat-runtime-obfuscation-unicode": ["pygments/lexers/apl.py:62"]}
        w = fehlalarme.bewerten(e, "pypi", "Pygments", "2.21.0", ["sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9"], pyg_regeln)
        self.assertEqual(w["art"], "bekannt")
        self.assertEqual(fehlalarme.bewerten(e, "pypi", "Pygments", "2.21.1", ["sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9"],
                                             pyg_regeln)["art"], "abweichend")

    def test_stelle_im_quellarchiv_hat_ordner_vorn(self):
        self.assertEqual(fehlalarme.stelle_normal("beispielpaket-1.2.3/beispielpaket/lexer.py:45", "beispielpaket", "1.2.3"),
                         "beispielpaket/lexer.py:45")
        self.assertEqual(fehlalarme.stelle_normal("anderes-1.0/x.py:1", "beispielpaket", "1.2.3"), "anderes-1.0/x.py:1")

    def test_pypi_pruefsumme_der_ersten_archivdatei(self):
        d = {"releases": {"1.0": [{"filename": "p-1.0.egg-info", "digests": {"sha256": "0" * 64}},
                                  {"filename": "p-1.0-py3-none-any.whl", "digests": {"sha256": SUMME_A.upper()}},
                                  {"filename": "p-1.0.tar.gz", "digests": {"sha256": SUMME_B}}]}}
        self.assertEqual(pakete.pruefsummen_pypi(d, "1.0"), [f"sha256:{SUMME_A}"])
        d["releases"]["1.0"].reverse()   # Quellarchiv zuerst: das prüft GuardDog dann
        self.assertEqual(pakete.pruefsummen_pypi(d, "1.0"), [f"sha256:{SUMME_B}"])
        self.assertEqual(pakete.pruefsummen_pypi(d, "2.0"), [])

    def test_npm_pruefsumme(self):
        v = {"dist": {"tarball": "https://registry.npmjs.org/x/-/x-1.0.0.tgz", "integrity": "sha512-QUJD", "shasum": "ABCDEF0123"}}
        self.assertEqual(pakete.pruefsummen_npm(v), ["sha512:QUJD", "sha1:abcdef0123"])
        self.assertEqual(pakete.pruefsummen_npm({}), [])

    def test_pruefsummen_holen_mit_ersatz_fuer_das_netz(self):
        d = {"releases": {"1.0": [{"filename": "p-1.0.tar.gz", "digests": {"sha256": SUMME_B}}]}}
        urls = []
        self.assertEqual(pakete.pruefsummen_holen("p", "pypi", "1.0", lambda u, *a: urls.append(u) or d), [f"sha256:{SUMME_B}"])
        self.assertEqual(urls, ["https://pypi.org/pypi/p/json"])
        self.assertEqual(pakete.pruefsummen_holen("p", "pypi", "1.0", lambda u, *a: None), [])


GEHEIMNIS = "generic-password"
INHALT = '{\n "a": "erfundene Beschreibung",\n "art": "Ein erfundener Beschreibungstext."\n}\n'


class DateiFehlalarme(unittest.TestCase):
    """AP-SEC14f Teil A: Einträge für eine Datei (Betterleaks, Opengrep). Alles erfunden."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="riegel_test_fa_"))
        self.kopie = self.tmp / "kopie"
        (self.kopie / "daten").mkdir(parents=True)
        self.datei = self.kopie / "daten" / "schema.json"
        self.datei.write_text(INHALT, encoding="utf-8")
        self.repos = [{"name": "app", "ok": True, "pfad": self.kopie}]
        self.laeufe = {"app": {"status": {"betterleaks": "FAILED", "opengrep": "FAILED"}}}
        self.text = f"""
eintraege:
  - id: FA8
    art: datei
    werkzeug: betterleaks
    regel: {GEHEIMNIS}
    sha256: "{hashlib.sha256(INHALT.encode()).hexdigest()}"
    zeilen: [3]
    pfad: original/schema.json
    herkunft: {{adresse: "https://beispiel.example/schema", version: "1.0"}}
    begruendung: Erfundener Beschreibungstext, kein Geheimnis.
    geprueft: "2000-01-01"
    pruefer: Test-Prüfer
"""
        self.liste = self.laden(self.text)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def laden(self, text):
        (self.tmp / "liste.yaml").write_text(text, encoding="utf-8")
        return fehlalarme.dateien_laden(self.tmp / "liste.yaml")

    def fund(self, zeile=3, regel=GEHEIMNIS, datei="daten/schema.json", werkzeug="betterleaks", ende=None):
        return {"repo": "app", "werkzeug": werkzeug, "regel": regel, "datei": datei, "zeile": zeile, "zeile_ende": ende or zeile,
                "schwere": "hoch", "text": "erfunden", "paket": None, "version": None, "festgelegt": None, "behoben_ab": None}

    def lauf(self, *funde, l=None):
        fehlalarme.dateien_markieren(list(funde), self.repos, self.liste)
        l = l if l is not None else {"befunde": [], "kein_befund": []}
        a = pruefen.abgleichen(l, list(funde), {"app": self.repos[0]}, self.laeufe, HEUTE, "L", projekt="beispiel")
        return l, a

    def nicht_uebernommen(self, fund, grund):
        l, a = self.lauf(fund)
        b = l["befunde"][0]
        self.assertEqual(b["status"], "neu")
        self.assertNotIn("fehlalarm_bekannt", b)
        self.assertIn("Früher als Fehlalarm bekannt, jetzt abweichend: bitte neu prüfen", b["neu_pruefen"])
        self.assertIn(grund, b["neu_pruefen"])
        self.assertEqual((a["bekannte_fehlalarme"], a["neu_pruefen"]), ([], [b["id"]]))
        self.assertNotEqual(pruefen.note_kurz(l["befunde"])[0], "A")

    def test_genauer_treffer_wird_uebernommen(self):
        l, a = self.lauf(self.fund())
        b = l["befunde"][0]
        self.assertEqual((b["status"], b["baustein"]), ("akzeptiert", "datei_fehlalarm_bekannt"))
        self.assertIn("bekannter Fehlalarm", b["titel"])
        self.assertEqual((a["bekannte_fehlalarme"], a["neu"]), ([b["id"]], []))
        self.assertEqual(pruefen.note_kurz(l["befunde"])[0], "A")
        d = pruefen.bericht_daten(l, {"projekt": "beispiel", "pl": "PL Test"}, [], self.laeufe, a, [], {}, HEUTE, "L",
                                  {"teile": {"code"}, "werkzeugstatus": ws.zusammenfassung([])})
        html = bauen.baue(d, "html")
        self.assertIn("Erfundener Beschreibungstext", html)   # bleibt mit Begründung sichtbar
        self.assertIn("https://beispiel.example/schema", html)
        self.assertIn("Bekannte Fehlalarme", "\n".join(d["kurzfassung"]))

    def test_der_pfad_entscheidet_nicht(self):
        (self.kopie / "woanders.txt").write_text(INHALT, encoding="utf-8")
        l, _ = self.lauf(self.fund(datei="woanders.txt"))
        self.assertEqual(l["befunde"][0]["status"], "akzeptiert")

    def test_eine_zeile_anders_in_der_datei(self):
        self.datei.write_text(INHALT.replace("erfundene Beschreibung", "andere Beschreibung"), encoding="utf-8")
        self.nicht_uebernommen(self.fund(), "andere Prüfsumme")

    def test_andere_zeile(self):
        self.nicht_uebernommen(self.fund(zeile=2), "andere Zeile (2)")

    def test_laengerer_bereich(self):
        self.nicht_uebernommen(self.fund(ende=4), "andere Zeile (3)")

    def test_andere_regel(self):
        self.nicht_uebernommen(self.fund(regel="generic-api-key"), "andere Regel")

    def test_anderes_werkzeug(self):
        self.nicht_uebernommen(self.fund(werkzeug="opengrep"), "andere Regel")

    def test_fremde_datei_ohne_hinweis(self):
        (self.kopie / "x.py").write_text("a = 1\n" * 5, encoding="utf-8")
        l, a = self.lauf(self.fund(datei="x.py"))
        self.assertEqual(l["befunde"][0]["status"], "neu")
        self.assertFalse(l["befunde"][0].get("neu_pruefen"))

    def test_link_und_ausbruch_haben_keine_pruefsumme(self):
        (self.kopie / "link.json").symlink_to(self.datei)
        (self.tmp / "aussen.json").write_text(INHALT, encoding="utf-8")
        self.assertEqual(fehlalarme.datei_summe(self.kopie, "link.json"), "")
        self.assertEqual(fehlalarme.datei_summe(self.kopie, "../aussen.json"), "")
        self.assertEqual(fehlalarme.datei_summe(self.kopie, "fehlt.json"), "")

    def test_echter_fund_bekommt_eine_eigene_karte(self):
        (self.kopie / "config.py").write_text("x\n" * 5, encoding="utf-8")
        l, _ = self.lauf(self.fund(), self.fund(datei="config.py"))
        self.assertEqual(sorted(b["status"] for b in l["befunde"]), ["akzeptiert", "neu"])

    def test_offene_karte_wird_uebernommen_und_bei_abweichung_wieder_offen(self):
        voll, self.liste = self.liste, []
        l, _ = self.lauf(self.fund())
        b = l["befunde"][0]
        art = b["baustein"]
        self.assertEqual(b["status"], "neu")
        self.liste = voll
        _, a = self.lauf(self.fund(), l=l)
        self.assertEqual((len(l["befunde"]), b["status"], b["baustein"]), (1, "akzeptiert", "datei_fehlalarm_bekannt"))
        _, a = self.lauf(self.fund(), l=l)   # zweiter Lauf: bleibt
        self.assertEqual((b["status"], a["bekannte_fehlalarme"]), ("akzeptiert", [b["id"]]))
        self.datei.write_text(INHALT + "\n", encoding="utf-8")
        _, a = self.lauf(self.fund(), l=l)
        self.assertEqual((b["status"], b["baustein"], a["neu_pruefen"]), ("offen", art, [b["id"]]))
        self.assertIn("andere Prüfsumme", b["neu_pruefen"])
        self.assertNotIn("bekannter Fehlalarm", b["titel"])

    def test_datei_im_projekt_legt_nichts_fest(self):
        (self.kopie / "konfig").mkdir()
        for name in ("QUELLEN.yaml", "konfig/bekannte_fehlalarme.yaml", "bekannte_fehlalarme.yaml"):
            (self.kopie / name).write_text(self.text, encoding="utf-8")
        self.liste = fehlalarme.dateien_laden()   # Riegels eigene Liste kennt die erfundene Datei nicht
        l, _ = self.lauf(self.fund())
        self.assertEqual(l["befunde"][0]["status"], "neu")

    def test_unvollstaendige_eintraege(self):
        for alt, neu in (("zeilen: [3]", "zeilen: []"), ("zeilen: [3]", "zeilen: [alle]"), ("zeilen: [3]", "zeilen: [5-3]"),
                         ("werkzeug: betterleaks", "werkzeug: osv-scanner"), ("art: datei", "art: ordner"), ('version: "1.0"', 'stand: "1"'),
                         ('sha256: "', 'sha256: "zz'), ("    pruefer: Test-Prüfer\n", "")):
            with self.assertRaises(fehlalarme.ListenFehler, msg=neu):
                self.laden(self.text.replace(alt, neu))
            with self.assertRaises(fehlalarme.ListenFehler, msg=neu):   # ein kaputter Eintrag macht die ganze Liste ungültig
                fehlalarme.laden(self.tmp / "liste.yaml")
        self.assertEqual(fehlalarme.laden(self.tmp / "gibt-es-nicht.yaml"), [])

    def test_mitgelieferte_eintraege(self):
        fa2 = next(e for e in fehlalarme.dateien_laden() if e["id"] == "FA2")
        self.assertEqual((fa2["werkzeug"], fa2["regel"], fa2["zeilen"]), ("betterleaks", "generic-password", {(5434, 5434)}))
        fa3 = next(e for e in fehlalarme.laden() if e["id"] == "FA3")
        self.assertIn("safe_load", fa3["begruendung"])
        stellen = {"threat-runtime-dynamic-loader": [f"yaml/constructor.py:{n}" for n in (531, 551, 563)]}
        self.assertEqual(fehlalarme.bewerten(fehlalarme.laden(), "pypi", "PyYAML", "6.0.3", fa3["pruefsummen"], stellen)["art"], "bekannt")
        self.assertEqual(fehlalarme.bewerten(fehlalarme.laden(), "pypi", "PyYAML", "6.0.2", fa3["pruefsummen"], stellen)["art"], "abweichend")

    def test_mitgelieferte_eintraege_pdf_bibliotheken(self):
        """AP-SEC14g: FA4 (reportlab) und FA5 (pillow) gelten nur bei genau gleicher Version, Prüfsumme, Regel und Stelle."""
        liste, regel = fehlalarme.laden(), "threat-runtime-obfuscation-steganography"
        for kennung, paket, version, stelle in (("FA4", "reportlab", "5.1.3", "reportlab/lib/testutils.py:188"),
                                                ("FA5", "pillow", "13.0.0", "PIL/Image.py:3791")):
            e = next(x for x in liste if x["id"] == kennung)
            gut = (version, e["pruefsummen"], {regel: [stelle]})
            b = fehlalarme.bewerten(liste, "pypi", paket, *gut)
            self.assertEqual((b["art"], b["eintrag"]["id"]), ("bekannt", kennung))
            for v, s, r in ((version + ".1", gut[1], gut[2]), (version, ["sha256:" + "0" * 64], gut[2]), (version, [], gut[2]),
                            (version, gut[1], {regel: [stelle + "0"]}), (version, gut[1], {regel: [stelle, "x.py:1"]}),
                            (version, gut[1], {regel: [stelle], "threat-network-exfiltration": ["x.py:1"]})):
                self.assertEqual(fehlalarme.bewerten(liste, "pypi", paket, v, s, r)["art"], "abweichend", (kennung, v, r))
        self.assertIn("gilt nur, solange das Projekt `reportlab.lib.testutils` nicht lädt",
                      next(x for x in liste if x["id"] == "FA4")["begruendung"])


class YamlUnsicherWirdGemeldet(unittest.TestCase):
    """AP-SEC14h Teil A: FA3 (PyYAML) stützt sich auf die eigene Regel riegel_python_yaml_unsicher (nur erfundener Code)."""
    REGEL = "riegel_python_yaml_unsicher"
    UNSICHER = [
        "yaml.full_load(t)", "yaml.full_load_all(t)", "yaml.unsafe_load(t)", "yaml.unsafe_load_all(t)",
        "yaml.load(t)", "yaml.load(stream=t)", "yaml.load(t, Loader=yaml.Loader)", "yaml.load(t, Loader=yaml.FullLoader)",
        "yaml.load(t, Loader=yaml.UnsafeLoader)", "yaml.load(t, Loader=yaml.CLoader)", "yaml.load(t, yaml.Loader)",
        "yaml.load_all(t)", "yaml.load_all(t, Loader=yaml.Loader)", "yaml.load_all(t, Loader=yaml.FullLoader)",
        "yaml.load_all(t, Loader=yaml.UnsafeLoader)", "y.full_load(t)", "load(t, Loader=FullLoader)"]
    SICHER = [
        "yaml.safe_load(t)", "yaml.safe_load_all(t)", "yaml.load(t, Loader=yaml.SafeLoader)", "yaml.load(t, yaml.SafeLoader)",
        "yaml.load(t, Loader=yaml.CSafeLoader)", "yaml.load_all(t, Loader=yaml.SafeLoader)", "load(t, Loader=SafeLoader)"]

    def test_jede_form(self):
        programm = pruefen.BIN / "opengrep"
        if not programm.exists():
            self.skipTest("Opengrep nicht installiert")
        tmp = Path(tempfile.mkdtemp(prefix="riegel_test_fa_"))
        try:
            regelsaetze.eigene_kopieren(tmp / "regeln")
            (tmp / "code").mkdir()
            kopf = ["import yaml", "import yaml as y", "from yaml import load, FullLoader, SafeLoader", 't = "a: 1"']
            zeilen = kopf + self.UNSICHER + self.SICHER
            (tmp / "code" / "erfunden.py").write_text("\n".join(zeilen) + "\n", encoding="utf-8")
            r = subprocess.run([str(programm), "scan", "--config", str(tmp / "regeln"), "--json", "--no-git-ignore", str(tmp / "code")],
                               capture_output=True, text=True, timeout=300, cwd=tmp)
            gemeldet = {zeilen[x["start"]["line"] - 1] for x in json.loads(r.stdout)["results"] if x["check_id"].endswith(self.REGEL)}
            self.assertEqual(gemeldet, set(self.UNSICHER))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_schwere_mittel_und_laeuft_mit_auto(self):
        tmp = Path(tempfile.mkdtemp(prefix="riegel_test_fa_"))
        try:
            saetze, fehler = pruefen.regelsaetze_laden(["patched"], tmp / "regeln")
            if not saetze:
                self.skipTest("Regelsätze nicht installiert: " + fehler)
            index = regelsaetze.stufen_index(tmp / "regeln")   # auch bei nur einem gewählten Satz dabei
            self.assertEqual(index[self.REGEL], ("riegel", "WARNING"))
            self.assertEqual(regelsaetze.schwere_fuer("pfad." + self.REGEL, "CRITICAL", index, pruefen.opengrep_schwere_laden()), ("mittel", "satz"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fehlende_eigene_regeln_sind_ein_fehler(self):
        tmp = Path(tempfile.mkdtemp(prefix="riegel_test_fa_"))
        try:
            with self.assertRaises(regelsaetze.RegelFehler):
                regelsaetze.eigene_kopieren(tmp / "ziel", tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_text_von_fa3_nennt_die_regel(self):
        fa3 = next(e for e in fehlalarme.laden() if e["id"] == "FA3")
        self.assertIn("Opengrep meldet unsichere YAML-Aufrufe über die Riegel-Regel " + self.REGEL, fa3["begruendung"])


def tearDownModule():
    shutil.rmtree(Path(os.environ["SICHERHEIT_SALZ_DATEI"]).parent, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
