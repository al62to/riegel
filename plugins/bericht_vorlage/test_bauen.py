# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer die Notenregel in bauen.py (nur unittest aus der Standardbibliothek).

Aufruf im Ordner:  python3 -I -m unittest   oder   python3 -I test_bauen.py
"""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bauen  # noqa: E402


def bf(schwere, n=1, status=None):
    out = []
    for i in range(n):
        b = {"id": f"{schwere}{i}", "schwere": schwere, "titel": "t"}
        if status:
            b["status"] = status
        out.append(b)
    return out


def buchst(befunde):
    return bauen.note(befunde)[0]


class NoteTest(unittest.TestCase):
    def test_leer_ist_a(self):
        self.assertEqual(buchst([]), "A")

    def test_mittel_grenze(self):
        self.assertEqual(buchst(bf("mittel", 1)), "A")
        self.assertEqual(buchst(bf("mittel", 2)), "A")
        self.assertEqual(buchst(bf("mittel", 3)), "B")
        self.assertEqual(buchst(bf("mittel", 9)), "B")

    def test_hoch_grenze(self):
        self.assertEqual(buchst(bf("hoch", 1)), "C")
        self.assertEqual(buchst(bf("hoch", 2)), "C")
        self.assertEqual(buchst(bf("hoch", 3)), "D")
        self.assertEqual(buchst(bf("hoch", 2) + bf("mittel", 5)), "C")

    def test_kritisch_grenze(self):
        self.assertEqual(buchst(bf("kritisch", 1)), "D")
        self.assertEqual(buchst(bf("kritisch", 1) + bf("hoch", 5)), "D")
        self.assertEqual(buchst(bf("kritisch", 2)), "E")
        self.assertEqual(buchst(bf("kritisch", 3) + bf("hoch", 1)), "E")

    def test_niedrige_aendern_nichts(self):
        self.assertEqual(buchst(bf("niedrig", 50)), "A")
        self.assertEqual(buchst(bf("mittel", 2) + bf("niedrig", 50)), "A")
        self.assertEqual(buchst(bf("hoch", 1) + bf("niedrig", 50)), "C")

    def test_behoben_und_akzeptiert_zaehlen_nicht(self):
        self.assertEqual(buchst(bf("kritisch", 3, "behoben")), "A")
        self.assertEqual(buchst(bf("kritisch", 3, "akzeptiert")), "A")
        self.assertEqual(buchst(bf("hoch", 3, "akzeptiert") + bf("mittel", 3)), "B")

    def test_neu_und_offen_zaehlen(self):
        self.assertEqual(buchst(bf("hoch", 1, "neu")), "C")
        self.assertEqual(buchst(bf("hoch", 1, "neu") + bf("hoch", 2, "offen")), "D")

    def test_altes_format_behoben(self):
        # alt: "schwere": "behoben" heisst Status behoben, Schwere unbekannt
        self.assertEqual(buchst(bf("behoben", 4) + bf("mittel", 2)), "A")
        self.assertEqual(bauen.status({"schwere": "behoben"}), "behoben")
        self.assertIsNone(bauen.schwere({"schwere": "behoben"}))
        self.assertEqual(bauen.status({"schwere": "mittel"}), "offen")

    def test_satz_nennt_grund(self):
        b, satz = bauen.note(bf("mittel", 5))
        self.assertEqual(b, "B")
        self.assertTrue(satz.startswith("Note B:"))
        self.assertIn("5 mittlere", satz)
        self.assertIn("1 hoher", bauen.note(bf("hoch", 1))[1])
        self.assertIn("1 kritischer", bauen.note(bf("kritisch", 1))[1])


class DatenTest(unittest.TestCase):
    def test_schlimmster_tag(self):
        self.assertEqual(bauen.schlimmster_tag({"schlimmster_tag": "1 USD"})[0], "1 USD")
        wert, rest = bauen.schlimmster_tag({"kennzahlen": [["Schlimmster Tag (laut X)", "2 USD"], ["Anderes", "3"]]})
        self.assertEqual(wert, "2 USD")
        self.assertEqual(rest, [("Anderes", "3")])
        self.assertIsNone(bauen.schlimmster_tag({})[0])

    def test_beispiel_baut(self):
        import json
        with open(os.path.join(bauen.HIER, "beispiel_daten.json"), encoding="utf-8") as f:
            d = json.load(f)
        for modus in ("html", "pdf"):
            t = bauen.baue(d, modus)
            self.assertIn("Wie die Note entsteht", t)
            self.assertNotIn("http://", t)
            self.assertNotIn("https://", t)


    def test_tabelle_im_anhang(self):
        """AP-SEC5: Anhang-Eintraege mit Tabelle (KI-Karte) werden als Tabelle gebaut."""
        import json
        with open(os.path.join(bauen.HIER, "beispiel_daten.json"), encoding="utf-8") as f:
            d = json.load(f)
        d["anhang"] = d.get("anhang", []) + [{"titel": "Tabelle", "tabelle": {"kopf": ["Nr.", "Wert <x>"], "zeilen": [["K1", "a & b"]]},
                                              "text": ["Fussnote"]}]
        t = bauen.baue(d, "html")
        self.assertIn("<th>Nr.</th><th>Wert &lt;x&gt;</th>", t)
        self.assertIn("<td>a &amp; b</td>", t)
        self.assertIn("Fussnote", t)

    def test_kopfleiste_ohne_doppeltes_datum(self):
        """AP-SEC4b Teil A2: Kopfleiste nur Projekt, "Geprueft am <Datum>" und Plaketten."""
        import json, re
        with open(os.path.join(bauen.HIER, "beispiel_daten.json"), encoding="utf-8") as f:
            d = json.load(f)
        d["pl"] = "Interner Lauf XY vom 01.01.2030"
        for modus in ("html", "pdf"):
            t = bauen.baue(d, modus)
            kopf = re.search(r'<header class="kopf">(.*?)</header>', t, re.S).group(1)
            self.assertIn("Geprüft am " + d["datum"], kopf)
            self.assertEqual(kopf.count(d["datum"]), 1)
            self.assertNotIn("Interner Lauf", kopf)
            self.assertNotIn("Stand", kopf)

    def test_kein_satz_unter_dem_ring(self):
        """AP-SEC4b Teil A1: Der Satz unter dem Ring entfaellt (nur noch als Bildbeschreibung)."""
        import json, re
        with open(os.path.join(bauen.HIER, "beispiel_daten.json"), encoding="utf-8") as f:
            d = json.load(f)
        t = bauen.baue(d, "html")
        box = re.search(r'<div class="notebox">(.*?)</div>', t, re.S).group(1)
        self.assertNotIn("<p", box)
        self.assertNotIn("notesatz", t)

    def test_analyse_abschnitt_optional_und_ohne_einfluss_auf_note(self):
        """AP-SECV1: Der optionale Abschnitt "analyse" erscheint nur, wenn er da ist, und aendert die Note nicht."""
        import json
        with open(os.path.join(bauen.HIER, "beispiel_daten.json"), encoding="utf-8") as f:
            d = json.load(f)
        d.pop("analyse", None)
        ohne = bauen.baue(d, "html")
        self.assertNotIn('id="analyse"', ohne)
        d["analyse"] = {"titel": "Bedrohungsanalyse", "hinweis": "Zaehlt nicht zur Note.",
                        "abschnitte": [{"titel": "Rollen", "tabelle": {"kopf": ["Rolle", "darf"], "zeilen": [["Mitglied", "lesen"]]}},
                                       {"titel": "Top 5", "punkte": ["Erstens <b>x</b>"]}]}
        mit = bauen.baue(d, "html")
        self.assertIn('id="analyse"', mit)
        self.assertIn("Bedrohungsanalyse", mit)
        self.assertIn("Erstens &lt;b&gt;x&lt;/b&gt;", mit)
        self.assertEqual(bauen.note(d.get("befunde", []))[0], buchst(d.get("befunde", [])))


class OhneBrowserTest(unittest.TestCase):
    """AP-SEC8a: ohne Chrome oder Chromium kommt die HTML-Datei, das PDF entfaellt, kein Fehler."""

    def test_ohne_browser_nur_html(self):
        import subprocess
        import sys
        import tempfile
        hier = os.path.dirname(os.path.abspath(__file__))
        with tempfile.TemporaryDirectory() as t:
            html_aus, pdf_aus = os.path.join(t, "b.html"), os.path.join(t, "b.pdf")
            env = dict(os.environ, SICHERHEIT_CHROME="")
            r = subprocess.run([sys.executable, "-I", os.path.join(hier, "bauen.py"), os.path.join(hier, "beispiel_daten.json"),
                                "--html", html_aus, "--pdf", pdf_aus], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(html_aus))
            self.assertFalse(os.path.exists(pdf_aus))
            self.assertIn("Kein Chrome oder Chromium", r.stderr)

    def test_browser_suche_mit_vorgabe(self):
        import bauen
        old = os.environ.get("SICHERHEIT_CHROME")
        try:
            os.environ["SICHERHEIT_CHROME"] = ""
            self.assertIsNone(bauen.chrome_finden())
            os.environ["SICHERHEIT_CHROME"] = "/bin/sh"
            self.assertEqual(bauen.chrome_finden(), "/bin/sh")
        finally:
            if old is None:
                del os.environ["SICHERHEIT_CHROME"]
            else:
                os.environ["SICHERHEIT_CHROME"] = old


class ChromeUnsichtbarTest(unittest.TestCase):
    """AP-SEC8b: Chrome fuer das PDF startet unsichtbar, mit Wegwerf-Profil und ohne Schluesselbund."""

    def test_aufruf_hat_alle_schutzflaggen(self):
        import tempfile
        from unittest import mock
        gesehen = {}

        def falsch(cmd, **kw):
            gesehen["cmd"], gesehen["kw"] = cmd, kw
            with open([a.split("=", 1)[1] for a in cmd if a.startswith("--print-to-pdf=")][0], "wb") as f:
                f.write(b"%PDF")
            return mock.Mock(returncode=0)
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, {"SICHERHEIT_CHROME": "/bin/sh"}), \
                mock.patch.object(bauen.subprocess, "run", falsch):
            bauen.chrome([f"--print-to-pdf={t}/x.pdf", "file:///x"], t + "/profil")
        cmd = gesehen["cmd"]
        for flagge in ("--headless=new", "--use-mock-keychain", "--password-store=basic", "--no-first-run",
                       "--no-default-browser-check", "--noerrdialogs", "--disable-extensions", "--disable-sync",
                       "--user-data-dir=" + t + "/profil"):
            self.assertIn(flagge, cmd)
        self.assertEqual(gesehen["kw"].get("stdin"), bauen.subprocess.DEVNULL)

    @unittest.skipUnless(sys.platform == "darwin" and bauen.chrome_finden() and os.path.exists("/usr/bin/lsappinfo")
                         and not os.environ.get("SICHERHEIT_CHROME"), "nur am Mac mit Chrome")
    def test_echtes_pdf_ohne_neues_fenster(self):
        """PDF entsteht; waehrend des Laufs taucht keine neue Anwendung (Dock, Fenster) auf, auch wenn ein normales Chrome laeuft."""
        import subprocess, tempfile, threading, time, re

        def apps():
            """ASN -> Art der Chrome-Anwendung. "BackgroundOnly" heisst: kein Dock-Symbol, kein Fenster (so laeuft Chrome headless).
            Nur Prozesse, die von diesem Test abstammen, zaehlen: ein offenes Chrome des Nutzers (und andere Programme) nicht."""
            def stammt_von_uns(pid):
                for _ in range(12):
                    if pid == os.getpid():
                        return True
                    r = subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
                    if not r.isdigit() or int(r) <= 1:
                        return False
                    pid = int(r)
                return False
            out = subprocess.run(["/usr/bin/lsappinfo", "list"], capture_output=True, text=True).stdout
            erg = {}
            for block in re.split(r"\n(?=\s*\d+\) )", out):
                m = re.search(r"ASN:(0x[0-9a-f]+-0x[0-9a-f]+):", block)
                t = re.search(r'type="(\w+)"', block)
                pid = re.search(r"pid = (\d+)", block)
                if m and t and pid and stammt_von_uns(int(pid.group(1))):
                    erg[m.group(1)] = t.group(1)
            return erg
        vorher, sichtbar, stop = set(apps()), set(), threading.Event()

        def beobachter():
            while not stop.is_set():
                for k, art in apps().items():
                    if k not in vorher and art != "BackgroundOnly":
                        sichtbar.add((k, art))
                time.sleep(0.1)
        t = threading.Thread(target=beobachter)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as d:
                import json
                daten = os.path.join(d, "d.json")
                json.dump({"titel": "T", "projekt": "t", "datum": "01.01.2000", "ergebnis": "Note A.", "befunde": []}, open(daten, "w"))
                subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "bauen.py"),
                                daten, "--pdf", os.path.join(d, "o.pdf")], check=True, timeout=200)
                self.assertGreater(os.path.getsize(os.path.join(d, "o.pdf")), 1000)
        finally:
            stop.set()
            t.join()
        self.assertEqual(sichtbar, set(), "sichtbare Anwendung (Dock, Fenster) waehrend des PDF-Drucks: " + str(sichtbar))


class SeitenumbruchTest(unittest.TestCase):
    def test_kein_erzwungener_umbruch(self):
        """AP-SEC9c Teil E: kein erzwungener Seitenumbruch im Druck (sonst fast leere Seiten nach der Übersicht)."""
        h = bauen.baue({"titel": "T", "projekt": "P", "datum": "1"}, "pdf")
        self.assertNotIn("break-after:page", h)
        self.assertNotIn("break-before:page", h)
        self.assertNotIn("page-break-after:always", h)


# ---------------------------------------------------------------- AP-SEC9d Teil B: breite Tabellen im PDF nie abschneiden

def mini_pdf(inhalt: str) -> bytes:
    """Kleinstes PDF wie von Chrome: eine A4-Seite, eine Schrift mit Breiten (jedes Zeichen 500/1000), Inhalt unkomprimiert."""
    objs = ["<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 594.96 841.92] >>",
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
            f"<< /Length {len(inhalt)} >>\nstream\n{inhalt}\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FirstChar 32 /LastChar 126 /Widths [" + " ".join(["500"] * 95) + "] >>"]
    return ("%PDF-1.4\n" + "".join(f"{i} 0 obj\n{o}\nendobj\n" for i, o in enumerate(objs, 1)) + "%%EOF\n").encode("latin1")


def basis():
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def galerie_pdfs(endung: str = "") -> list:
    """Die sechs Galerie-PDFs und der Beispielbericht: privat unter oeffentlich_quelle/beispiel, öffentlich unter beispiel.
    endung "" deutsch, ".en" englisch (AP-SEC9e), None beide."""
    if endung is None:
        return galerie_pdfs("") + galerie_pdfs(".en")
    for wurzel in (os.path.join(basis(), "oeffentlich_quelle", "beispiel"), os.path.join(basis(), "beispiel")):
        g = os.path.join(wurzel, "galerie")
        if os.path.isdir(g):
            out = sorted(os.path.join(g, d, f"bericht{endung}.pdf") for d in os.listdir(g) if os.path.isdir(os.path.join(g, d)))
            return out + [os.path.join(wurzel, "bericht", f"Beispielbericht{endung}.pdf")]
    return []


# AP-SEC9e A8: häufige deutsche Wörter, die im englischen Bericht (ohne Code, Pfade und Werkzeug-Originale) nie stehen dürfen
DEUTSCHE_WOERTER = {"und", "nicht", "geprüft", "befund", "befunde", "hinweis", "hinweise", "oder", "der", "die", "das", "ist", "mit",
                    "für", "kein", "keine", "ein", "eine", "auf", "von", "wird", "werden", "sind", "nur", "auch", "noch", "bei",
                    "schwere", "note", "stufe", "grundstufe", "unvollständig", "behoben", "offen", "datei", "zeile", "bereich",
                    "werkzeug", "werkzeuge", "geheimnisse", "abhängigkeiten", "prüfen", "prüfung", "bericht", "kosten", "fehlt"}
# Eigennamen und Kennungen, die auch im englischen Bericht deutsch bleiben (Name der Beispiel-App, Befehle, Einstellungen)
ERLAUBT_IM_ENGLISCHEN = {"beispiel", "beispiel-app", "beispielapp", "beispielnutzer"}


def deutsch_im_englischen(zeilen: list) -> list:
    """Stellen mit Umlaut, ß oder einem häufigen deutschen Wort (Text ohne Code, Pfade, Werkzeug-Originale)."""
    import re
    out = []
    for z in zeilen:
        if re.search(r"[äöüÄÖÜß„]", z):   # “ ist im Englischen das öffnende Anführungszeichen, nur „ ist deutsch
            out.append(z)
            continue
        # Wörter nur in Großbuchstaben sind Abkürzungen (zum Beispiel die Lizenz MIT), kein deutsches „mit“
        woerter = {w.lower() for w in re.findall(r"[A-Za-zÄÖÜäöüß]+(?:-[A-Za-z]+)*", z) if not (len(w) > 1 and w.isupper())}
        treffer = (woerter & DEUTSCHE_WOERTER) - ERLAUBT_IM_ENGLISCHEN
        # „note“ ist auch englisch (Hinweis = note): nur als deutsches Wort zählen, wenn eine Note A bis E folgt
        if "note" in treffer and not re.search(r"\bNote [A-E]\b", z):
            treffer.discard("note")
        if treffer:
            out.append(f"{sorted(treffer)}: {z}")
    return out


class DeutschBleibtGleichTest(unittest.TestCase):
    """AP-SEC9e Teil A3: Der Text der deutschen Galerie-Berichte ist nach dem Umbau auf zwei Sprachen derselbe wie vorher
    (test_daten/galerie_de/, gesichert vor dem Umbau), ohne Datum, Uhrzeit, Laufzeit und Commit-Kennung. Wird ein deutscher
    Text absichtlich geändert, die Vorlage mit `berichtstext.py BERICHT.html --vergleichbar` neu schreiben und das begründen."""

    def test_galerie_deutsch_gleich(self):
        import berichtstext
        ref = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_daten", "galerie_de")
        pdfs = galerie_pdfs("")
        self.assertEqual(len(pdfs), 7, pdfs)
        for p in pdfs:
            html_datei = p[:-4] + ".html"
            name = "beispielbericht" if os.path.basename(p) == "Beispielbericht.pdf" else os.path.basename(os.path.dirname(p))
            with open(html_datei, encoding="utf-8") as f:
                jetzt = berichtstext.vergleichbar(berichtstext.text(f.read()))
            with open(os.path.join(ref, name + ".txt"), encoding="utf-8") as f:
                vorher = f.read().splitlines()
            if jetzt != vorher:
                import difflib
                self.fail(name + ":\n" + "\n".join(list(difflib.unified_diff(vorher, jetzt, "vorher", "jetzt", lineterm=""))[:40]))


class EnglischOhneDeutschTest(unittest.TestCase):
    """AP-SEC9e A8: Im englischen Bericht (Text ohne Code, Pfade und Werkzeug-Originale) keine Umlaute, kein ß und keine
    häufigen deutschen Wörter. Geprüft an allen englischen Galerie-Berichten."""

    def test_prueffunktion(self):
        self.assertTrue(deutsch_im_englischen(["Open findings und more"]))
        self.assertTrue(deutsch_im_englischen(["Grade für you"]))
        self.assertTrue(deutsch_im_englischen(["Note D: 1 kritischer"]))
        self.assertEqual(deutsch_im_englischen(["Opengrep rules patched-codes (MIT, Apache-2.0)"]), [])
        self.assertTrue(deutsch_im_englischen(["Open findings mit more"]))
        self.assertEqual(deutsch_im_englischen(["Note: this is a note about Beispiel-App, grade D."]), [])

    def test_englische_galerie_ohne_deutsch(self):
        import berichtstext
        pdfs = galerie_pdfs(".en")
        self.assertEqual(len(pdfs), 7, pdfs)
        fehler = {}
        for p in pdfs:
            with open(p[:-4] + ".html", encoding="utf-8") as f:
                h = f.read()
            self.assertIn('<html lang="en"', h)
            stellen = deutsch_im_englischen(berichtstext.text(h, ohne_code=True))
            if stellen:
                fehler[os.path.relpath(p, basis())] = stellen[:8]
        self.assertEqual(fehler, {})


class BreiteTabelleTest(unittest.TestCase):
    KOPF = ["Nr.", "Werkzeuge übergeben", "Ausgabegrenze", "Längenprüfung Eingabe", "Feste Antwortform", "Kanarienvogel",
            "Vorprüfung", "Kostenbremse", "Melde-Knopf"]

    def daten(self, kopf, zeilen):
        return {"titel": "T", "projekt": "P", "datum": "1", "anhang": [{"titel": "KI-Karte: Prüfliste", "tabelle": {"kopf": kopf, "zeilen": zeilen}}]}

    def test_breite_tabelle_im_druck_als_liste(self):
        z = ["K1", "nein"] + ["von einem Menschen oder einer KI zu beurteilen"] * 6 + [""]
        h = bauen.baue(self.daten(self.KOPF, [z]), "pdf")
        self.assertIn('<div class="table-wrap nurscreen">', h)   # im HTML rollt die Tabelle seitlich
        liste = h[h.index('<div class="tabliste nurdruck">'):]
        for k in self.KOPF[1:]:
            self.assertIn(f"<dt>{k}</dt>", liste)   # jedes Merkmal steht in der Druckfassung
        self.assertIn("<strong>K1</strong>", liste)
        self.assertIn("<dd>–</dd>", liste)   # leere Zelle sichtbar als Strich
        druck = h[h.index("@media print{"):]
        self.assertIn(".nurdruck{display:block}", druck)
        self.assertIn(".nurscreen{display:none!important}", druck)
        # Merkmal und Stand bleiben in einer Zeile, auch wenn ein langes Merkmal umbricht (kein Verrutschen der Werte)
        self.assertIn(".tabliste dl{display:grid;grid-template-columns:", druck)
        self.assertIn(".tabliste dt{float:none", druck)

    def test_schmale_tabelle_bleibt_tabelle(self):
        h = bauen.baue(self.daten(["Repo", "A", "B", "C"], [["`x`", "an", "aus", "an"]]), "pdf")
        self.assertNotIn("tabliste", h.split("</style>", 1)[1])
        self.assertIn('<div class="table-wrap"><table>', h)
        g = bauen.baue(self.daten(["Repo", "A", "B", "C", "D"], [["`x`", "an", "aus", "an", "aus"]]), "pdf")
        self.assertIn("<strong>Repo: <code>x</code></strong>", g)   # erste Spalte ohne „Nr.“: mit Namen

    def test_leere_werkzeugliste_ohne_leere_tabelle(self):
        """AP-SEC9d: Variante 5 (nur App) zeigte eine Tabelle nur mit Kopfzeile."""
        h = bauen.baue({"titel": "T", "projekt": "P", "datum": "1", "werkzeuge": []}, "pdf")
        self.assertIn('<tr><td colspan="2">Keine Angaben in diesem Lauf.</td></tr>', h)
        self.assertNotIn("<tbody></tbody>", h)
        # der Fußtext rutscht nicht allein auf eine neue letzte Seite
        self.assertIn("footer{margin-top:1rem;padding-top:.4rem;font-size:8.5pt;line-height:1.3;break-before:avoid", h[h.index("@media print{"):])

    def test_druck_verkleinert_nicht(self):
        """Ein Rollbereich darf im Druck nicht auf „sichtbar“ stehen: sonst verkleinert Chrome die ganze Seite."""
        h = bauen.baue(self.daten(self.KOPF, [["K1"] + ["x"] * 8]), "pdf")
        self.assertNotRegex(h, r"\.table-wrap\{[^}]*overflow:visible")

    def test_pruefung_erkennt_text_ausserhalb(self):
        import tempfile, pdf_rand
        with tempfile.TemporaryDirectory() as d:
            def probe(inhalt):
                p = os.path.join(d, "p.pdf")
                open(p, "wb").write(mini_pdf(inhalt))
                return pdf_rand.pruefen(p)
            gut = probe("q .75 0 0 .75 0 0 cm BT /F1 12 Tf 1 0 0 1 100 500 Tm (Hallo) Tj ET 100 400 400 1 re f Q")
            self.assertTrue(pdf_rand.ok(gut), gut)
            self.assertEqual(gut["zeichen"], 5)
            rechts = probe("q .75 0 0 .75 0 0 cm BT /F1 12 Tf 1 0 0 1 720 500 Tm (Vorpruefung) Tj ET Q")   # 540 bis 606 pt
            self.assertFalse(pdf_rand.ok(rechts))
            self.assertEqual(rechts["ausserhalb"][0]["seite"], 1)
            self.assertEqual(rechts["ausserhalb"][0]["text"], "rpruefung")   # „Vo|rpruefung“: „r“ endet bei 553,5 pt, Grenze 551,1 pt
            links = probe("q .75 0 0 .75 0 0 cm BT /F1 12 Tf 1 0 0 1 20 500 Tm [(Ha) -200 (llo)] TJ ET Q")
            self.assertFalse(pdf_rand.ok(links))
            linie = probe("q .75 0 0 .75 0 0 cm 100 400 700 1 re f Q")   # Zelllinie bis 600 pt: Tabelle abgeschnitten
            self.assertEqual(len(linie["formen_ausserhalb"]), 1)
            kurve = probe("q .75 0 0 .75 0 0 cm 700 400 m 900 400 900 420 700 420 c f Q")   # runde Form: zählt nicht
            self.assertEqual(kurve["formen_ausserhalb"], [])
            klein = probe("q .5 0 0 .5 0 0 cm BT /F1 12 Tf 1 0 0 1 100 500 Tm (Hallo) Tj ET Q")   # Chrome hat verkleinert
            self.assertEqual(pdf_rand.verkleinert(klein), [(1, 0.5)])

    def test_galerie_und_beispielbericht_im_rand(self):
        """Alle sechs Galerie-PDFs und der Beispielbericht: kein Text und keine Zelllinie außerhalb des Rands, nicht verkleinert."""
        import pdf_rand
        pdfs = galerie_pdfs(None)   # deutsch und englisch (AP-SEC9e Teil C4)
        self.assertEqual(len(pdfs), 14, pdfs)   # nie still überspringen: fehlt die Galerie, ist das ein Fehler
        schlecht = {}
        for p in pdfs:
            e = pdf_rand.pruefen(p)
            self.assertGreater(e["zeichen"], 1000, p)
            if not pdf_rand.ok(e):
                schlecht[os.path.relpath(p, basis())] = (e["ausserhalb"][:3], e["formen_ausserhalb"][:3], pdf_rand.verkleinert(e))
        self.assertEqual(schlecht, {})

    @unittest.skipUnless(bauen.chrome_finden() and not os.environ.get("SICHERHEIT_CHROME"), "Chrome nicht gefunden")
    def test_echtes_pdf_mit_breiter_tabelle(self):
        """Mit Chrome gebaut: Die Prüfliste mit 9 Spalten (größte Tabelle im Bericht) bleibt im Rand."""
        import json, subprocess, tempfile, pdf_rand
        z = [["K1", "nein"] + ["von einem Menschen oder einer KI zu beurteilen"] * 7,
             ["K2", "ja"] + ["vorhanden (`app/server/sehr_lange_datei_mit_namen.py:120`)"] * 7]
        with tempfile.TemporaryDirectory() as d:
            daten = os.path.join(d, "d.json")
            json.dump(self.daten(self.KOPF, z), open(daten, "w", encoding="utf-8"), ensure_ascii=False)
            subprocess.run([sys.executable, "-I", os.path.join(bauen.HIER, "bauen.py"), daten, "--pdf", os.path.join(d, "o.pdf")],
                           check=True, timeout=200, capture_output=True)
            e = pdf_rand.pruefen(os.path.join(d, "o.pdf"))
        self.assertTrue(pdf_rand.ok(e), (e["ausserhalb"][:3], e["formen_ausserhalb"][:3], pdf_rand.verkleinert(e)))


if __name__ == "__main__":
    unittest.main()
