# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer pruefung_aussen.py ohne Netz (nur erfundene Werte, Domains nach RFC 2606).

Aufruf im Ordner:  python3 -I -m unittest test_aussen
"""
import datetime as dt
import json
import re
import tempfile
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pruefung_aussen as pa  # noqa: E402
import sprache  # noqa: E402  (pruefung_aussen legt werkzeuge/ in den Suchpfad)

sprache.setzen("de")   # die Tests prüfen deutsche Sätze; LANG ist hier oft leer (leer = Englisch)


class Einstellungen(unittest.TestCase):
    def test_schutzschalter(self):
        self.assertFalse(pa.schutzschalter({}))
        self.assertFalse(pa.schutzschalter({"eigene_domains_bestaetigt": "ja"}))
        self.assertTrue(pa.schutzschalter({"eigene_domains_bestaetigt": True}))

    def test_ohne_schalter_kein_netz(self):
        r = pa.pruefen({"websites": ["example.com"]}, Path("/nicht/da"), Path("/nicht/da"), None)
        self.assertIn("eigene_domains_bestaetigt", r["uebersprungen"])
        self.assertEqual(r["funde"], [])

    def test_ziele(self):
        z = pa.ziele_aus_konfig({"websites": ["example.com", {"name": "example.org"}],
                                 "server": {"host_api": "api.example.com"}})
        self.assertEqual(z["websites"], ["example.com", "example.org"])
        self.assertEqual(z["server"], ["api.example.com"])
        self.assertEqual(z["domains"], ["example.com", "example.org"])

    def test_ungueltiger_name(self):
        with self.assertRaises(ValueError):
            pa.ziele_aus_konfig({"websites": ["example.com; rm -rf /"]})
        with self.assertRaises(ValueError):
            pa.ziele_aus_konfig({"websites": ["-x.example.com"]})


class Mail(unittest.TestCase):
    def test_spf(self):
        self.assertEqual(pa.spf_bewerten([])[0], "spf-fehlt")
        self.assertIsNone(pa.spf_bewerten(["v=spf1 +mx -all"])[0])
        self.assertIsNone(pa.spf_bewerten(["v=spf1 include:_spf.example.net ~all"])[0])
        self.assertEqual(pa.spf_bewerten(["v=spf1 +a +mx ?all"])[0], "spf-neutral")
        self.assertEqual(pa.spf_bewerten(["v=spf1 +all"])[0], "spf-offen")
        self.assertEqual(pa.spf_bewerten(["v=spf1 a", "v=spf1 mx"])[0], "spf-mehrfach")
        self.assertEqual(pa.spf_bewerten(["google-site-verification=abc", "v=spf1 mx"])[0], "spf-ohne-all")

    def test_spf_nennt_keinen_ganzen_eintrag(self):
        _, t = pa.spf_bewerten(["v=spf1 ip4:192.0.2.1 include:geheim.example.net ?all"])
        self.assertNotIn("192.0.2.1", t)
        self.assertNotIn("geheim", t)

    def test_dmarc(self):
        self.assertEqual(pa.dmarc_bewerten([])[0], "dmarc-fehlt")
        r, t = pa.dmarc_bewerten(["v=DMARC1; p=none; rua=mailto:dmarc@example.com"])
        self.assertEqual(r, "dmarc-p-none")
        self.assertNotIn("example.com", t)
        self.assertIsNone(pa.dmarc_bewerten(["v=DMARC1; p=reject"])[0])
        self.assertIsNone(pa.dmarc_bewerten(["v=DMARC1;p=quarantine;pct=25"])[0])

    def test_caa(self):
        self.assertEqual(pa.caa_bewerten([])[0], "caa-fehlt")
        r, t = pa.caa_bewerten(['0 issue "letsencrypt.org"', '0 iodef "mailto:x@example.com"'])
        self.assertIsNone(r)
        self.assertIn("letsencrypt.org", t)


class Web(unittest.TestCase):
    def test_header_website_ohne_alles(self):
        regeln = [r for r, _ in pa.header_bewerten({}, "<html></html>", "website")]
        self.assertEqual(regeln, ["header-fehlt-hsts", "header-fehlt-nosniff", "header-fehlt-csp",
                                  "header-fehlt-frame", "header-fehlt-permissions"])

    def test_header_website_vollstaendig(self):
        h = {"Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff",
             "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "Permissions-Policy": "camera=()"}
        self.assertEqual(pa.header_bewerten(h, "", "website"), [])

    def test_meta_csp_zaehlt_aber_nicht_fuer_frame(self):
        text = '<head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'; frame-ancestors \'none\'"></head>'
        regeln = [r for r, _ in pa.header_bewerten({}, text, "website")]
        self.assertNotIn("header-fehlt-csp", regeln)
        self.assertIn("header-fehlt-frame", regeln)  # frame-ancestors wirkt per Meta nicht

    def test_header_server(self):
        self.assertEqual(pa.header_bewerten({"strict-transport-security": "max-age=31536000",
                                             "x-content-type-options": "nosniff"}, "", "server"), [])
        self.assertEqual([r for r, _ in pa.header_bewerten({"strict-transport-security": "max-age=600",
                                                            "x-content-type-options": "nosniff"}, "", "server")],
                         ["header-hsts-kurz"])

    def test_sri(self):
        text = ('<script src="/eigen.js"></script>'
                '<script src="https://cdn.example.net/a.js"></script>'
                '<script src="https://cdn.example.org/b.js" integrity="sha384-x" crossorigin></script>'
                '<link rel="stylesheet" href="https://fonts.example.net/c.css">'
                '<link rel="canonical" href="https://example.com/">'
                '<script src="https://static.example.com/d.js"></script>')
        self.assertEqual(pa.sri_bewerten(text, "example.com"),
                         [("script", "https://cdn.example.net"), ("stylesheet", "https://fonts.example.net")])

    def test_ablauf(self):
        self.assertEqual(pa.ablauf_bewerten(-1, "zertifikat"), ("zertifikat-abgelaufen", "hoch"))
        self.assertEqual(pa.ablauf_bewerten(10, "zertifikat"), ("zertifikat-laeuft-bald-ab", "mittel"))
        self.assertEqual(pa.ablauf_bewerten(20, "zertifikat"), (None, None))
        self.assertEqual(pa.ablauf_bewerten(20, "domain"), ("domain-laeuft-bald-ab", "mittel"))
        jetzt = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)
        self.assertEqual(pa.tage_bis(dt.datetime(2030, 1, 31, tzinfo=dt.timezone.utc), jetzt), 30)

    def test_rdap(self):
        boot = {"services": [[["com", "net"], ["https://rdap.example.net/com/v1/"]], [["org"], ["http://x/", "https://y"]]]}
        self.assertEqual(pa.rdap_basis(boot, "example.com"), "https://rdap.example.net/com/v1/")
        self.assertEqual(pa.rdap_basis(boot, "example.org"), "https://y/")
        self.assertIsNone(pa.rdap_basis(boot, "example.invalid"))
        d = {"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                        {"eventAction": "expiration", "eventDate": "2031-10-25T10:00:00Z"}]}
        self.assertEqual(pa.rdap_ablauf(d).year, 2031)

    def test_testssl_uebersetzung(self):
        daten = [
            {"id": "TLS1_3", "severity": "OK", "finding": "offered with final"},
            {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
            {"id": "BREACH", "severity": "MEDIUM", "finding": "potentially VULNERABLE"},
            {"id": "HSTS", "severity": "LOW", "finding": "not offered"},
            {"id": "DNS_CAArecord", "severity": "LOW", "finding": "--"},
            {"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "failed"},
            {"id": "scanProblem", "severity": "FATAL", "finding": "No connection"},
        ]
        funde, fehler = pa.testssl_funde(daten)
        self.assertEqual([f[0] for f in funde], ["TLS1", "BREACH", "cert_chain_of_trust"])
        self.assertEqual(funde[2][1], "kritisch")
        self.assertEqual(len(fehler), 1)


class Ergebnisform(unittest.TestCase):
    def test_status(self):
        e = pa.Ergebnis()
        e.gelaufen("example.com", "header")
        e.fund("example.com", "dns-spf", "spf-neutral", "mittel", "t")
        e.gelaufen("example.com", "dns-spf")  # ein Fund bleibt ein Fund
        e.kaputt("example.org", "rdap", "x")
        self.assertEqual(e.status["aussen:example.com"], {"header": "PASSED", "dns-spf": "FAILED"})
        self.assertEqual(e.status["aussen:example.org"], {"rdap": "FEHLER"})
        self.assertEqual(e.funde[0]["repo"], "aussen:example.com")


class OhneDigTest(unittest.TestCase):
    """AP-SEC8a: fehlendes dig (Linux ohne dnsutils) gibt eine klare Meldung statt eines Absturzes."""

    def test_dig_fehlt(self):
        alt = os.environ.get("PATH")
        os.environ["PATH"] = "/nonexistent"
        try:
            with self.assertRaises(pa.WerkzeugFehlt):
                pa.dig("example.com", "TXT")
        finally:
            os.environ["PATH"] = alt


class LokalesZiel(unittest.TestCase):
    """AP-SEC9b: Website auf dem eigenen Rechner (nur 127.0.0.1), ein kleiner Server nur für diesen Test."""
    def test_nur_loopback(self):
        self.assertEqual(pa.lokale_ziele({"lokale_websites": ["http://127.0.0.1:8765/", "localhost:9000"]}),
                         ["127.0.0.1:8765", "localhost:9000"])
        for falsch in ("10.0.0.1:80", "beispiel.example:80", "127.0.0.1", "127.0.0.1:80/../x", "127.0.0.2:80"):
            with self.assertRaises(ValueError):
                pa.lokale_ziele({"lokale_websites": [falsch]})

    def test_abruf_header_und_fremde_skripte(self):
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                b = b'<html><script src="https://cdn.beispiel.example/a.js"></script></html>'
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(b)
            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ziel = f"127.0.0.1:{srv.server_port}"
            erg = pa.pruefen({"lokale_websites": [ziel]}, Path(tempfile.mkdtemp()), Path("/nicht/da"), None, meldung=lambda x: None)
        finally:
            srv.shutdown()
        self.assertEqual(erg["lokal"], [ziel])
        regeln = {f["regel"] for f in erg["funde"]}
        self.assertIn("sri-fehlt-script", regeln)
        self.assertFalse(any("hsts" in r for r in regeln))
        self.assertFalse(any("nosniff" in r for r in regeln))
        self.assertEqual(erg["fehler"], [])
        self.assertNotIn("testssl", json.dumps(erg["status"]))


# ---------------------------------------------------------------- Deutsch und Englisch (AP-SEC9e)

DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|geprüft|Befund|Hinweis|oder|der|die|das|ist|mit|für|kein|keine|keiner|Abruf|Umleitung|"
                     r"Tage|vorhanden|fehlt|Zertifikat|Einstellungsdatei|weiter)\b")


class Attrappen:
    """Fernprüfung ohne Netz: Abruf, Zertifikat, DNS, RDAP und testssl sind erfunden (Domains nach RFC 2606)."""

    def __enter__(self):
        jetzt = dt.datetime.now(dt.timezone.utc)
        self.alt = {k: getattr(pa, k) for k in ("abrufen", "zertifikat_ablauf", "dig", "json_holen", "testssl_laufen", "loest_auf")}

        def abrufen(url, umleitungen=True):
            h = url.split("/")[2]
            if url.startswith("http://"):
                return (200, {}, "", url) if h == "b.example" else (301, {"Location": f"https://{h}/"}, "", url)
            return 200, {}, '<script src="https://cdn.fremd.example/x.js"></script>', "https://next.example/" if h == "a.example" else url

        def zert(host):
            if host == "b.example":
                e = pa.ssl.SSLCertVerificationError(1, "x")
                e.verify_message = "self-signed certificate"
                raise e
            return jetzt + dt.timedelta(days=5, hours=1)

        def dig(name, typ):
            return {"CNAME": ["tot.example."] if name == "a.example" else [], "TXT": [], "CAA": [], "MX": []}[typ]

        def json_holen(url):
            if url == pa.RDAP_BOOTSTRAP:
                return {"services": [[["example"], ["https://rdap.example/"]]]}
            return {"events": [{"eventAction": "expiration", "eventDate": (jetzt + dt.timedelta(days=1, hours=1)).isoformat()}]}

        pa.abrufen, pa.zertifikat_ablauf, pa.dig, pa.json_holen = abrufen, zert, dig, json_holen
        pa.testssl_laufen = lambda *a: (_ for _ in ()).throw(RuntimeError("x"))
        pa.loest_auf = lambda n: False
        return self

    def __exit__(self, *a):
        for k, v in self.alt.items():
            setattr(pa, k, v)


def lauf() -> dict:
    with Attrappen():
        ts = Path(tempfile.mkdtemp()) / "testssl.sh"
        ts.write_text("x")
        meld = []
        erg = pa.pruefen({"eigene_domains_bestaetigt": True, "websites": ["a.example", "b.example"]}, Path(tempfile.mkdtemp()), ts,
                         None, None, 0, meld.append)
    erg["meldungen"] = meld
    return erg


def anzeige(erg: dict) -> list:
    """Anzeige-Texte: Zeilen, Fund-Texte, Fehler, Konsole (ohne Regeln und Werkzeug-Kennwerte)."""
    return ([p for _, p, _ in erg["zeilen"]] + [e for _, _, e in erg["zeilen"]] + [f["text"] for f in erg["funde"]]
            + erg["fehler"] + erg["meldungen"])


class Sprachen(unittest.TestCase):
    def tearDown(self):
        sprache.setzen("de")

    def test_englisch_ohne_deutsche_woerter(self):
        sprache.setzen("en")
        texte = anzeige(lauf())
        texte += [pa.pruefen({"websites": ["example.com"]}, Path("/nicht/da"), Path("/nicht/da"), None)["uebersprungen"],
                  pa.pruefen({}, Path("/nicht/da"), Path("/nicht/da"), None)["uebersprungen"]]
        for f in (pa.spf_bewerten, pa.dmarc_bewerten, pa.caa_bewerten):
            for x in ([], ["v=spf1 ~all"], ["v=DMARC1; p=quarantine; pct=5"], ['0 issue "x.example"']):
                texte.append(f(x)[1])
        texte += [t for _, t in pa.header_bewerten({}, "", "website")]
        for t in texte:
            self.assertIsNone(DEUTSCH.search(t), t)
        z = {(ziel, p): e for ziel, p, e in lauf()["zeilen"]}
        self.assertRegex(z[("a.example", "Certificate")], r"^valid until \d{4}-\d{2}-\d{2} \(5 days left\)$")   # Datum englisch als JJJJ-MM-TT

    def test_deutsch_unveraendert(self):
        sprache.setzen("en")
        lauf()
        sprache.setzen("de")
        erg = lauf()
        z = {(ziel, p): e for ziel, p, e in erg["zeilen"]}
        self.assertEqual(z[("a.example", "Abruf HTTPS")], "Status 200, weiter zu next.example")
        self.assertRegex(z[("a.example", "Zertifikat")], r"^gültig bis \d\d\.\d\d\.\d{4} \(5 Tage\)$")
        self.assertEqual(z[("b.example", "HTTP auf HTTPS")], "keine Umleitung (Status 200)")
        self.assertIn("a.example testssl: RuntimeError", erg["fehler"])
        self.assertIn("  a.example (website) …", erg["meldungen"])
        f = {f["regel"]: f for f in erg["funde"]}
        self.assertEqual(f["zertifikat-ungueltig"]["text"], "Zertifikat nicht gültig (self-signed certificate)")   # Werkzeugtext bleibt
        self.assertEqual(f["cname-verwaist"]["schwere"], "hoch")   # Kennwert
        self.assertEqual(pa.spf_bewerten([]), ("spf-fehlt", "kein SPF-Eintrag"))

    def test_ein_und_mehrzahl(self):
        sprache.setzen("en")
        self.assertEqual([pa._anz("domain_wert", n, datum="2030-01-01") for n in (0, 1, 2)],
                         ["2030-01-01 (in 0 days)", "2030-01-01 (in 1 day)", "2030-01-01 (in 2 days)"])
        self.assertIn("Domain expires on", " ".join(f["text"] for f in lauf()["funde"]))
        self.assertIn("(in 1 day)", " ".join(f["text"] for f in lauf()["funde"]))
        sprache.setzen("de")
        self.assertEqual([pa._anz("domain_wert", n, datum="01.01.2030") for n in (0, 1, 2)],
                         ["01.01.2030 (0 Tage)", "01.01.2030 (1 Tag)", "01.01.2030 (2 Tage)"])   # AP-SEC9f D3: Einzahl richtig

    def test_werkzeugname_nur_in_der_anzeige(self):
        e = pa.Ergebnis()
        sprache.setzen("en")
        e.kaputt("example.com", "zertifikat", "x")
        self.assertEqual(e.fehler, ["example.com certificate: x"])
        self.assertEqual(e.status["aussen:example.com"], {"zertifikat": "FEHLER"})


class RdapOhneDienst(unittest.TestCase):
    """AP-SEC12a Teil E: Endung ohne RDAP-Dienst (wie .at) ist „nicht möglich“, kein Ausfall; echte Fehler verständlich.
    Ohne Netz: erfundene Bootstrap-Liste (nur `example`), erfundene Endung `.beispiel`."""

    def lauf(self, websites, json_fehler=None):
        alt = pa.json_holen
        with Attrappen():
            boot = pa.json_holen

            def json_holen(url):
                if json_fehler and url != pa.RDAP_BOOTSTRAP:
                    raise json_fehler
                return boot(url)
            pa.json_holen = json_holen
            ts = Path(tempfile.mkdtemp()) / "testssl.sh"
            ts.write_text("x")
            erg = pa.pruefen({"eigene_domains_bestaetigt": True, "websites": websites}, Path(tempfile.mkdtemp()), ts, None, None, 0,
                             lambda *_: None)
        self.assertIs(pa.json_holen, alt)
        return erg

    def tearDown(self):
        sprache.setzen("de")

    def test_kein_dienst_ist_nicht_moeglich(self):
        import werkzeugstatus
        erg = self.lauf(["c.beispiel"])
        self.assertEqual(erg["status"]["aussen:c.beispiel"]["rdap"], pa.NICHT_MOEGLICH)
        self.assertFalse([f for f in erg["fehler"] if "rdap" in f.lower()], erg["fehler"])
        self.assertEqual(erg["nicht_moeglich"][0]["grund"],
                         "Für .beispiel gibt es keine öffentliche Abfrage des Ablaufdatums. Bitte beim Registrar prüfen.")
        self.assertIn(("c.beispiel", "Domain-Ablauf (RDAP)",
                       "Für .beispiel gibt es keine öffentliche Abfrage des Ablaufdatums. Bitte beim Registrar prüfen."), erg["zeilen"])
        zeilen = werkzeugstatus.sammeln({"aussen"}, [], {}, erg, None, None, None, [])
        rdap = [z for z in zeilen if z["werkzeug"] == "rdap"]
        self.assertEqual([z["zustand"] for z in rdap], [werkzeugstatus.UEBERSPRUNGEN])
        self.assertIn("nicht möglich", rdap[0]["grund"])
        self.assertFalse(any(z["werkzeug"] == "rdap" for z in werkzeugstatus.zusammenfassung(zeilen)["ausgefallen"]))
        sprache.setzen("en")
        erg = self.lauf(["c.beispiel"])
        self.assertEqual(erg["nicht_moeglich"][0]["grund"],
                         "There is no public lookup of the expiry date for .beispiel. Please check with your registrar.")

    def test_echte_fehler_bleiben_ausfall_mit_klarem_text(self):
        import urllib.error
        for fehler, wort in ((urllib.error.URLError(TimeoutError("x")), "Zeitüberschreitung"),
                             (urllib.error.URLError(OSError("x")), "nicht erreichbar"),
                             (ValueError("x"), "nicht lesbar")):
            erg = self.lauf(["a.example"], fehler)
            self.assertEqual(erg["status"]["aussen:a.example"]["rdap"], "FEHLER")
            rdap = [f for f in erg["fehler"] if "rdap" in f.lower()]
            self.assertEqual(len(rdap), 1, erg["fehler"])
            self.assertIn(wort, rdap[0])
            self.assertNotIn("Error", rdap[0])


if __name__ == "__main__":
    unittest.main()
