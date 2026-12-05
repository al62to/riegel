# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Passive Pruefung von Websites und Servern von aussen (Teil von werkzeuge/pruefen).

Nur das, was jeder Browser und jedes Mailprogramm auch tut:
- ein normaler Abruf der Startseite je Ziel (HTTPS, dazu einmal HTTP fuer die Umleitung),
- TLS-Handshakes mit testssl.sh, nur Port 443, gemaessigt (--ids-friendly, eine IP, nacheinander),
- DNS-Abfragen (SPF, DMARC, CAA, CNAME) mit dig,
- oeffentliche RDAP-Abfrage fuer das Ablaufdatum der Domain.

Bewusst NICHT: Portscan, nmap, ZAP, Nuclei, Lasttests, Anmeldeversuche, Formulare, SSH.

Schutzschalter: Laeuft nur, wenn in der Einstellungsdatei `eigene_domains_bestaetigt: true` steht.
Dieser Code enthaelt keine Projektdaten; Ziele kommen aus der Einstellungsdatei.

Ergebnis je Ziel: Funde im selben Format wie die ASH-Funde in pruefen.py
(repo = "aussen:<ziel>", werkzeug, regel, datei = ziel, schwere, text) und Status je Werkzeug
(PASSED = gelaufen ohne Fund, FAILED = gelaufen mit Fund, FEHLER = nicht gelaufen).
Nutzertexte aus der Sprachdatei (werkzeuge/sprache, Abschnitt texte.aussen); Regeln, Werkzeugnamen und Meldungen
von testssl.sh bleiben wie sie sind.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html.parser
import http.client as http_client
import json
import os
import re
import socket
import ssl
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

if str(Path(__file__).resolve().parent.parent.parent / "werkzeuge") not in sys.path:
    sys.path.append(str(Path(__file__).resolve().parent.parent.parent / "werkzeuge"))   # sprache (AP-SEC9e)
import sprache  # noqa: E402

BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/158.0 Safari/537.36")
RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
NICHT_MOEGLICH = "NICHT_MOEGLICH"   # Status: die Prüfung gibt es für dieses Ziel nicht (kein Ausfall), AP-SEC12a
TIMEOUT = 20

# testssl-Kennungen, die andere Teile dieses Moduls schon pruefen (Header, CAA, Ablauf) oder nur Beschreibung sind.
TESTSSL_SELBST_GEPRUEFT = re.compile(
    r"^(HSTS.*|HPKP.*|banner_.*|cookie_.*|security_headers|X-.*|DNS_CAArecord|cert_notAfter|cert_notBefore|"
    r"cert_validityPeriod|cert_expirationStatus|cert_extlifeSpan|overall_grade|grade_cap.*|engine_problem|"
    r"pre_128cipher|service|scanTime|clientsimulation.*|optimal_proto|TLS_session_ticket|sessionresumption_.*|"
    r"rp_banner|app_banner|trust|cert_crlDistributionPoints|cert_ocspURL|OCSP_stapling|cert_mustStapleExtension|"
    r"certificate_transparency|cert_caIssuers|intermediate_cert.*|cert_eTLS|DNS_HTTPS_rrecord)$")
TESTSSL_SCHWERE = {"CRITICAL": "kritisch", "HIGH": "hoch", "MEDIUM": "mittel", "LOW": "niedrig"}


def _t(schluessel: str, /, **werte) -> str:
    return sprache.t("aussen." + schluessel, **werte)


def _anz(schluessel: str, n: int, /, **werte) -> str:
    return sprache.anz("aussen." + schluessel, n, **werte)


def werkzeug_anzeige(werkzeug: str) -> str:
    """Name eines Werkzeugs (Kennwert im Status) für die Anzeige; unbekannte Namen bleiben."""
    try:
        return _t("werkzeug." + werkzeug)
    except KeyError:
        return werkzeug


def _datum(zeitpunkt: dt.datetime) -> str:
    """Deutsch 03.12.2026, englisch 2026-12-03."""
    return sprache.datum(zeitpunkt.date().isoformat())


# ---------------------------------------------------------------- Einstellungen

def ziele_aus_konfig(konfig: dict) -> dict:
    """Liest Websites, Server und Domains aus der Einstellungsdatei.

    websites: Liste von Hostnamen (oder {name: ...}).
    server:   {host_api: name} oder {hosts: [namen]} oder Liste von Namen.
    domains:  optional; sonst die letzten zwei Teile jedes Namens.
    """
    def namen(x):
        out = []
        for e in x or []:
            n = e.get("name") if isinstance(e, dict) else e
            if n:
                out.append(str(n).strip().lower().rstrip("."))
        return out

    websites = namen(konfig.get("websites"))
    s = konfig.get("server") or {}
    if isinstance(s, list):
        server = namen(s)
    else:
        server = namen(s.get("hosts")) + ([str(s["host_api"]).lower()] if s.get("host_api") else [])
    for n in websites + server:
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", n):
            raise ValueError(_t("ungueltiger_host", name=repr(n)))
    domains = namen(konfig.get("domains")) or sorted({".".join(n.split(".")[-2:]) for n in websites + server})
    return {"websites": websites, "server": [x for x in server if x not in websites], "domains": domains}


def schutzschalter(konfig: dict) -> bool:
    return konfig.get("eigene_domains_bestaetigt") is True


# ---------------------------------------------------------------- Bewertungen (rein, testbar)

def spf_bewerten(txts: list) -> tuple:
    """Gibt (regel oder None, kurztext) zurueck. Nur der all-Teil wird genannt, nie der ganze Eintrag."""
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf:
        return "spf-fehlt", _t("spf_fehlt")
    if len(spf) > 1:
        return "spf-mehrfach", _t("spf_mehrfach")
    m = re.search(r"(^|\s)([+?~-]?)all(\s|$)", spf[0].lower())
    if not m:
        if "redirect=" in spf[0].lower():
            return None, _t("spf_redirect")
        return "spf-ohne-all", _t("spf_ohne_all")
    q = m.group(2) or "+"
    if q == "-":
        return None, _t("spf_streng")
    if q == "~":
        return None, _t("spf_weich")
    return ("spf-neutral" if q == "?" else "spf-offen"), _t("spf_endet", q=q)


def dmarc_bewerten(txts: list) -> tuple:
    d = [t for t in txts if t.lower().replace(" ", "").startswith("v=dmarc1")]
    if not d:
        return "dmarc-fehlt", _t("dmarc_fehlt")
    tags = {}
    for teil in d[0].split(";"):
        if "=" in teil:
            k, v = teil.split("=", 1)
            tags[k.strip().lower()] = v.strip().lower()
    p = tags.get("p", "")
    pct = tags.get("pct", "100")
    if p == "none" or p not in ("quarantine", "reject"):
        return "dmarc-p-none", _t("dmarc_none", p=p or '?')
    if pct != "100":
        return None, _t("dmarc_pct", p=p, pct=pct)
    return None, _t("dmarc_ok", p=p)


def caa_bewerten(eintraege: list) -> tuple:
    issue = [e for e in eintraege if re.search(r"\bissue(wild)?\b", e)]
    if not issue:
        return "caa-fehlt", _t("caa_fehlt")
    stellen = sorted({m.group(1) for e in issue for m in [re.search(r'"([^"]*)"', e)] if m})
    return None, _t("caa_erlaubt", liste=", ".join(stellen or ["?"]))


def header_bewerten(header: dict, html_text: str, art: str) -> list:
    """art: website oder server. Gibt Liste (regel, text) fehlender Schutz-Header zurueck."""
    h = {k.lower(): v for k, v in header.items()}
    meta = MetaLeser.lesen(html_text or "")
    csp = h.get("content-security-policy", "") or meta.get("content-security-policy", "")
    fehlt = []
    if "strict-transport-security" not in h:
        fehlt.append(("header-fehlt-hsts", _t("hsts_fehlt")))
    else:
        m = re.search(r"max-age=(\d+)", h["strict-transport-security"])
        if not m or int(m.group(1)) < 15552000:
            fehlt.append(("header-hsts-kurz", _t("hsts_kurz")))
    if (h.get("x-content-type-options", "").lower() != "nosniff"):
        fehlt.append(("header-fehlt-nosniff", _t("nosniff_fehlt")))
    if art == "website":
        if not csp:
            fehlt.append(("header-fehlt-csp", _t("csp_fehlt")))
        if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
            fehlt.append(("header-fehlt-frame", _t("frame_fehlt")))
        if "permissions-policy" not in h:
            fehlt.append(("header-fehlt-permissions", _t("permissions_fehlt")))
    return fehlt


class MetaLeser(html.parser.HTMLParser):
    """Liest Meta-Angaben (http-equiv, referrer) und eingebundene Skripte und Stylesheets."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta: dict = {}
        self.quellen: list = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta":
            if a.get("http-equiv"):
                self.meta[a["http-equiv"].lower()] = a.get("content", "")
            elif a.get("name", "").lower() == "referrer":
                self.meta["referrer"] = a.get("content", "")
        elif tag == "script" and a.get("src"):
            self.quellen.append(("script", a["src"], "integrity" in a))
        elif tag == "link" and "stylesheet" in a.get("rel", "").lower().split() and a.get("href"):
            self.quellen.append(("stylesheet", a["href"], "integrity" in a))

    @classmethod
    def lesen(cls, text: str) -> dict:
        p = cls()
        try:
            p.feed(text)
        except Exception:  # noqa: BLE001 (kaputtes HTML: was gelesen ist, gilt)
            pass
        return p.meta


def sri_bewerten(html_text: str, host: str) -> list:
    """Fremde Skripte und Stylesheets ohne integrity-Attribut. Gibt Liste (art, ursprung) zurueck."""
    p = MetaLeser()
    try:
        p.feed(html_text or "")
    except Exception:  # noqa: BLE001
        pass
    out = []
    for art, url, hat_integrity in p.quellen:
        u = urllib.parse.urlparse(urllib.parse.urljoin(f"https://{host}/", url))
        fremd = u.hostname and u.hostname.lower() != host and not u.hostname.lower().endswith("." + host)
        if fremd and not hat_integrity:
            out.append((art, f"{u.scheme}://{u.hostname}"))
    return sorted(set(out))


# AP-SEC12b Teil D (Fehlalarm aus einem echten Lauf): Unter der Domain lag noch die Platzhalterseite des Hosters; deren Skripte
# und Stylesheets (ohne integrity) kamen vom Hoster. Das ist kein Mangel der eigenen Seite, sondern ein Hinweis.
PLATZHALTER_HOST = re.compile(r"^(defaultpage|default-page|parkingpage|parking-page|placeholder|platzhalter)\.", re.I)
PLATZHALTER_TITEL = re.compile(r"<title>\s*(default\s*(web\s*)?page|domain\s+(is\s+)?parked|this\s+domain\s+is\s+parked|"
                               r"diese\s+domain\s+(ist\s+)?(reserviert|geparkt)|willkommen\s+auf\s+ihrer\s+(neuen\s+)?(domain|webseite)|"
                               r"website\s+coming\s+soon)\b", re.I)


def platzhalter_seite(html_text: str, fremd: list) -> bool:
    """True, wenn die Seite die Platzhalterseite eines Hosters ist: alle fremden Quellen von einem Platzhalter-Host
    (zum Beispiel defaultpage.<hoster>) oder ein typischer Titel einer Platzhalterseite."""
    hosts = [urllib.parse.urlparse(u).hostname or "" for _, u in fremd]
    if hosts and all(PLATZHALTER_HOST.match(h) for h in hosts):
        return True
    return bool(PLATZHALTER_TITEL.search(html_text or ""))


def tage_bis(ende: dt.datetime, jetzt: dt.datetime | None = None) -> int:
    jetzt = jetzt or dt.datetime.now(dt.timezone.utc)
    return int((ende - jetzt).total_seconds() // 86400)


def ablauf_bewerten(tage: int, art: str) -> tuple:
    """art: zertifikat oder domain. Gibt (regel oder None, schwere)."""
    if tage < 0:
        return f"{art}-abgelaufen", "hoch"
    grenze = 14 if art == "zertifikat" else 30
    if tage < grenze:
        return f"{art}-laeuft-bald-ab", "mittel"
    return None, None


def rdap_ablauf(daten: dict) -> dt.datetime | None:
    for e in daten.get("events") or []:
        if e.get("eventAction") == "expiration" and e.get("eventDate"):
            return dt.datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
    return None


def rdap_basis(bootstrap: dict, domain: str) -> str | None:
    tld = domain.rsplit(".", 1)[-1]
    for tlds, urls in bootstrap.get("services") or []:
        if tld in tlds and urls:
            u = next((x for x in urls if x.startswith("https://")), urls[0])
            return u if u.endswith("/") else u + "/"
    return None


def testssl_funde(eintraege: list) -> tuple:
    """Uebersetzt die JSON-Ausgabe von testssl.sh. Gibt (funde, fehler) zurueck; funde = Liste (id, schwere, text)."""
    funde, fehler = [], []
    for e in eintraege:
        i, sev = str(e.get("id", "")), str(e.get("severity", "")).upper()
        if i in ("scanProblem",) or sev == "FATAL":
            fehler.append(str(e.get("finding", ""))[:200])
            continue
        if sev not in TESTSSL_SCHWERE or TESTSSL_SELBST_GEPRUEFT.match(i):
            continue
        funde.append((i, TESTSSL_SCHWERE[sev], str(e.get("finding", ""))[:200]))
    return funde, fehler


# ---------------------------------------------------------------- Abfragen (Netz)

class WerkzeugFehlt(RuntimeError):
    """Ein Programm des Rechners fehlt (zum Beispiel dig unter Linux ohne das Paket dnsutils)."""


class AussenFehler(RuntimeError):
    """Fehler einer Außen-Prüfung mit bekannter Art (AP-SEC12b C5). `art` ist ein Schlüssel unter texte.aussen
    (fehler_name, fehler_abgelehnt, fehler_tls, fehler_zeit, fehler_antwort, fehler_dns, ...); `werte` füllt den Text."""

    def __init__(self, art: str, detail: str = "", **werte):
        super().__init__(f"{art}: {detail}" if detail else art)
        self.art, self.werte = art, werte


def dig(name: str, typ: str) -> list:
    try:
        r = subprocess.run(["dig", "+short", "+time=5", "+tries=2", typ, name], capture_output=True, text=True, timeout=30)
    except FileNotFoundError as e:
        raise WerkzeugFehlt("dig fehlt") from e
    except subprocess.TimeoutExpired as e:
        raise AussenFehler("fehler_zeit", f"dig {typ}") from e
    if r.returncode != 0 or "connection timed out" in (r.stdout or "").lower():
        # dig: 9 = keine Antwort vom DNS-Server (Zeitüberschreitung), sonst Abfrage fehlgeschlagen
        if r.returncode == 9 or "timed out" in (r.stdout + r.stderr).lower():
            raise AussenFehler("fehler_zeit", f"dig {typ}")
        raise AussenFehler("fehler_dns", f"dig {typ}", code=r.returncode)
    zeilen = [z.strip() for z in r.stdout.splitlines() if z.strip() and not z.startswith(";")]
    if typ == "TXT":
        # "teil1" "teil2" -> zusammenfuegen
        return ["".join(re.findall(r'"((?:[^"\\]|\\.)*)"', z)) or z for z in zeilen]
    return zeilen


def loest_auf(name: str) -> bool:
    try:
        socket.getaddrinfo(name, 443)
        return True
    except socket.gaierror:
        return False


class _KeineUmleitung(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def abrufen(url: str, umleitungen: bool = True) -> tuple:
    """Ein normaler Abruf wie ein Browser. Gibt (status, header, text, endadresse) zurueck."""
    req = urllib.request.Request(url, headers={"User-Agent": BROWSER_UA, "Accept": "text/html,*/*;q=0.8",
                                               "Accept-Language": "de,en;q=0.8"})
    opener = urllib.request.build_opener() if umleitungen else urllib.request.build_opener(_KeineUmleitung)
    try:
        with opener.open(req, timeout=TIMEOUT) as r:  # noqa: S310 (nur https/http auf Ziele aus der Einstellungsdatei)
            text = r.read(2_000_000).decode("utf-8", "replace")
            return r.status, dict(r.headers.items()), text, r.geturl()
    except urllib.error.HTTPError as e:
        text = e.read(2_000_000).decode("utf-8", "replace") if e.fp else ""
        return e.code, dict(e.headers.items()), text, url


def zertifikat_ablauf(host: str) -> dt.datetime:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=TIMEOUT) as s:
        with ctx.wrap_socket(s, server_hostname=host) as t:
            cert = t.getpeercert()
    return dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)


def fehler_art(e: BaseException) -> tuple:
    """Ordnet einen Fehler einer verständlichen Art zu (AP-SEC12b C5). Gibt (Schlüssel unter texte.aussen, Werte) zurück.
    Arten: Name nicht auflösbar, Verbindung abgelehnt, kein TLS/Handshake, Zertifikat, Zeitüberschreitung,
    Fehlerantwort (HTTP), unerwartete Antwort, Netz allgemein, Programm fehlt; sonst unerwarteter Fehler mit Meldung."""
    if isinstance(e, AussenFehler):
        return e.art, e.werte
    if isinstance(e, WerkzeugFehlt):
        return "fehler_programm", {"name": str(e).split()[0] if str(e) else "?"}
    if isinstance(e, urllib.error.HTTPError):
        return "fehler_http", {"code": e.code}
    grund = getattr(e, "reason", None)
    for x in (e, grund):   # urllib verpackt den eigentlichen Fehler in URLError.reason
        if isinstance(x, (TimeoutError, socket.timeout, subprocess.TimeoutExpired)):
            return "fehler_zeit", {}
        if isinstance(x, socket.gaierror):
            return "fehler_name", {}
        if isinstance(x, ConnectionRefusedError):
            return "fehler_abgelehnt", {}
        if isinstance(x, ssl.SSLCertVerificationError):
            return "fehler_zertifikat", {"grund": getattr(x, "verify_message", "") or "?"}
        if isinstance(x, ssl.SSLError):
            return "fehler_tls", {}
    if isinstance(e, (http_client.HTTPException, json.JSONDecodeError, UnicodeDecodeError, ValueError)):
        return "fehler_antwort", {}
    if isinstance(e, (urllib.error.URLError, ConnectionError, OSError)):
        return "fehler_netz", {}
    return "fehler_sonst", {"typ": type(e).__name__ + (f": {str(e)[:120]}" if str(e) else "")}


def fehler_text(e: BaseException) -> str:
    """Verständliche Meldung statt Programmfehler (AP-SEC12a Teil E, AP-SEC12b C5); nie nur der Klassenname."""
    art, werte = fehler_art(e)
    return _t(art, **werte)


# Meldungen von testssl.sh (Ausgabe oder scanProblem/FATAL im JSON) und ihre Art (AP-SEC12b C5). Reihenfolge zählt.
TESTSSL_MELDUNGEN = (
    (re.compile(r"no (ip|ipv4|ipv6|ipv4/ipv6) address|can't resolve|cannot resolve|not resolvable|no a(aaa)? record|"
                r"doesn't resolve|could not resolve", re.I), "fehler_name"),
    (re.compile(r"doesn't seem to be a tls/ssl enabled server|not a tls/ssl enabled|handshake failure|handshake failed|"
                r"no tls/ssl|ssl handshake", re.I), "fehler_tls"),
    (re.compile(r"connection refused", re.I), "fehler_abgelehnt"),
    (re.compile(r"timed? ?out|timeout", re.I), "fehler_zeit"),
    (re.compile(r"can't connect|cannot connect|couldn't connect|unable to connect|connect problem", re.I), "fehler_verbindung"),
)


def testssl_fehler_art(text: str) -> str | None:
    """Übersetzt eine Meldung von testssl.sh in eine Fehler-Art (Schlüssel unter texte.aussen) oder None (unbekannt)."""
    for muster, art in TESTSSL_MELDUNGEN:
        if muster.search(text or ""):
            return art
    return None


def testssl_meldung(fehler: list) -> str:
    """Text für scanProblem/FATAL aus dem JSON von testssl.sh: bekannte Art verständlich, sonst Originaltext mit Hinweis."""
    roh = "; ".join(fehler)
    art = testssl_fehler_art(roh)
    return _t(art) if art else _t("fehler_testssl_meldung", text=roh[:200] or "?")


def json_holen(url: str) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 (feste https-Quellen)
        return json.loads(r.read(5_000_000).decode("utf-8"))


def testssl_laufen(testssl: Path, host: str, ordner: Path, openssl: str | None) -> list:
    aus = ordner / f"testssl_{host}.json"
    if aus.exists():
        aus.unlink()
    cmd = ["bash", str(testssl), "--quiet", "--color", "0", "--warnings", "batch", "--ids-friendly",
           "--ip", "one", "--connect-timeout", "10", "--openssl-timeout", "10",
           "-p", "-S", "-U", "--jsonfile", str(aus)]
    if openssl:
        cmd += ["--openssl", openssl]
    cmd.append(f"{host}:443")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=900, cwd=str(ordner))
    except subprocess.TimeoutExpired as e:
        raise AussenFehler("fehler_zeit", "testssl") from e
    if not aus.exists():
        # AP-SEC12b C5: Ausgabe auswerten (Name, kein TLS, abgelehnt, Zeitüberschreitung), sonst Exitcode nennen
        art = testssl_fehler_art(f"{r.stdout}\n{r.stderr}")
        raise AussenFehler(art or "fehler_testssl_exit", "testssl", code=r.returncode)
    try:
        daten = json.loads(aus.read_text(encoding="utf-8") or "[]")
    except ValueError as e:
        raise AussenFehler("fehler_antwort", "testssl") from e
    finally:
        aus.unlink()
    if not isinstance(daten, list):
        raise AussenFehler("fehler_antwort", "testssl")
    return daten


def datei_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- Ablauf

class Ergebnis:
    def __init__(self):
        self.funde: list = []
        self.status: dict = {}     # "aussen:<ziel>" -> {werkzeug: PASSED|FAILED|FEHLER}
        self.zeilen: list = []     # Ergebnis-Tabelle fuer den Anhang: (ziel, pruefung, ergebnis)
        self.fehler: list = []
        self.nicht_moeglich_liste: list = []   # [{"ziel", "werkzeug", "grund"}], AP-SEC12a

    def fund(self, ziel, werkzeug, regel, schwere, text):
        self.funde.append({"repo": f"aussen:{ziel}", "werkzeug": werkzeug, "regel": regel, "datei": ziel,
                           "zeile": None, "schwere": schwere, "text": text, "paket": None, "version": None,
                           "festgelegt": None, "behoben_ab": None})
        self._setze(ziel, werkzeug, "FAILED")

    def gelaufen(self, ziel, werkzeug):
        self._setze(ziel, werkzeug, "PASSED")

    def kaputt(self, ziel, werkzeug, grund):
        self.status.setdefault(f"aussen:{ziel}", {})[werkzeug] = "FEHLER"
        zeile = f"{ziel} {werkzeug_anzeige(werkzeug)}: {grund}"
        if zeile not in self.fehler:   # zum Beispiel CNAME für Name und www-Name: gleiche Meldung nur einmal
            self.fehler.append(zeile)

    def nicht_moeglich(self, ziel, werkzeug, grund):
        """AP-SEC12a Teil E: Die Prüfung gibt es für dieses Ziel nicht (zum Beispiel kein RDAP-Dienst für .at). Kein Ausfall,
        der Lauf bleibt vollständig; im Bericht „nicht möglich“ mit Grund. Frühere Befunde dazu gelten nicht als behoben."""
        st = self.status.setdefault(f"aussen:{ziel}", {})
        if st.get(werkzeug) not in ("FAILED", "FEHLER"):
            st[werkzeug] = NICHT_MOEGLICH
        self.nicht_moeglich_liste.append({"ziel": ziel, "werkzeug": werkzeug, "grund": grund})

    def _setze(self, ziel, werkzeug, wert):
        st = self.status.setdefault(f"aussen:{ziel}", {})
        if st.get(werkzeug) not in ("FAILED", "FEHLER"):
            st[werkzeug] = wert


LOKAL = re.compile(r"(127\.0\.0\.1|localhost):(\d{2,5})")


def lokale_ziele(konfig: dict) -> list:
    """Websites auf dem eigenen Rechner (AP-SEC9b, Beispiel-Galerie): nur 127.0.0.1 oder localhost mit Port.
    Alles andere ist ein Fehler, damit nie ein fremdes Ziel über diesen Weg geprüft wird."""
    out = []
    for e in konfig.get("lokale_websites") or []:
        z = str(e).strip().lower().removeprefix("http://").rstrip("/")
        if not LOKAL.fullmatch(z):
            raise ValueError(_t("lokal_falsch", ziel=repr(e)))
        if z not in out:
            out.append(z)
    return out


def lokal_pruefen(ziele: list, meldung=print) -> dict:
    """Website auf dem eigenen Rechner: ein normaler Abruf über HTTP, Sicherheits-Header und fremde Skripte.
    TLS, Zertifikat, HSTS, DNS, Mail-Schutz und Domain-Ablauf entfallen (gibt es auf 127.0.0.1 nicht)."""
    erg = Ergebnis()
    for z in ziele:
        meldung("  " + _t("meldung_lokal", ziel=z))
        try:
            st, header, text, _ = abrufen(f"http://{z}/")
            fehlt = [(r, t) for r, t in header_bewerten(header, text, "website") if "hsts" not in r]
            for regel, t in fehlt:
                erg.fund(z, "header", regel, "niedrig", t)
            if not fehlt:
                erg.gelaufen(z, "header")
            erg.zeilen.append((z, _t("z_abruf_lokal"), _t("status", status=st)))
            erg.zeilen.append((z, _t("z_header_lokal"), _t("vollstaendig") if not fehlt else
                               _t("fehlt", liste=", ".join(r.replace("header-fehlt-", "").replace("header-", "") for r, _ in fehlt))))
            fremd = sri_bewerten(text, z.split(":")[0])
            for a, u in fremd:
                erg.fund(z, "sri", f"sri-fehlt-{a}", "mittel", _t("sri_fund", art=a, ursprung=u))
            if not fremd:
                erg.gelaufen(z, "sri")
            erg.zeilen.append((z, _t("z_sri"), _t("sri_keine") if not fremd else ", ".join(u for _, u in fremd)))
        except Exception as e:  # noqa: BLE001
            erg.kaputt(z, "header", _t("abruf_fehler_typ", typ=fehler_text(e)))
            erg.kaputt(z, "sri", _t("abruf_fehler"))
    return {"uebersprungen": None, "funde": erg.funde, "status": erg.status, "zeilen": erg.zeilen, "fehler": erg.fehler,
            "ziele": {"websites": list(ziele), "server": [], "domains": []}, "lokal": list(ziele)}


def pruefen(konfig: dict, arbeitsordner: Path, testssl: Path, testssl_sha: str | None,
            openssl: str | None = None, pause: float = 3.0, meldung=print) -> dict:
    """Fuehrt alle passiven Pruefungen aus. Gibt ein dict fuer pruefen.py zurueck."""
    lokal = lokale_ziele(konfig)
    if lokal:
        erg_lokal = lokal_pruefen(lokal, meldung)
        if not (konfig.get("websites") or konfig.get("server")):
            return erg_lokal
        fern = pruefen({k: v for k, v in konfig.items() if k != "lokale_websites"}, arbeitsordner, testssl, testssl_sha,
                       openssl, pause, meldung)
        if fern.get("uebersprungen"):
            erg_lokal["fehler"].append(fern["uebersprungen"])
            return erg_lokal
        for k in ("funde", "zeilen", "fehler", "nicht_moeglich"):
            fern[k] = erg_lokal.get(k, []) + fern.get(k, [])
        fern["status"] = {**erg_lokal["status"], **fern["status"]}
        fern["ziele"]["websites"] = lokal + fern["ziele"]["websites"]
        fern["lokal"] = lokal
        return fern
    if not (konfig.get("websites") or konfig.get("server")):
        return {"uebersprungen": _t("nichts_angegeben"), "nichts_angegeben": True,
                "funde": [], "status": {}, "zeilen": [], "fehler": [], "ziele": {}}
    if not schutzschalter(konfig):
        # Gleicher Wortlaut in Übersicht, Kurzfassung und Anhang (AP-SEC9c Teil C1)
        return {"uebersprungen": _t("nicht_bestaetigt"),
                "funde": [], "status": {}, "zeilen": [], "fehler": [], "ziele": {}}
    ziele = ziele_aus_konfig(konfig)
    erg = Ergebnis()
    arbeitsordner.mkdir(parents=True, exist_ok=True)
    os.chmod(arbeitsordner, 0o700)
    jetzt = dt.datetime.now(dt.timezone.utc)

    testssl_ok = testssl.exists() and (testssl_sha is None or datei_sha256(testssl) == testssl_sha)
    if not testssl_ok:
        erg.fehler.append(_t("testssl_fehlt"))
    if not shutil.which("dig"):
        # testssl.sh braucht dig (oder host, drill, nslookup) selbst; ohne dig laufen DNS-Teil und TLS-Test nicht.
        erg.fehler.append(_t("dig_fehlt"))
        testssl_ok = False
    elif testssl_ok and not shutil.which("hexdump"):
        erg.fehler.append(_t("hexdump_fehlt"))
        testssl_ok = False

    # Je Host: Abruf, Header, SRI, Zertifikat, TLS, CNAME
    for host in ziele["websites"] + ziele["server"]:
        art = "website" if host in ziele["websites"] else "server"
        meldung("  " + _t("meldung_host", host=host, art=_t("art." + art)))
        # Normaler Abruf
        try:
            st, header, text, ende = abrufen(f"https://{host}/")
            fehlt = header_bewerten(header, text, art)
            for regel, t in fehlt:
                erg.fund(host, "header", regel, "niedrig", t)
            if not fehlt:
                erg.gelaufen(host, "header")
            erg.zeilen.append((host, _t("z_abruf"), _t("status", status=st) + (_t("weiter_zu", host=urllib.parse.urlparse(ende).hostname)
                                                                                if urllib.parse.urlparse(ende).hostname != host else "")))
            erg.zeilen.append((host, _t("z_header"), _t("vollstaendig") if not fehlt else
                               _t("fehlt", liste=", ".join(r.replace("header-fehlt-", "").replace("header-", "") for r, _ in fehlt))))
            if art == "website":
                fremd = sri_bewerten(text, host)
                if fremd and platzhalter_seite(text, fremd):
                    erg.fund(host, "sri", "sri-platzhalterseite", "hinweis",
                             _t("sri_platzhalter", ursprung=", ".join(sorted({u for _, u in fremd}))))
                else:
                    for a, u in fremd:
                        erg.fund(host, "sri", f"sri-fehlt-{a}", "mittel", _t("sri_fund", art=a, ursprung=u))
                if not fremd:
                    erg.gelaufen(host, "sri")
                erg.zeilen.append((host, _t("z_sri"), _t("sri_keine") if not fremd else ", ".join(u for _, u in fremd)))
        except Exception as e:  # noqa: BLE001
            erg.kaputt(host, "header", _t("abruf_fehler_typ", typ=fehler_text(e)))
            if art == "website":
                erg.kaputt(host, "sri", _t("abruf_fehler"))
        # Umleitung von HTTP auf HTTPS (ein Abruf, ohne der Umleitung zu folgen)
        try:
            st, header, _, _ = abrufen(f"http://{host}/", umleitungen=False)
            ort = header.get("Location") or header.get("location") or ""
            if st in (301, 302, 307, 308) and ort.startswith("https://"):
                erg.gelaufen(host, "umleitung")
                erg.zeilen.append((host, _t("z_umleitung"), _t("umleitung", status=st)))
            else:
                erg.fund(host, "umleitung", "http-ohne-umleitung", "niedrig", _t("ohne_umleitung_fund", status=st))
                erg.zeilen.append((host, _t("z_umleitung"), _t("ohne_umleitung", status=st)))
        except Exception as e:  # noqa: BLE001
            # Port 80 geschlossen ist in Ordnung (dann gibt es kein unsicheres HTTP).
            erg.gelaufen(host, "umleitung")
            erg.zeilen.append((host, _t("z_umleitung"), _t("http_zu", typ=fehler_text(e))))
        # Zertifikat
        try:
            ende = zertifikat_ablauf(host)
            tage = tage_bis(ende, jetzt)
            regel, schwere = ablauf_bewerten(tage, "zertifikat")
            if regel:
                erg.fund(host, "zertifikat", regel, schwere, _anz("zertifikat_fund", tage, datum=_datum(ende)))
            else:
                erg.gelaufen(host, "zertifikat")
            erg.zeilen.append((host, _t("z_zertifikat"), _anz("zertifikat_gueltig", tage, datum=_datum(ende))))
        except ssl.SSLCertVerificationError as e:
            erg.fund(host, "zertifikat", "zertifikat-ungueltig", "hoch", _t("zertifikat_ungueltig_fund", grund=e.verify_message))
            erg.zeilen.append((host, _t("z_zertifikat"), _t("zertifikat_ungueltig")))
        except Exception as e:  # noqa: BLE001
            erg.kaputt(host, "zertifikat", fehler_text(e))
        # CNAME (verwaist?)
        for name in sorted({host, "www." + host} if art == "website" and host.count(".") == 1 else {host}):
            try:
                cn = dig(name, "CNAME")
                if not cn:
                    erg.gelaufen(host, "dns-cname")
                    continue
                ziel = cn[-1].rstrip(".")
                if not loest_auf(ziel):
                    erg.fund(host, "dns-cname", "cname-verwaist", "hoch", _t("cname_verwaist_fund", name=name, ziel=ziel))
                    erg.zeilen.append((host, "CNAME", _t("cname_verwaist", name=name, ziel=ziel)))
                    continue
                if ziel.endswith(".github.io"):
                    try:
                        _, _, t, _ = abrufen(f"https://{name}/")
                        if "There isn't a GitHub Pages site here" in t:
                            erg.fund(host, "dns-cname", "cname-verwaist", "hoch",
                                     _t("cname_pages", name=name))
                            continue
                    except Exception:  # noqa: BLE001
                        pass
                erg.gelaufen(host, "dns-cname")
                erg.zeilen.append((host, "CNAME", _t("cname_ok", name=name, ziel=ziel)))
            except Exception as e:  # noqa: BLE001
                erg.kaputt(host, "dns-cname", fehler_text(e))
        # TLS mit testssl (gemaessigt, nacheinander)
        if testssl_ok:
            try:
                daten = testssl_laufen(testssl, host, arbeitsordner, openssl)
                funde, fehler = testssl_funde(daten)
                if fehler and not funde and len(daten) < 5:
                    erg.kaputt(host, "testssl", testssl_meldung(fehler))
                else:
                    for i, s, t in funde:
                        erg.fund(host, "testssl", f"tls-{i}", s, f"testssl {i}: {t}")
                    if not funde:
                        erg.gelaufen(host, "testssl")
                    proto = [e["id"] for e in daten if str(e.get("id", "")).startswith(("SSL", "TLS"))
                             and "offered" in str(e.get("finding", "")) and "not offered" not in str(e.get("finding", ""))]
                    erg.zeilen.append((host, _t("z_tls"),
                                       _t("protokolle", liste=", ".join(p.replace("TLS1_", "TLS 1.").replace("TLS1", "TLS 1.0") for p in proto) or "?")
                                       + (_t("tls_meldungen", liste=", ".join(i for i, _, _ in funde)) if funde else _t("tls_keine"))))
            except Exception as e:  # noqa: BLE001
                erg.kaputt(host, "testssl", fehler_text(e))
            time.sleep(pause)
        else:
            erg.kaputt(host, "testssl", _t("testssl_nicht"))

    # Je Domain: SPF, DMARC, CAA, Ablauf
    try:
        bootstrap = json_holen(RDAP_BOOTSTRAP)
    except Exception as e:  # noqa: BLE001
        bootstrap = None
        erg.fehler.append(_t("rdap_fehlt_typ", typ=fehler_text(e)))
    for d in ziele["domains"]:
        meldung("  " + _t("meldung_domain", domain=d))
        for werkzeug, abfrage, bewerten, schwere in (
                ("dns-spf", lambda: dig(d, "TXT"), spf_bewerten, "mittel"),
                ("dns-dmarc", lambda: dig("_dmarc." + d, "TXT"), dmarc_bewerten, "mittel"),
                ("dns-caa", lambda: dig(d, "CAA"), caa_bewerten, "niedrig")):
            try:
                regel, t = bewerten(abfrage())
                if regel:
                    erg.fund(d, werkzeug, regel, schwere, t)
                else:
                    erg.gelaufen(d, werkzeug)
                erg.zeilen.append((d, werkzeug.replace("dns-", "").upper(), t))
            except Exception as e:  # noqa: BLE001
                erg.kaputt(d, werkzeug, fehler_text(e))
        try:
            mx = dig(d, "MX")
            erg.zeilen.append((d, "MX", _t("mx_da") if mx else _t("mx_keiner")))
        except Exception:  # noqa: BLE001
            pass
        if bootstrap is None:
            erg.kaputt(d, "rdap", _t("rdap_fehlt"))
            continue
        basis = rdap_basis(bootstrap, d)
        if not basis:
            # AP-SEC12a Teil E: Für manche Endungen (zum Beispiel .at) gibt es keinen öffentlichen RDAP-Dienst. Kein Ausfall.
            grund = _t("rdap_nicht_moeglich", tld=d.rsplit(".", 1)[-1])
            erg.nicht_moeglich(d, "rdap", grund)
            erg.zeilen.append((d, _t("z_domain"), grund))
            continue
        try:
            ende = rdap_ablauf(json_holen(basis + "domain/" + d))
            if ende is None:
                erg.kaputt(d, "rdap", _t("rdap_kein_ablauf"))
                continue
            tage = tage_bis(ende, jetzt)
            regel, schwere = ablauf_bewerten(tage, "domain")
            if regel:
                erg.fund(d, "rdap", regel, schwere, _anz("domain_fund", tage, datum=_datum(ende)))
            else:
                erg.gelaufen(d, "rdap")
            erg.zeilen.append((d, _t("z_domain"), _anz("domain_wert", tage, datum=_datum(ende))))
        except Exception as e:  # noqa: BLE001
            erg.kaputt(d, "rdap", fehler_text(e))
        time.sleep(min(pause, 1.0))

    return {"uebersprungen": None, "funde": erg.funde, "status": erg.status, "zeilen": erg.zeilen,
            "fehler": erg.fehler, "ziele": ziele, "nicht_moeglich": erg.nicht_moeglich_liste}
