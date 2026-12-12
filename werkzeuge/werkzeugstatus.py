# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Kein stiller Ausfall (AP-SEC8b, Teil A).

Jedes Werkzeug meldet je Lauf genau einen von drei Zustaenden:
  gelaufen      das Werkzeug hat seine Arbeit getan (mit oder ohne Funde)
  uebersprungen mit Grund, aus Absicht oder weil es hier nichts zu tun gab (kein Fehler)
  ausgefallen   mit Grund; das Werkzeug haette in dieser Stufe laufen sollen

Ist etwas ausgefallen, bekommt die Note den Zusatz "unvollstaendig", oben im Bericht steht, was fehlt,
und kein Befund dieses Werkzeugs gilt als behoben. Nur Standardbibliothek.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import sprache

GELAUFEN_STATUS = {"PASSED", "FAILED"}
NICHT_MOEGLICH_STATUS = "NICHT_MOEGLICH"   # AP-SEC12a: Prüfung gibt es für dieses Ziel nicht (zum Beispiel kein RDAP für .at); kein Ausfall
ANZEIGE = {"betterleaks": "Betterleaks", "osv-scanner": "OSV-Scanner", "zizmor": "zizmor", "opengrep": "Opengrep",
           "betterleaks-bundle": "Betterleaks (App-Paket)", "manifest-pruefung": "Manifest-Prüfung (App)",
           "mobsf": "MobSF", "ios-pruefung": "iPhone-Prüfung", "betterleaks-ios": "Betterleaks (iPhone)", "mobsf-ios": "MobSF (iPhone)", "ios-ablauf": "Ablauf Profil und Zertifikat (iPhone)",
           "guarddog": "GuardDog", "hadolint": "hadolint", "header": "Abruf (Header)", "sri": "Fremde Skripte (SRI)", "umleitung": "HTTP auf HTTPS",
           "zertifikat": "Zertifikat", "testssl": "testssl.sh", "dns-cname": "DNS (CNAME)", "dns-spf": "DNS (SPF)",
           "dns-dmarc": "DNS (DMARC)", "dns-caa": "DNS (CAA)", "rdap": "RDAP (Domain-Ablauf)", "ki-erkenner": "KI-Stellen-Erkenner"}
# ANZEIGE bleibt als deutsche Tabelle (abwärtskompatibel); angezeigt wird werkzeug_anzeige() aus der Sprachdatei (AP-SEC9e).
# Sammel-Schritte ohne eigenes Werkzeug: Kennwert (deutsch, wird verglichen) -> Schlüssel in texte.status.namen
SAMMEL_SCHLUESSEL = {"Kopie holen": "kopie", "Außen-Prüfung": "aussen", "App-Prüfung": "app", "KI-Stellen-Erkenner": "ki",
                     "GitHub-Einstellungen lesen": "github"}
# Teile eines Laufs: Kennwert -> Schlüssel in texte.status.teile
TEIL_SCHLUESSEL = {"Code": "code", "Website und Server": "aussen", "App": "app", "KI-Stellen": "ki", "GitHub": "github"}


def werkzeug_anzeige(w) -> str:
    """Anzeige-Name eines Werkzeugs (oder Sammel-Schritts) in der gewählten Sprache; Unbekanntes wie es ist."""
    namen = sprache.roh("status.namen")
    return namen.get(SAMMEL_SCHLUESSEL.get(w, w)) or str(w)


def teil_anzeige(teil) -> str:
    k = TEIL_SCHLUESSEL.get(teil)
    return sprache.t(f"status.teile.{k}") if k else str(teil)

GELAUFEN, UEBERSPRUNGEN, AUSGEFALLEN = "gelaufen", "übersprungen", "ausgefallen"

# Status-Wörter der Werkzeuge (ASH, GuardDog) auf Deutsch (AP-SEC9d Teil C1). In Nutzertexten steht nur das Wort der
# gewählten Sprache (texte.status.wort); das Original höchstens im Anhang („Werkzeuge in diesem Lauf“).
# STATUS_DEUTSCH bleibt als deutsche Tabelle (abwärtskompatibel).
STATUS_DEUTSCH = {"PASSED": "gelaufen, ohne Funde", "FAILED": "gelaufen, mit Funden", "SKIPPED": "übersprungen",
                  "MISSING": "Werkzeug fehlt", "ERROR": "Fehler beim Lauf", "TIMEOUT": "Zeit überschritten",
                  "TEILWEISE": "nur teilweise gelaufen", "FEHLER": "Fehler beim Lauf"}


def status_anzeige(s) -> str:
    """Wort für einen Werkzeug-Status in der gewählten Sprache (deutsch „Werkzeug fehlt“, englisch „tool missing“).
    Unbekannt oder leer: nie das Status-Wort des Werkzeugs ausgeben."""
    if not s:
        return sprache.t("status.nicht_gelaufen")
    return sprache.roh("status.wort").get(str(s).upper()) or sprache.t("status.unbekannt")


status_deutsch = status_anzeige   # alter Name (pruefen.py)

# Opengrep-Fehlerarten, die nur heissen "diese Datei war nicht lesbar" (kein Ausfall, aber sichtbar)
SYNTAX_ARTEN = ("syntax", "partial", "lexical", "parse error", "parseerror")


def opengrep_fehler_lesen(daten: dict) -> dict:
    """Wertet das Feld "errors" der Opengrep-Ausgabe aus. Gibt {"fatal": [...], "syntax": n} zurueck.
    "fatal" sind Fehler, bei denen Regeln oder Dateien nicht ausgewertet wurden (Absturz, Zeitgrenze, Speicher);
    "syntax" zaehlt Dateien, die Opengrep nicht lesen konnte."""
    fatal, syntax = [], 0
    for e in (daten or {}).get("errors") or []:
        art = str(e.get("type") if isinstance(e.get("type"), str) else (e.get("type") or [""])[0]).lower()
        if any(s in art for s in SYNTAX_ARTEN):
            syntax += 1
        else:
            fatal.append(art or sprache.t("karten.unbekannt"))
    return {"fatal": fatal, "syntax": syntax}


# ---------------------------------------------------------------- Grund eines Ausfalls (AP-SEC14b, Teil B)

GRUND_MAX = 200
# Zeilen, die nach einem Fehler klingen: die letzte davon ist „die letzte aussagekräftige Zeile“ des Fehlerprotokolls
_FEHLERWORT = re.compile(r"error|fehler|fail|fatal|panic|exception|traceback|cannot|can't|unable|denied|not found|invalid|"
                         r"time(?:d)? ?out|no such|refused|unauthori[sz]ed|killed|abort|crash", re.I)
_PFAD_TOKEN = re.compile(r"(?:~/|/)[^\s'\"`),;|]*")
_WERT_NACH_NAME = re.compile(r"(?i)\b(token|secret|password|passwort|passwd|api[_-]?key|apikey|authorization|bearer)\b(\s*[=:]\s*|\s+)(\S+)")
EXIT_ERKLAERUNG = {124: "zeit", 126: "nicht_ausfuehrbar", 127: "nicht_gestartet", 130: "abgebrochen", 137: "beendet", 139: "abgestuerzt"}


def _schwaerzen(text: str) -> str:
    """Die vorhandene Maskierung für Geheimnisse (plugins/app/pruefung_app.schwaerzen); fehlt sie, eine einfache Ersatzregel."""
    try:
        import pruefung_app
        return pruefung_app.schwaerzen(text)
    except ImportError:
        return re.sub(r"[A-Za-z0-9+/_\-]{24,}", "[…]", text)


def bereinigen(text, baeume=(), home=None, grenze: int = GRUND_MAX) -> str:
    """Macht einen Fehlertext für den Bericht tauglich: Ordner des geprüften Baums als relative Pfade, Heimordner als „~“,
    Pfade außerhalb des Baums als „…“, Geheimnisse maskiert, höchstens ``grenze`` Zeichen in einer Zeile."""
    t = str(text or "")
    wurzeln = []
    for b in baeume or ():
        for x in (str(b), os.path.realpath(str(b))):
            x = x.rstrip("/")
            if x and x not in wurzeln:
                wurzeln.append(x)
    for w in sorted(wurzeln, key=len, reverse=True):
        t = t.replace(w + "/", "").replace(w.lstrip("/") + "/", "").replace(w, ".")
    h = str(home or Path.home()).rstrip("/")
    if h:
        t = t.replace(h, "~")

    def pfad(m):
        tok = m.group(0)
        vorher = m.string[m.start() - 1] if m.start() > 0 else ""
        if vorher and (vorher.isalnum() or vorher in ".:/~-_"):
            return tok   # Teil eines Wortes oder einer Adresse (https://…), kein Pfad
        ende = re.search(r"[:.]+$", tok)
        return "…" + (ende.group(0) if ende else "")
    t = _PFAD_TOKEN.sub(pfad, t)
    t = _WERT_NACH_NAME.sub(lambda m: f"{m.group(1)}{m.group(2)}[…]", t)
    t = _schwaerzen(t)
    t = " ".join(t.split())
    return t if len(t) <= grenze else t[:grenze - 1].rstrip() + "…"


def letzte_zeile(text: str) -> str:
    """Letzte aussagekräftige Zeile eines Fehlerprotokolls: die letzte, die nach Fehler klingt, sonst die letzte nicht leere."""
    zeilen = [z.strip() for z in str(text or "").splitlines() if z.strip()]
    for z in reversed(zeilen):
        if _FEHLERWORT.search(z):
            return z
    return zeilen[-1] if zeilen else ""


def exit_text(code) -> str:
    """Rückgabewert mit kurzer Erklärung (leer, wenn es keinen Wert gibt)."""
    if not isinstance(code, int) or isinstance(code, bool):
        return ""
    k = EXIT_ERKLAERUNG.get(code)
    if k:
        return sprache.t("status.ausfall_exit", code=code, erklaerung=sprache.t("status.ausfall_erklaerung." + k))
    return sprache.t("status.ausfall_exit_roh", code=code)


def ausfallgrund(protokoll: str, code, baeume=(), home=None) -> str:
    """Grund eines Ausfalls in einer Zeile: die letzte aussagekräftige Zeile des Fehlerprotokolls, sonst der Rückgabewert
    mit kurzer Erklärung, sonst „ohne Angabe“. Bereinigt (siehe ``bereinigen``)."""
    zeile = letzte_zeile(protokoll)
    roh = zeile or exit_text(code) or sprache.t("status.ausfall_ohne_angabe")
    return bereinigen(roh, baeume, home)


def _zeile(teil: str, werkzeug: str, ziel: str, zustand: str, grund: str = "", original: str = "") -> dict:
    z = {"teil": teil, "werkzeug": werkzeug, "ziel": ziel, "zustand": zustand, "grund": grund}
    if original:
        z["original"] = original   # englisches Status-Wort des Werkzeugs, nur für den Anhang
    return z


def sammeln(teile: set, repos: list, laeufe: dict, aussen: dict | None, app: dict | None, github: dict | None,
            ki: dict | None, scanner: list, mit_docker: bool = True, docker_grund: str = "") -> list:
    """Baut die Liste aller Werkzeug-Zeilen dieses Laufs."""
    z: list = []
    if "code" in teile:
        for r in repos:
            if not r.get("ok"):
                z.append(_zeile("Code", "Kopie holen", r["name"], AUSGEFALLEN, sprache.t("status.kopie_fehlgeschlagen")))
                continue
            lauf = laeufe.get(r["name"]) or {}
            st = lauf.get("status") or {}
            for w in scanner:
                s = st.get(w)
                if w == "zizmor" and s == "SKIPPED":
                    z.append(_zeile("Code", w, r["name"], UEBERSPRUNGEN, sprache.t("status.keine_ablaeufe")))
                elif s in GELAUFEN_STATUS:
                    teil_grund = ""
                    if w == "opengrep" and lauf.get("opengrep_syntax"):
                        teil_grund = sprache.anz("status.syntax", lauf["opengrep_syntax"])
                    z.append(_zeile("Code", w, r["name"], GELAUFEN, teil_grund))
                elif s == "TEILWEISE":
                    z.append(_zeile("Code", w, r["name"], AUSGEFALLEN,
                                    sprache.t("status.teilweise", grund=lauf.get("opengrep_fatal") or sprache.t("status.fehler_im_werkzeug"))))
                else:
                    # AP-SEC14b Teil B: der Grund des Werkzeugs (bereinigt) steht in derselben Zeile
                    ursache = (lauf.get("ausfall") or {}).get(w) or lauf.get("ausfall_ash") or ""
                    if s == "MISSING" and ursache == sprache.t("status.ausfall_ohne_angabe"):
                        ursache = ""   # „Werkzeug fehlt“ ist schon der Grund; „ohne Angabe“ dahinter sagt nichts mehr
                    z.append(_zeile("Code", w, r["name"], AUSGEFALLEN,
                                    status_anzeige(s) + (sprache.t("status.exitcode", code=lauf["exit"]) if lauf.get("exit") not in (None, 0, 1, 2) else "")
                                    + (sprache.t("status.ausfall_grund", grund=ursache) if ursache else ""),
                                    original=str(s or "")))
            # GuardDog (verdächtige Pakete, AP-SEC9b): eigener Schritt neben ASH
            g = st.get("guarddog")
            grund = lauf.get("guarddog_grund") or ""
            if g in GELAUFEN_STATUS:
                z.append(_zeile("Code", "guarddog", r["name"], GELAUFEN, grund))
            elif g == "SKIPPED":
                z.append(_zeile("Code", "guarddog", r["name"], UEBERSPRUNGEN, grund or sprache.t("status.keine_abhaengigkeitsdatei")))
            elif g in ("FEHLER", "TEILWEISE"):
                z.append(_zeile("Code", "guarddog", r["name"], AUSGEFALLEN, grund or sprache.t("status.nicht_gelaufen")))
            # hadolint (Dockerfiles, AP-SEC9h): eigener Schritt; ohne Dockerfiles „entfällt“
            h = st.get("hadolint")
            grund = lauf.get("hadolint_grund") or ""
            if h in GELAUFEN_STATUS:
                z.append(_zeile("Code", "hadolint", r["name"], GELAUFEN, grund))
            elif h == "SKIPPED":
                z.append(_zeile("Code", "hadolint", r["name"], UEBERSPRUNGEN, grund or sprache.t("uebersicht.keine_dockerfiles")))
            elif h in ("FEHLER", "TEILWEISE"):
                z.append(_zeile("Code", "hadolint", r["name"], AUSGEFALLEN, grund or sprache.t("status.nicht_gelaufen")))
    if "aussen" in teile and aussen is not None:
        if aussen.get("uebersprungen"):
            z.append(_zeile("Website und Server", "Außen-Prüfung", "–", UEBERSPRUNGEN, aussen["uebersprungen"]))
        else:
            for ziel, wst in sorted((aussen.get("status") or {}).items()):
                for w, s in sorted(wst.items()):
                    if s in GELAUFEN_STATUS:
                        z.append(_zeile("Website und Server", w, ziel.replace("aussen:", ""), GELAUFEN))
            for x in aussen.get("nicht_moeglich") or []:
                z.append(_zeile("Website und Server", x["werkzeug"], x["ziel"], UEBERSPRUNGEN,
                                sprache.t("status.nicht_moeglich", grund=x["grund"])))
            for f in aussen.get("fehler") or []:
                z.append(_zeile("Website und Server", "Außen-Prüfung", "–", AUSGEFALLEN, str(f)))
    if "app" in teile and app is not None:
        if app.get("uebersprungen"):
            z.append(_zeile("App", "App-Prüfung", "–", UEBERSPRUNGEN, app["uebersprungen"]))
        else:
            for ziel, wst in sorted((app.get("status") or {}).items()):
                for w, s in sorted(wst.items()):
                    if s in GELAUFEN_STATUS:
                        z.append(_zeile("App", w, ziel.replace("app:", ""), GELAUFEN))
            if not mit_docker:
                z.append(_zeile("App", "mobsf", "–", UEBERSPRUNGEN, sprache.t("status.grundstufe_ohne_docker_grund", grund=docker_grund) if docker_grund
                                   else sprache.t("status.grundstufe_ohne_docker")))
            for f in app.get("fehler") or []:
                z.append(_zeile("App", "App-Prüfung", "–", AUSGEFALLEN, str(f)))
    if "ki" in teile and ki is not None:
        z.append(_zeile("KI-Stellen", "KI-Stellen-Erkenner", "–", GELAUFEN))
    if "github" in teile and github is not None:
        if github.get("fehler"):
            for f in github["fehler"]:
                z.append(_zeile("GitHub", "GitHub-Einstellungen lesen", "–", AUSGEFALLEN, str(f)))
        else:
            z.append(_zeile("GitHub", "GitHub-Einstellungen lesen", "–", GELAUFEN))
    # AP-SEC14b Teil B: jeder Grund eines Ausfalls ist bereinigt (Heimordner als ~, keine fremden Pfade, Geheimnisse maskiert)
    baeume = [r["pfad"] for r in repos if r.get("pfad")]
    for x in z:
        if x["zustand"] == AUSGEFALLEN and x.get("grund"):
            x["grund"] = bereinigen(x["grund"], baeume, grenze=GRUND_MAX + 60)
    return z


def zusammenfassung(zeilen: list) -> dict:
    aus = [x for x in zeilen if x["zustand"] == AUSGEFALLEN]
    return {"zeilen": zeilen, "ausgefallen": aus, "unvollstaendig": bool(aus),
            "uebersprungen": [x for x in zeilen if x["zustand"] == UEBERSPRUNGEN]}


# Sammel-Zeilen ohne eigenes Werkzeug: der Teil sagt schon, was gemeint ist (kein "App: App-Prüfung, App-Prüfung übersprungen").
SAMMEL = ("Außen-Prüfung", "App-Prüfung")


def anzeige(x: dict) -> str:
    name = werkzeug_anzeige(x["werkzeug"])
    teil = teil_anzeige(x["teil"])
    ort = f" ({x['ziel']})" if x.get("ziel") not in (None, "", "–") else ""
    if x["werkzeug"] in SAMMEL and x.get("grund"):
        return f"{teil}{ort}: {x['grund']}"
    return f"{teil}: {name}{ort}" + (f", {x['grund']}" if x.get("grund") else "")


# „keine Website angegeben“, „keine App angegeben“ (englisch „no website specified“, „no app specified“): kein Ziel,
# also nichts, was fehlt. Erkennt beide Sprachen (pruefen.py nutzt den Ausdruck auf dem Text der Übersicht).
NICHT_ANGEGEBEN = re.compile(r"^(?:keine? (.+?) angegeben(?: und .*)?|no (.+?) specified(?: and .*)?)$")


def ohne_ziel(zeile: dict) -> bool:
    """Zeile der Übersicht ohne angegebenes Ziel („keine … angegeben“), in beiden Sprachen."""
    return bool(NICHT_ANGEGEBEN.match(zeile.get("text") or ""))


def gruende_text(zeilen: list) -> str:
    """Grund aus Zeilen der Übersicht: ein gemeinsamer Satz, „keine Website und keine Server-Adresse angegeben“
    oder „Website: …; Server: …“."""
    texte = [z["text"] for z in zeilen if z.get("text")]
    if not texte:
        return ""
    if len(set(texte)) == 1:
        return texte[0]
    ende = " " + sprache.t("uebersicht.angegeben_ende")
    if all(re.fullmatch(r"(?:keine?|no) .+" + re.escape(ende), x) for x in texte):
        und = " " + sprache.t("allgemein.und") + " "
        return und.join(x.removesuffix(ende) for x in texte) + ende
    return "; ".join(f"{bereich_anzeige(z['bereich'])}: {z['text']}" for z in zeilen if z.get("text"))


def gruende_fuer(uebers: list | None, bereiche) -> str:
    """Grund für nicht geprüfte Bereiche aus der Übersicht (eine Quelle, AP-SEC9c Teil C1). Bereiche ohne Ziel
    („keine … angegeben“) zählen nur, wenn es sonst keinen Grund gibt."""
    je = {x["bereich"]: x for x in uebers or []}
    zeilen = [je[b] for b in bereiche if b in je and je[b]["zustand"] != GEPRUEFT]
    mit_ziel = [z for z in zeilen if z["zustand"] != NICHT_VORHANDEN and not ohne_ziel(z)]
    return gruende_text(mit_ziel or zeilen)


def gruende_angleichen(zs: dict, uebers: list) -> None:
    """Eine Quelle für den Grund (AP-SEC9c Teil C): Übersprungene Außen- und App-Prüfung nennen im Anhang
    denselben Grund wie die Übersicht „Was geprüft wurde“ (und damit wie Kurzfassung und Galerie)."""
    for z in zs.get("zeilen") or []:
        if z["zustand"] != UEBERSPRUNGEN or z["werkzeug"] not in SAMMEL:
            continue
        bereiche = ("Website", "Server") if z["werkzeug"] == "Außen-Prüfung" else ("Android-App", "iPhone-App")
        g = gruende_fuer(uebers, bereiche)
        if g:
            z["grund"] = g


def note_mit_zusatz(note: str, unvollstaendig: bool) -> str:
    """"B" -> "B, unvollständig" bzw. "B, incomplete" (nie eine Note ohne den Zusatz, wenn etwas ausgefallen ist)."""
    return sprache.t("status.unvollstaendig", note=note) if unvollstaendig else note


def zeilen_fuer_bericht(zs: dict) -> list:
    """Text fuer den Anhang: eine Zeile je Werkzeug und Zustand."""
    out = []
    for art, z in ((AUSGEFALLEN, zs["ausgefallen"]), (UEBERSPRUNGEN, zs["uebersprungen"]),
                   (GELAUFEN, [x for x in zs["zeilen"] if x["zustand"] == GELAUFEN])):
        titel = sprache.t({AUSGEFALLEN: "status.titel_ausgefallen", UEBERSPRUNGEN: "status.titel_uebersprungen",
                           GELAUFEN: "status.titel_gelaufen"}[art])
        if z:
            if art == GELAUFEN:
                out.append(f"{titel}: " + "; ".join(sorted({werkzeug_anzeige(x["werkzeug"]) for x in z})) + ".")
            else:
                out += [f"{titel}: {anzeige(x)}" + (sprache.t("status.original", status=x["original"]) if x.get("original") else "")
                        for x in z]
    return out or [sprache.t("status.keine_zeilen")]


# ---------------------------------------------------------------- Übersicht "Was geprüft wurde" (AP-SEC9b, Teil A)

GEPRUEFT, NICHT_GEPRUEFT, NICHT_VORHANDEN = "geprüft", "nicht geprüft", "nicht vorhanden"
BEREICHE = ["Code", "Geheimnisse", "Abhängigkeiten", "Verdächtige Pakete", "GitHub-Abläufe", "Dockerfiles", "GitHub-Einstellungen",
            "Website", "Server", "Android-App", "iPhone-App", "KI-Stellen", "Kosten", "Echtheitsprüfung der App"]
# Kennwerte bleiben deutsch (verglichen in pruefen.py, bauen.py, galerie_bauen.py); angezeigt wird bereich_anzeige().
BEREICH_SCHLUESSEL = dict(zip(BEREICHE, ("code", "geheimnisse", "abhaengigkeiten", "pakete", "ablaeufe", "dockerfiles", "gh_einstellungen",
                                         "website", "server", "android", "iphone", "ki", "kosten", "echtheit")))
ZUSTAND_SCHLUESSEL = {GEPRUEFT: "geprueft", NICHT_GEPRUEFT: "nicht_geprueft", NICHT_VORHANDEN: "nicht_vorhanden",
                      UEBERSPRUNGEN: "uebersprungen"}


def bereich_anzeige(kennwert) -> str:
    """Anzeige eines Bereichs der Übersicht in der gewählten Sprache (deutsch gleich dem Kennwert)."""
    k = BEREICH_SCHLUESSEL.get(kennwert)
    return sprache.t(f"uebersicht.bereiche.{k}") if k else str(kennwert)


def zustand_anzeige(kennwert) -> str:
    """Anzeige eines Zustands („geprüft“ bzw. „checked“; deutsch gleich dem Kennwert)."""
    k = ZUSTAND_SCHLUESSEL.get(kennwert)
    return sprache.t(f"uebersicht.zustand.{k}") if k else str(kennwert)


def _werkzeug_lage(zs: dict, werkzeug: str) -> tuple:
    """Fasst die Zeilen eines Code-Werkzeugs über alle Repos zusammen: (zustand, grund)."""
    z = [x for x in zs["zeilen"] if x["werkzeug"] == werkzeug]
    if not z:
        return None, ""
    aus = [x for x in z if x["zustand"] == AUSGEFALLEN]
    if aus:
        return NICHT_GEPRUEFT, sprache.t("uebersicht.ausgefallen", grund="; ".join(x["grund"] for x in aus if x["grund"])[:200])
    if all(x["zustand"] == UEBERSPRUNGEN for x in z):
        return UEBERSPRUNGEN, "; ".join(sorted({x["grund"] for x in z if x["grund"]}))
    return GEPRUEFT, "; ".join(sorted({x["grund"] for x in z if x["grund"] and x["zustand"] == GELAUFEN}))


class _CodeSatz:
    """Bereiche des Code-Teils in der Reihenfolge des Satzes „Code: …“ in der Kurzfassung: Paare (Bereich der Übersicht,
    Wort im Satz). Das Wort kommt beim Durchlaufen aus der Sprachdatei (texte.uebersicht.im_satz), damit
    `[w for _, w in CODE_SATZ]` (pruefen.py) in der gewählten Sprache steht."""
    PAARE = (("Abhängigkeiten", "abhaengigkeiten"), ("Verdächtige Pakete", "pakete"), ("Geheimnisse", "geheimnisse"),
             ("GitHub-Abläufe", "ablaeufe"), ("Dockerfiles", "dockerfiles"))

    def __iter__(self):
        return iter([(b, sprache.t(f"uebersicht.im_satz.{k}")) for b, k in self.PAARE])

    def __len__(self):
        return len(self.PAARE)


CODE_SATZ = _CodeSatz()


def code_bereiche_geprueft(uebers: list) -> list:
    """Nachtrag AP-SEC9d: Der Satz „Code: …“ nennt nur Bereiche mit Stand „geprüft“ in der Übersicht, dieselbe Quelle wie
    roter Kasten, Stufen-Kasten, Kennzahl, Plakette und Galerie. Ein ausgefallenes Werkzeug fehlt also auch hier.
    Gibt die Wörter für den Satz in der gewählten Sprache zurück."""
    je = {x["bereich"]: x["zustand"] for x in uebers or []}
    return [wort for bereich, wort in CODE_SATZ if je.get(bereich) == GEPRUEFT]


def ziele_ohne_code(lage: dict) -> str:
    """Was statt Code angegeben war, genau benannt (AP-SEC9d Teil C2): „Website“, „iPhone-App“, „Website und Server“ …
    (Anzeige in der gewählten Sprache)."""
    teile = [sprache.t(f"uebersicht.ziel_im_satz.{BEREICH_SCHLUESSEL[n]}")   # AP-SEC9f D2: im Satz klein („the website“)
             for n, da in (("Website", lage.get("websites")), ("Server", lage.get("server")),
                           ("Android-App", lage.get("app_android") is not None),
                           ("iPhone-App", lage.get("app_ios") is not None)) if da]
    if not teile:
        return ""
    return sprache.aufzaehlen(teile)


def uebersicht(zs: dict, lage: dict) -> list:
    """Eine Zeile je Bereich: {"bereich", "zustand" (geprüft | nicht geprüft | nicht vorhanden), "text", "bereich_text",
    "zustand_text"}. bereich und zustand sind deutsche Kennwerte (werden verglichen); bereich_text, zustand_text und text
    sind Anzeige in der gewählten Sprache (deutsch: bereich_text und zustand_text gleich dem Kennwert).

    lage (von pruefen.py): teile, quelle ("github" | "git" | "ordner" | "keine"), hat_code, hat_android, hat_ios,
    websites, server, aussen (dict oder None), app_android / app_ios ({"zustand", "text"} oder None), github (dict oder None),
    github_attrappe, ki (Zahl der Stellen oder None), kosten ({"zustand", "text"}), echtheit ({"zustand", "text"}),
    mit_docker."""
    t = lage.get("teile") or set()
    out = []

    def zeile(b, zustand, text=""):
        out.append({"bereich": b, "zustand": zustand, "text": text,
                    "bereich_text": bereich_anzeige(b), "zustand_text": zustand_anzeige(zustand)})

    def tx(_k, **w):
        return sprache.t("uebersicht." + _k, **w)

    def nicht_gewaehlt(teil):
        return tx("teil_nicht_gewaehlt", teil=teil)

    def ohne_code(b):
        if not lage.get("hat_code"):
            z = ziele_ohne_code(lage)
            zeile(b, NICHT_GEPRUEFT, tx("kein_code_nur", ziele=z) if z else tx("kein_code"))
        else:
            zeile(b, NICHT_GEPRUEFT, nicht_gewaehlt("code"))

    for b, w, leer in (("Code", "opengrep", tx("keine_quelldateien")), ("Geheimnisse", "betterleaks", ""),
                       ("Abhängigkeiten", "osv-scanner", tx("keine_abhaengigkeitsdatei")),
                       ("Verdächtige Pakete", "guarddog", tx("keine_paketdatei")),
                       ("GitHub-Abläufe", "zizmor", tx("keine_ablaufdateien")),
                       ("Dockerfiles", "hadolint", tx("keine_dockerfiles"))):
        if "code" not in t:
            ohne_code(b)
            continue
        zu, grund = _werkzeug_lage(zs, w)
        if zu is None:
            zeile(b, NICHT_GEPRUEFT, tx("nicht_vorgesehen"))
        elif zu == UEBERSPRUNGEN:
            zeile(b, NICHT_VORHANDEN, grund or leer)
        elif zu == GEPRUEFT and w in ("guarddog", "hadolint") and grund:
            zeile(b, GEPRUEFT, grund)
        else:
            zeile(b, zu, grund if zu != GEPRUEFT else "")
    # GitHub-Einstellungen
    gh = lage.get("github")
    if gh is not None and not gh.get("fehler"):
        zeile("GitHub-Einstellungen", GEPRUEFT, tx("nur_gelesen") + (tx("attrappe") if lage.get("github_attrappe") else ""))
    elif gh is not None:
        zeile("GitHub-Einstellungen", NICHT_GEPRUEFT, tx("nicht_lesbar", fehler="; ".join(gh["fehler"])[:160]))
    elif "github" not in t:
        zeile("GitHub-Einstellungen", NICHT_GEPRUEFT, nicht_gewaehlt("github"))
    else:
        q = lage.get("quelle")
        zeile("GitHub-Einstellungen", NICHT_GEPRUEFT, tx({"ordner": "gh_ordner", "git": "gh_git", "keine": "gh_keine"}.get(q, "gh_sonst")))
    # Website und Server
    a = lage.get("aussen")
    for b, schluessel in (("Website", "websites"), ("Server", "server")):
        ziele = lage.get(schluessel) or []
        if not ziele:
            zeile(b, NICHT_GEPRUEFT, tx("keine_website" if b == "Website" else "keine_server"))
        elif "aussen" not in t:
            zeile(b, NICHT_GEPRUEFT, nicht_gewaehlt("aussen"))
        elif a is None or a.get("uebersprungen"):
            zeile(b, NICHT_GEPRUEFT, (a or {}).get("uebersprungen") or tx("nicht_gelaufen"))
        else:
            st = {k.replace("aussen:", ""): v for k, v in (a.get("status") or {}).items()}
            kaputt = [z for z in ziele if any(s not in GELAUFEN_STATUS and s != NICHT_MOEGLICH_STATUS for s in (st.get(z) or {}).values())]
            lokal = [z for z in ziele if z in (a.get("lokal") or [])]
            text = ", ".join(f"`{z}`" for z in ziele)
            if lokal:
                text += tx("lokal")
            if kaputt:
                zeile(b, NICHT_GEPRUEFT, tx("teilweise_ausgefallen", ziele=", ".join(f"`{z}`" for z in kaputt)))
            else:
                zeile(b, GEPRUEFT, text)
    # Apps
    for b, schl, hat in (("Android-App", "app_android", "hat_android"), ("iPhone-App", "app_ios", "hat_ios")):
        x = lage.get(schl)
        if x:
            zeile(b, x["zustand"], x.get("text", ""))
        elif lage.get(hat):
            zeile(b, NICHT_GEPRUEFT, tx("app_ohne_datei", eintrag="`release_bundle`" if b == "Android-App" else "`release_ios`"))
        else:
            zeile(b, NICHT_VORHANDEN, tx("keine_app_kein_code") if lage.get("hat_code") else tx("keine_app"))
    # KI-Stellen
    ki = lage.get("ki")
    if ki is not None:
        zeile("KI-Stellen", GEPRUEFT, sprache.anz("uebersicht.ki_stellen", ki))
    elif "ki" not in t and lage.get("hat_code"):
        zeile("KI-Stellen", NICHT_GEPRUEFT, nicht_gewaehlt("ki"))
    else:
        zeile("KI-Stellen", NICHT_GEPRUEFT, tx("kein_code"))
    for b, schl in (("Kosten", "kosten"), ("Echtheitsprüfung der App", "echtheit")):
        x = lage.get(schl) or {"zustand": NICHT_GEPRUEFT, "text": tx("nicht_in_diesem_lauf")}
        zeile(b, x["zustand"], x.get("text", ""))
    return out


def stufe_text(lage: dict, uebers: list) -> dict:
    """Kennzeichen und Satz der Stufe (AP-SEC9b, Teil A3): nennt nur, was wirklich lief (Anzeige in der gewählten Sprache)."""
    def tx(_k, **w):
        return sprache.t("status." + _k, **w)
    voll = bool(lage.get("mit_docker"))
    ohne = ziele_ohne_code(lage)   # AP-SEC9d Teil C2: nur nennen, was angegeben war
    q = lage.get("quelle") or "keine"
    quelle = (tx("quelle_nur", ziele=ohne) if ohne else tx("quelle_nichts")) if q == "keine" else \
        tx({"github": "quelle_github", "git": "quelle_git", "ordner": "quelle_ordner"}.get(q, "quelle_unbekannt"))
    geprueft = [bereich_anzeige(x["bereich"]) for x in uebers if x["zustand"] == GEPRUEFT]
    # Mit Docker: kein Zusatz. Ohne: der echte Grund (nicht gefunden, läuft nicht, auf Wunsch mit --ohne-docker).
    satz = [(tx("mit_docker") if voll else tx("ohne_docker_grund", grund=lage["docker_grund"]) if lage.get("docker_grund") else tx("ohne_docker")),
            tx("quelle", quelle=quelle),
            (tx("geprueft", liste=", ".join(geprueft)) if geprueft else tx("nichts_geprueft")),
            tx("siehe_uebersicht")]
    if not voll and any(x["bereich"].endswith("-App") and x["zustand"] == GEPRUEFT for x in uebers):
        satz.append(tx("app_leicht"))
    return {"name": tx("stufe_voll") if voll else tx("stufe_grund"), "voll": voll, "text": " ".join(satz)}
