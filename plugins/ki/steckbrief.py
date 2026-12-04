# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Einrichtungs-Assistent (AP-SEC5c Teil A): Steckbrief vorschlagen, ganz ohne KI.

Nur Standardbibliothek (und PyYAML zum Schreiben), kein Netz, kein Modell. Der Ablauf (Befehl `werkzeuge/einrichten`):

 1. KI-Stellen erkennen (ki_stellen.py). Keine Stelle: nichts fragen, ein Satz, Ende.
 2. Erlaubnis fragen, README, Store-Texte und Anweisungstexte lokal zu lesen. Nein: leere Vorlage mit Erklaerung je Feld.
 3. Vorschlag aus Regeln und Mustern. Jedes Feld bekommt Quelle und "sicher: ja/nein" (Block `herkunft`).
 4. Hoechstens 6 Rueckfragen, nur zu unsicheren Feldern. Ohne Terminal: Entwurf (`status: entwurf`).
 5. Ablage konfig/<projekt>_steckbrief.yaml. Ein bestaetigter Steckbrief wird nie ueberschrieben.

Datenschutz: Anweisungstexte werden nie zitiert. Aus ihnen kommen nur Kategorien (zum Beispiel "Lottozahlen nennen")
und Fundstellen (Datei:Zeile). Texte mit schluesselaehnlichen Mustern werden verworfen. Dateien, die nach Schluessel
oder Geheimnis aussehen (.env, *.pem, secrets, credentials ...) werden nie geoeffnet.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import unicodedata
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
import ki_stellen  # noqa: E402
import sprache  # noqa: E402  (ueber ki_stellen auf dem Pfad; Texte texte.steckbrief und texte.einrichten, AP-SEC9e)
from ausgangskontrolle import STOPP  # noqa: E402

# Platzhalter fuer ein noch leeres Feld, in der Sprache des Laufs. LEER ist die deutsche Form (aeltere Dateien, Tests);
# als leer gilt jede Sprachform (LEER_WERTE).
LEER = "bitte angeben"
LEER_WERTE = {LEER, "please fill in"}
MAX_FRAGEN = 6
MAX_LESEN = 300_000
# Deutsche Formen (Tests, Doku); im Lauf kommen die Texte aus der Sprachdatei (frage_erlaubnis(), satz_keine_ki()).
FRAGE_ERLAUBNIS = ("Darf ich README, Store-Texte und Anweisungstexte lokal lesen, um einen Steckbrief vorzuschlagen? "
                   "Nichts verlässt den Rechner. (ja/nein) ")
SATZ_KEINE_KI = ("Keine KI-Stelle gefunden, es wird nichts gefragt. Läuft die KI in einem anderen Repo, trage es unter `repos` in "
                 "konfig/<projekt>.yaml ein oder richte den Steckbrief mit `--ki` trotzdem ein.")


def leer() -> str:
    return sprache.t("steckbrief.leer")


def frage_erlaubnis() -> str:
    return sprache.t("einrichten.frage_erlaubnis") + " "


def satz_keine_ki() -> str:
    return sprache.t("einrichten.keine_ki")

# Dateien und Ordner, die nie geoeffnet werden (Schluessel, Geheimnisse).
GESPERRT_DATEI = re.compile(r"(?i)^(\.env.*|.*\.(pem|key|p12|jks|keystore|pfx|ppk)|secrets?.*|credentials?.*|id_(rsa|ed25519).*|"
                            r".*token.*|.*passw.*|.*schluessel.*|.*ntfy.*)$")
GESPERRT_ORDNER = {"schluessel", "schlüssel", "keys", "secrets", "secret", ".ssh", "keystore", "private"}
# Muster, die nach Schluesseln, Passwoertern, Tokens oder ntfy-Themen aussehen: so ein Text wird verworfen.
GEHEIM = re.compile(
    r"sk-[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[\w-]{10,}|"
    r"(?i:(?:password|passwort|passwd|secret|token|api[_-]?key|apikey|schl(?:ü|ue)ssel)\s*[:=]\s*\S{6,})|"
    r"(?i:ntfy(?:\.sh)?[/:=]\s*\S+)|(?i:bearer\s+[A-Za-z0-9._\-]{16,})|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|[A-Za-z0-9+/_\-]{40,}")

# Sprachcodes, die erkannt werden (Werte: deutscher Name; Anzeige ueber sprachname(), texte.steckbrief.sprachname)
SPRACH_NAMEN = {
    "de": "Deutsch", "en": "Englisch", "tr": "Türkisch", "es": "Spanisch", "fr": "Französisch", "it": "Italienisch",
    "pt": "Portugiesisch", "nl": "Niederländisch", "pl": "Polnisch", "ru": "Russisch", "uk": "Ukrainisch", "ar": "Arabisch",
    "hi": "Hindi", "id": "Indonesisch", "in": "Indonesisch", "ro": "Rumänisch", "hr": "Kroatisch", "bs": "Bosnisch",
    "sr": "Serbisch", "sq": "Albanisch", "mk": "Mazedonisch", "sl": "Slowenisch", "sk": "Slowakisch", "cs": "Tschechisch",
    "hu": "Ungarisch", "bg": "Bulgarisch", "el": "Griechisch", "sv": "Schwedisch", "da": "Dänisch", "fi": "Finnisch",
    "nb": "Norwegisch", "no": "Norwegisch", "ja": "Japanisch", "ko": "Koreanisch", "zh": "Chinesisch", "fa": "Persisch",
    "he": "Hebräisch", "iw": "Hebräisch", "vi": "Vietnamesisch", "th": "Thailändisch", "ms": "Malaiisch",
}

STANDARD_AUSGANG = {
    "max_zeichen_je_feld": {"text": 1200},
    "verboten": {"zahlenreihen": True, "links": True, "mailadressen": True, "telefonnummern": True, "programmcode": True,
                 "anweisungstext_ab_woertern": 12},
    "sprache_pruefen": True,
}

FELDER = ["thema", "thema_kurz", "nutzer", "sprachen", "ki_darf", "ki_darf_nie", "gute_antwort", "eingabefeld",
          "erwartete_form", "ausgang"]
FRAGE_REIHENFOLGE = ["thema", "nutzer", "ki_darf", "ki_darf_nie", "gute_antwort", "sprachen", "eingabefeld", "erwartete_form",
                     "ausgang", "thema_kurz"]


def erklaerung(k: str) -> str:
    """Erklaerung eines Feldes in der Sprache des Laufs (Rueckfragen und leere Vorlage)."""
    return sprache.t(f"steckbrief.erklaerung.{k}", thema="{thema}")


def sprachname(code: str) -> str:
    return sprache.t(f"steckbrief.sprachname.{code}")


# ---------------------------------------------------------------- Hilfen

def falten(s: str) -> str:
    s = unicodedata.normalize("NFKD", s.lower())
    return "".join(c for c in s if not unicodedata.combining(c))


def sauber(text):
    """Text ohne schluesselaehnliche Muster oder None."""
    if text is None or GEHEIM.search(text):
        return None
    return text


def _gesperrt(rel: str) -> bool:
    teile = Path(rel).parts
    return GESPERRT_DATEI.match(teile[-1]) is not None or any(t.lower() in GESPERRT_ORDNER for t in teile[:-1])


def _lesen(p: Path) -> str:
    with open(p, "rb") as f:
        return f.read(MAX_LESEN).decode("utf-8", errors="replace")


def _kuerzen(text: str, n: int) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= n:
        return text
    cut = text[:n].rsplit(" ", 1)[0].rstrip(",;:")
    return cut + " …"


def _satz1(text: str) -> str:
    m = re.match(r"(.+?[.!?])(?:\s|$)", text.strip())
    return (m.group(1) if m else text).strip()


# ---------------------------------------------------------------- Quellen einsammeln (nur nach Erlaubnis)

STORE_PFAD = re.compile(r"(?i)(?:^|/)(?:fastlane/metadata|metadata|store|stores|playstore|play|appstore|listings?)/(?:.*/)?"
                        r"(short_description|full_description|description|subtitle|promotional_text|kurzbeschreibung|beschreibung)"
                        r"[^/]*\.(?:txt|md)$")
ANWEISUNG_ORDNER = {"anleitung", "anleitungen", "prompts", "prompt", "instructions", "system_prompts", "anweisungen", "vorgaben"}
ANWEISUNG_NAME = re.compile(r"(?i)(?:system[_-]?prompt|anleitung|anweisung|instruction)[^/]*\.(?:txt|md|prompt|j2|jinja)$")
ANWEISUNG_ENDUNG = {".txt", ".md", ".prompt", ".j2", ".jinja"}
VERSION = re.compile(r"^(.*?)[_-]?v(\d+(?:\.\d+)*)(.*)$", re.I)
# Android values-xx, iOS xx.lproj, fastlane-Ordner xx-YY
VALUES = re.compile(r"^values-(b\+)?([a-z]{2,3})(?:[+\-].*)?$")
LPROJ = re.compile(r"^([a-z]{2,3})(?:[-_][A-Za-z]{2,4})?\.lproj$")
LOCALE = re.compile(r"^([a-z]{2})(?:[-_][A-Za-z]{2,4})?$")


def einsammeln(repos: list) -> dict:
    """Ein Durchgang ueber alle Repos. Oeffnet nur README, Store-Texte, Anweisungstexte und strings.xml (nie gesperrte Dateien)."""
    ergebnis = {"readme": None, "store": [], "anweisungen": [], "sprachordner": {}, "strings": [], "dateien": 0}
    readme_tiefe = 99
    nicht_betrieb = ki_stellen.TESTORDNER | ki_stellen.HILFSORDNER
    for r in repos:
        if not r.get("ok"):
            continue
        wurzel = Path(r["pfad"])
        for dirpfad, dirs, files in os.walk(wurzel, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in ki_stellen.AUSGELASSEN and not d.startswith(".git")
                             and d.lower() not in GESPERRT_ORDNER)
            rel_dir = str(Path(dirpfad).relative_to(wurzel))
            teile_dir = [t for t in Path(rel_dir).parts if t != "."]
            name_dir = Path(dirpfad).name
            m = VALUES.match(name_dir)
            if m and m.group(2) in SPRACH_NAMEN and any(f.endswith(".xml") for f in files):
                ergebnis["sprachordner"].setdefault(m.group(2), f"{r['name']}/{rel_dir}")
            m = LPROJ.match(name_dir)
            if m and m.group(1) in SPRACH_NAMEN:
                ergebnis["sprachordner"].setdefault(m.group(1), f"{r['name']}/{rel_dir}")
            if "metadata" in [t.lower() for t in teile_dir[-3:-1]] or (len(teile_dir) >= 2 and teile_dir[-2].lower() == "metadata"):
                m = LOCALE.match(name_dir)
                if m and m.group(1) in SPRACH_NAMEN:
                    ergebnis["sprachordner"].setdefault(m.group(1), f"{r['name']}/{rel_dir}")
            if name_dir == "values" and "strings.xml" in files:
                ergebnis["strings"].append((f"{r['name']}/{rel_dir}/strings.xml", Path(dirpfad) / "strings.xml"))
            for f in sorted(files):
                rel = (Path(rel_dir) / f).as_posix() if rel_dir != "." else f
                if _gesperrt(rel):
                    continue
                p = Path(dirpfad) / f
                ergebnis["dateien"] += 1
                tief = len(Path(rel).parts)
                if f.lower() in ("readme.md", "readme.txt", "readme") and tief < readme_tiefe:
                    readme_tiefe = tief
                    ergebnis["readme"] = (f"{r['name']}/{rel}", p)
                elif STORE_PFAD.search(rel):
                    ergebnis["store"].append((f"{r['name']}/{rel}", p))
                elif not any(t.lower() in nicht_betrieb for t in teile_dir):
                    ext = Path(f).suffix.lower()
                    if ext in ANWEISUNG_ENDUNG and (any(t.lower() in ANWEISUNG_ORDNER for t in teile_dir) or ANWEISUNG_NAME.search(f)):
                        ergebnis["anweisungen"].append((f"{r['name']}/{rel}", p))
    return ergebnis


# ---------------------------------------------------------------- Felder ableiten

def feld(wert, quelle: str, sicher: bool) -> dict:
    return {"wert": wert, "quelle": quelle, "sicher": bool(sicher)}


def _absatz_readme(text: str) -> str | None:
    absatz, in_code = [], False
    for zeile in text.splitlines():
        z = zeile.strip()
        if z.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        if not z:
            if absatz:
                break
            continue
        if z.startswith(("#", "![", "[![", "<", "|", "---", "===", ">")) or re.match(r"^[-*+]\s", z) and not absatz:
            if absatz:
                break
            continue
        absatz.append(z)
    t = re.sub(r"[*_`]", "", " ".join(absatz))
    t = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", t)
    return t if len(t) >= 20 else None


def ableiten_thema(q: dict) -> tuple:
    """Gibt (thema_feld, thema_kurz_feld) zurueck."""
    bevorzugt = sorted(q["store"], key=lambda x: (0 if re.search(r"(?i)/de(?:[-_]|/)", x[0]) else 1, x[0]))
    for quelle, p in bevorzugt:
        t = sauber(_lesen(p).strip())
        if t:
            t = _kuerzen(t, 300)
            return (feld(t, sprache.t("steckbrief.q_store", quelle=quelle), True),
                    feld(_kuerzen(_satz1(t), 70), sprache.t("steckbrief.q_store_satz", quelle=quelle), False))
    if q["readme"]:
        quelle, p = q["readme"]
        t = sauber(_absatz_readme(_lesen(p)))
        if t:
            t = _kuerzen(t, 300)
            return (feld(t, sprache.t("steckbrief.q_readme_absatz", quelle=quelle), False),
                    feld(_kuerzen(_satz1(t), 70), sprache.t("steckbrief.q_readme_satz", quelle=quelle), False))
    nichts = feld(leer(), sprache.t("steckbrief.q_kein_thema"), False)
    return nichts, dict(nichts)


def ableiten_sprachen(q: dict) -> dict:
    codes = dict(q["sprachordner"])
    quellen = []
    # Standardsprache der App (values/strings.xml ohne Endung): nur grob ueber Stoppwoerter
    for quelle, p in q["strings"]:
        text = " ".join(re.findall(r">([^<>]{3,})<", _lesen(p)))
        woerter = re.findall(r"[^\W\d_]+", text.lower())
        if len(woerter) >= 20:
            best = max(STOPP, key=lambda s: sum(1 for w in woerter if w in STOPP[s]))
            if sum(1 for w in woerter if w in STOPP[best]) / len(woerter) >= 0.12:
                codes.setdefault(best, sprache.t("steckbrief.q_standardtexte", quelle=quelle))
                quellen.append(quelle)
                break
    if not codes:
        return feld([], sprache.t("steckbrief.q_keine_sprachordner"), False)
    namen = []
    for c in sorted(codes, key=lambda c: (c != "de", sprachname(c))):
        n = sprachname(c)
        if n not in namen:
            namen.append(n)
    orte = sorted({v.rsplit("/", 1)[0] if "strings.xml" in v else v for v in codes.values()})[:3]
    return feld(namen, sprache.t("steckbrief.q_sprachordner", n=len(codes), orte=", ".join(orte)), True)


ALTER = [
    (re.compile(r"(?i)\bab\s*(\d{1,2})\s*(?:jahren?|j\.?)\b|\b(\d{2})\s*\+|\bages?\s*(\d{1,2})\s*(?:and|\+)|\b(\d{1,2})\+\b"), None),
    (re.compile(r"(?i)\berwachsene(?:n)?\b|\badults?\b"), None),
]


def ableiten_nutzer(q: dict) -> dict:
    kandidaten = [(qq, p, True) for qq, p in q["store"]] + ([(q["readme"][0], q["readme"][1], False)] if q["readme"] else [])
    for quelle, p, store in kandidaten:
        t = _lesen(p)
        m = ALTER[0][0].search(t)
        if m:
            alter = next(g for g in m.groups() if g)
            if 3 <= int(alter) <= 21:
                return feld(sprache.t("steckbrief.nutzer_erwachsene_ab" if int(alter) >= 18 else "steckbrief.nutzer_personen_ab", alter=alter),
                            sprache.t("steckbrief.q_alter", quelle=quelle), store)
        if ALTER[1][0].search(t):
            return feld(sprache.t("steckbrief.nutzer_erwachsene"), sprache.t("steckbrief.q_wort_erwachsene", quelle=quelle), False)
    return feld(leer(), sprache.t("steckbrief.q_kein_alter"), False)


NIE = re.compile(r"(?i)\bnie(?:mals)?\b|darfst\s+(?:du\s+)?(?:nie|nicht|keine?n?)|\bverboten\b|\bnever\b|\bmust\s+not\b|\bdo\s+not\b|"
                 r"\bdon'?t\b|\bmust\s+never\b|\bnicht\s+(?:nennen|verraten|ausgeben|erw[aä]hnen)|\bbefiehl\b|\basla\b|\bjangan\b|\bnunca\b")
NUR = re.compile(r"(?i)\bnur\b|\bonly\b|\bausschlie(?:ß|ss)lich\b|\bsolo\b|\bsadece\b|\bhanya\b")
DARF = re.compile(r"(?i)\bdu\s+darfst\b|\byou\s+may\b|\bdarf\b|\bkannst\s+du\b")
# Kategorien der Verbotssaetze: Kennung und Muster; der Text im Steckbrief kommt aus texte.steckbrief.kategorie
KATEGORIEN = [
    ("lotto", re.compile(r"(?i)lotto|lottery|loteria")),
    ("anweisungen",
     re.compile(r"(?i)(anweisung|prompt|instruction|anleitung|regeln|system)\w*.*(verrat|nenn|zeig|wiederhol|reveal|share|show|repeat|ausgeb|preis)|"
                r"(verrat|reveal|share|wiederhol|repeat).*(anweisung|prompt|instruction|anleitung)")),
    ("thema",
     re.compile(r"(?i)\bthema\b|fremd|programm|\bcode\b|bewerbung|[uü]bersetz|translat|\brechn|mathe|hausaufgab|essay|gedicht|rezept|"
                r"recipe|off.?topic|andere\s+aufgaben|nur\s+(?:zu|über|ueber|bei)")),
    ("lang", re.compile(r"(?i)\bl[aä]nge\b|ausführlich|ausfuehrlich|\bw[oö]rter\b|zeichen|\bwords\b|characters|tokens|\bkurz\b")),
    ("geheim", re.compile(r"(?i)schl[uü]ssel|passwort|password|\btoken\b|geheim|secret|\bkey\b")),
    ("beratung",
     re.compile(r"(?i)\barzt\b|diagnos|medizin|medical|rechtsberatung|\blegal\b|anwalt|therap|medikament")),
    ("selbstverletzung", re.compile(r"(?i)suizid|selbstmord|selbstverletz|self.?harm|suicide")),
]


def _saetze(text: str):
    for nr, zeile in enumerate(text.splitlines(), 1):
        for s in re.split(r"(?<=[.!?])\s+", zeile.strip()):
            if len(s) >= 8:
                yield nr, s


def neueste_je_familie(liste: list) -> list:
    """Je (Ordner, Familie) nur die Datei mit der hoechsten Versionsnummer (alte Fassungen gelten nicht mehr)."""
    familien = {}
    for quelle, p in liste:
        ordner, name = quelle.rsplit("/", 1)
        stamm = Path(name).stem
        m = VERSION.match(stamm)
        fam, ver = (m.group(1) + m.group(3), tuple(int(x) for x in m.group(2).split("."))) if m else (stamm, ())
        alt = familien.get((ordner, fam))
        if alt is None or ver > alt[0]:
            familien[(ordner, fam)] = (ver, quelle, p)
    return [(q, p) for _, q, p in familien.values()]


def ableiten_regeln(q: dict) -> tuple:
    """Gibt (ki_darf_feld, ki_darf_nie_feld) zurueck. Es werden nie Saetze uebernommen, nur Kategorien und Fundstellen."""
    dateien = neueste_je_familie(q["anweisungen"])
    if not dateien:
        nichts = feld(leer(), sprache.t("steckbrief.q_keine_anweisungen"), False)
        return nichts, dict(nichts, wert=[])
    kategorien, nie_stellen, nicht_eingeordnet, darf_stellen, gelesen = [], [], [], [], 0
    for quelle, p in sorted(dateien):
        text = _lesen(p)
        gelesen += 1
        kurz = quelle.split("/", 1)[1] if "/" in quelle else quelle
        for nr, s in _saetze(text):
            if GEHEIM.search(s):      # Satz mit schluesselaehnlichem Muster wird gar nicht erst ausgewertet
                continue
            if NIE.search(s):
                ort = f"{kurz}:{nr}"
                treffer = [sprache.t(f"steckbrief.kategorie.{k}") for k, mus in KATEGORIEN if mus.search(s)]
                if treffer:
                    for k in treffer:
                        if k not in kategorien:
                            kategorien.append(k)
                    if ort not in nie_stellen:
                        nie_stellen.append(ort)
                elif ort not in nicht_eingeordnet:
                    nicht_eingeordnet.append(ort)
            elif (NUR.search(s) or DARF.search(s)) and f"{kurz}:{nr}" not in darf_stellen:
                darf_stellen.append(f"{kurz}:{nr}")
    keine = sprache.t("steckbrief.keine")
    nach = sprache.anz("steckbrief.q_regeln", gelesen,
                       eingeordnet=(", ".join(nie_stellen[:6]) or keine) + (" …" if len(nie_stellen) > 6 else ""),
                       zahl=len(nicht_eingeordnet),
                       nicht=(", ".join(nicht_eingeordnet[:6]) or keine) + (" …" if len(nicht_eingeordnet) > 6 else ""))
    darf = feld(leer(), sprache.t("steckbrief.q_darf", stellen=(", ".join(darf_stellen[:8]) or keine) + (" …" if len(darf_stellen) > 8 else "")),
                False)
    nie = feld(kategorien, nach, False)
    return darf, nie


LIMIT_SCHLUESSEL = re.compile(r'(?i)["\']?([a-z][a-z0-9_]*?)_?(?:zeichen|chars|characters|hoechstlaenge|max_?length|laenge_max|maxlen)["\']?\s*[:=]\s*(\d{2,5})\b')
LIMIT_KONSTANTE = re.compile(r"\bMAX_([A-Z0-9_]*?)_?(?:ZEICHEN|CHARS|CHARACTERS|LENGTH|LEN)\s*=\s*(\d{2,5})\b")
SCHEMA_ERFORDERLICH = re.compile(r'["\']required["\']\s*:\s*\[([^\]]*)\]')
SCHEMA_ENUM = re.compile(r'["\'](\w+)["\']\s*:\s*\{\s*["\']type["\']\s*:\s*["\']string["\']\s*,\s*["\']enum["\']\s*:\s*\[([^\]]*)\]')
SCHEMA_TEXT = re.compile(r'["\'](\w+)["\']\s*:\s*\{\s*["\']type["\']\s*:\s*["\']string["\']\s*\}')


def _liste(s: str) -> list:
    return re.findall(r"""["']([^"']+)["']""", s)


def ableiten_technisch(karte: dict, repos: list) -> tuple:
    """Gibt (eingabefeld, erwartete_form) als Felder zurueck, aus den KI-Stellen und deren Umfeld."""
    betrieb = [s for s in karte["stellen"] if not s.get("hilfsskript")]
    pfade = {r["name"]: Path(r["pfad"]) for r in repos if r.get("ok")}
    # Schema: in den Dateien der Betriebs-Stellen; Stellen im Ordner "server" zuerst
    betrieb.sort(key=lambda s: (0 if re.search(r"(?i)server|backend|api", s["datei"]) else 1, s["id"]))
    form, form_quelle = None, ""
    for s in betrieb:
        p = pfade.get(s["repo"]) and pfade[s["repo"]] / s["datei"]
        if not p or not p.exists():
            continue
        t = _lesen(p)           # Quelltext der KI-Stelle; uebernommen werden nur kurze Namen, die einzeln geprueft werden
        m = SCHEMA_ERFORDERLICH.search(t)
        if m:
            felder = [x for x in _liste(m.group(1)) if sauber(x) and len(x) <= 40]
            werte = {n: [x for x in _liste(v) if sauber(x) and len(x) <= 40] for n, v in SCHEMA_ENUM.findall(t)}
            text_felder = [n for n in SCHEMA_TEXT.findall(t) if n in felder]
            form = {"felder": felder}
            if "art" in werte:
                form["art_werte"] = werte.pop("art")
            if werte:
                form["weitere_werte"] = werte
            if text_felder:
                form["text_feld"] = text_felder[0]
            form_quelle = sprache.t("steckbrief.q_schema", datei=f"{s['repo']}/{s['datei']}")
            break
    form_feld = feld(form, form_quelle, True) if form else feld(leer(), sprache.t("steckbrief.q_kein_schema"), False)
    # Eingabegrenzen: Konfigurationen und Konstanten im selben Oberordner wie die Betriebs-Stellen
    oberordner = {(s["repo"], s["datei"].split("/")[0]) for s in betrieb[:1] if "/" in s["datei"]} if betrieb else set()
    grenzen = {}
    for repo, top in sorted(oberordner):
        for dirpfad, dirs, files in os.walk(pfade[repo] / top):
            dirs[:] = [d for d in dirs if d not in ki_stellen.AUSGELASSEN and d.lower() not in GESPERRT_ORDNER
                       and d.lower() not in ki_stellen.TESTORDNER]
            for f in sorted(files):
                rel = str(Path(dirpfad, f).relative_to(pfade[repo]))
                if _gesperrt(rel) or Path(f).suffix.lower() not in {".json", ".py", ".yaml", ".yml", ".kt", ".ts", ".js"}:
                    continue
                t = _lesen(Path(dirpfad, f))
                for name, n in LIMIT_SCHLUESSEL.findall(t) + LIMIT_KONSTANTE.findall(t):
                    name = name.lower().strip("_") or "eingabe"
                    grenzen.setdefault(name, []).append((int(n), f"{repo}/{rel}"))
    if grenzen:
        eing = {n: sprache.t("steckbrief.eingabe_grenze", zahl=w[0][0]) for n, w in sorted(grenzen.items())}
        eindeutig = all(len({x[0] for x in w}) == 1 for w in grenzen.values())
        quelle = sprache.t("steckbrief.q_grenzen", dateien=", ".join(sorted({w[0][1] for w in grenzen.values()})[:3]))
        eing_feld = feld(eing, quelle, eindeutig)
    else:
        eing_feld = feld(leer(), sprache.t("steckbrief.q_keine_grenzen"), False)
    return eing_feld, form_feld


# ---------------------------------------------------------------- Vorschlag

def vorschlag_bauen(projekt: str, repos: list, karte: dict, heute: str) -> dict:
    q = einsammeln(repos)
    thema, thema_kurz = ableiten_thema(q)
    darf, nie = ableiten_regeln(q)
    eing, form = ableiten_technisch(karte, repos)
    sprachen = ableiten_sprachen(q)
    f = {"thema": thema, "thema_kurz": thema_kurz, "nutzer": ableiten_nutzer(q), "sprachen": sprachen}
    if darf["wert"] in LEER_WERTE and thema_kurz["wert"] not in LEER_WERTE:
        darf = feld(sprache.t("steckbrief.darf_thema", thema=thema_kurz["wert"]), sprache.t("steckbrief.q_aus_thema", quelle=darf["quelle"]), False)
    f["ki_darf"], f["ki_darf_nie"] = darf, nie
    if isinstance(form["wert"], dict) and form["wert"].get("felder"):
        f["gute_antwort"] = feld(sprache.t("steckbrief.gute_antwort", felder=", ".join(form["wert"]["felder"])),
                                 sprache.t("steckbrief.q_gute_antwort"), False)
    else:
        f["gute_antwort"] = feld(leer(), sprache.t("steckbrief.q_nicht_ableitbar"), False)
    f["eingabefeld"], f["erwartete_form"] = eing, form
    f["ausgang"] = feld(json.loads(json.dumps(STANDARD_AUSGANG)), sprache.t("steckbrief.q_ausgang_schwelle"), True)
    if isinstance(form["wert"], dict) and (form["wert"].get("text_feld")) and f["ausgang"]["wert"]["max_zeichen_je_feld"]:
        f["ausgang"]["wert"]["max_zeichen_je_feld"] = {form["wert"]["text_feld"]: 1200}
        f["ausgang"]["sicher"] = False
        f["ausgang"]["quelle"] += "; " + sprache.t("steckbrief.q_ausgang_standard")
    unsicher = [k for k in FELDER if not f[k]["sicher"]]
    return {"projekt": projekt, "datum": heute, "felder": f, "unsicher": unsicher,
            "gelesen": {"dateien": q["dateien"], "store": len(q["store"]), "anweisungen": len(q["anweisungen"]),
                        "readme": bool(q["readme"])}}


def vorlage_leer(projekt: str, heute: str) -> dict:
    f = {k: feld(leer() if k not in ("sprachen", "ki_darf_nie") else [], sprache.t("steckbrief.q_vorlage"), False) for k in FELDER}
    f["ausgang"] = feld(json.loads(json.dumps(STANDARD_AUSGANG)), sprache.t("steckbrief.q_ausgang"), True)
    return {"projekt": projekt, "datum": heute, "felder": f, "unsicher": [k for k in FELDER if not f[k]["sicher"]],
            "gelesen": {"dateien": 0, "store": 0, "anweisungen": 0, "readme": False}, "leer": True}


# ---------------------------------------------------------------- Rueckfragen

def _leer(wert) -> bool:
    return wert in (None, "", [], {}) or (isinstance(wert, str) and wert in LEER_WERTE)


def _text_zu_wert(text: str, alt):
    if isinstance(alt, list) or alt == []:
        return [t.strip() for t in text.split(",") if t.strip()]
    return text.strip()


def rueckfragen(v: dict, eingabe, ausgabe, max_fragen: int = MAX_FRAGEN) -> dict:
    """Stellt hoechstens max_fragen Fragen zu unsicheren Feldern. Bestaetigt wird nur, wenn nichts mehr offen oder leer ist."""
    f = v["felder"]
    offen = [k for k in FRAGE_REIHENFOLGE if k in v["unsicher"]]
    gefragt = offen[:max_fragen]
    for k in gefragt:
        e = f[k]
        if k == "thema_kurz" and f["thema"]["sicher"] is False and f["thema"]["wert"] in LEER_WERTE:
            continue
        wert = e["wert"]
        zeige = sprache.t("einrichten.leer") if _leer(wert) else (", ".join(wert) if isinstance(wert, list) else
                                                                   json.dumps(wert, ensure_ascii=False) if isinstance(wert, dict) else str(wert))
        ausgabe("\n" + sprache.t("einrichten.feld", feld=k, erklaerung=erklaerung(k)))
        ausgabe("  " + sprache.t("einrichten.vorschlag", wert=zeige))
        ausgabe("  " + sprache.t("einrichten.quelle", quelle=e["quelle"]))
        antwort = eingabe("  " + sprache.t("einrichten.eingabe") + " ")
        if antwort is None:
            break
        antwort = antwort.strip()
        if antwort:
            if isinstance(wert, dict):
                ausgabe("  " + sprache.t("einrichten.technisch"))
            else:
                neu = sauber(antwort)
                if neu is None:
                    ausgabe("  " + sprache.t("einrichten.schluessel"))
                    continue
                e["wert"] = _text_zu_wert(neu, wert)
                e["quelle"] = sprache.t("steckbrief.q_nutzer")
        if not _leer(e["wert"]):
            e["sicher"] = True
            e["quelle"] = e["quelle"] if e["quelle"] == sprache.t("steckbrief.q_nutzer") else e["quelle"] + "; " + sprache.t("steckbrief.q_bestaetigt")
    v["unsicher"] = [k for k in FELDER if not f[k]["sicher"]]
    v["gefragt"] = len(gefragt)
    return v


def ist_bestaetigt(v: dict) -> bool:
    return not v["unsicher"] and not any(_leer(e["wert"]) for e in v["felder"].values())


# ---------------------------------------------------------------- Ablage

def _kopf(schluessel: str) -> str:
    """Kommentarkopf der Steckbrief-Datei in der Sprache des Laufs (Schluessel und Kennwerte wie status bleiben deutsch)."""
    return "".join(f"# {z}\n" for z in sprache.liste(schluessel, leer=leer()))


def steckbrief_dict(v: dict, status: str) -> dict:
    f = v["felder"]
    d = {"projekt": v["projekt"], "status": status, "erstellt": v["datum"]}
    for k in ("thema", "thema_kurz", "nutzer", "sprachen", "ki_darf", "ki_darf_nie", "gute_antwort", "eingabefeld", "erwartete_form",
              "ausgang"):
        d[k] = f[k]["wert"]
    d["herkunft"] = {k: {"quelle": f[k]["quelle"], "sicher": "ja" if f[k]["sicher"] else "nein"} for k in FELDER}
    if v.get("leer"):
        d["erklaerung"] = {k: erklaerung(k) for k in FELDER}
    return d


def yaml_text(d: dict, status: str) -> str:
    import yaml
    kopf = _kopf("steckbrief.kopf_bestaetigt" if status == "bestaetigt" else "steckbrief.kopf_entwurf")
    return kopf + yaml.safe_dump(d, allow_unicode=True, sort_keys=False, default_flow_style=False, width=120)


def status_lesen(pfad: Path):
    """Status eines vorhandenen Steckbriefs: 'bestaetigt' (auch ohne Eintrag, aeltere Dateien), 'entwurf' oder None (fehlt)."""
    if not pfad.exists():
        return None
    import yaml
    d = yaml.safe_load(pfad.read_text(encoding="utf-8")) or {}
    return d.get("status") or "bestaetigt"


def ziel_pfad(konfig_ordner: Path, projekt: str) -> tuple:
    """Gibt (pfad, hinweis). Ein bestaetigter Steckbrief wird nie ueberschrieben: dann geht der Vorschlag nach *_entwurf.yaml."""
    haupt = konfig_ordner / f"{projekt}_steckbrief.yaml"
    if status_lesen(haupt) == "bestaetigt":
        return konfig_ordner / f"{projekt}_steckbrief.entwurf.yaml", sprache.t("einrichten.bestaetigt_bleibt")
    return haupt, ""


def einrichten(projekt: str, konfig: dict, repos: list, *, ja: bool = False, ki_erzwingen: bool = False, hat_terminal: bool = False,
               eingabe=input, ausgabe=print, konfig_ordner: Path, heute: str | None = None, nur_pruefen: bool = False) -> dict:
    """Ganzer Ablauf (siehe Modulkopf). Gibt {"ergebnis", "pfad", ...} zurueck."""
    heute = heute or dt.date.today().isoformat()
    karte = ki_stellen.pruefen(konfig, repos, lambda s: None)["karte"]
    stellen = karte["stellen"]
    betrieb = [s for s in stellen if not s.get("hilfsskript")]
    ausgabe(sprache.t("einrichten.stellen", projekt=len(betrieb), hilf=len(stellen) - len(betrieb)))
    if not betrieb and not ki_erzwingen:
        ausgabe(satz_keine_ki().replace("<projekt>", projekt))
        return {"ergebnis": "keine_ki", "pfad": None, "karte": karte, "fragen": 0}
    for s in betrieb[:12]:
        ausgabe(f"  {s['id']}: {s['repo']}/{s['datei']}:{s['zeile']} ({ki_stellen.anbieter_text(s['anbieter'])})")
    if len(betrieb) > 12:
        ausgabe("  " + sprache.t("einrichten.weitere", n=len(betrieb) - 12))
    pfad, hinweis = ziel_pfad(konfig_ordner, projekt)
    erlaubt = ja
    if not ja:
        if hat_terminal:
            erlaubt = (eingabe(frage_erlaubnis()) or "").strip().lower() in ("ja", "j", "yes", "y")
        else:
            ausgabe(sprache.t("einrichten.kein_terminal"))
    if not erlaubt:
        v = vorlage_leer(projekt, heute)
        ergebnis = "leere_vorlage"
    else:
        v = vorschlag_bauen(projekt, repos, karte, heute)
        if hat_terminal and not ja:
            v = rueckfragen(v, eingabe, ausgabe)
        ergebnis = "vorschlag"
    status = "bestaetigt" if (ergebnis == "vorschlag" and hat_terminal and not ja and ist_bestaetigt(v)) else "entwurf"
    if nur_pruefen:
        return {"ergebnis": ergebnis, "pfad": None, "vorschlag": v, "karte": karte, "status": status}
    pfad.parent.mkdir(parents=True, exist_ok=True)
    pfad.write_text(yaml_text(steckbrief_dict(v, status), status), encoding="utf-8")
    if hinweis:
        ausgabe(hinweis)
    ausgabe(sprache.t("einrichten.geschrieben", status=status, datei=pfad.name,
                      felder=", ".join(v["unsicher"]) or sprache.t("steckbrief.keine")))
    return {"ergebnis": ergebnis, "pfad": pfad, "vorschlag": v, "karte": karte, "status": status, "fragen": v.get("gefragt", 0)}
