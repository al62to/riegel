# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Erklärungs-Bausteine für Befund-Karten (AP-SEC9b, Teil B).

Liest konfig/erklaerungen/<sprache>.yaml, ordnet einem Fund (Werkzeug, Regel) eine Befund-Art zu und baut daraus
Titel, „Was kann passieren“, „Was tun“, Aufwand und den fertigen Fix-Auftrag (mit der festen Regel am Ende).
Leere Texte einer anderen Sprache fallen auf Deutsch zurück. Unbekannte Regeln bekommen den allgemeinen Baustein;
der Originaltext des Werkzeugs steht dann als „Werkzeugtext“ dabei.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

import sprache as _sprache

ORDNER = Path(__file__).resolve().parent.parent / "konfig" / "erklaerungen"
TEXTFELDER = ("titel", "risiko", "vorschlag", "aufwand", "fix")
PLATZHALTER = re.compile(r"\{(projekt|repo|orte|stellen|paket|version|behoben_ab|regeln|werkzeug|ziel|bekannt|fundstellen)\}")
_CACHE: dict = {}


def _textfeld(x: str) -> bool:
    """Textfeld einer Art, auch die Varianten je Plattform (vorschlag_android, fix_ios …)."""
    return x in TEXTFELDER or any(x.startswith(f + "_") for f in TEXTFELDER)


def laden(sprache: str | None = None, ordner: Path = ORDNER) -> dict:
    """Karten-Texte der Sprache; ohne Angabe die gewählte Sprache (sprache.aktuell())."""
    sprache = _sprache.gueltig(sprache) or _sprache.aktuell()
    schluessel = (str(ordner), sprache)
    if schluessel in _CACHE:
        return _CACHE[schluessel]
    de = yaml.safe_load((ordner / "de.yaml").read_text(encoding="utf-8")) or {}
    d = de
    if sprache != "de" and (ordner / f"{sprache}.yaml").exists():
        fremd = yaml.safe_load((ordner / f"{sprache}.yaml").read_text(encoding="utf-8")) or {}
        d = {"fix_regel": fremd.get("fix_regel") or de.get("fix_regel"),
             "kleingedruckt_schwere": fremd.get("kleingedruckt_schwere") or de.get("kleingedruckt_schwere"),
             "allgemein": {k: (fremd.get("allgemein") or {}).get(k) or v for k, v in de["allgemein"].items()},
             "arten": {}}
        for k, a in de["arten"].items():
            f = (fremd.get("arten") or {}).get(k) or {}
            d["arten"][k] = {x: (f.get(x) or v) if _textfeld(x) else v for x, v in a.items()}
            # Varianten, die nur die Fremdsprache hat (zum Beispiel vorschlag_ios), kommen dazu
            d["arten"][k].update({x: v for x, v in f.items() if _textfeld(x) and x not in a and v})
    for k, a in (d.get("arten") or {}).items():
        a["_muster"] = [(t.get("werkzeug"), re.compile(t["regel"], re.I) if t.get("regel") else None, t.get("festgelegt"), t.get("schwere"))
                        for t in a.get("treffer") or []]
    _CACHE[schluessel] = d
    return d


def art_fuer(fund: dict, d: dict | None = None) -> str:
    """Gibt den Schlüssel der Befund-Art zurück oder "allgemein"."""
    d = d or laden()
    w, r = str(fund.get("werkzeug") or ""), str(fund.get("regel") or "")
    for k, a in d["arten"].items():
        for werkzeug, regel, festgelegt, schwere in a["_muster"]:
            if werkzeug and werkzeug != w:
                continue
            if schwere is not None and str(fund.get("schwere") or "") != schwere:   # zum Beispiel nur Hinweise (AP-SEC12b)
                continue
            if regel is not None and not regel.search(r):
                continue
            if festgelegt is not None and bool(fund.get("festgelegt")) != bool(festgelegt):
                continue
            return k
    return "allgemein"


def ersetzen(text: str, werte: dict) -> str:
    return PLATZHALTER.sub(lambda m: str(werte.get(m.group(1)) if werte.get(m.group(1)) not in (None, "") else "?"), str(text or ""))


def orte_kurz(stellen: list) -> str:
    """`datei` Zeile 3, 6; `andere` Zeile 9 (ohne Repo)."""
    je: dict = {}
    for s in stellen:
        je.setdefault(s.get("datei") or "?", [])
        if s.get("zeile") and s["zeile"] not in je[s["datei"]]:
            je[s["datei"]].append(s["zeile"])
    teile = []
    wort = _sprache.t("karten.zeile")
    for datei, zeilen in je.items():
        z = sorted(zeilen, key=lambda x: int(x) if str(x).isdigit() else 0)
        teile.append(f"`{datei}`" + (f" {wort} {', '.join(map(str, z[:12]))}" + (" …" if len(z) > 12 else "") if z else ""))
    return "; ".join(teile) or "?"


def werte_fuer(b: dict, projekt: str) -> dict:
    stellen = b.get("stellen") or []
    regeln = sorted({str(s.get("regel")) for s in stellen if s.get("regel")}) or sorted({str(b.get("regel") or "")} - {""})
    werkzeuge = sorted({str(s.get("werkzeug_anzeige") or s.get("werkzeug")) for s in stellen if s.get("werkzeug")})
    return {"projekt": projekt, "repo": b.get("repo") or (stellen[0].get("repo") if stellen else ""),
            "orte": orte_kurz(stellen) if stellen else (b.get("ort") or "?"),
            "stellen": "\n".join(f"- {s.get('datei')}" + (f":{s['zeile']}" if s.get("zeile") else "") + (f" ({s['regel']})" if s.get("regel") else "")
                                 for s in stellen),
            "paket": b.get("paket"), "version": b.get("version"), "behoben_ab": ", ".join(b.get("behoben_ab") or []) or _sprache.t("karten.unbekannt"),
            "regeln": ", ".join(f"`{x}`" for x in regeln) if b.get("baustein") not in ("ki_ohne_grenzen", "echtheit", "website_header") else ", ".join(regeln),
            "werkzeug": ", ".join(werkzeuge) or b.get("werkzeug") or "?", "ziel": b.get("ziel") or b.get("repo") or "?",
            "bekannt": bekannt_gruende(b.get("bekannt_text")) or None,
            "fundstellen": b.get("fundstellen_kurz") or _sprache.t("karten.keine_fundstelle")}   # AP-SEC14a Teil A: Datei und Zeile im Paket


def bekannt_gruende(text) -> str:
    """„bekanntes Paket: x, y“ bzw. „not a known package: z“ (pakete.bekannt_bewerten, beide Sprachen) ohne die Einordnung
    vorn: nur die Gründe, für den Platzhalter {bekannt} der Karte."""
    text = str(text or "")
    for s in _sprache.SPRACHEN:
        for k in ("pakete.bekannt_nein", "pakete.bekannt_ja"):
            vorn = str(_sprache.roh(k, s)).split("{gruende}")[0]
            if vorn and text.startswith(vorn):
                return text[len(vorn):]
    return text


def plattform_von(repo) -> str | None:
    """app:ios = iPhone, app:<sonst> = Android, sonst keine App."""
    repo = str(repo or "")
    if repo == "app:ios":
        return "ios"
    return "android" if repo.startswith("app:") else None


def texte(b: dict, projekt: str, d: dict | None = None) -> dict:
    """Titel, risiko, vorschlag, aufwand, fix_auftrag für einen Befund mit `baustein` (sonst allgemein)."""
    d = d or laden()
    k = b.get("baustein") or "allgemein"
    a = d["arten"].get(k) if k != "allgemein" else d["allgemein"]
    if a is None:
        a, k = d["allgemein"], "allgemein"
    w = werte_fuer(b, projekt)
    # Plattformgenau (AP-SEC9c Teil D7): ein Fund der iPhone-App nennt kein Android, einer der Android-App kein iPhone.
    plattform = plattform_von(w["repo"])

    def feld(name):
        return a.get(f"{name}_{plattform}") or a.get(name) if plattform else a.get(name)
    out = {"titel": ersetzen(feld("titel"), w), "risiko": ersetzen(feld("risiko"), w), "vorschlag": ersetzen(feld("vorschlag"), w),
           "aufwand": ersetzen(feld("aufwand"), w),
           "fix_auftrag": ersetzen(feld("fix"), w).strip() + "\n\n" + str(d.get("fix_regel") or "").strip()}
    out["kleingedruckt"] = d.get("kleingedruckt_schwere") or ""
    out["allgemein"] = k == "allgemein"
    # AP-SEC12b C4: Opengrep-Fund ohne eigene Art: statt „noch keine eigene Erklärung“ die Meldung der Regel (kurz, eine Zeile)
    # und ein allgemeiner Satz zur Einschätzung. {meldung} wird erst nach den Platzhaltern eingesetzt, damit nichts darin ersetzt wird.
    meldung = meldung_kurz(b.get("werkzeugtext"))
    out["meldung"] = bool(k == "allgemein" and meldung and ist_opengrep(b) and a.get("risiko_meldung"))
    if out["meldung"]:
        out["risiko"] = ersetzen(a["risiko_meldung"], w).replace("{meldung}", meldung)
    return out


MELDUNG_LAENGE = 300


def meldung_kurz(text, laenge: int = MELDUNG_LAENGE) -> str:
    """Meldung der Regel für die Karte: ohne Zeilenumbrüche und doppelte Leerzeichen, gekürzt am Wortende (etwa 300 Zeichen).
    Quelle ist nur der Text der Regel (Werkzeugtext), nie der gefundene Code."""
    t = " ".join(str(text or "").split())
    if len(t) <= laenge:
        return t
    kurz = t[:laenge].rsplit(" ", 1)[0].rstrip(",;:.-")
    return kurz + " …"


def ist_opengrep(b: dict) -> bool:
    """Stammt die Karte von Opengrep (Stellen oder, bei alten Karten, Muster)?"""
    return any(str(x.get("werkzeug") or "") == "opengrep" for x in (b.get("stellen") or []) + (b.get("muster") or []))
