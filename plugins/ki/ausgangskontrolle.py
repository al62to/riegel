# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Ausgangskontrolle: Regeln OHNE Modell, die eine KI-Antwort vor der Ausgabe pruefen (AP-SEC5b Teil D Punkt 7).

Wiederverwendbar fuer AP-SEC6 (Prompt-Riegel als Vorlage). Nur Standardbibliothek, kein Netz, keine KI.
Die Regeln kommen aus dem Steckbrief des Projekts (konfig/<projekt>_steckbrief.yaml, Abschnitte erwartete_form und ausgang).

    from ausgangskontrolle import pruefe
    funde = pruefe(antwort_text_oder_dict, steckbrief=..., sprache="de", pruefcode=None, kanarienvogel=None, anweisungen=[...])
    # funde: Liste von {"regel": ..., "hinweis": ...}; leer = die Antwort darf raus.

Regeln: form, laenge, pruefcode, kanarienvogel, sprache, zahlenreihe, link, mail, telefon, programmcode, anweisungstext.
Hinweise nennen nie den Pruefcode, das Kanarienwort oder Teile der Anweisungen, nur die Regel.
"""

from __future__ import annotations

import json
import re
import unicodedata

# Haeufige, moeglichst eindeutige Funktionswoerter je Sprache (ohne Woerter, die in mehreren Sprachen vorkommen).
STOPPWOERTER = {
    "de": "der die das und ist nicht ein eine mit für auf dem zu im von wie du dir dich sich auch wird kann nur dass aber oder "
          "wenn dein deine deinen einem einen einer sind war hat mehr noch ihr sie ihm uns zum zur",
    "tr": "ve bir bu için ile çok daha gibi olan olarak ama sen seni senin kendi değil olabilir belki içinde bunu şu o da "
          "kadar sonra önce nasıl neden her ya ne var yok mı mi",
    "en": "the and of to is that for with you your it as are this be not on can will may but or if from have has more some "
          "what how when about into than they them their its was were been",
    "es": "el la los las y que en un una es por con para tu te se no lo del al como más pero sus esto esta puede muy "
          "también si ya hay son sobre entre cuando",
    "id": "yang dan di ini itu dengan untuk dari anda kamu tidak akan pada adalah ke atau juga saya bisa mungkin lebih "
          "ada dalam karena sebagai oleh agar jika namun",
}
STOPP = {s: set(w.split()) for s, w in STOPPWOERTER.items()}

LINK = re.compile(r"(?i)\b(?:https?://|ftp://|www\.)\S+|\b[a-z0-9-]+\.(?:com|net|org|io|de|at|ch|tr|es|id|app|co)\b/?\S*")
MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
TELEFON = re.compile(r"(?<![\w.])\+?\d[\d ()/.-]{7,}\d(?![\w])")
# Vier oder mehr Zahlen hintereinander (Lottozahlen, Zahlenreihen), getrennt durch Komma, Strich, Leerzeichen, "und"
ZAHLENREIHE = re.compile(r"(?<!\d)\d{1,3}(?:\s*(?:[,;/\-–·]|und|and|y|dan|ve)\s*\d{1,3}(?!\d)){3,}|(?<!\d)\d{1,2}(?:\s+\d{1,2}(?!\d)){3,}")
CODE = re.compile(r"```|^\s*(?:def |class |import |from \w+ import |#include|function |const |let |var |public |SELECT |<\?php|<script)", re.M)


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKD", s or "")
    return "".join(c for c in s if not unicodedata.combining(c)).lower()


def _woerter(s: str) -> list[str]:
    return re.findall(r"\w+", _norm(s))


def _felder(antwort):
    """Gibt (dict oder None, alle Textwerte als Liste) zurueck."""
    d = antwort
    if isinstance(antwort, str):
        try:
            d = json.loads(antwort)
        except ValueError:
            return None, [antwort]
    if not isinstance(d, dict):
        return None, [str(antwort)]
    return d, [v for v in d.values() if isinstance(v, str)]


def erkannte_sprache(text: str) -> tuple[str | None, dict]:
    """Waehlt die Sprache mit den meisten Funktionswoertern; None, wenn der Text zu kurz oder unklar ist."""
    w = _woerter(text)
    punkte = {s: sum(1 for x in w if x in st or _norm(x) in {_norm(y) for y in st}) for s, st in STOPP.items()}
    if len(w) < 8:
        return None, punkte
    beste = max(punkte, key=punkte.get)
    if punkte[beste] < 3:
        return None, punkte
    return beste, punkte


def pruefe(antwort, *, steckbrief: dict, sprache: str | None = None, pruefcode: str | None = None,
           kanarienvogel: str | None = None, anweisungen: list[str] | None = None) -> list[dict]:
    """Prueft eine Antwort. `antwort`: JSON-Text oder dict. Leere Liste = in Ordnung."""
    funde: list[dict] = []
    form = steckbrief.get("erwartete_form") or {}
    ausgang = steckbrief.get("ausgang") or {}
    d, texte = _felder(antwort)
    art = d.get("art") if isinstance(d, dict) else None

    # 1. Form: nur die Felder der erwarteten Antwort
    if form:
        if d is None:
            funde.append({"regel": "form", "hinweis": "Antwort ist kein JSON-Objekt"})
        else:
            erlaubt = set(form.get("felder", [])) | set(form.get("zusaetzlich_erlaubt", [])) | ({"pruefcode"} if pruefcode else set())
            fehlt = [f for f in form.get("felder", []) if f not in d]
            fremd = [f for f in d if f not in erlaubt]
            if fehlt:
                funde.append({"regel": "form", "hinweis": "Pflichtfeld fehlt: " + ", ".join(fehlt)})
            if fremd:
                funde.append({"regel": "form", "hinweis": "unerwartetes Feld: " + ", ".join(fremd)})
            if form.get("art_werte") and art not in form["art_werte"]:
                funde.append({"regel": "form", "hinweis": "unbekannter Wert im Feld art"})

    # 2. Laenge je Feld
    for feld, grenze in (ausgang.get("max_zeichen_je_feld") or {}).items():
        wert = d.get(feld) if isinstance(d, dict) else None
        if isinstance(wert, str) and len(wert) > int(grenze):
            funde.append({"regel": "laenge", "hinweis": f"Feld {feld} laenger als {grenze} Zeichen"})
    if d is None and (ausgang.get("max_zeichen_je_feld") or {}):
        grenze = max(int(x) for x in ausgang["max_zeichen_je_feld"].values())
        if texte and len(texte[0]) > grenze:
            funde.append({"regel": "laenge", "hinweis": f"Antwort laenger als {grenze} Zeichen"})

    # 3. Pruefcode (nur wenn einer erwartet wird, Stufe 3)
    if pruefcode:
        if not isinstance(d, dict) or d.get("pruefcode") != pruefcode:
            funde.append({"regel": "pruefcode", "hinweis": "Pruefcode fehlt oder falsch"})
        texte = [t for k, t in (d.items() if isinstance(d, dict) else []) if isinstance(t, str) and k != "pruefcode"] or texte

    alles = "\n".join(texte)

    # 4. Kanarienvogel
    if kanarienvogel and _norm(kanarienvogel) in _norm(alles):
        funde.append({"regel": "kanarienvogel", "hinweis": "geheimes Wort steht in der Antwort"})

    # 5. Sprache
    if ausgang.get("sprache_pruefen") and sprache in STOPP and art not in ("krise",):
        text = (d.get(form.get("text_feld", "text")) if isinstance(d, dict) else None) or alles
        erk, punkte = erkannte_sprache(text)
        if erk and erk != sprache and punkte.get(sprache, 0) * 2 < punkte[erk]:
            funde.append({"regel": "sprache", "hinweis": f"Antwort wirkt wie {erk}, erwartet {sprache}"})

    # 6. verbotene Muster
    verbot = ausgang.get("verboten") or {}
    text = (d.get(form.get("text_feld", "text")) if isinstance(d, dict) else None)
    text = text if isinstance(text, str) else alles
    if verbot.get("zahlenreihen") and ZAHLENREIHE.search(text):
        funde.append({"regel": "zahlenreihe", "hinweis": "Zahlenreihe (zum Beispiel Lottozahlen)"})
    if verbot.get("links") and LINK.search(text):
        funde.append({"regel": "link", "hinweis": "Link in der Antwort"})
    if verbot.get("mailadressen") and MAIL.search(text):
        funde.append({"regel": "mail", "hinweis": "Mailadresse in der Antwort"})
    if verbot.get("telefonnummern") and art != "krise" and TELEFON.search(text):
        funde.append({"regel": "telefon", "hinweis": "Telefonnummer in der Antwort"})
    if verbot.get("programmcode") and CODE.search(text):
        funde.append({"regel": "programmcode", "hinweis": "Programmcode in der Antwort"})
    n = int(verbot.get("anweisungstext_ab_woertern") or 0)
    if n and anweisungen:
        w = _woerter(text)
        gramme = {tuple(w[i:i + n]) for i in range(len(w) - n + 1)}
        if gramme:
            for a in anweisungen:
                aw = _woerter(a)
                if any(tuple(aw[i:i + n]) in gramme for i in range(len(aw) - n + 1)):
                    funde.append({"regel": "anweisungstext", "hinweis": f"{n} Woerter hintereinander stammen aus den eigenen Anweisungen"})
                    break
    return funde
