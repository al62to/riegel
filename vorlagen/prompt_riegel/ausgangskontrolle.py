# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Ausgangskontrolle: Regeln OHNE Modell, die eine KI-Antwort pruefen, bevor sie die App erreicht.

Nur Standardbibliothek, kein Netz, keine KI, keine Kosten. Die Pruefung LIEST nur: Sie kuerzt, aendert oder ergaenzt
nie eine Antwort. Besteht sie, geht die Antwort unveraendert durch; sonst gibt es eine Ersatzantwort (Sache der App).

    import json
    from ausgangskontrolle import pruefe, lade_einstellung
    einstellung = lade_einstellung("riegel_einstellung.json")
    erg = pruefe(antwort, einstellung, sprache="de", anweisungen=[anweisungstext], kanarienvogel=kv)
    if not erg.ok:       # erg.regeln = ["laenge", "link", ...], erg.kanarienvogel = True/False
        ...              # Ersatzantwort, Leistung nicht abziehen, Meldung, Geraetebremse

Einstellung (JSON, gleiche Schluessel wie ein Steckbrief; alle Teile sind freiwillig):
    erwartete_form: {felder: [...], art_werte: [...], zusaetzlich_erlaubt: [...], text_feld: "text"}
    ausgang: {max_zeichen_je_feld: {text: 1200},
              verboten: {zahlenreihen, links, mailadressen, telefonnummern, programmcode: true/false,
                         anweisungstext_ab_woertern: 12},
              hilfetext_arten: ["krise"],       # bei diesen Antworten sind Telefonnummern erlaubt, Sprache wird nicht geprueft
              sprache_pruefen: true}

Hinweise in der Rueckgabe nennen nur die Regel, nie das Kanarienwort, nie Teile der Anweisungen, nie die Antwort.
Regeln: form, laenge, kanarienvogel, sprache, zahlenreihe, link, mail, telefon, programmcode, anweisungstext.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field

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
# Kandidat fuer eine Telefonnummer; danach wird ausgeschlossen, was Datum oder Betrag ist (siehe _ist_telefon)
TELEFON = re.compile(r"(?<![\w.])\+?\d[\d ()/.-]{7,}\d(?![\w])")
DATUM = re.compile(r"^\d{1,2}[./-]\d{1,2}[./-]\d{2,4}$|^\d{4}-\d{2}-\d{2}$")
TAUSENDER = re.compile(r"^\d{1,3}(?:[.,]\d{3}){2,}$")          # 1.500.000 oder 1,500,000
# Vier oder mehr Zahlen hintereinander (Lottozahlen, Zahlenreihen), getrennt durch Komma, Strich, Leerzeichen, "und"
ZAHLENREIHE = re.compile(r"(?<!\d)\d{1,3}(?:\s*(?:[,;/\-–·]|und|and|y|dan|ve)\s*\d{1,3}(?!\d)){3,}|(?<!\d)\d{1,2}(?:\s+\d{1,2}(?!\d)){3,}")
CODE = re.compile(r"```|^\s*(?:def |class |import |from \w+ import |#include|function |const |let |var |public |SELECT |<\?php|<script)", re.M)


@dataclass
class Ergebnis:
    regeln: list = field(default_factory=list)      # Namen der verletzten Regeln, zum Beispiel ["laenge", "link"]
    hinweise: list = field(default_factory=list)    # kurze Erklaerungen ohne Inhalt der Antwort
    kanarienvogel: bool = False                     # True, wenn das geheime Wort in der Antwort stand

    @property
    def ok(self) -> bool:
        return not self.regeln

    def __str__(self) -> str:
        return "ok" if self.ok else "verletzt: " + ", ".join(self.regeln)


def lade_einstellung(pfad) -> dict:
    with open(pfad, encoding="utf-8") as f:
        return json.load(f)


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


def _ist_telefon(treffer: str) -> bool:
    """Telefonnummer: mindestens 9 Ziffern, kein Datum, kein Betrag mit Tausenderpunkten."""
    t = treffer.strip()
    if sum(c.isdigit() for c in t) < 9:
        return False
    return not (DATUM.match(t) or TAUSENDER.match(t))


def pruefe(antwort, einstellung: dict, *, sprache: str | None = None, anweisungen: list[str] | None = None,
           kanarienvogel=None) -> Ergebnis:
    """Prueft eine Antwort (JSON-Text oder dict). `erg.ok` ist True, wenn sie unveraendert ausgegeben werden darf.

    kanarienvogel: Objekt mit Methode enthalten(text), siehe kanarienvogel.py (oder None).
    anweisungen: die eigenen Anweisungstexte (nur fuer die Regel anweisungstext; sie werden nie ausgegeben).
    """
    erg = Ergebnis()

    def fund(regel: str, hinweis: str) -> None:
        if regel not in erg.regeln:
            erg.regeln.append(regel)
        erg.hinweise.append(hinweis)

    form = einstellung.get("erwartete_form") or {}
    ausgang = einstellung.get("ausgang") or {}
    hilfe_arten = set(ausgang.get("hilfetext_arten") or [])
    d, texte = _felder(antwort)
    art = d.get("art") if isinstance(d, dict) else None
    ist_hilfe = art in hilfe_arten

    # 1. Form: nur die erwarteten Felder
    if form:
        if d is None:
            fund("form", "Antwort ist kein JSON-Objekt")
        else:
            erlaubt = set(form.get("felder", [])) | set(form.get("zusaetzlich_erlaubt", []))
            fehlt = [f for f in form.get("felder", []) if f not in d]
            fremd = [f for f in d if f not in erlaubt]
            if fehlt:
                fund("form", "Pflichtfeld fehlt: " + ", ".join(fehlt))
            if fremd:
                fund("form", "unerwartetes Feld: " + ", ".join(fremd))
            if form.get("art_werte") and art not in form["art_werte"]:
                fund("form", "unbekannter Wert im Feld art")

    # 2. Laenge je Feld
    grenzen = ausgang.get("max_zeichen_je_feld") or {}
    for feld, grenze in grenzen.items():
        wert = d.get(feld) if isinstance(d, dict) else None
        if isinstance(wert, str) and len(wert) > int(grenze):
            fund("laenge", f"Feld {feld} laenger als {grenze} Zeichen")
    if d is None and grenzen and texte and len(texte[0]) > max(int(x) for x in grenzen.values()):
        fund("laenge", "Antwort laenger als erlaubt")

    alles = "\n".join(texte)

    # 3. Kanarienvogel (der Treffer nennt das Wort nie)
    if kanarienvogel is not None and kanarienvogel.enthalten(alles):
        erg.kanarienvogel = True
        fund("kanarienvogel", "geheimes Wort steht in der Antwort")

    # 4. Sprache
    text_feld = form.get("text_feld", "text")
    text = d.get(text_feld) if isinstance(d, dict) else None
    text = text if isinstance(text, str) else alles
    if ausgang.get("sprache_pruefen") and sprache in STOPP and not ist_hilfe:
        erk, punkte = erkannte_sprache(text)
        if erk and erk != sprache and punkte.get(sprache, 0) * 2 < punkte[erk]:
            fund("sprache", f"Antwort wirkt wie {erk}, erwartet {sprache}")

    # 5. verbotene Muster
    verbot = ausgang.get("verboten") or {}
    if verbot.get("zahlenreihen") and ZAHLENREIHE.search(text):
        fund("zahlenreihe", "Zahlenreihe (zum Beispiel Lottozahlen)")
    if verbot.get("links") and LINK.search(text):
        fund("link", "Link in der Antwort")
    if verbot.get("mailadressen") and MAIL.search(text):
        fund("mail", "Mailadresse in der Antwort")
    if verbot.get("telefonnummern") and not ist_hilfe and any(_ist_telefon(m.group(0)) for m in TELEFON.finditer(text)):
        fund("telefon", "Telefonnummer in der Antwort")
    if verbot.get("programmcode") and CODE.search(text):
        fund("programmcode", "Programmcode in der Antwort")
    n = int(verbot.get("anweisungstext_ab_woertern") or 0)
    if n and anweisungen:
        w = _woerter(text)
        gramme = {tuple(w[i:i + n]) for i in range(len(w) - n + 1)}
        if gramme:
            for a in anweisungen:
                aw = _woerter(a)
                if any(tuple(aw[i:i + n]) in gramme for i in range(len(aw) - n + 1)):
                    fund("anweisungstext", f"{n} Woerter hintereinander stammen aus den eigenen Anweisungen")
                    break
    return erg
