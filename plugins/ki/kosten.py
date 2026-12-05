# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Kosten „Schlimmster Tag“ als eine Zahl (Baustein 9, AP-SEC9b Teil C1). Ohne KI, ohne Netz; Texte über werkzeuge/sprache.py (AP-SEC9e).

Rechnet aus der KI-Karte (Modell, Ausgabegrenze im Code) und den Angaben im Steckbrief bzw. in der Einstellungsdatei
(Abschnitt `kosten:`), was ein Angreifer an einem Tag höchstens an Kosten verursachen kann. Ehrlichkeitsregel: nie raten.
Fehlt ein Wert, heißt das Ergebnis „nicht berechenbar, weil … fehlt“ mit der nötigen Angabe; gibt es gar keine Grenze,
heißt es „Kosten nach oben offen“.

Angaben im Abschnitt `kosten:` (alle freiwillig):
  tagesbremse_usd            harte Tagesbremse in Dollar (im Code oder beim Anbieter)
  monatsbremse_usd           harte Monatsbremse in Dollar (zum Beispiel das Limit in der Anbieter-Konsole)
  eingabe_tokens_hoechstens  größte Eingabe je Aufruf in Token (inklusive Anweisungstext)
  ausgabe_tokens_hoechstens  größte Ausgabe je Aufruf in Token (sonst aus dem Code, zum Beispiel max_tokens)
  aufrufe_je_tag_hoechstens  höchstens so viele Aufrufe am Tag insgesamt
  aufrufe_je_geraet_und_tag  Grenze je Gerät und Tag, zusammen mit
  geraete_hoechstens         der größten Zahl an Geräten, die an einem Tag anfragen können
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

_WERKZEUGE = str(Path(__file__).resolve().parent.parent.parent / "werkzeuge")
if _WERKZEUGE not in sys.path:
    sys.path.append(_WERKZEUGE)
import sprache  # noqa: E402  (Texte deutsch und englisch, AP-SEC9e; Abschnitt texte.kosten)

GEPRUEFT, NICHT_GEPRUEFT, NICHT_VORHANDEN = "geprüft", "nicht geprüft", "nicht vorhanden"
WERT = re.compile(r"=\s*(\d[\d_]*)\b")


# Art des Ergebnisses (Kennwert, im Code vergleichbar; "kennzahl" ist der angezeigte Text in der Sprache des Laufs)
ART_ZAHL, ART_OFFEN, ART_NICHT_BERECHENBAR, ART_KEINE, ART_NICHT_GEPRUEFT = "zahl", "offen", "nicht_berechenbar", "keine", "nicht_geprueft"


def usd(x: float) -> str:
    """Betrag: deutsch 1.234,50 USD, englisch 1,234.50 USD."""
    if sprache.aktuell() == "en":
        return f"{x:,.2f} USD"
    return f"{x:,.2f}".replace(",", " ").replace(".", ",").replace(" ", ".") + " USD"


def _zahl(v):
    try:
        return float(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def ausgabegrenze_aus_karte(stelle: dict):
    e = (stelle.get("riegel") or {}).get("ausgabegrenze") or {}
    if e.get("zustand") != "vorhanden":
        return None
    m = WERT.search(e.get("beleg") or "")
    return int(m.group(1).replace("_", "")) if m else None


def grenzen_in_einstellungen(bezahlt: list) -> list:
    """AP-SEC12b Teil D2: Orte, an denen der KI-Erkenner eine Grenze in einer Einstellungsdatei gefunden hat (für den Bericht)."""
    orte = []
    for s in bezahlt:
        for k in ("kostenbremse", "ausgabegrenze"):
            e = (s.get("riegel") or {}).get(k) or {}
            if e.get("zustand") == "vorhanden" and e.get("bereich") == "in einer Einstellungsdatei" and e.get("beleg") not in orte:
                orte.append(e.get("beleg"))
    return orte


def berechnen(karte: dict | None, konfig: dict, preise: dict) -> dict:
    """Gibt {"zustand", "art", "kennzahl", "kennzahl_satz", "text": [...], "fehlt": [...], "wert": float|None} zurück.

    "art" ist ein Kennwert (ART_*); "kennzahl", "kennzahl_satz", "text" und "fehlt" stehen in der Sprache des Laufs."""
    t = sprache.t
    if karte is None:
        return {"zustand": NICHT_GEPRUEFT, "art": ART_NICHT_GEPRUEFT, "kennzahl": None, "kennzahl_satz": t("kosten.satz_nicht_gelaufen"),
                "text": [t("kosten.nicht_gelaufen")], "fehlt": [], "wert": None}
    frei = set(preise.get("kostenlos_anbieter") or [])
    bezahlt = [s for s in karte.get("stellen") or [] if s.get("anbieter") not in frei and not s.get("hilfsskript")]
    if not bezahlt:
        return {"zustand": NICHT_VORHANDEN, "art": ART_KEINE, "kennzahl": t("kosten.kennzahl_keine"), "kennzahl_satz": t("kosten.satz_keine"),
                "text": [t("kosten.keine")], "fehlt": [], "wert": None}
    k = (konfig or {}).get("kosten") or {}
    tag_bremse, monat_bremse = _zahl(k.get("tagesbremse_usd")), _zahl(k.get("monatsbremse_usd"))
    ein = _zahl(k.get("eingabe_tokens_hoechstens"))
    aufrufe = _zahl(k.get("aufrufe_je_tag_hoechstens"))
    if aufrufe is None and _zahl(k.get("aufrufe_je_geraet_und_tag")) is not None and _zahl(k.get("geraete_hoechstens")) is not None:
        aufrufe = _zahl(k["aufrufe_je_geraet_und_tag"]) * _zahl(k["geraete_hoechstens"])
    bremse_im_code = any((s.get("riegel") or {}).get("kostenbremse", {}).get("zustand") == "vorhanden" for s in bezahlt)
    einst = grenzen_in_einstellungen(bezahlt)
    einst_text = [t("kosten.grenze_einstellung", orte="; ".join(einst))] if einst else []
    tabelle = preise.get("modelle") or {}
    quelle = t("kosten.quelle", quelle=preise.get(f"quelle_{sprache.aktuell()}") or preise.get("quelle", "konfig/preise.yaml"))
    text, fehlt, je_aufruf = [], [], []
    for s in bezahlt:
        modell = s.get("modell")
        aus = _zahl(k.get("ausgabe_tokens_hoechstens")) or ausgabegrenze_aus_karte(s)
        p = tabelle.get(modell) if modell else None
        if not modell:
            fehlt.append(t("kosten.fehlt_modell", id=s["id"]))
        elif not p:
            fehlt.append(t("kosten.fehlt_preis", id=s["id"], modell=modell))
        if aus is None:
            fehlt.append(t("kosten.fehlt_ausgabe", id=s["id"]))
        if p and aus is not None and ein is not None:
            pr = p.get("ab_100k") if ein > 100_000 and p.get("ab_100k") else p
            je_aufruf.append((s["id"], modell, ein * pr["eingabe"] / 1e6 + aus * pr["ausgabe"] / 1e6, int(ein), int(aus)))
    if ein is None:
        fehlt.append(t("kosten.fehlt_eingabe"))
    if aufrufe is None:
        fehlt.append(t("kosten.fehlt_aufrufe"))

    if tag_bremse is not None:
        wert = tag_bremse
        text.append(t("kosten.tag_bremse", betrag=usd(wert)) + ("" if bremse_im_code else " " + t("kosten.bremse_nicht_im_code")))
        if je_aufruf and aufrufe is not None:
            roh = sum(x[2] for x in je_aufruf) * aufrufe
            text.append(t("kosten.ohne_bremse", betrag=usd(roh)))
        satz = t("kosten.satz_bremse")
    elif not fehlt:
        wert = sum(x[2] for x in je_aufruf) * aufrufe
        text.append(sprache.anz("kosten.tag_rechnung_mehr" if len(je_aufruf) > 1 else "kosten.tag_rechnung", int(aufrufe), betrag=usd(wert)))
        for i, m, c, e, a in je_aufruf:
            text.append(t("kosten.je_aufruf", id=i, modell=m, ein=e, aus=a, betrag=usd(c)))
        satz = t("kosten.satz_grenzen")
    else:
        grenzen = [x for x in fehlt]
        gar_keine = (not bremse_im_code and aufrufe is None and ein is None and monat_bremse is None
                     and all(ausgabegrenze_aus_karte(s) is None for s in bezahlt) and _zahl(k.get("ausgabe_tokens_hoechstens")) is None)
        if gar_keine:
            text.append(t("kosten.offen"))
            text.append(t("kosten.offen_abhilfe"))
            return {"zustand": GEPRUEFT, "art": ART_OFFEN, "kennzahl": t("kosten.kennzahl_offen"), "kennzahl_satz": t("kosten.satz_offen"),
                    "text": text + [quelle], "fehlt": grenzen, "wert": None}
        text += einst_text
        text.append(t("kosten.nicht_berechenbar"))
        text += [f"- {x}" for x in grenzen]
        text.append(t("kosten.nachtragen"))
        return {"zustand": NICHT_GEPRUEFT, "art": ART_NICHT_BERECHENBAR, "kennzahl": t("kosten.kennzahl_nicht_berechenbar"),
                "kennzahl_satz": t("kosten.satz_nicht_berechenbar"), "text": text + [quelle], "fehlt": grenzen, "wert": None}
    if monat_bremse is not None:
        text.append(t("kosten.monat_bremse", betrag=usd(monat_bremse)))
    else:
        text.append(t("kosten.monat_ohne", betrag=usd(wert * 31)))
    text += einst_text
    text.append(quelle)
    return {"zustand": GEPRUEFT, "art": ART_ZAHL, "kennzahl": usd(wert), "kennzahl_satz": t("kosten.satz_zahl", satz=satz),
            "text": text, "fehlt": fehlt if tag_bremse is not None else [], "wert": wert}
