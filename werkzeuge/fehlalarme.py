# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Liste bekannter Fehlalarme für GuardDog-Funde (AP-SEC14a Teil B) und für Funde von Betterleaks und Opengrep in einer
Datei (AP-SEC14f Teil A).

Die Liste steht in konfig/bekannte_fehlalarme.yaml. Ein Eintrag für ein Paket gilt genau für:
  Ökosystem, Paket, Version, Prüfsumme der Datei, die GuardDog tatsächlich prüft, die Regeln und je Regel die Fundstellen.
Ein Eintrag für eine Datei (`art: datei`) gilt genau für: Werkzeug, Regel, SHA-256 der Datei im geprüften Stand, Zeile(n).
Passt alles genau, ist der Fund ein „bekannter Fehlalarm“: Er zählt nicht zur Note, bleibt im Bericht aber mit Begründung sichtbar.
Weicht irgendetwas ab (andere Version, andere Prüfsumme, andere oder zusätzliche Stelle, weitere Regel, fehlende Stelle),
gilt der Eintrag nicht. Der Fund erscheint normal, mit dem Hinweis „früher als Fehlalarm bekannt, jetzt abweichend: bitte neu prüfen“.
Im Zweifel gilt der Eintrag nicht (Prüfsumme nicht ermittelbar, Eintrag unvollständig).

Nur Standardbibliothek (plus PyYAML für die Datei).
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import sprache

DATEI = Path(__file__).resolve().parent.parent / "konfig" / "bekannte_fehlalarme.yaml"
PFLICHT = ("id", "oekosystem", "paket", "version", "pruefsummen", "regeln", "begruendung", "geprueft", "pruefer")
OEKOSYSTEME = ("pypi", "npm")
# AP-SEC14f Teil A: Einträge für eine Datei im geprüften Stand (`art: datei`), gebunden an Werkzeug, Regel, SHA-256 und Zeile(n)
PFLICHT_DATEI = ("id", "werkzeug", "regel", "sha256", "zeilen", "pfad", "herkunft", "begruendung", "geprueft", "pruefer")
WERKZEUGE_DATEI = ("betterleaks", "opengrep")


class ListenFehler(ValueError):
    """Die Liste ist unvollständig oder falsch aufgebaut."""


def paket_name(name: str, oeko: str) -> str:
    """PyPI: Groß- und Kleinschreibung sowie - _ . gelten als gleich (PEP 503); npm: nur Kleinschreibung."""
    n = str(name or "").strip().lower()
    return re.sub(r"[-_.]+", "-", n) if oeko == "pypi" else n


def stelle_normal(stelle: str, paket: str = "", version: str = "") -> str:
    """Fundstelle „Datei:Zeile“ ohne den Ordner `<paket>-<version>/` vorn (Quellarchive packen alles in einen solchen Ordner,
    Wheels nicht); nur genau dieser Ordner wird entfernt."""
    s = str(stelle or "").strip().replace("\\", "/")
    for pre in {f"{paket}-{version}/", f"{paket.replace('-', '_')}-{version}/"}:
        if paket and version and s.startswith(pre):
            return s[len(pre):]
    return s


def pruefsumme_norm(wert) -> str:
    """„sha256:<hex>“ (klein) bzw. „sha512:<base64>“, „sha1:<hex>“; eine blanke 64er Hexfolge gilt als sha256."""
    w = str(wert or "").strip()
    if not w:
        return ""
    m = re.fullmatch(r"(sha1|sha256|sha384|sha512)[:-](.+)", w, re.I)
    if m:
        a, rest = m.group(1).lower(), m.group(2).strip()
        return f"{a}:{rest.lower() if re.fullmatch(r'[0-9a-fA-F]+', rest) else rest}"
    if re.fullmatch(r"[0-9a-fA-F]{64}", w):
        return "sha256:" + w.lower()
    return w


def laden(pfad: Path = DATEI) -> list:
    """Einträge für Pakete (GuardDog). Fehlt die Datei: leere Liste. Ein unvollständiger Eintrag, gleich welcher Art, wirft
    ListenFehler (nie still ein halber Eintrag)."""
    return [e for e in _lesen(pfad) if e["art"] == "paket"]


def dateien_laden(pfad: Path = DATEI) -> list:
    """Einträge für Dateien (Betterleaks, Opengrep; AP-SEC14f Teil A). Gelesen wird nur Riegels eigene Liste, nie eine Datei des
    geprüften Projekts: sonst könnte ein Projekt sich selbst freisprechen."""
    return [e for e in _lesen(pfad) if e["art"] == "datei"]


def _zeilen(wert) -> set:
    """Zeilen eines Eintrags als {(Anfang, Ende)}: Zahl (5) oder Bereich ("5-7"). ValueError, wenn etwas anderes darin steht."""
    out = set()
    for z in wert if isinstance(wert, list) else [wert]:
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", str(z).strip())
        if not m or int(m.group(1)) < 1 or int(m.group(2) or m.group(1)) < int(m.group(1)):
            raise ValueError(str(z))
        out.add((int(m.group(1)), int(m.group(2) or m.group(1))))
    return out


def _datei_eintrag(e: dict) -> dict:
    for k in PFLICHT_DATEI:
        if e.get(k) in (None, "", [], {}):
            raise ListenFehler(sprache.t("fehlalarme.feld_fehlt", id=e.get("id") or "?", feld=k))
    if e["werkzeug"] not in WERKZEUGE_DATEI:
        raise ListenFehler(sprache.t("fehlalarme.werkzeug", id=e["id"], wert=str(e["werkzeug"])))
    if not re.fullmatch(r"[0-9a-fA-F]{64}", str(e["sha256"])):
        raise ListenFehler(sprache.t("fehlalarme.datei_summe", id=e["id"]))
    h = e["herkunft"]
    if not isinstance(h, dict) or not h.get("adresse") or not h.get("version"):
        raise ListenFehler(sprache.t("fehlalarme.herkunft", id=e["id"]))
    try:
        zeilen = _zeilen(e["zeilen"])
    except ValueError as x:
        raise ListenFehler(sprache.t("fehlalarme.zeilen", id=e["id"], wert=str(x)[:40])) from x
    return {"art": "datei", "id": str(e["id"]), "werkzeug": str(e["werkzeug"]), "regel": str(e["regel"]), "sha256": str(e["sha256"]).lower(),
            "zeilen": zeilen, "pfad": str(e["pfad"]), "herkunft": {"adresse": str(h["adresse"]), "version": str(h["version"])},
            "begruendung": " ".join(str(e["begruendung"]).split()), "geprueft": str(e["geprueft"]), "pruefer": str(e["pruefer"])}


def _lesen(pfad: Path) -> list:
    try:
        import yaml  # noqa: PLC0415
        daten = yaml.safe_load(Path(pfad).read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        return []
    except (OSError, ImportError, ValueError) as e:
        raise ListenFehler(sprache.t("fehlalarme.nicht_lesbar", datei=str(pfad), grund=str(e)[:200])) from e
    roh = daten.get("eintraege") if isinstance(daten, dict) else None
    if roh is None:
        return []
    if not isinstance(roh, list):
        raise ListenFehler(sprache.t("fehlalarme.keine_liste", datei=str(pfad)))
    out, ids = [], set()
    for e in roh:
        if not isinstance(e, dict):
            raise ListenFehler(sprache.t("fehlalarme.eintrag_kein_dict", datei=str(pfad)))
        art = str(e.get("art") or "paket")
        if art not in ("paket", "datei"):
            raise ListenFehler(sprache.t("fehlalarme.art", id=e.get("id") or "?", wert=art))
        for k in PFLICHT if art == "paket" else ("id",):
            if e.get(k) in (None, "", []):
                raise ListenFehler(sprache.t("fehlalarme.feld_fehlt", id=e.get("id") or "?", feld=k))
        if e["id"] in ids:
            raise ListenFehler(sprache.t("fehlalarme.doppelt", id=e["id"]))
        ids.add(e["id"])
        if art == "datei":
            out.append(_datei_eintrag(e))
            continue
        oeko = str(e["oekosystem"]).lower()
        if oeko not in OEKOSYSTEME:
            raise ListenFehler(sprache.t("fehlalarme.oekosystem", id=e["id"], wert=str(e["oekosystem"])))
        paket, version = paket_name(e["paket"], oeko), str(e["version"])
        sums = []
        for p in e["pruefsummen"]:   # {datei: Name, sha256: Wert} (oder sha512/sha1), oder nur der Wert als Text
            if isinstance(p, dict):
                a = next((k for k in ("sha256", "sha512", "sha1") if p.get(k)), "")
                n = pruefsumme_norm(f"{a}:{p[a]}") if a else ""
            else:
                n = pruefsumme_norm(p)
            if not n:
                raise ListenFehler(sprache.t("fehlalarme.pruefsumme_leer", id=e["id"]))
            sums.append(n)
        regeln = {}
        for r in e["regeln"]:
            if not isinstance(r, dict) or not r.get("regel") or not isinstance(r.get("fundstellen"), list):
                raise ListenFehler(sprache.t("fehlalarme.regel_unvollstaendig", id=e["id"]))
            regeln[str(r["regel"])] = {stelle_normal(s, paket, version) for s in r["fundstellen"]}
        out.append({"art": "paket", "id": str(e["id"]), "oekosystem": oeko, "paket": paket, "version": version, "pruefsummen": sums,
                    "regeln": regeln, "begruendung": " ".join(str(e["begruendung"]).split()), "geprueft": str(e["geprueft"]),
                    "pruefer": str(e["pruefer"])})
    return out


def kandidaten(eintraege: list, oeko: str, paket: str) -> list:
    """Einträge für dasselbe Paket (Ökosystem und Name, beliebige Version): nur dann lohnt sich das Nachschlagen der Prüfsumme."""
    n = paket_name(paket, oeko)
    return [e for e in eintraege or [] if e["oekosystem"] == oeko and e["paket"] == n]


def _abweichungen(e: dict, version: str, summen: set, regeln: dict, paket: str) -> list:
    """Gründe, warum ein Eintrag für diesen Fund nicht gilt (leer = genau passend)."""
    gruende = []
    if str(version) != e["version"]:
        gruende.append(sprache.t("fehlalarme.abw_version", eintrag=e["version"], jetzt=version or "?"))
    if not summen:
        gruende.append(sprache.t("fehlalarme.abw_summe_unbekannt"))
    elif not summen & set(e["pruefsummen"]):
        gruende.append(sprache.t("fehlalarme.abw_summe"))
    for regel in sorted(set(regeln) - set(e["regeln"])):
        gruende.append(sprache.t("fehlalarme.abw_regel_neu", regel=regel))
    for regel in sorted(set(e["regeln"]) - set(regeln)):
        gruende.append(sprache.t("fehlalarme.abw_regel_fehlt", regel=regel))
    for regel in sorted(set(regeln) & set(e["regeln"])):
        jetzt = {stelle_normal(s, paket, version) for s in regeln[regel]}
        for s in sorted(jetzt - e["regeln"][regel]):
            gruende.append(sprache.t("fehlalarme.abw_stelle_neu", regel=regel, stelle=s))
        for s in sorted(e["regeln"][regel] - jetzt):
            gruende.append(sprache.t("fehlalarme.abw_stelle_fehlt", regel=regel, stelle=s))
    return gruende


def bewerten(eintraege: list, oeko: str, paket: str, version: str, pruefsummen, regeln: dict) -> dict:
    """Bewertet die Funde eines Pakets (alle Regeln mit Treffern: {regel: [Fundstellen "Datei:Zeile", ...]}).

    Gibt zurück:
      {"art": "keiner"}                                          kein Eintrag für dieses Paket
      {"art": "bekannt", "eintrag": {...}}                       alles passt genau
      {"art": "abweichend", "eintrag": {...}, "gruende": [...]}  Eintrag da, aber etwas weicht ab
    `pruefsummen`: Prüfsummen der Datei, die GuardDog prüft (Liste von Texten, leer = nicht ermittelbar)."""
    kand = kandidaten(eintraege, oeko, paket)
    if not kand:
        return {"art": "keiner"}
    summen = {s for s in (pruefsumme_norm(x) for x in (pruefsummen or [])) if s}
    beste = None
    for e in kand:
        g = _abweichungen(e, str(version or ""), summen, regeln, paket_name(paket, oeko))
        if not g:
            return {"art": "bekannt", "eintrag": e}
        if beste is None or (e["version"] == str(version) and beste[0]["version"] != str(version)) or \
                (e["version"] == beste[0]["version"] and len(g) < len(beste[1])):
            beste = (e, g)
    return {"art": "abweichend", "eintrag": beste[0], "gruende": beste[1]}


def datei_summe(wurzel, datei: str) -> str:
    """SHA-256 einer Datei der Prüfkopie. Leer, wenn sie nicht lesbar ist, ein Link ist oder außerhalb der Kopie liegt."""
    try:
        w = Path(wurzel).resolve()
        p = w / str(datei)
        if p.is_symlink() or w not in p.resolve().parents or not p.is_file():
            return ""
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while block := f.read(1 << 20):
                h.update(block)
        return h.hexdigest()
    except (OSError, ValueError):
        return ""


def datei_bewerten(eintraege: list, f: dict, summe: str) -> dict:
    """Bewertet einen Fund von Betterleaks oder Opengrep (gleiche Rückgabe wie `bewerten`). Bekannt ist er nur, wenn Werkzeug, Regel,
    SHA-256 der Datei und Zeile(n) genau passen; der Pfad entscheidet nie darüber. Ein Hinweis „abweichend“ kommt, wenn der Fund
    erkennbar zum Eintrag gehört: gleiche Datei (Prüfsumme), oder gleicher Dateiname mit gleichem Werkzeug und gleicher Regel."""
    try:
        zeile = (int(f.get("zeile")), int(f.get("zeile_ende") or f.get("zeile")))
    except (TypeError, ValueError):
        zeile = None
    name = str(f.get("datei") or "").rsplit("/", 1)[-1]
    beste = None
    for e in eintraege or []:
        gruende = []
        if not summe:
            gruende.append(sprache.t("fehlalarme.abw_summe_unbekannt"))
        elif summe != e["sha256"]:
            gruende.append(sprache.t("fehlalarme.abw_summe"))
        if f.get("werkzeug") != e["werkzeug"] or f.get("regel") != e["regel"]:
            gruende.append(sprache.t("fehlalarme.abw_regel_anders", regel=f"{f.get('werkzeug')}: {f.get('regel')}"))
        if zeile not in e["zeilen"]:
            gruende.append(sprache.t("fehlalarme.abw_zeile", zeile=f.get("zeile") or "?"))
        if not gruende:
            return {"art": "bekannt", "eintrag": e}
        gleiche_datei = summe == e["sha256"]
        gleicher_name = name == e["pfad"].rsplit("/", 1)[-1] and (f.get("werkzeug"), f.get("regel")) == (e["werkzeug"], e["regel"])
        if (gleiche_datei or gleicher_name) and (beste is None or len(gruende) < len(beste[1])):
            beste = (e, gruende)
    return {"art": "abweichend", "eintrag": beste[0], "gruende": beste[1]} if beste else {"art": "keiner"}


def dateien_markieren(funde: list, repos: list, eintraege: list) -> None:
    """Setzt bei Funden in Dateien `bekannter_fehlalarm` oder `neu_pruefen_fertig` (dieselben Felder wie bei GuardDog)."""
    if not eintraege:
        return
    wurzeln = {r["name"]: r["pfad"] for r in repos if r.get("ok") and r.get("pfad")}
    summen: dict = {}
    for f in funde:
        if f.get("werkzeug") not in WERKZEUGE_DATEI or f.get("repo") not in wurzeln or not f.get("datei"):
            continue
        k = (f["repo"], f["datei"])
        if k not in summen:
            summen[k] = datei_summe(wurzeln[f["repo"]], f["datei"])
        b = datei_bewerten(eintraege, f, summen[k])
        if b["art"] == "bekannt":
            e = b["eintrag"]
            f["bekannter_fehlalarm"] = {
                "id": e["id"], "geprueft": e["geprueft"], "pruefer": e["pruefer"], "art": "datei",
                "begruendung": e["begruendung"] + " " + sprache.t("fehlalarme.original", adresse=e["herkunft"]["adresse"], version=e["herkunft"]["version"])}
        elif b["art"] == "abweichend":
            f["neu_pruefen_fertig"] = hinweis_abweichend(b["gruende"])
            f["fehlalarm_abweichung"] = {"id": b["eintrag"]["id"], "gruende": b["gruende"]}


def hinweis_abweichend(gruende: list) -> str:
    """Text für den Fund: früher als Fehlalarm bekannt, jetzt abweichend."""
    return sprache.t("fehlalarme.neu_pruefen", gruende="; ".join(gruende[:4]) + (" …" if len(gruende) > 4 else ""))


def begruendung_text(e: dict) -> str:
    """Text für die Karte „bekannter Fehlalarm“."""
    return sprache.t("fehlalarme.karte", id=e["id"], begruendung=e["begruendung"], pruefer=e["pruefer"], datum=e["geprueft"])
