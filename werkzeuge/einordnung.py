# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Automatische Einordnung von Laerm (AP-SEC7a): Meldungen, die nach festen, belegten Regeln
kein Befund sind, werden schon im Rohlauf weggeordnet, damit die Note gleich stimmt.

Die Regeln stehen in konfig/standard_einordnung.yaml (allgemein, ohne Projektnamen). Jede so
eingeordnete Meldung bleibt im Bericht sichtbar ("Kein Befund (automatisch eingeordnet)"),
mit Regel und Begruendung. Eine Projekt-Einstellung in konfig/<projekt>.yaml (Abschnitt
`einordnung`) kann Regeln oder Gruppen abschalten.

Sicherheitsgrenzen (im Code fest, nicht per Regeldatei aenderbar):
 1. Kritische Meldungen werden nie eingeordnet. Opengrep-Regeln mit `opengrep_error_ok: true` (nur Bau-Werkzeuge und
    Testdaten, mit genauem Ort) dürfen Meldungen der Stufe ERROR einordnen; die ergibt seit AP-SEC9g2 "hoch" (Zuordnung
    je Regelsatz in konfig/standard_einordnung.yaml). Solche Meldungen werden trotzdem im Bericht gezeigt.
 2. Ein gefundenes Geheimnis (Betterleaks) wird nur eingeordnet, wenn die Regel ein
    ausdruecklich belegter Fehlalarm ist: `belegter_fehlalarm: true`, mit `beleg`, einer
    genauen Regelkennung und einem genauen Dateimuster (nicht "*"). Sonst bleibt es ein Befund.
 3. Abhaengigkeits-Funde (OSV-Scanner) werden nie eingeordnet.
 4. Hat eine Regel eine Pruefung (`pruefung`) und die Pruefung gelingt nicht (Datei fehlt,
    nicht lesbar), bleibt die Meldung ein Befund. Im Zweifel bleibt es ein Befund.
 5. Meldungen ueber der Schwerestufe der Regel (`schwere_max`, Standard mittel) bleiben Befund.
 6. (AP-SEC7b) Eine Einordnung gilt nur fuer die genaue Stelle: Regel, Datei und Fingerabdruck der Fundstelle
    (Pruefsumme von Zeilennummer und Zeilentext). Aendert oder verschiebt sich die Stelle, verliert die Einordnung
    ihre Wirkung, und die Meldung erscheint als "neu pruefen" (nie still weggeordnet). Gilt fuer Funde in Code-Kopien;
    Funde ohne Datei und Zeile (Websites, Server, App-Bestandteile) haben keine Fundstelle in einer Datei.
    Der Fingerabdruck ist ein HMAC mit einem Salz, das nur auf diesem Rechner liegt: so steht nie eine Pruefsumme
    einer Zeile mit einem Geheimnis im Klartext in einem Bericht (kein Raten bei kurzen Werten).
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import os
import re
import secrets
import xml.etree.ElementTree as ET
from pathlib import Path

import sprache

RANG = {"hinweis": 0, "niedrig": 1, "mittel": 2, "hoch": 3, "kritisch": 4}
GEHEIMNIS_WERKZEUGE = {"betterleaks", "betterleaks-bundle"}
NIE_WERKZEUGE = {"osv-scanner"}
STANDARD_SCHWERE_MAX = "mittel"
ANDROID = "{http://schemas.android.com/apk/res/android}"


class RegelFehler(ValueError):
    """Die Regeldatei verletzt eine Sicherheitsgrenze oder ist unvollstaendig."""


SALZ_DATEI = Path(os.environ.get("SICHERHEIT_SALZ_DATEI") or Path.home() / ".sicherheit_fingerabdruck_salz")
MAX_ZEILEN = 40   # laengere Fundstellen: nur die ersten Zeilen (plus Zeilennummer) gehen in den Fingerabdruck


def _salz() -> bytes:
    """Salz fuer die Fingerabdruecke: liegt ausserhalb jedes Repos (Rechte 600), wird einmal zufaellig angelegt."""
    pfad = Path(os.environ.get("SICHERHEIT_SALZ_DATEI") or SALZ_DATEI)
    try:
        return bytes.fromhex(pfad.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pass
    wert = secrets.token_bytes(32)
    fd = os.open(pfad, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(wert.hex() + "\n")
    return wert


def ist_code_stelle(f: dict, repos: dict) -> bool:
    """Fund in einer Code-Kopie (Repo mit Pfad): hat eine Fundstelle in einer Datei, also einen Fingerabdruck."""
    r = (repos or {}).get(f.get("repo"))
    return bool(r and r.get("pfad"))


def fingerabdruck(f: dict, repos: dict) -> str | None:
    """Fingerabdruck der genauen Stelle: Regel, Datei, Zeilennummer(n) und Text der betroffenen Zeilen (aus der
    Kopie gelesen, Zeilenenden vereinheitlicht). None, wenn die Stelle nicht lesbar ist (dann bleibt es Befund)."""
    r = (repos or {}).get(f.get("repo"))
    z = f.get("zeile")
    if not r or not r.get("pfad") or not f.get("datei"):
        return None
    if not z:
        return _fingerabdruck_ohne_zeile(f, r)
    try:
        start = int(z)
        ende = int(f.get("zeile_ende") or start)
        wurzel = Path(r["pfad"]).resolve()
        p = (wurzel / f["datei"]).resolve()
        if wurzel not in p.parents:
            return None
        zeilen = p.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").split("\n")
        if start < 1 or start > len(zeilen):
            return None
        ende = min(max(ende, start), start + MAX_ZEILEN - 1, len(zeilen))
        text = "\n".join(x.rstrip() for x in zeilen[start - 1:ende])
    except (OSError, ValueError):
        return None
    roh = "\x1f".join([str(f.get("werkzeug") or ""), str(f.get("regel") or ""), str(f["datei"]), str(start), str(ende), text])
    return hmac.new(_salz(), roh.encode("utf-8"), hashlib.sha256).hexdigest()[:20]


def _fingerabdruck_ohne_zeile(f: dict, r: dict) -> str | None:
    """AP-SEC12b Teil D (Akzeptieren hielt bei Binärdateien nicht): Stelle ohne Zeile, zum Beispiel ein Schlüsselspeicher.
    Fingerabdruck aus Werkzeug, Regel, Pfad und Dateigröße. Der Inhalt wird dafür nicht gelesen (nur os.stat); liegt die
    Datei nicht in der Kopie (Schlüsselspeicher im Ordner-Weg), zählt nur der Pfad. Neue Datei oder andere Größe: neu prüfen."""
    try:
        wurzel = Path(r["pfad"]).resolve()
        p = (wurzel / f["datei"]).resolve()
        if wurzel not in p.parents:
            return None
        groesse = str(p.stat().st_size) if p.is_file() else "-"
    except (OSError, ValueError):
        return None
    roh = "\x1f".join([str(f.get("werkzeug") or ""), str(f.get("regel") or ""), str(f["datei"]), "ohne-zeile", groesse])
    return hmac.new(_salz(), roh.encode("utf-8"), hashlib.sha256).hexdigest()[:20]


def _liste(x) -> list:
    if x is None:
        return []
    return list(x) if isinstance(x, (list, tuple)) else [x]


def regeln_pruefen(daten: dict) -> list:
    """Prueft die Regeldatei und gibt die Regeln zurueck. Wirft RegelFehler bei Verstoss gegen Sicherheitsgrenzen."""
    regeln = (daten or {}).get("regeln") or []
    ids = set()
    for r in regeln:
        i = r.get("id")
        if not i or i in ids:
            raise RegelFehler(sprache.t("einordnung.f_kennung", id=repr(i)))
        ids.add(i)
        for k in ("gruppe", "werkzeug", "begruendung"):
            if not r.get(k):
                raise RegelFehler(sprache.t("einordnung.f_feld", id=i, feld=k))
        if not (r.get("regel") or r.get("datei")):
            raise RegelFehler(sprache.t("einordnung.f_zu_breit", id=i))
        if r.get("schwere_max") and r["schwere_max"] not in RANG:
            raise RegelFehler(sprache.t("einordnung.f_schwere", id=i))
        if RANG.get(r.get("schwere_max") or STANDARD_SCHWERE_MAX, 2) >= RANG["kritisch"]:
            raise RegelFehler(sprache.t("einordnung.f_kritisch", id=i))
        werkzeuge = set(_liste(r["werkzeug"]))
        if r.get("opengrep_error_ok") and (werkzeuge != {"opengrep"} or not r.get("regel") or not r.get("datei")
                                           or r["gruppe"] not in ("bau-werkzeuge", "testdaten")):
            raise RegelFehler(sprache.t("einordnung.f_error_ok", id=i))
        if werkzeuge & NIE_WERKZEUGE:
            raise RegelFehler(sprache.t("einordnung.f_abhaengigkeit", id=i))
        if werkzeuge & GEHEIMNIS_WERKZEUGE:
            if not r.get("belegter_fehlalarm") or not r.get("beleg") or not r.get("regel") or not r.get("datei") \
                    or any(p.strip() in ("*", "**", "*/*") for p in _liste(r["datei"])):
                raise RegelFehler(sprache.t("einordnung.f_geheimnis", id=i))
            if len(werkzeuge) != len(werkzeuge & GEHEIMNIS_WERKZEUGE):
                raise RegelFehler(sprache.t("einordnung.f_gemischt", id=i))
    return regeln


def datei_passt(muster: str, pfad: str) -> bool:
    """Dateimuster: `*` steht auch fuer Ordner-Trenner; `**/` am Anfang heisst "in beliebiger Tiefe"."""
    pfad = (pfad or "").lstrip("./")
    m = muster.replace("/**", "/*")
    if m.startswith("**/"):
        rest = m[3:]
        return fnmatch.fnmatchcase(pfad, rest) or fnmatch.fnmatchcase(pfad, "*/" + rest)
    return fnmatch.fnmatchcase(pfad, m)


# ----------------------------------------------------------------- Pruefungen (nur lesend, auf der Kopie)

def _pruef_nur_start_aktivitaet(f: dict, repos: dict) -> bool:
    """AndroidManifest: jede exportierte Aktivitaet ist eine Start-Aktivitaet (Intent MAIN); mindestens eine."""
    r = repos.get(f["repo"])
    if not r or not r.get("ok") or not r.get("pfad"):
        return False
    p = Path(r["pfad"]) / f["datei"]
    if not p.is_file():
        return False
    try:
        text = p.read_text(encoding="utf-8")
        if "<!DOCTYPE" in text or "<!ENTITY" in text:   # fremde Repos: keine Entitaeten (Speicher-Bombe), im Zweifel Befund
            return False
        wurzel = ET.fromstring(text)
    except (ET.ParseError, OSError, UnicodeDecodeError):
        return False
    exportiert = 0
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in wurzel.iter(tag):
            if el.get(ANDROID + "exported") != "true":
                continue
            if tag not in ("activity", "activity-alias"):
                return False   # exportierter Dienst, Empfaenger oder Provider: bleibt Befund
            exportiert += 1
            haupt = any(a.get(ANDROID + "name") == "android.intent.action.MAIN"
                        for fil in el.iter("intent-filter") for a in fil.iter("action"))
            if not haupt:
                return False
    return exportiert >= 1


def _pruef_zeile_enthaelt(f: dict, repos: dict, muster: str) -> bool:
    """Die gemeldete Zeile der Datei enthaelt das Muster (zum Beispiel rel="canonical")."""
    r = repos.get(f["repo"])
    z = f.get("zeile")
    if not r or not r.get("ok") or not r.get("pfad") or not z:
        return False
    p = Path(r["pfad"]) / f["datei"]
    try:
        zeilen = p.read_text(encoding="utf-8", errors="replace").splitlines()
        return re.search(muster, zeilen[int(z) - 1]) is not None
    except (OSError, IndexError, ValueError):
        return False


SQL_AUFRUF = re.compile(r"\b(rawQuery|execSQL)\s*\(\s*")
TEXT = re.compile(r'"""(?:.|\n)*?"""|"(?:\\.|[^"\\\n])*"')


def sql_fester_text(code: str) -> bool:
    """AP-SEC9g2 Teil C1: rawQuery/execSQL mit festem Text. Wahr nur, wenn das erste Argument ein Text in Anführungszeichen
    ist, darin keine Einsetzung ($name, ${...}) steht und außerhalb der Texte weder + noch format/buildString/plus vorkommt.
    Platzhalter ? oder :name mit getrennten Werten sind erlaubt. Im Zweifel falsch (bleibt Befund)."""
    m = SQL_AUFRUF.search(code)
    if not m:
        return False
    rest = code[m.end():]
    if not rest.startswith('"'):
        return False   # erstes Argument ist kein fester Text (Variable, Aufruf ...)
    texte = TEXT.findall(rest)
    if not texte or any("$" in t for t in texte):
        return False
    ausserhalb = TEXT.sub('""', rest)
    tiefe, ende = 1, len(ausserhalb)
    for i, c in enumerate(ausserhalb):   # nur bis zur schließenden Klammer des Aufrufs
        tiefe += {"(": 1, ")": -1}.get(c, 0)
        if tiefe == 0:
            ende = i
            break
    else:
        return False   # Aufruf nicht vollständig gelesen: im Zweifel Befund
    arg = ausserhalb[:ende]
    while re.search(r'""\s*\+\s*""', arg):   # Text + Text (Zeilenumbruch im Quelltext) setzt nichts ein
        arg = re.sub(r'""\s*\+\s*""', '""', arg)
    return not re.search(r"\+|\bformat\b|\bbuildString\b|\.plus\b|\btrimIndent\(\)\s*\+", arg)


def _pruef_sql_fester_text(f: dict, repos: dict) -> bool:
    r = repos.get(f["repo"])
    z = f.get("zeile")
    if not r or not r.get("ok") or not r.get("pfad") or not z:
        return False
    try:
        zeilen = (Path(r["pfad"]) / f["datei"]).read_text(encoding="utf-8", errors="replace").splitlines()
        start = int(z) - 1
        ende = max(int(f.get("zeile_ende") or z), int(z)) + 15   # Aufruf kann über mehrere Zeilen gehen
        return sql_fester_text("\n".join(zeilen[start:min(ende, start + MAX_ZEILEN)]))
    except (OSError, ValueError):
        return False


def _pruefung(r: dict, f: dict, repos: dict) -> bool:
    p = r.get("pruefung")
    if not p:
        return True
    if p == "nur_start_aktivitaet":
        return _pruef_nur_start_aktivitaet(f, repos)
    if p == "sql_fester_text":
        return _pruef_sql_fester_text(f, repos)
    if isinstance(p, dict) and p.get("zeile_enthaelt"):
        return _pruef_zeile_enthaelt(f, repos, p["zeile_enthaelt"])
    return False   # unbekannte Pruefung: im Zweifel Befund


# ----------------------------------------------------------------- Einordnen

def regel_trifft(r: dict, f: dict, einstellung: dict, repos: dict) -> bool:
    # AP-SEC9g2 Teil B: Opengrep-Stufe ERROR ergibt jetzt "hoch"; "kritisch" kommt nur noch über die kurze Kritisch-Liste
    # (echte Gefahr, zum Beispiel Befehl aus einer Anfrage) und wird darum nie automatisch eingeordnet.
    error_ok = bool(r.get("opengrep_error_ok")) and f.get("werkzeug") == "opengrep"
    if f.get("schwere") == "kritisch":
        return False
    if f.get("werkzeug") in NIE_WERKZEUGE:
        return False
    if f.get("werkzeug") in GEHEIMNIS_WERKZEUGE and not (r.get("belegter_fehlalarm") and r.get("beleg")):
        return False
    if RANG.get(f.get("schwere"), 9) > RANG[r.get("schwere_max") or STANDARD_SCHWERE_MAX] and not (error_ok and f.get("schwere") == "hoch"):
        return False
    if f.get("werkzeug") not in _liste(r["werkzeug"]):
        return False
    if r.get("regel") and not re.search(r["regel"], f.get("regel") or ""):
        return False
    if r.get("nicht_regel") and re.search(r["nicht_regel"], f.get("regel") or ""):
        return False
    if r.get("datei") and not any(datei_passt(m, f.get("datei") or "") for m in _liste(r["datei"])):
        return False
    if r.get("nicht_datei") and any(datei_passt(m, f.get("datei") or "") for m in _liste(r["nicht_datei"])):
        return False
    if r.get("nur_statische_seiten"):
        ziele = {"aussen:" + str(z) for z in _liste(einstellung.get("statische_seiten"))}
        if f.get("repo") not in ziele:
            return False
    return _pruefung(r, f, repos)


def aktive_regeln(regeln: list, einstellung: dict) -> list:
    """Regeln ohne die per Projekt-Einstellung abgeschalteten; `standard: aus` gilt nur, wenn das Projekt sie einschaltet."""
    einstellung = einstellung or {}
    if einstellung.get("alle_aus"):
        return []
    aus = set(_liste(einstellung.get("aus")))
    gruppen_aus = set(_liste(einstellung.get("gruppen_aus")))
    an = set(_liste(einstellung.get("an")))
    out = []
    for r in regeln:
        if r["id"] in aus or r["gruppe"] in gruppen_aus:
            continue
        if r.get("standard") == "aus" and r["id"] not in an:
            continue
        out.append(r)
    return out


def register_schluessel(regel_id: str, f: dict) -> str:
    return "|".join([regel_id, str(f.get("repo")), str(f.get("werkzeug")), str(f.get("regel")), str(f.get("datei"))])


def einordnen(funde: list, regeln: list, einstellung: dict | None, repos: dict, register: dict | None = None) -> tuple:
    """Gibt (uebrig, eingeordnet) zurueck. `eingeordnet`: Liste von Dicts mit Regel, Gruppe, Begruendung und der Meldung.

    `register` (AP-SEC7b): Stand der bisher eingeordneten Stellen, Schluessel Regel|Repo|Werkzeug|Kennung|Datei,
    Wert Liste von Fingerabdruecken. Fund in einer Code-Kopie, auf den eine Regel passt:
      - Fingerabdruck nicht lesbar: bleibt Befund.
      - Fingerabdruck steht im Register: eingeordnet.
      - Schluessel steht im Register, Fingerabdruck aber nicht (Stelle geaendert, verschoben oder neu): bleibt Befund,
        der Fund bekommt `neu_pruefen` mit der Regel.
      - Schluessel noch nicht im Register (erste Einordnung): eingeordnet und eingetragen.
    Ohne `register` gilt die Regel allein (nur fuer Tests und Funde ohne Datei)."""
    einstellung = einstellung or {}
    aktiv = aktive_regeln(regeln, einstellung)
    uebrig, ein = [], []
    # AP-SEC9g2: verglichen wird nur mit dem Stand VOR diesem Lauf. Sonst sperrt die erste Stelle, die in diesem Lauf
    # eingetragen wird, alle weiteren Stellen derselben Datei ("andere Stelle, neu prüfen"), obwohl keine je eingeordnet war.
    vorher = {k: list(v) for k, v in (register or {}).items()}
    for f in funde:
        treffer = next((r for r in aktiv if regel_trifft(r, f, einstellung, repos)), None)
        fp = None
        if treffer is not None and ist_code_stelle(f, repos):
            fp = fingerabdruck(f, repos)
            if fp is None:
                treffer = None   # im Zweifel Befund
            elif register is not None:
                bekannt = vorher.get(register_schluessel(treffer["id"], f))
                if bekannt is not None and fp not in bekannt:
                    f["neu_pruefen"] = sprache.t("einordnung.neu_pruefen", id=treffer["id"])
                    treffer = None
                else:
                    register.setdefault(register_schluessel(treffer["id"], f), [])
                    if fp not in register[register_schluessel(treffer["id"], f)]:
                        register[register_schluessel(treffer["id"], f)].append(fp)
        if treffer is None:
            uebrig.append(f)
        else:
            ein.append({"regel_id": treffer["id"], "gruppe": treffer["gruppe"], "begruendung": treffer["begruendung"],
                        "repo": f.get("repo"), "werkzeug": f.get("werkzeug"), "kennung": f.get("regel"),
                        "datei": f.get("datei"), "zeile": f.get("zeile"), "schwere": f.get("schwere"),
                        "fingerabdruck": fp})
    return uebrig, ein


def zusammenfassen(ein: list) -> list:
    """Fasst gleiche Regel + Repo + Datei zusammen: ein Eintrag je Stelle mit Trefferzahl (fuer den Bericht)."""
    gruppen: dict = {}
    for e in ein:
        k = (e["regel_id"], e["repo"], e["datei"])
        g = gruppen.setdefault(k, {**e, "treffer": 0, "kennungen": set()})
        g["treffer"] += 1
        g["kennungen"].add(e["kennung"])
    out = []
    for g in gruppen.values():
        g["kennungen"] = sorted(g["kennungen"])
        out.append(g)
    return sorted(out, key=lambda g: (g["regel_id"], g["repo"] or "", g["datei"] or ""))


def begruendung_anzeige(regel_id: str, begruendung: str) -> str:
    """Begründung einer Regel in der gewählten Sprache. Deutsch: das Feld begruendung der Regeldatei (eine Quelle; der
    deutsche Eintrag in der Sprachdatei ist gleich, ein Test prüft das). Andere Sprache: texte.einordnung.begruendung.<Kennung>;
    eine Regel ohne Eintrag (eigene Regel) zeigt ihre begruendung aus der Regeldatei."""
    if sprache.aktuell() == "de":
        return begruendung
    return (sprache.roh("einordnung.begruendung") or {}).get(str(regel_id)) or begruendung


def gruppe_anzeige(gruppe: str) -> str:
    return (sprache.roh("einordnung.gruppen") or {}).get(str(gruppe)) or str(gruppe)


def bericht_eintraege(ein: list) -> list:
    """Eintraege fuer den Berichtsabschnitt "Kein Befund (automatisch eingeordnet)" (Anzeige in der gewählten Sprache)."""
    out = []
    for g in zusammenfassen(ein):
        ort = f"{g['repo']}: {g['datei']}" if g["repo"] else g["datei"]
        out.append({"ort": sprache.t("einordnung.treffer", ort=ort, n=g["treffer"]) if g["treffer"] > 1 else ort,
                    "werkzeug": sprache.t("einordnung.werkzeug", werkzeug=g["werkzeug"], regel=g["regel_id"], gruppe=gruppe_anzeige(g["gruppe"])),
                    "begruendung": begruendung_anzeige(g["regel_id"], g["begruendung"])})
    return out
