# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Aufgabendatei für Nutzer ohne KI (AP-SEC9f Teil C).

Jeder Lauf legt neben den Bericht SICHERHEIT_AUFGABEN.md (deutsch) bzw. SECURITY_TASKS.md (englisch): die offenen Befunde als
Liste zum Abhaken, nach Schwere sortiert, je Punkt Titel, „Was tun“ in Schritten, Aufwand und Ort. Ohne Fix-Aufträge für eine KI,
ohne Werkzeugtexte und ohne Belege. Bewusst akzeptierte, behobene und automatisch eingeordnete Funde stehen nicht drin, Hinweise
auch nicht. Bei „unvollständig“ steht oben derselbe Hinweis wie im Bericht.
Quelle sind nur die Berichtsdaten (bericht_daten_*.json), damit Bericht und Aufgabenliste dasselbe sagen.
"""
from __future__ import annotations

import re
from pathlib import Path

import sprache

REIHE = ("kritisch", "hoch", "mittel", "niedrig")
OFFEN = ("neu", "offen")
# Abkürzungen, nach denen kein neuer Schritt beginnt
ABKUERZUNGEN = ("z. B.", "d. h.", "u. a.", "z.B.", "d.h.", "u.a.", "bzw.", "ggf.", "usw.", "evtl.", "Nr.", "ca.", "e.g.", "i.e.", "etc.",
                "vs.", "Ver.", "No.")


def dateiname(spr: str | None = None) -> str:
    return sprache.t("aufgaben.datei", spr)


def alle_dateinamen() -> list:
    return [sprache.t("aufgaben.datei", s) for s in ("de", "en")]


def schritte(text: str) -> list:
    """„Was tun“ in Schritte teilen: ein Satz je Schritt. Code in Backticks und Abkürzungen bleiben ganz."""
    text = " ".join(str(text or "").split())
    if not text:
        return []
    schutz = {}

    def merken(m):
        k = f"\x00{len(schutz)}\x00"
        schutz[k] = m.group(0)
        return k
    t = re.sub(r"`[^`]*`", merken, text)
    for a in ABKUERZUNGEN:
        t = t.replace(a, merken(re.match(".*", a, re.S)))
    teile = re.split(r"(?<=[.!?])\s+(?=[A-ZÄÖÜ„\"\x00])", t)

    def zurueck(s):
        for k, v in schutz.items():
            s = s.replace(k, v)
        return s
    return [zurueck(x).strip() for x in teile if x.strip()]


def _id_schluessel(i: str) -> tuple:
    m = re.fullmatch(r"([A-Za-z]*)(\d+)(.*)", str(i))
    return (m.group(1), int(m.group(2)), m.group(3)) if m else (str(i), 0, "")


def offene(daten: dict) -> list:
    """Offene Befunde der Berichtsdaten, nach Schwere (kritisch zuerst), dann nach Kennung."""
    bs = [b for b in daten.get("befunde") or [] if b.get("status") in OFFEN and b.get("schwere") in REIHE]
    return sorted(bs, key=lambda b: (REIHE.index(b["schwere"]), _id_schluessel(b.get("id", ""))))


def text(daten: dict, projekt: str) -> str:
    """Inhalt der Aufgabendatei in der aktuellen Sprache."""
    T = sprache.t
    schwere = (daten.get("ui") or {}).get("schwere") or sprache.roh("vorlage.schwere") or {}   # „Hoch“, „High“ wie im Bericht
    z = [f"# {T('aufgaben.titel', projekt=daten.get('projekt') or projekt)}", ""]
    unv = daten.get("unvollstaendig") or []
    if unv:
        ui = daten.get("ui") or sprache.roh("vorlage") or {}
        z += [f"> **{ui.get('unvollstaendig_kasten', '')}** {daten.get('unvollstaendig_satz') or ''}".rstrip()]
        z += [f"> - {x}" for x in unv] + [""]
    z += [T("aufgaben.stand", datum=daten.get("datum", ""), ergebnis=daten.get("ergebnis", "")), "",
          T("aufgaben.neu_pruefen", projekt=projekt), "",
          T("aufgaben.nicht_drin"), ""]
    bs = offene(daten)
    if not bs:
        return "\n".join(z + [T("aufgaben.leer"), ""])
    for s in REIHE:
        gruppe = [b for b in bs if b["schwere"] == s]
        if not gruppe:
            continue
        # Eine enge Aufgabenliste nach GitHub-Markdown (AP-SEC9g Teil D): keine Leerzeilen zwischen den Punkten, Ort, Aufwand
        # und Schritte eingerückt unter dem Kästchen. Erst nach der ganzen Gruppe eine Leerzeile.
        z += [f"## {schwere.get(s, s)} ({len(gruppe)})", ""]
        for b in gruppe:
            z.append(f"- [ ] **{b.get('id')}: {b.get('titel', '')}**")
            if b.get("ort"):
                z.append(f"  - {T('aufgaben.feld.ort')}: {b['ort']}")
            if b.get("aufwand"):
                z.append(f"  - {T('aufgaben.feld.aufwand')}: {b['aufwand']}")
            st = schritte(b.get("vorschlag") or "")
            if st:
                z.append(f"  - {T('aufgaben.feld.was_tun')}:")
                z += [f"    {n}. {x}" for n, x in enumerate(st, 1)]
        z.append("")
    return "\n".join(z)


def schreiben(daten: dict, projekt: str, ordner: Path) -> Path:
    """Schreibt die Datei der aktuellen Sprache und entfernt die der anderen Sprache (sonst läge eine veraltete Liste daneben)."""
    ziel = ordner / dateiname()
    for n in alle_dateinamen():
        if n != ziel.name:
            (ordner / n).unlink(missing_ok=True)
    ziel.write_text(text(daten, projekt), encoding="utf-8")
    return ziel
