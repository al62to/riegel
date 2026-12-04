# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Sprache des Berichts und aller Nutzertexte (AP-SEC9e). Deutsch und Englisch.

Die Texte stehen in konfig/erklaerungen/de.yaml und en.yaml unter `texte:` (je Bereich ein Abschnitt), die
Befund-Karten wie bisher unter `allgemein:` und `arten:` (werkzeuge/erklaerungen.py).

Wahl der Sprache (`waehlen`): --sprache de|en, sonst `sprache:` in der Einstellungsdatei, sonst LC_ALL bzw. LANG
(beginnt mit „de“: Deutsch, alles andere: Englisch).

Platzhalter in Texten: {name}. Ein- und Mehrzahl: ein Eintrag mit `eins:` und `mehr:` (wahlweise `null:`), die Zahl
steht als {n} im Text; `anz("bericht.befunde", 2)` ergibt „2 Befunde“ bzw. „2 findings“.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import yaml

ORDNER = Path(__file__).resolve().parent.parent / "konfig" / "erklaerungen"
SPRACHEN = ("de", "en")
STANDARD = "de"
_PLATZ = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
_CACHE: dict = {}
_aktuell = STANDARD   # Standard ohne Wahl (Bibliothek, Tests); pruefen setzt die gewählte Sprache und SICHERHEIT_SPRACHE


def gueltig(s) -> str | None:
    s = str(s or "").strip().lower()
    return s if s in SPRACHEN else None


def aus_umgebung(env=None) -> str:
    """LC_ALL, sonst LANG: beginnt mit „de“ ergibt Deutsch, alles andere (auch leer, C, POSIX) Englisch."""
    env = os.environ if env is None else env
    wert = env.get("LC_ALL") or env.get("LANG") or ""
    return "de" if wert.lower().startswith("de") else "en"


def waehlen(argument=None, konfig: dict | None = None, env=None) -> str:
    """--sprache, sonst `sprache:` der Einstellungsdatei, sonst Umgebung. Ein ungültiger Wert gilt als nicht gesetzt."""
    return gueltig(argument) or gueltig((konfig or {}).get("sprache")) or aus_umgebung(env)


def setzen(s: str, umgebung: bool = False) -> str:
    """Sprache für diesen Prozess; mit umgebung=True auch für gestartete Unterprozesse (SICHERHEIT_SPRACHE)."""
    global _aktuell
    _aktuell = gueltig(s) or STANDARD
    if umgebung:
        os.environ["SICHERHEIT_SPRACHE"] = _aktuell
    return _aktuell


def aktuell() -> str:
    return _aktuell


setzen(os.environ.get("SICHERHEIT_SPRACHE") or STANDARD)   # Unterprozess eines Laufs: Sprache des Laufs


def laden(sprache: str | None = None, ordner: Path = ORDNER) -> dict:
    """Abschnitt `texte:` der Sprachdatei."""
    s = gueltig(sprache) or _aktuell
    k = (str(ordner), s)
    if k not in _CACHE:
        d = yaml.safe_load((ordner / f"{s}.yaml").read_text(encoding="utf-8")) or {}
        texte = dict(d.get("texte") or {})
        _CACHE[k] = texte
    return _CACHE[k]


def roh(schluessel: str, sprache: str | None = None):
    """Wert zu „bereich.name“ (Text, Liste oder Abschnitt). Fehlt er: KeyError mit dem Schlüssel."""
    d = laden(sprache)
    for teil in schluessel.split("."):
        if not isinstance(d, dict) or teil not in d:
            raise KeyError(f"Text fehlt in {gueltig(sprache) or _aktuell}.yaml: texte.{schluessel}")
        d = d[teil]
    return d


def fuellen(text, werte: dict) -> str:
    def ein(m):
        if m.group(1) not in werte:
            raise KeyError(f"Platzhalter {{{m.group(1)}}} ohne Wert")
        return str(werte[m.group(1)])
    return _PLATZ.sub(ein, str(text))


def t(schluessel: str, sprache: str | None = None, /, **werte) -> str:
    """Text mit Platzhaltern. Ein Eintrag mit eins/mehr braucht `n=` (oder `anz`)."""
    v = roh(schluessel, sprache)
    if isinstance(v, dict) and "eins" in v:
        if "n" not in werte:
            raise KeyError(f"texte.{schluessel} braucht n=")
        return anz(schluessel, werte.pop("n"), sprache, **werte)
    if isinstance(v, (dict, list)):
        raise TypeError(f"texte.{schluessel} ist kein Text")
    return fuellen(v, werte)


def anz(schluessel: str, n: int, sprache: str | None = None, /, **werte) -> str:
    """Ein- und Mehrzahl: 0 nimmt `null:` (falls da), sonst `mehr:`; 1 nimmt `eins:`."""
    v = roh(schluessel, sprache)
    null = v.get("null", v.get(None))   # YAML liest ein unquotiertes null: als Schlüssel None
    form = (null if null is not None else v["mehr"]) if n == 0 else (v["eins"] if n == 1 else v["mehr"])
    return fuellen(form, {**werte, "n": n})


def liste(schluessel: str, sprache: str | None = None, /, **werte) -> list:
    return [fuellen(x, werte) for x in roh(schluessel, sprache)]


def aufzaehlen(teile: list, sprache: str | None = None) -> str:
    """„a und b“, „a, b und c“ bzw. „a and b“, „a, b and c“."""
    und = t("allgemein.und", sprache)
    teile = [str(x) for x in teile]
    return f" {und} ".join(teile) if len(teile) <= 2 else ", ".join(teile[:-1]) + f" {und} " + teile[-1]


def datum(iso: str, sprache: str | None = None) -> str:
    """JJJJ-MM-TT: deutsch 03.12.2026, englisch 2026-12-03."""
    s = gueltig(sprache) or _aktuell
    iso = str(iso or "")
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", iso[:10])
    if not m:
        return iso
    return iso[:10] if s == "en" else f"{m.group(3)}.{m.group(2)}.{m.group(1)}"


def schluessel_flach(d, vorn: str = "") -> set:
    """Alle Schlüssel als Pfade (für den Test „jeder Schlüssel in beiden Sprachen“)."""
    out = set()
    if isinstance(d, dict):
        for k, v in d.items():
            p = f"{vorn}.{k}" if vorn else str(k)
            out.add(p)
            out |= schluessel_flach(v, p)
    return out
