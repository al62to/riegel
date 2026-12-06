# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Log-Zeilen, die im Release gar nicht vorkommen (AP-SEC13b Teil B).

Riegel liest den Quelltext und meldet auch Log-Aufrufe, die nur in Testversionen laufen. Dieses Modul sagt fuer eine
Stelle, ob sie nur in Testversionen vorkommt, und warum:

- Android: der Aufruf liegt in einem Zweig ``if (BuildConfig.DEBUG)``, oder die R8- bzw. ProGuard-Regeln im Projekt
  enthalten ``-assumenosideeffects`` fuer genau diese Log-Klasse (``android.util.Log``) und Methode (zum Beispiel ``d``).
  Die Regel gilt nur, wenn der Release-Build verkleinert wird (``minifyEnabled true`` bzw. ``isMinifyEnabled = true``);
  steht dort ``false`` oder gar nichts (Standard ist aus), gilt der Hinweis nicht, und das wird so gesagt.
- iPhone: der Aufruf liegt in einem Block ``#if DEBUG ... #endif`` (nicht im ``#else``-Teil).

Die Schwere eines Fundes aendert sich dadurch nie; der Hinweis hilft nur bei der Einordnung. Nur Standardbibliothek.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
ANDROID_ENDUNGEN = (".kt", ".java", ".kts")
IOS_ENDUNGEN = (".swift", ".m", ".mm", ".h")
NIE_BETRETEN = {".git", "node_modules", "build", ".gradle", "Pods", "DerivedData", ".idea"}

_DEBUG_IF = re.compile(r"\bif\s*\(\s*(?:[\w.]+\.)?BuildConfig\.DEBUG\s*\)")
_LOG_AUFRUF = re.compile(r"(?<![\w.])(?:android\.util\.)?Log\s*\.\s*([a-z]+)\s*\(")
_STRING = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_IF_DEBUG = re.compile(r"^\s*#\s*if\s+DEBUG\s*(?://.*)?$")
_PRAEPROZ = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elseif|elif|else|endif)\b")
_KEEP_LOG = re.compile(r"-assumenosideeffects\s+class\s+android\.util\.Log\b")
_RELEASE_BLOCK = re.compile(r"^\s*(?:release|getByName\(\s*\"release\"\s*\)|named\(\s*\"release\"\s*\))\s*\{")
_MINIFY = re.compile(r"\b(?:minifyEnabled|isMinifyEnabled)\s*(?:=\s*)?(true|false)\b")


def _lesen(pfad: Path) -> list[str] | None:
    try:
        if pfad.is_symlink() or not pfad.is_file() or pfad.stat().st_size > MAX_BYTES:
            return None
        return pfad.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").split("\n")
    except OSError:
        return None


def _ohne_text(zeile: str) -> str:
    """Zeile ohne Zeichenketten und ohne Kommentar am Ende (grob, reicht fuer Klammern und Bedingungen)."""
    z = _STRING.sub('""', zeile)
    return z.split("//", 1)[0]


def in_debug_zweig_android(zeilen: list[str], zeile: int) -> int | None:
    """Zeile des umschliessenden ``if (BuildConfig.DEBUG)`` oder None.

    Zaehlt geschweifte Klammern von oben bis zur Zeile; ein Block ist ein Debug-Zweig, wenn seine oeffnende Klammer
    auf ``if (BuildConfig.DEBUG)`` folgt (``else``-Zweige also nicht). Dazu die Form ohne Klammern:
    ``if (BuildConfig.DEBUG) Log.d(...)`` in derselben Zeile oder als einzige Anweisung in der Zeile danach.
    """
    if zeile < 1 or zeile > len(zeilen):
        return None
    stapel: list[int | None] = []
    offen_if: int | None = None   # Zeile eines ``if (BuildConfig.DEBUG)`` am Zeilenende, dessen Rumpf noch kommt
    kommentar = False
    for nr in range(1, zeile + 1):
        roh = zeilen[nr - 1]
        if kommentar:
            if "*/" not in roh:
                continue
            roh, kommentar = roh.split("*/", 1)[1], False
        z = _ohne_text(roh)
        if "/*" in z and "*/" not in z.split("/*", 1)[1]:
            z, kommentar = z.split("/*", 1)[0], True
        if offen_if is not None and offen_if < nr and z.strip() and not z.lstrip().startswith("{"):
            if nr == zeile:
                return offen_if   # Rumpf ohne Klammern in der Zeile nach der Bedingung
            offen_if = None
        if nr == zeile:
            m = _DEBUG_IF.search(z)
            log = _LOG_AUFRUF.search(z)
            if m and log and m.start() < log.start():
                return nr
            break
        pos = 0
        rest_nach_if = ""
        while pos < len(z):
            m = _DEBUG_IF.search(z, pos)
            klammer = min((i for i in (z.find("{", pos), z.find("}", pos), z.find(";", pos)) if i >= 0), default=-1)
            if m and (klammer < 0 or m.start() < klammer):
                offen_if = nr
                pos = m.end()
                rest_nach_if = z[pos:]
                continue
            if klammer < 0:
                break
            c = z[klammer]
            if c == "{":
                stapel.append(offen_if)
            elif c == "}" and stapel:
                stapel.pop()
            offen_if = None
            rest_nach_if = ""
            pos = klammer + 1
        if offen_if == nr and rest_nach_if.strip():
            offen_if = None   # Rumpf ohne Klammern in derselben Zeile
    for x in reversed(stapel):
        if x is not None:
            return x
    return None


def in_debug_block_ios(zeilen: list[str], zeile: int) -> int | None:
    """Zeile des umschliessenden ``#if DEBUG`` (nicht im ``#else``-Teil) oder None."""
    if zeile < 1 or zeile > len(zeilen):
        return None
    stapel: list[tuple[int, bool]] = []   # (Zeile, ist Debug-Teil)
    for nr in range(1, zeile):
        z = zeilen[nr - 1]
        m = _PRAEPROZ.match(z)
        if not m:
            continue
        w = m.group(1)
        if w in ("if", "ifdef", "ifndef"):
            stapel.append((nr, bool(_IF_DEBUG.match(z))))
        elif w in ("elseif", "elif", "else") and stapel:
            stapel[-1] = (stapel[-1][0], False)
        elif w == "endif" and stapel:
            stapel.pop()
    for nr, debug in reversed(stapel):
        if debug:
            return nr
    return None


def _regeldateien(wurzel: Path) -> list[Path]:
    out = []
    for ordner, unter, dateien in os.walk(wurzel, followlinks=False):
        unter[:] = sorted(u for u in unter if u not in NIE_BETRETEN)
        for d in sorted(dateien):
            n = d.lower()
            if n.endswith(".pro") or (n.startswith(("proguard", "r8")) and n.endswith((".txt", ".cfg"))):
                out.append(Path(ordner) / d)
    return out


def r8_regel(wurzel: Path, methode: str) -> tuple[Path, int] | None:
    """(Datei, Zeile) einer Regel ``-assumenosideeffects class android.util.Log`` mit genau dieser Methode, oder None.

    Platzhalter fuer alle Methoden (``*;``, ``***``) zaehlen nicht: verlangt ist genau diese Methode."""
    for datei in _regeldateien(wurzel):
        zeilen = _lesen(datei)
        if not zeilen:
            continue
        i = 0
        while i < len(zeilen):
            z = zeilen[i].split("#", 1)[0]
            if _KEEP_LOG.search(z):
                tiefe = z.count("{") - z.count("}")
                j = i
                koerper = [(i + 1, z.split("{", 1)[1] if "{" in z else "")]
                while tiefe > 0 and j + 1 < len(zeilen):
                    j += 1
                    zj = zeilen[j].split("#", 1)[0]
                    koerper.append((j + 1, zj))
                    tiefe += zj.count("{") - zj.count("}")
                for nr, text in koerper:
                    if re.search(r"(?<![\w*])" + re.escape(methode) + r"\s*\(", text):
                        return datei, nr
                i = j + 1
                continue
            i += 1
    return None


def release_verkleinert(wurzel: Path, regeldatei: Path) -> tuple[bool | None, Path | None, int | None]:
    """Ob der Release-Build des Moduls mit der Regeldatei verkleinert wird (R8 an).

    Sucht ``build.gradle`` bzw. ``build.gradle.kts`` im Ordner der Regeldatei und darueber (bis zur Wurzel) und darin den
    Block ``release { ... }`` mit ``minifyEnabled``/``isMinifyEnabled``. Rueckgabe (an, Datei, Zeile); an ist None, wenn
    keine Angabe gefunden wurde (dann gilt der Standard: aus)."""
    ordner = regeldatei.parent
    wurzel = wurzel.resolve()
    while True:
        for name in ("build.gradle.kts", "build.gradle"):
            datei = ordner / name
            zeilen = _lesen(datei) if datei.exists() else None
            if zeilen:
                erg = _minify_im_release(zeilen)
                if erg is not None:
                    return erg[0], datei, erg[1]
                return None, datei, None
        if ordner.resolve() == wurzel or wurzel not in ordner.resolve().parents:
            return None, None, None
        ordner = ordner.parent


def _minify_im_release(zeilen: list[str]) -> tuple[bool, int] | None:
    """(an, Zeile) aus dem ersten Block ``release { ... }`` mit einer Angabe zu minify (Signatur-Bloecke haben keine)."""
    for i, z in enumerate(zeilen):
        if not _RELEASE_BLOCK.match(z.split("//", 1)[0]):   # mit Zeichenketten: getByName("release")
            continue
        tiefe = 0
        for j in range(i, len(zeilen)):
            zj = _ohne_text(zeilen[j])
            m = _MINIFY.search(zj)
            if m:
                return m.group(1) == "true", j + 1
            tiefe += zj.count("{") - zj.count("}")
            if tiefe <= 0:
                break
    return None


def hinweis(wurzel: Path, datei: str, zeile, cache: dict | None = None) -> dict | None:
    """Einordnung einer Log-Stelle: None (kein Hinweis) oder ein Eintrag

    ``{"entfernt": True, "grund": "debug_zweig" | "ios_debug" | "r8", ...}`` bzw.
    ``{"entfernt": False, "grund": "r8_aus", ...}`` (Regel da, im Release aber nicht eingeschaltet).
    Felder: ``zeile`` (Stelle), ``bedingung_zeile``, ``regel_datei``, ``regel_zeile``, ``build_datei``, ``build_zeile``
    (Pfade relativ zur Wurzel)."""
    try:
        nr = int(zeile)
        wurzel = Path(wurzel).resolve()
        p = (wurzel / datei).resolve()
    except (TypeError, ValueError, OSError):
        return None
    if wurzel not in p.parents:
        return None
    zeilen = _lesen(p)
    if not zeilen or nr < 1 or nr > len(zeilen):
        return None
    endung = p.suffix.lower()
    if endung in IOS_ENDUNGEN:
        b = in_debug_block_ios(zeilen, nr)
        return {"entfernt": True, "grund": "ios_debug", "zeile": nr, "bedingung_zeile": b} if b else None
    if endung not in ANDROID_ENDUNGEN:
        return None
    b = in_debug_zweig_android(zeilen, nr)
    if b:
        return {"entfernt": True, "grund": "debug_zweig", "zeile": nr, "bedingung_zeile": b}
    m = _LOG_AUFRUF.search(_ohne_text(zeilen[nr - 1]))
    if not m:
        return None
    cache = cache if cache is not None else {}
    schl = (str(wurzel), m.group(1))
    if schl not in cache:
        cache[schl] = r8_regel(wurzel, m.group(1))
    regel = cache[schl]
    if not regel:
        return None
    an, build, build_zeile = release_verkleinert(wurzel, regel[0])
    eintrag = {"zeile": nr, "methode": m.group(1), "regel_datei": regel[0].relative_to(wurzel).as_posix(), "regel_zeile": regel[1],
               "build_datei": build.relative_to(wurzel).as_posix() if build else None, "build_zeile": build_zeile}
    eintrag.update({"entfernt": True, "grund": "r8"} if an else {"entfernt": False, "grund": "r8_aus"})
    return eintrag
