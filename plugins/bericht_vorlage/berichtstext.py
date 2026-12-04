#!/usr/bin/env python3
# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Sichtbarer Text eines HTML-Berichts (AP-SEC9e). Nur Standardbibliothek.

Zwei Zwecke:
- Der deutsche Bericht bleibt beim Umbau auf zwei Sprachen gleich: Text der Galerie-Berichte vorher gesichert
  (test_daten/galerie_de/), nachher verglichen, ohne Datum, Uhrzeit, Laufzeit und Commit-Kennung (`vergleichbar`).
- Im englischen Bericht keine deutschen Wörter: `text(..., ohne_code=True)` lässt Code, Pfade (`<code>`, `<pre>`) und
  Originaltexte der Werkzeuge (`lang="en"` im deutschen, `class="orig"` im englischen Bericht) weg.

Aufruf: python3 -I berichtstext.py BERICHT.html [--ohne-code] [--vergleichbar]
"""
from __future__ import annotations

import argparse
import re
from html.parser import HTMLParser

_BLOCK = {"p", "div", "li", "tr", "h1", "h2", "h3", "h4", "dt", "dd", "summary", "details", "td", "th", "pre", "br",
          "section", "header", "footer", "nav", "ul", "ol", "dl", "table", "button"}
_NIE = {"script", "style", "head", "title"}
_CODE = {"code", "pre", "kbd", "samp"}


class _Leser(HTMLParser):
    def __init__(self, ohne_code: bool):
        super().__init__(convert_charrefs=True)
        self.ohne_code = ohne_code
        self.stapel: list = []      # (tag, weglassen)
        self.teile: list = []

    def _weg(self) -> bool:
        return any(w for _, w in self.stapel)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        weg = tag in _NIE
        if self.ohne_code:
            klassen = (a.get("class") or "").split()
            weg = weg or tag in _CODE or (tag != "html" and a.get("lang") not in (None, "")) or "orig" in klassen
        if tag in _BLOCK:
            self.teile.append("\n")
        if tag not in ("br", "img", "meta", "link", "input", "hr", "circle", "path"):
            self.stapel.append((tag, weg))

    def handle_startendtag(self, tag, attrs):
        if tag in _BLOCK:
            self.teile.append("\n")

    def handle_endtag(self, tag):
        for i in range(len(self.stapel) - 1, -1, -1):
            if self.stapel[i][0] == tag:
                del self.stapel[i:]
                break
        if tag in _BLOCK:
            self.teile.append("\n")
        elif tag in _CODE and self.ohne_code:
            self.teile.append(" ")

    def handle_data(self, data):
        if not self._weg():
            self.teile.append(data)


def text(html: str, ohne_code: bool = False) -> list:
    """Sichtbare Zeilen in Reihenfolge, Leerraum zusammengefasst, leere Zeilen weg."""
    p = _Leser(ohne_code)
    p.feed(html)
    p.close()
    zeilen = []
    for z in "".join(p.teile).split("\n"):
        z = re.sub(r"\s+", " ", z).strip()
        if z:
            zeilen.append(z)
    return zeilen


_DATUM = re.compile(r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}\.\d{1,2}\.\d{4}\b")
_UHR = re.compile(r"\b\d{1,2}:\d{2}(:\d{2})?\b")
_COMMIT = re.compile(r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b")   # Kennung eines Commits (Wegwerf-Ablage der Galerie)
_DAUER = re.compile(r"\b\d+([.,]\d+)?\s*(s|Sek\.?|Sekunden?|seconds?|min|Minuten?|minutes?)\b")


def vergleichbar(zeilen: list) -> list:
    """Für den Vergleich vorher und nachher: Datum, Uhrzeit, Laufzeit und Commit-Kennung durch feste Zeichen ersetzt."""
    return [_COMMIT.sub("<COMMIT>", _DAUER.sub("<DAUER>", _UHR.sub("<UHR>", _DATUM.sub("<DATUM>", z)))) for z in zeilen]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("html")
    ap.add_argument("--ohne-code", action="store_true")
    ap.add_argument("--vergleichbar", action="store_true")
    a = ap.parse_args()
    with open(a.html, encoding="utf-8") as f:
        z = text(f.read(), ohne_code=a.ohne_code)
    print("\n".join(vergleichbar(z) if a.vergleichbar else z))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
