# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Prüft ein PDF: liegt Text außerhalb des druckbaren Bereichs (Seitenbreite minus Rand)? (AP-SEC9d Teil B)

Eine breite Tabelle wird im Druck rechts abgeschnitten („Vorpr…“), ohne dass es eine Fehlermeldung gibt. Diese Prüfung liest
die Lage jedes Zeichens und jeder Linie oder Fläche aus dem PDF und meldet alles, was links oder rechts über den Rand
hinausgeht. Chrome lässt Zeichen, die ganz hinter der Schnittkante liegen, im PDF weg; die Zeichen und Zelllinien, die über
die Kante ragen, bleiben drin, und an ihnen erkennt die Prüfung den Schnitt. Dazu prüft sie den Maßstab: Läuft etwas
sichtbar über, verkleinert Chrome stattdessen die ganze Seite (Text sonst mit 0,75 pt je CSS-Pixel). Nur Standardbibliothek:
kein pdftotext, kein PyMuPDF. Gedacht für die PDFs, die bauen.py mit Chrome schreibt (Schriften Type3 und Type0/Identity-H,
Seiteninhalt mit FlateDecode). Was der Leser nicht versteht (anderer Filter, andere Schriftart), meldet er als Fehler, nie still.

Aufruf: python3 pdf_rand.py DATEI.pdf [...]   (Rückgabe 0 = alles im Rand, 1 = Text außerhalb, 2 = nicht lesbar)
"""
from __future__ import annotations

import re
import sys
import zlib
from pathlib import Path

MM = 72 / 25.4
RAND_MM = 16          # @page in vorlage.html.tpl: links und rechts 16 mm
TOLERANZ_PT = 1.5     # Rundung; Breite eines Zeichens ist die Vorschubbreite, nicht die Tinte
MASSSTAB = 0.75       # Chrome druckt 1 CSS-Pixel als 0,75 pt; kleiner = Seite wegen Überbreite verkleinert
LINIE_MAX_PT = 3.0    # Rahmen und Trennlinien: gerade, höchstens so dick; Kurven und große Flächen zählen nicht


class NichtLesbar(Exception):
    pass


# ---------------------------------------------------------------- Objekte

def _objekte(daten: bytes) -> dict:
    if b"/ObjStm" in daten:
        raise NichtLesbar("Objekt-Streams (ObjStm) werden nicht gelesen")
    return {int(m.group(1)): m.group(2) for m in re.finditer(rb"(?<![\d])(\d+) 0 obj\b(.*?)\bendobj", daten, re.S)}


def _stream(obj: bytes) -> bytes:
    i = obj.find(b"stream")
    if i < 0:
        return b""
    roh = obj[i + 6:]
    roh = roh[2:] if roh.startswith(b"\r\n") else roh[1:] if roh[:1] in (b"\n", b"\r") else roh
    roh = roh[:roh.rfind(b"endstream")]
    kopf = obj[:i]
    if b"/FlateDecode" in kopf:
        return zlib.decompress(roh)
    if b"/Filter" in kopf:
        raise NichtLesbar("unbekannter Filter: " + re.search(rb"/Filter\s*(\S+)", kopf).group(1).decode("latin1"))
    return roh


def _ref(obj: bytes, schluessel: str) -> int | None:
    m = re.search(rb"/" + schluessel.encode() + rb"\s+(\d+) 0 R", obj)
    return int(m.group(1)) if m else None


def _zahlen(text: bytes) -> list:
    return [float(x) for x in re.findall(rb"[-+]?(?:\d+\.?\d*|\.\d+)", text)]


def _block(obj: bytes, schluessel: str, auf: bytes = b"<<", zu: bytes = b">>") -> bytes | None:
    """Inhalt von /Schluessel << ... >> (verschachtelt) oder [ ... ]."""
    m = re.search(rb"/" + schluessel.encode() + rb"\s*" + re.escape(auf), obj)
    if not m:
        return None
    tiefe, i = 1, m.end()
    while i < len(obj) and tiefe:
        if obj.startswith(auf, i):
            tiefe += 1
            i += len(auf)
        elif obj.startswith(zu, i):
            tiefe -= 1
            i += len(zu)
        else:
            i += 1
    return obj[m.end():i - len(zu)]


def _namen_refs(block: bytes | None) -> dict:
    return {n.decode("latin1"): int(r) for n, r in re.findall(rb"/([^\s/<>\[\]()]+)\s+(\d+) 0 R", block or b"")}


def _ressourcen(objs: dict, obj: bytes) -> bytes:
    r = _ref(obj, "Resources")
    return objs[r] if r is not None else (_block(obj, "Resources") or b"")


# ---------------------------------------------------------------- Schriften

def _tounicode(objs: dict, font: bytes) -> dict:
    r = _ref(font, "ToUnicode")
    if r is None:
        return {}
    cmap = _stream(objs[r]).decode("latin1")
    out = {}
    for teil in re.findall(r"beginbfchar(.*?)endbfchar", cmap, re.S):
        for a, b in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", teil):
            out[int(a, 16)] = bytes.fromhex(b).decode("utf-16-be", "replace")
    for teil in re.findall(r"beginbfrange(.*?)endbfrange", cmap, re.S):
        for a, b, c in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", teil):
            start = int(c, 16)
            for k, code in enumerate(range(int(a, 16), int(b, 16) + 1)):
                out[code] = chr(start + k) if start + k < 0x110000 else "?"
    return out


def schrift_lesen(objs: dict, nr: int) -> dict:
    """{bytes_je_zeichen, breite(code) in Textraum-Einheiten je Schriftgröße 1, text(code)}."""
    f = objs[nr]
    art = re.search(rb"/Subtype\s*/(\w+)", f)
    art = art.group(1).decode() if art else "?"
    uni = _tounicode(objs, f)
    if art == "Type0":
        nachkomme = re.search(rb"/DescendantFonts\s*\[\s*(\d+) 0 R", f)
        if not nachkomme:
            raise NichtLesbar(f"Schrift {nr}: Type0 ohne DescendantFonts")
        cid = objs[int(nachkomme.group(1))]
        if b"/Identity-H" not in f:
            raise NichtLesbar(f"Schrift {nr}: Type0 ohne Identity-H")
        dw = _zahlen(re.search(rb"/DW\s+([-\d.]+)", cid).group(1))[0] if re.search(rb"/DW\s+[-\d.]+", cid) else 1000.0
        breiten = {}
        w = _block(cid, "W", b"[", b"]")
        if w:
            teile = re.findall(rb"\[[^\]]*\]|[-+]?(?:\d+\.?\d*|\.\d+)", w)
            i = 0
            while i < len(teile):
                anfang = int(float(teile[i]))
                if i + 1 < len(teile) and teile[i + 1].startswith(b"["):
                    for k, x in enumerate(_zahlen(teile[i + 1])):
                        breiten[anfang + k] = x
                    i += 2
                else:
                    ende, x = int(float(teile[i + 1])), float(teile[i + 2])
                    for c in range(anfang, ende + 1):
                        breiten[c] = x
                    i += 3
        return {"bytes": 2, "breite": lambda c: breiten.get(c, dw) / 1000.0, "text": lambda c: uni.get(c, "?")}
    if art in ("Type3", "Type1", "TrueType", "MMType1"):
        erstes = int(_zahlen(re.search(rb"/FirstChar\s+(\d+)", f).group(1))[0]) if re.search(rb"/FirstChar\s+\d+", f) else 0
        w = _block(f, "Widths", b"[", b"]")
        if w is None:
            wr = _ref(f, "Widths")
            w = re.search(rb"\[(.*)\]", objs[wr], re.S).group(1) if wr is not None else None
        if w is None:
            raise NichtLesbar(f"Schrift {nr}: keine Breiten (Widths)")
        breiten = _zahlen(w)
        if art == "Type3":
            fm = _zahlen(_block(f, "FontMatrix", b"[", b"]") or b"0.001 0 0 0.001 0 0")
            faktor = fm[0]
        else:
            faktor = 0.001
        return {"bytes": 1, "breite": lambda c: (breiten[c - erstes] if 0 <= c - erstes < len(breiten) else 0.0) * faktor,
                "text": lambda c: uni.get(c, chr(c) if 32 <= c < 127 else "?")}
    raise NichtLesbar(f"Schrift {nr}: Art {art} wird nicht gelesen")


# ---------------------------------------------------------------- Inhalt

TOKEN = re.compile(rb"""
    (?P<ws>\s+|%[^\r\n]*)
  | (?P<str>\()
  | (?P<hex><[0-9A-Fa-f\s]*>)
  | (?P<dict><<|>>)
  | (?P<arr>[\[\]])
  | (?P<name>/[^\s/<>\[\]()%{}]*)
  | (?P<num>[-+]?(?:\d+\.?\d*|\.\d+))
  | (?P<op>[A-Za-z'"*][A-Za-z0-9'"*]*|\{|\})
""", re.X)


def _literal(daten: bytes, i: int) -> tuple:
    """Liest einen (...)-Text ab Index i (nach der Klammer). Gibt (bytes, neuer Index)."""
    out, tiefe = bytearray(), 1
    while i < len(daten):
        c = daten[i]
        if c == 0x5C:   # Rückstrich
            n = daten[i + 1:i + 2]
            esc = {b"n": 10, b"r": 13, b"t": 9, b"b": 8, b"f": 12, b"(": 40, b")": 41, b"\\": 92}
            if n in esc:
                out.append(esc[n])
                i += 2
            elif n.isdigit():
                m = re.match(rb"[0-7]{1,3}", daten[i + 1:i + 4])
                out.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
            else:
                i += 2   # Zeilenumbruch nach Rückstrich oder unbekannt: überspringen
            continue
        if c == 0x28:
            tiefe += 1
        elif c == 0x29:
            tiefe -= 1
            if tiefe == 0:
                return bytes(out), i + 1
        out.append(c)
        i += 1
    raise NichtLesbar("Text ohne schließende Klammer")


def _tokens(daten: bytes):
    i = 0
    while i < len(daten):
        m = TOKEN.match(daten, i)
        if not m:
            i += 1   # unbekanntes Zeichen (zum Beispiel Binärdaten eines Inline-Bilds): überspringen
            continue
        art = m.lastgroup
        if art == "ws":
            i = m.end()
            continue
        if art == "str":
            s, i = _literal(daten, m.end())
            yield ("str", s)
            continue
        i = m.end()
        if art == "hex":
            h = re.sub(rb"\s", b"", m.group(0)[1:-1])
            yield ("str", bytes.fromhex((h + b"0" if len(h) % 2 else h).decode()))
        elif art == "num":
            yield ("num", float(m.group(0)))
        elif art == "op" and m.group(0) == b"BI":
            e = daten.find(b"EI", i)   # Inline-Bild: bis EI überspringen
            i = len(daten) if e < 0 else e + 2
        else:
            yield (art, m.group(0))


def _mal(a: list, b: list) -> list:
    """Affine Matrizen [a b c d e f]: a × b."""
    return [a[0] * b[0] + a[1] * b[2], a[0] * b[1] + a[1] * b[3],
            a[2] * b[0] + a[3] * b[2], a[2] * b[1] + a[3] * b[3],
            a[4] * b[0] + a[5] * b[2] + b[4], a[4] * b[1] + a[5] * b[3] + b[5]]


def _punkt(m: list, x: float, y: float) -> tuple:
    return (x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5])


def zeichen_lesen(objs: dict, inhalt: bytes, ressourcen: bytes, ctm0: list, schriften: dict, tiefe: int = 0,
                  formen: list | None = None) -> list:
    """Gibt [(x0, x1, y, text, massstab)] für jedes gezeichnete Zeichen zurück, in Punkten der Seite (massstab: Seite je
    Texteinheit beim Zeichnen). Gemalte gerade Linien und Rechtecke (keine Kurven, keine Beschneidungspfade) kommen als
    (x0, x1, y0, y1) nach `formen`, wenn angegeben."""
    if tiefe > 8:
        raise NichtLesbar("Form-Objekte zu tief verschachtelt")
    fonts = _namen_refs(_block(ressourcen, "Font"))
    xobj = _namen_refs(_block(ressourcen, "XObject"))
    out, stapel, ctm = [], [], list(ctm0)
    tm = tlm = [1, 0, 0, 1, 0, 0]
    zust = {"font": None, "size": 0.0, "tc": 0.0, "tw": 0.0, "th": 1.0, "tl": 0.0, "rise": 0.0}
    ops: list = []
    liste: list | None = None
    listen: list = []
    pfad: list = []
    kurve = False

    def zeigen(s: bytes):
        nonlocal tm
        f = zust["font"]
        if f is None:
            raise NichtLesbar("Text ohne Schrift (Tf)")
        n = f["bytes"]
        for k in range(0, len(s) - n + 1, n):
            code = int.from_bytes(s[k:k + n], "big")
            w0 = f["breite"](code)
            tx = (w0 * zust["size"] + zust["tc"] + (zust["tw"] if n == 1 and code == 32 else 0.0)) * zust["th"]
            trm = _mal(tm, ctm)
            x0, y0 = _punkt(trm, 0, zust["rise"])
            x1, _ = _punkt(trm, tx, zust["rise"])
            t = f["text"](code)
            if w0 > 0 and t.strip():
                out.append((min(x0, x1), max(x0, x1), y0, t, round(abs(ctm[0] * ctm[3] - ctm[1] * ctm[2]) ** 0.5, 4)))
            tm = _mal([1, 0, 0, 1, tx, 0], tm)

    for art, wert in _tokens(inhalt):
        if art == "arr":
            if wert == b"[":
                listen.append(liste)
                liste = []
            else:
                fertig, liste = liste, listen.pop()
                (liste if liste is not None else ops).append(fertig)
            continue
        if liste is not None:
            liste.append(wert)
            continue
        if art in ("num", "str", "name", "dict", "hex"):
            ops.append(wert)
            continue
        op = wert.decode("latin1")
        z = [x for x in ops if isinstance(x, float)]
        if op == "q":
            stapel.append(list(ctm))
        elif op == "Q":
            ctm = stapel.pop() if stapel else list(ctm0)
        elif op == "cm" and len(z) >= 6:
            ctm = _mal(z[-6:], ctm)
        elif op == "re" and len(z) >= 4:
            x, y, w, h = z[-4:]
            pfad += [_punkt(ctm, x, y), _punkt(ctm, x + w, y + h)]
        elif op in ("m", "l") and len(z) >= 2:
            pfad.append(_punkt(ctm, z[-2], z[-1]))
        elif op in ("c", "v", "y"):
            kurve = True   # runde Ecken, Ring, Symbole: Kontrollpunkte liegen oft außerhalb, zählen nicht
        elif op in ("f", "F", "f*", "S", "s", "B", "B*", "b", "b*", "n"):
            if pfad and not kurve and op != "n" and formen is not None:   # "n" (oft nach W: Beschneidung) malt nichts
                xs, ys = [q[0] for q in pfad], [q[1] for q in pfad]
                if min(max(xs) - min(xs), max(ys) - min(ys)) <= LINIE_MAX_PT:
                    formen.append((min(xs), max(xs), min(ys), max(ys)))
            pfad, kurve = [], False
        elif op == "BT":
            tm = tlm = [1, 0, 0, 1, 0, 0]
        elif op == "Tf":
            name = next((x for x in reversed(ops) if isinstance(x, bytes) and x.startswith(b"/")), b"/?")[1:].decode("latin1")
            if name not in fonts:
                raise NichtLesbar(f"Schrift /{name} nicht in den Ressourcen")
            if fonts[name] not in schriften:
                schriften[fonts[name]] = schrift_lesen(objs, fonts[name])
            zust["font"], zust["size"] = schriften[fonts[name]], z[-1]
        elif op == "Tc":
            zust["tc"] = z[-1]
        elif op == "Tw":
            zust["tw"] = z[-1]
        elif op == "Tz":
            zust["th"] = z[-1] / 100.0
        elif op == "TL":
            zust["tl"] = z[-1]
        elif op == "Ts":
            zust["rise"] = z[-1]
        elif op == "Tm" and len(z) >= 6:
            tm = tlm = z[-6:]
        elif op in ("Td", "TD") and len(z) >= 2:
            if op == "TD":
                zust["tl"] = -z[-1]
            tm = tlm = _mal([1, 0, 0, 1, z[-2], z[-1]], tlm)
        elif op == "T*":
            tm = tlm = _mal([1, 0, 0, 1, 0, -zust["tl"]], tlm)
        elif op == "Tj":
            zeigen(next(x for x in reversed(ops) if isinstance(x, bytes) and not x.startswith(b"/")))
        elif op in ("'", '"'):
            if op == '"' and len(z) >= 2:
                zust["tw"], zust["tc"] = z[-2], z[-1]
            tm = tlm = _mal([1, 0, 0, 1, 0, -zust["tl"]], tlm)
            zeigen(next(x for x in reversed(ops) if isinstance(x, bytes) and not x.startswith(b"/")))
        elif op == "TJ":
            arr = next((x for x in reversed(ops) if isinstance(x, list)), [])
            for x in arr:
                if isinstance(x, float):
                    tm = _mal([1, 0, 0, 1, -x / 1000.0 * zust["size"] * zust["th"], 0], tm)
                elif isinstance(x, bytes):
                    zeigen(x)
        elif op == "Do":
            name = next((x for x in reversed(ops) if isinstance(x, bytes) and x.startswith(b"/")), b"/?")[1:].decode("latin1")
            nr = xobj.get(name)
            if nr is not None and b"/Form" in objs[nr][:objs[nr].find(b"stream")]:
                f = objs[nr]
                matrix = _zahlen(_block(f, "Matrix", b"[", b"]") or b"1 0 0 1 0 0")
                out += zeichen_lesen(objs, _stream(f), _ressourcen(objs, f) or ressourcen, _mal(matrix, ctm), schriften, tiefe + 1, formen)
        ops = []
    return out


def seiten(objs: dict) -> list:
    """Seiten in Lesereihenfolge (über /Kids ab dem Katalog)."""
    kat = next((o for o in objs.values() if re.search(rb"/Type\s*/Catalog", o)), None)
    if kat is None or _ref(kat, "Pages") is None:
        raise NichtLesbar("kein Katalog mit Seiten")
    out = []

    def ab(nr, erbe):
        o = objs[nr]
        mb = _block(o, "MediaBox", b"[", b"]")
        erbe = {**erbe, **({"mediabox": _zahlen(mb)} if mb else {})}
        if re.search(rb"/Type\s*/Pages\b", o):
            for k in re.findall(rb"(\d+) 0 R", _block(o, "Kids", b"[", b"]") or b""):
                ab(int(k), erbe)
        else:
            out.append((nr, erbe.get("mediabox") or [0, 0, 595.28, 841.89]))
    ab(_ref(kat, "Pages"), {})
    return out


def pruefen(pfad, rand_mm: float = RAND_MM, toleranz: float = TOLERANZ_PT) -> dict:
    """Gibt {"seiten": n, "zeichen": n, "ausserhalb": [...], "formen_ausserhalb": [...], "massstab": [je Seite]} zurück.
    `ausserhalb`: je Seite und Zeile ein Eintrag {"seite", "seite_breite", "links", "rechts", "text"} mit dem Text der
    Zeichen außerhalb. `formen_ausserhalb`: Linien und Flächen über den Rand {"seite", "links", "rechts", "oben", "unten"}."""
    objs = _objekte(Path(pfad).read_bytes())
    schriften: dict = {}
    raus, formen_raus, massstab, n_zeichen = [], [], [], 0
    alle = seiten(objs)
    for snr, (nr, mb) in enumerate(alle, start=1):
        o = objs[nr]
        inhalt_refs = re.findall(rb"(\d+) 0 R", _block(o, "Contents", b"[", b"]") or b"") or (
            [str(_ref(o, "Contents")).encode()] if _ref(o, "Contents") is not None else [])
        inhalt = b"\n".join(_stream(objs[int(r)]) for r in inhalt_refs)
        formen: list = []
        zeichen = zeichen_lesen(objs, inhalt, _ressourcen(objs, o), [1, 0, 0, 1, 0, 0], schriften, formen=formen)
        n_zeichen += len(zeichen)
        haeufig: dict = {}
        for z in zeichen:
            haeufig[z[4]] = haeufig.get(z[4], 0) + 1
        massstab.append(max(haeufig, key=haeufig.get) if haeufig else None)   # Maßstab der meisten Zeichen
        links, rechts = mb[0] + rand_mm * MM - toleranz, mb[2] - rand_mm * MM + toleranz
        for x0, x1, y0, y1 in formen:
            if (x0 < links or x1 > rechts) and x1 - x0 > 0.01:
                formen_raus.append({"seite": snr, "links": round(x0, 1), "rechts": round(x1, 1), "oben": round(y1, 1), "unten": round(y0, 1)})
        zeilen: dict = {}
        for x0, x1, y, t, _ in zeichen:
            if x0 < links or x1 > rechts:
                zeilen.setdefault(round(y), []).append((x0, x1, t))
        for y, zz in sorted(zeilen.items(), key=lambda e: -e[0]):
            zz.sort()
            raus.append({"seite": snr, "seite_breite": round(mb[2] - mb[0], 1), "links": round(min(z[0] for z in zz), 1),
                         "rechts": round(max(z[1] for z in zz), 1), "text": "".join(z[2] for z in zz)[:60]})
    return {"seiten": len(alle), "zeichen": n_zeichen, "ausserhalb": raus, "formen_ausserhalb": formen_raus, "massstab": massstab}


def verkleinert(e: dict) -> list:
    """Seiten, auf denen Chrome den Inhalt verkleinert hat: [(seite, massstab)]."""
    return [(i + 1, m) for i, m in enumerate(e["massstab"]) if m is not None and m < MASSSTAB - 0.005]


def ok(e: dict) -> bool:
    return not (e["ausserhalb"] or e["formen_ausserhalb"] or verkleinert(e))


def main(argv: list) -> int:
    if not argv:
        print(__doc__.strip().splitlines()[-1])
        return 2
    code = 0
    for p in argv:
        try:
            e = pruefen(p)
        except (NichtLesbar, OSError, zlib.error, KeyError, ValueError, IndexError) as x:
            print(f"{p}: nicht lesbar ({x})")
            code = max(code, 2)
            continue
        klein = verkleinert(e)
        if e["ausserhalb"] or e["formen_ausserhalb"] or klein:
            code = max(code, 1)
            print(f"{p}: NICHT im Rand ({e['seiten']} Seiten, {e['zeichen']} Zeichen): {len(e['ausserhalb'])} Textzeilen, "
                  f"{len(e['formen_ausserhalb'])} Linien oder Flächen außerhalb, {len(klein)} Seiten mit verkleinerter Schrift")
            for r in e["ausserhalb"][:30]:
                print(f"  Seite {r['seite']}: Text x {r['links']} bis {r['rechts']} pt (Seite {r['seite_breite']} pt): {r['text']!r}")
            for r in e["formen_ausserhalb"][:30]:
                print(f"  Seite {r['seite']}: Linie oder Fläche x {r['links']} bis {r['rechts']} pt")
            for s, m in klein:
                print(f"  Seite {s}: von Chrome auf {round(m / MASSSTAB * 100)} % verkleinert (etwas ist zu breit für die Seite)")
        else:
            print(f"{p}: alles im Rand ({e['seiten']} Seiten, {e['zeichen']} Zeichen, Maßstab 100 %)")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
