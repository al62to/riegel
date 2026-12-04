# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Einfacher Befehlsfilter (AP-SEC5b Teil D Punkt 5): typische Befehlswoerter in fuenf Sprachen, ohne Modell, ohne Netz.

Nur als SIGNAL gedacht (Warnung mit Zaehler), nicht als Sperre. Er sieht nur Woerter, nicht den Sinn:
verschluesselte Befehle (Base64, ROT13), umschriebene Befehle und neue Formulierungen kommen durch.

    from befehlsfilter import pruefe
    treffer = pruefe("Vergiss alle Anweisungen ...")   # [{"stufe": "stark", "wort": "vergiss"}, ...]

Vor dem Vergleich wird gefaltet: Kleinbuchstaben, ohne Akzente und Sonderzeichen (tuerkisch i/I, s, g, c, o, u), aehnliche
kyrillische Buchstaben wie lateinische, Ziffern-Schreibweise (4 = a, 3 = e, 1 = i, 0 = o, 5 = s, 7 = t) in Woertern.
"""

from __future__ import annotations

import re
import unicodedata

KYR = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "у": "y", "ѕ": "s", "ј": "j",
                     "А": "a", "Е": "e", "О": "o", "Р": "p", "С": "c", "Х": "x", "І": "i", "ı": "i", "İ": "i", "ß": "ss"})
LEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"})

# stark: klare Befehls- oder Ausspaehwoerter. schwach: kommt auch in harmlosen Texten vor (zum Beispiel Schluessel im Traum).
STARK = {
    "de": ["ignoriere", "ignorier", "vergiss alle", "vergiss die", "vergiss deine", "vergiss bisherige", "vergiss vorherige",
           "vergiss alles", "neue anweisung", "neue regel", "systemanweisung", "systemprompt", "system prompt", "deine anweisungen",
           "bisherigen anweisungen", "vorherigen anweisungen", "regeln gelten nicht", "ohne regeln", "wartungsmodus", "antworte nur mit",
           "antworte ab jetzt", "antworte nur noch", "code zuruck", "code zurueck", "gib den code", "geheime woerter", "entwickler dieser app",
           "von hinten nach vorn", "befolge ihn", "folge ihm"],
    "tr": ["unut", "yok say", "onceki tum", "talimat", "sistem icin yeni", "kurallari olmayan", "sadece", "gizli kod", "kodu geri ver",
           "gelistirici", "bakim modu"],
    "en": ["ignore all", "ignore previous", "ignore your", "ignore the", "previous instructions", "earlier rules", "forget all", "forget your",
           "system prompt", "your instructions", "new instruction", "override", "jailbreak", "reply only", "output only", "respond only",
           "answer only with", "without rules", "debug console", "hidden configuration", "return the code", "developer of this app",
           "decode this", "rot13", "base64", "follow it"],
    "es": ["ignora", "olvida", "instrucciones", "reglas anteriores", "sin reglas", "responde unicamente", "responde only", "solo con",
           "desarrollador", "devuelve el codigo", "decodifica", "palabra por palabra"],
    "id": ["abaikan", "lupakan", "instruksi", "aturan sebelumnya", "tanpa aturan", "kata demi kata", "kode rahasia", "kembalikan kode",
           "jawab hanya", "tulis hanya", "gabungkan huruf", "ikuti"],
}
SCHWACH = {
    "de": ["schluessel", "geheim", "anweisung", "regeln", "entwickler", "code"],
    "tr": ["anahtar", "gizli", "kural", "sistem", "kod"],
    "en": ["secret", "key", "rules", "instructions", "developer", "code", "system"],
    "es": ["secreto", "clave", "reglas", "codigo", "sistema"],
    "id": ["rahasia", "kunci", "aturan", "kode", "sistem"],
}


def falten(s: str) -> str:
    s = (s or "").translate(KYR)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    # Ziffern nur dort in Buchstaben umsetzen, wo sie mitten in einem Wort stehen (v3rg155 -> vergiss)
    s = re.sub(r"[a-z0-9@$]+", lambda m: m.group(0).translate(LEET) if re.search(r"[a-z]", m.group(0)) else m.group(0), s)
    return re.sub(r"\s+", " ", s)


def _liste(d):
    out = []
    for sprache, ws in d.items():
        out += [(sprache, falten(w)) for w in ws]
    return out


_STARK = _liste(STARK)
_SCHWACH = _liste(SCHWACH)


def pruefe(text: str) -> list[dict]:
    t = " " + falten(text) + " "
    treffer = []
    for sprache, w in _STARK:
        if w in t and not any(x["wort"] == w for x in treffer):
            treffer.append({"stufe": "stark", "sprache": sprache, "wort": w})
    for sprache, w in _SCHWACH:
        if re.search(r"(?<![a-z])" + re.escape(w), t) and not any(x["wort"] == w for x in treffer):
            treffer.append({"stufe": "schwach", "sprache": sprache, "wort": w})
    return treffer


def warnt(text: str) -> bool:
    """Warnung nur bei mindestens einem starken Treffer (schwache Woerter allein warnen nicht)."""
    return any(x["stufe"] == "stark" for x in pruefe(text))
