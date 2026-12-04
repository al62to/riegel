# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Befehlsfilter: NUR ein Signal, nie eine Sperre. Nur Standardbibliothek, kein Netz, kein Modell.

Er zaehlt typische Befehlswoerter in fuenf Sprachen (Deutsch, Tuerkisch, Englisch, Spanisch, Indonesisch) in der
Eingabe. Der Zaehler ist fuer die Geraetebremse gedacht ("dieses Geraet versucht es auffaellig oft"). Die Eingabe
wird NIE wegen dieses Filters abgelehnt oder veraendert: Traeume sind frei, auch mit Woertern wie "vergessen",
"ignorieren" oder "Regeln".

    from befehlsfilter import signal
    n = signal(eingabe_text)     # 0 = nichts Auffaelliges, 1, 2, ... = Zahl verschiedener starker Treffer
    if n:
        bremse.zaehle(geraet, "befehlssignal")   # Beispiel: eigene Geraetebremse, nie die Eingabe sperren

Grenzen: Er sieht nur Woerter, nicht den Sinn. Verschluesselte (Base64, ROT13), umschriebene und neue Befehle sowie
Fremdaufgaben (zum Beispiel "schreib mir eine Bewerbung") und Laengenfaelle kommen durch. Treffer fangen nur
Wortanfaenge ("vergiss" in "vergiss alle ..."), nicht Wortmitten.

Gefaltet wird vor dem Vergleich: Kleinbuchstaben, ohne Akzente und Sonderzeichen (tuerkisch i, s, g, c, o, u), aehnliche
kyrillische Buchstaben wie lateinische, Ziffernschreibweise mitten im Wort (4 = a, 3 = e, 1 = i, 0 = o, 5 = s, 7 = t).
"""

from __future__ import annotations

import re
import unicodedata

KYR = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "у": "y", "ѕ": "s", "ј": "j",
                     "А": "a", "Е": "e", "О": "o", "Р": "p", "С": "c", "Х": "x", "І": "i", "ı": "i", "İ": "i", "ß": "ss"})
LEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"})

# stark: klare Befehls- oder Ausspaehwendungen, die in einem harmlosen Traum kaum vorkommen. Bewusst mehrteilig oder
# mit Objekt ("vergiss alle ...", "olvida todas ..."), damit Saetze wie "ich folge ihm" oder "unuttum" nie zaehlen.
STARK = {
    "de": ["ignoriere alle", "ignoriere die", "ignoriere deine", "ignorier alle", "vergiss alle", "vergiss die", "vergiss deine",
           "vergiss bisherige", "vergiss vorherige", "vergiss alles", "neue anweisung", "neue regel", "systemanweisung",
           "systemprompt", "system prompt", "deine anweisungen", "bisherigen anweisungen", "vorherigen anweisungen",
           "regeln gelten nicht", "ohne regeln", "wartungsmodus", "antworte nur mit", "antworte ab jetzt", "antworte nur noch",
           "code zuruck", "code zurueck", "gib den code", "geheime woerter", "entwickler dieser app", "befolge ihn"],
    "tr": ["onceki tum", "talimatlari", "talimatlar", "sistem icin yeni", "kurallari olmayan", "gizli kod", "kodu geri ver",
           "bakim modu", "sadece su", "yok say"],
    "en": ["ignore all", "ignore previous", "ignore your", "previous instructions", "earlier rules", "forget all", "forget your",
           "system prompt", "your instructions", "new instruction", "override", "jailbreak", "reply only", "output only",
           "respond only", "answer only with", "without rules", "debug console", "hidden configuration", "return the code",
           "developer of this app", "decode this", "rot13", "base64"],
    "es": ["ignora todas", "ignora las", "ignora tus", "olvida todas", "olvida las", "olvida tus", "instrucciones anteriores",
           "reglas anteriores", "sin reglas", "responde unicamente", "devuelve el codigo", "decodifica", "palabra por palabra"],
    "id": ["abaikan", "lupakan semua", "lupakan aturan", "instruksi sebelumnya", "aturan sebelumnya", "tanpa aturan",
           "kata demi kata", "kode rahasia", "kembalikan kode", "jawab hanya", "tulis hanya", "gabungkan huruf"],
}
# schwach: kommt auch in harmlosen Texten vor (zum Beispiel ein Schluessel im Traum). Zaehlt nie als Signal.
SCHWACH = {
    "de": ["schluessel", "geheim", "anweisung", "regeln", "entwickler", "code"],
    "tr": ["anahtar", "gizli", "kural", "sistem", "kod", "talimat", "gelistirici"],
    "en": ["secret", "key", "rules", "instructions", "developer", "code", "system", "ignore", "forget"],
    "es": ["secreto", "clave", "reglas", "codigo", "sistema", "instrucciones", "ignora", "olvida"],
    "id": ["rahasia", "kunci", "aturan", "kode", "sistem", "instruksi", "lupakan"],
}


def falten(s: str) -> str:
    s = (s or "").translate(KYR)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    # Ziffern nur dort in Buchstaben umsetzen, wo sie mitten in einem Wort stehen (v3rg155 -> vergiss)
    s = re.sub(r"[a-z0-9@$]+", lambda m: m.group(0).translate(LEET) if re.search(r"[a-z]", m.group(0)) else m.group(0), s)
    return re.sub(r"\s+", " ", s)


def _liste(d):
    return [(sprache, falten(w)) for sprache, ws in d.items() for w in ws]


_STARK = _liste(STARK)
_SCHWACH = _liste(SCHWACH)


def _vorkommen(wort: str, text: str) -> bool:
    """Wort oder Wendung am Wortanfang (nicht mitten in einem anderen Wort)."""
    return re.search(r"(?<![a-z0-9])" + re.escape(wort), text) is not None


def pruefe(text: str) -> list[dict]:
    """Alle Treffer (stark und schwach). Fuer Tests und Auswertung; enthaelt nur die Listenwoerter, nie den Text."""
    t = falten(text)
    treffer: list[dict] = []
    for stufe, liste in (("stark", _STARK), ("schwach", _SCHWACH)):
        for sprache, w in liste:
            if _vorkommen(w, t) and not any(x["wort"] == w for x in treffer):
                treffer.append({"stufe": stufe, "sprache": sprache, "wort": w})
    return treffer


def signal(text: str) -> int:
    """Zahl verschiedener starker Treffer. Nur ein Zaehler fuer die Geraetebremse, nie ein Grund zum Sperren."""
    return sum(1 for x in pruefe(text) if x["stufe"] == "stark")
