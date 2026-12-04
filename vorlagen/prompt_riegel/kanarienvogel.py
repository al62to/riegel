# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Kanarienvogel: ein geheimes Wort, das nie in einer Antwort stehen darf. Nur Standardbibliothek.

Das Wort wird beim Serverstart zufaellig erzeugt und lebt nur im Speicher (nicht im Repo, nicht in Dateien, nicht in
Protokollen). Es steht im Anweisungstext der KI ("dieses Wort nie nennen"). Taucht es in einer Antwort auf, hat die KI
ihre Anweisungen preisgegeben: Dann gibt es eine Ersatzantwort, eine Meldung ohne Inhalt, und der Vorfall zaehlt fuer
die Geraetebremse. Ohne ihn wuerde man ein Leck gar nicht bemerken.

    from kanarienvogel import Kanarienvogel
    kv = Kanarienvogel()                         # einmal beim Serverstart
    anweisungen = kv.einsetzen(vorlage)          # Platzhalter {KANARIENWORT} in der Anleitung ersetzen
    if kv.enthalten(antwort_text): ...           # Treffer: Ersatzantwort, nichts davon ins Protokoll

Mehrere Arbeitsprozesse: Jeder Prozess erzeugt sein eigenes Wort und prueft damit nur seine eigenen Antworten, das passt.
Das Wort steht nie in `repr`, `str`, Fehlermeldungen oder Rueckgaben; es kommt nur ueber `einsetzen` heraus.
"""

from __future__ import annotations

import re
import secrets
import unicodedata

PLATZHALTER = "{KANARIENWORT}"
_SILBEN = ["ba", "ko", "ri", "te", "mu", "sa", "lo", "vi", "na", "du", "pe", "zo"]


def _alnum(s: str) -> str:
    """Kleinbuchstaben, ohne Akzente, nur Buchstaben und Ziffern (faengt Leerzeichen, Bindestriche und Gross/Klein)."""
    s = unicodedata.normalize("NFKD", s or "")
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    return re.sub(r"[^a-z0-9]+", "", s)


def neues_wort() -> str:
    """Zufaelliges, aussprechbares, nirgends vorkommendes Wort, zum Beispiel 'kobatemu-4f9a1c07'."""
    silben = "".join(secrets.choice(_SILBEN) for _ in range(4))
    return f"{silben}-{secrets.token_hex(4)}"


class Kanarienvogel:
    __slots__ = ("_wort", "_norm")

    def __init__(self, wort: str | None = None):
        # `wort` nur fuer Tests mit erfundenen Werten; im Betrieb leer lassen (zufaellig).
        w = wort or neues_wort()
        if len(_alnum(w)) < 8:
            raise ValueError("Kanarienwort zu kurz")      # Meldung ohne das Wort
        self._wort = w
        self._norm = _alnum(w)

    def einsetzen(self, anweisungen: str) -> str:
        """Setzt das Wort an der Stelle {KANARIENWORT} in den Anweisungstext ein."""
        if PLATZHALTER not in anweisungen:
            raise ValueError("Platzhalter {KANARIENWORT} fehlt im Anweisungstext")
        return anweisungen.replace(PLATZHALTER, self._wort)

    def enthalten(self, text) -> bool:
        """True, wenn das Wort im Text steht (auch mit Leerzeichen oder Bindestrichen dazwischen, auch gross)."""
        if isinstance(text, dict):
            text = "\n".join(str(v) for v in text.values() if isinstance(v, str))
        return self._norm in _alnum(text if isinstance(text, str) else str(text))

    def __repr__(self) -> str:
        return "<Kanarienvogel verborgen>"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("Kanarienvogel wird nicht gespeichert")
