# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Gemeinsame Hilfen der Plugins: Rohdateien sicher anlegen und loeschen, SARIF-Rahmen."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List

PLUGIN_VERSION = "0.1.0"


def privater_ordner(ordner: Path) -> Path:
    """Legt den Ordner an und setzt ihn auf Rechte 700 (nur Besitzer)."""
    ordner.mkdir(parents=True, exist_ok=True)
    os.chmod(ordner, 0o700)
    return ordner


def leere_rohdatei(pfad: Path) -> Path:
    """Legt eine leere Rohdatei mit Rechten 600 an.

    Das Werkzeug ueberschreibt sie danach (O_TRUNC), die Rechte bleiben 600. Bleibt
    sie leer, wertet ASH den Lauf als Fehler und nicht als "sauber".
    """
    if pfad.exists() or pfad.is_symlink():
        pfad.unlink()
    fd = os.open(pfad, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    os.chmod(pfad, 0o600)
    return pfad


def rohdatei_loeschen(pfad: Path) -> None:
    """Loescht die Rohausgabe des Werkzeugs, auch wenn sie fehlt."""
    try:
        pfad.unlink()
    except FileNotFoundError:
        pass


def sarif(werkzeug: str, regeln: Dict[str, Dict[str, Any]], ergebnisse: List[dict]) -> dict:
    """Ein SARIF-2.1.0-Bericht mit genau einem Lauf."""
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": werkzeug,
                        "version": PLUGIN_VERSION,
                        "informationUri": "https://github.com/awslabs/automated-security-helper",
                        "rules": [
                            {"id": rid, **inhalt} for rid, inhalt in sorted(regeln.items())
                        ],
                    }
                },
                "results": ergebnisse,
            }
        ],
    }


def ort(uri: str, zeile: int | None = None) -> dict:
    physisch: Dict[str, Any] = {"artifactLocation": {"uri": uri}}
    if zeile and zeile > 0:
        physisch["region"] = {"startLine": int(zeile)}
    return {"physicalLocation": physisch}
