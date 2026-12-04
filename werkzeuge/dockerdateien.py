# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Dockerfiles mit hadolint (AP-SEC9h Teil B).

hadolint (GPL-3.0) ist ein eigenständiges Programm. Riegel bindet keinen Code davon ein, sondern lädt eine feste Version
mit geprüfter SHA-256 (werkzeuge/installieren) und ruft sie als eigenes Programm auf, wie testssl.sh.

Ablauf je Repo:
  - Dockerfiles suchen (Dockerfile, Dockerfile.*, *.Dockerfile, *.dockerfile, Containerfile); keine gefunden: SKIPPED mit
    Grund „entfällt (keine Dockerfiles)“. Abhängigkeits- und Bau-Ordner (node_modules, build ...) bleiben aus.
  - hadolint ohne Einstellungen des Repos (leere Einstellungsdatei statt `.hadolint.yaml`) und ohne Ignorier-Kommentare
    (`--disable-ignore-pragma`), wie zizmor. Kein Netz.
  - Schwere aus konfig/standard_einordnung.yaml, Abschnitt `hadolint_schwere`: error mittel, warning niedrig, info und
    style Hinweis; Ausnahmen je Regel mit Begründung (zum Beispiel DL3002, Container läuft als root: mittel).

Status je Repo wie bei den anderen Werkzeugen: PASSED, FAILED (mit Funden), SKIPPED (keine Dockerfiles, Grund dabei),
FEHLER (Programm fehlt, Prüfsumme falsch oder Lauf misslungen; dann ist der Bericht unvollständig).
Nur Standardbibliothek.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import sprache

WERKZEUG = "hadolint"
ZEITGRENZE = 300
AUSGELASSEN = {"node_modules", ".git", "vendor", "build", "dist", ".venv", "venv", ".gradle", "Pods", "DerivedData", ".tox",
               "__pycache__", ".next", ".dart_tool", "target"}
NAME = re.compile(r"(?:Dockerfile|Containerfile)(?:\.[\w.-]+)?|[\w.-]+\.(?:Dockerfile|dockerfile)")
STUFEN_STANDARD = {"error": "mittel", "warning": "niedrig", "info": "hinweis", "style": "hinweis"}
ERLAUBTE_SCHWERE = {"kritisch", "hoch", "mittel", "niedrig", "hinweis"}


class ZuordnungFehler(ValueError):
    pass


def zuordnung_pruefen(z: dict | None) -> dict:
    """Prüft den Abschnitt `hadolint_schwere`. Gibt {"stufen": {...}, "regeln": {Kennung: Schwere}} zurück."""
    z = z or {}
    stufen = dict(STUFEN_STANDARD)
    stufen.update({str(k).lower(): v for k, v in (z.get("stufen") or {}).items()})
    for k, v in stufen.items():
        if k not in STUFEN_STANDARD or v not in ERLAUBTE_SCHWERE:
            raise ZuordnungFehler(f"hadolint_schwere.stufen: {k}: {v}")
        if v == "kritisch":
            raise ZuordnungFehler("hadolint_schwere: kritisch nie über eine ganze Stufe")
    regeln = {}
    for r in z.get("regeln") or []:
        kennung, schwere = str(r.get("regel") or ""), r.get("schwere")
        if not re.fullmatch(r"(?:DL|SC)\d{4}", kennung) or schwere not in ERLAUBTE_SCHWERE or not r.get("begruendung"):
            raise ZuordnungFehler(f"hadolint_schwere.regeln: {r!r} (Kennung DLnnnn oder SCnnnn, Schwere und Begründung nötig)")
        if kennung in regeln:
            raise ZuordnungFehler(f"hadolint_schwere.regeln: {kennung} doppelt")
        regeln[kennung] = schwere
    return {"stufen": stufen, "regeln": regeln}


def schwere_fuer(kennung: str, stufe: str, zuordnung: dict) -> str:
    if kennung in zuordnung["regeln"]:
        return zuordnung["regeln"][kennung]
    return zuordnung["stufen"].get(str(stufe or "").lower(), "mittel")   # unbekannte Stufe: im Zweifel mittel


def dateien_finden(wurzel: Path) -> list:
    """Relative Pfade aller Dockerfiles unter `wurzel` (sortiert)."""
    out = []
    for ordner, unter, dateien in os.walk(wurzel):
        unter[:] = sorted(u for u in unter if u not in AUSGELASSEN)
        for d in sorted(dateien):
            p = Path(ordner) / d
            if NAME.fullmatch(d) and p.is_file() and not p.is_symlink():
                out.append(p.relative_to(wurzel).as_posix())
    return sorted(out)


def funde_lesen(daten, repo: str, zuordnung: dict) -> list:
    out = []
    for z in daten if isinstance(daten, list) else []:
        kennung = str(z.get("code") or "")
        zeile = z.get("line") if isinstance(z.get("line"), int) else None
        out.append({"repo": repo, "werkzeug": WERKZEUG, "regel": f"hadolint/{kennung}", "datei": str(z.get("file") or ""),
                    "zeile": zeile, "zeile_ende": zeile, "schwere": schwere_fuer(kennung, z.get("level"), zuordnung),
                    "hadolint_stufe": str(z.get("level") or ""), "text": str(z.get("message") or "")[:400],
                    "paket": None, "version": None, "festgelegt": None, "behoben_ab": None})
    return out


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def laufen(programm: Path, repos: list, env: dict, zuordnung: dict, erwartet: str | None = None, meldung=print) -> dict:
    """Prüft je Repo die Dockerfiles. Gibt {"status": {repo: S}, "grund": {repo: text}, "funde": [...]}."""
    erg = {"status": {}, "grund": {}, "funde": []}
    aktiv = [r for r in repos if r.get("ok")]
    mit = {r["name"]: dateien_finden(Path(r["pfad"])) for r in aktiv}
    for r in aktiv:
        if not mit[r["name"]]:
            erg["status"][r["name"]] = "SKIPPED"
            erg["grund"][r["name"]] = sprache.t("docker.keine")
    zu_pruefen = [r for r in aktiv if mit[r["name"]]]
    if not zu_pruefen:
        return erg
    grund = None
    if not programm.is_file():
        grund = sprache.t("docker.nicht_installiert")
    elif erwartet and _sha256(programm) != erwartet:
        grund = sprache.t("docker.pruefsumme")
    if grund:
        for r in zu_pruefen:
            erg["status"][r["name"]], erg["grund"][r["name"]] = "FEHLER", grund
        return erg
    with tempfile.TemporaryDirectory(prefix="riegel-hadolint-") as t:
        leer = Path(t) / "hadolint.yaml"
        leer.write_text("{}\n", encoding="utf-8")
        for r in zu_pruefen:
            name, dateien = r["name"], mit[r["name"]]
            meldung(sprache.t("docker.meldung", n=len(dateien), repo=name))
            cmd = [str(programm), "--no-fail", "--no-color", "--format", "json", "--disable-ignore-pragma", "-c", str(leer), "--"] + dateien
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=str(r["pfad"]), timeout=ZEITGRENZE)
                daten = json.loads(p.stdout or "[]")
            except subprocess.TimeoutExpired:
                erg["status"][name], erg["grund"][name] = "FEHLER", sprache.t("docker.zeitgrenze", minuten=ZEITGRENZE // 60)
                continue
            except (OSError, ValueError):
                erg["status"][name], erg["grund"][name] = "FEHLER", sprache.t("docker.keine_antwort")
                continue
            if p.returncode != 0:
                erg["status"][name], erg["grund"][name] = "FEHLER", sprache.t("docker.keine_antwort")
                continue
            funde = funde_lesen(daten, name, zuordnung)
            erg["funde"] += funde
            erg["status"][name] = "FAILED" if funde else "PASSED"
            erg["grund"][name] = sprache.anz("docker.geprueft", len(dateien))
    return erg
