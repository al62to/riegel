# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Echtheitsprüfung der App (Baustein 10, AP-SEC9b Teil C3): nur Muster im Quelltext, ohne KI, ohne Netz.

Sucht in den Prüfkopien
- ob es App-Code gibt (Android: AndroidManifest.xml oder Kotlin/Java unter src/main; iPhone: .swift, .xcodeproj),
- ob die App Play Integrity (Android) bzw. App Attest (iPhone) benutzt ("in der App vorhanden"),
- ob der Server-Code das Ergebnis prüft ("vom Server verlangt").

Ehrlich: Ein Treffer heißt nur, dass das Muster vorkommt; ob die Prüfung wirklich jede teure Anfrage schützt,
kann nur ein Mensch oder eine KI beim Lesen des Codes beurteilen. Standardbibliothek und werkzeuge/sprache
(Nutzertexte aus texte.echtheit; der Zustand „geprüft“/„nicht vorhanden“ bleibt ein Kennwert).
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent.parent.parent / "werkzeuge") not in sys.path:
    sys.path.append(str(Path(__file__).resolve().parent.parent.parent / "werkzeuge"))   # sprache (AP-SEC9e)
import sprache  # noqa: E402

AUSGELASSEN = {".git", "node_modules", "build", "dist", ".gradle", "venv", ".venv", "__pycache__", "Pods", "vendor",
               "DerivedData", ".build", "test", "tests", "androidTest", "fixtures"}
MAX_DATEI = 1_000_000

APP_ANDROID = re.compile(r"com\.google\.android\.play\.core\.integrity|IntegrityManagerFactory|StandardIntegrityManager|"
                         r"requestIntegrityToken|com\.google\.android\.play:integrity|PlayIntegrityAppCheckProviderFactory")
APP_IOS = re.compile(r"DCAppAttestService|\.attestKey\s*\(|\.generateAssertion\s*\(|AppAttestProvider|AppCheckProviderFactory")
SERVER = {
    "android": re.compile(r"decodeIntegrityToken|playintegrity\.googleapis\.com|playintegrity\b|verify_?integrity_?token|"
                          r"\bappCheck\(\)\.verifyToken|app_check\.verify_token|X-Firebase-AppCheck", re.I),
    "ios": re.compile(r"app_?attest|appattest|attestation_?object|verify_?assertion|\bappCheck\(\)\.verifyToken|"
                      r"app_check\.verify_token|X-Firebase-AppCheck", re.I),
}
SERVER_ENDUNGEN = {".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rb", ".php", ".rs"}
APP_ENDUNGEN = {".kt", ".java", ".swift", ".m", ".mm", ".gradle", ".kts", ".toml", ".dart"}


def _t(schluessel: str, /, **werte) -> str:
    return sprache.t("echtheit." + schluessel, **werte)


def _dateien(wurzel: Path):
    for ordner, unter, dateien in os.walk(wurzel):
        unter[:] = sorted(u for u in unter if u not in AUSGELASSEN and not u.startswith("."))
        for d in sorted(dateien):
            yield Path(ordner) / d


def _ist_server(rel: str) -> bool:
    teile = rel.lower().split("/")
    endung = Path(rel).suffix.lower()
    if endung in SERVER_ENDUNGEN:
        return True
    return endung in (".kt", ".java") and any(t in ("server", "backend", "api", "functions") for t in teile)


def suchen(repos: list) -> dict:
    """repos: Liste von {"name", "ok", "pfad"}. Gibt {"hat_android", "hat_ios", "app": {android: [orte], ios: [orte]},
    "server": {android: [orte], ios: [orte]}} zurück; Orte als "repo/datei:zeile"."""
    erg = {"hat_android": False, "hat_ios": False, "hat_server": False, "app": {"android": [], "ios": []}, "server": {"android": [], "ios": []}}
    for r in repos:
        if not r.get("ok") or not r.get("pfad"):
            continue
        wurzel = Path(r["pfad"])
        for p in _dateien(wurzel):
            rel = p.relative_to(wurzel).as_posix()
            n = p.name
            if n == "AndroidManifest.xml" or ("/src/main/" in "/" + rel and p.suffix in (".kt", ".java")):
                erg["hat_android"] = True
            if p.suffix == ".swift" or n == "project.pbxproj":
                erg["hat_ios"] = True
            endung = p.suffix.lower()
            if endung not in APP_ENDUNGEN | SERVER_ENDUNGEN:
                continue
            try:
                if p.stat().st_size > MAX_DATEI:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            server = _ist_server(rel)
            erg["hat_server"] = erg["hat_server"] or server
            for plat, muster in (("android", APP_ANDROID), ("ios", APP_IOS)):
                if not server:
                    m = muster.search(text)
                    if m:
                        erg["app"][plat].append(f"{r['name']}/{rel}:{text.count(chr(10), 0, m.start()) + 1}")
            if server:
                for plat, muster in SERVER.items():
                    m = muster.search(text)
                    if m:
                        erg["server"][plat].append(f"{r['name']}/{rel}:{text.count(chr(10), 0, m.start()) + 1}")
    return erg


def bewerten(erg: dict, hat_server_code: bool) -> dict:
    """Ergebnis für Übersicht und Hinweis: {"zustand", "text", "fehlt": [..], "zeilen": [..]}.
    zustand: "geprüft" oder "nicht vorhanden" (kein App-Code)."""
    plats = [p for p in ("android", "ios") if erg.get("hat_" + p)]
    if not plats:
        return {"zustand": "nicht vorhanden", "text": _t("kein_app_code"), "fehlt": [], "zeilen": []}
    name = {"android": ("Android", "Play Integrity"), "ios": ("iPhone", "App Attest")}
    teile, fehlt, zeilen = [], [], []
    for p in plats:
        plat, dienst = name[p]
        in_app = erg["app"][p]
        vom_server = erg["server"][p]
        a = _t("in_app", ort=in_app[0]) if in_app else _t("nicht_in_app")
        s = (_t("vom_server", ort=vom_server[0]) if vom_server else
             (_t("nicht_vom_server") if hat_server_code else _t("server_nicht_im_umfang")))
        teile.append(f"{plat}: {dienst} {a}; {s}")
        zeilen.append((_t("z_echtheit", plattform=plat, dienst=dienst), f"{a}; {s}"))
        if not in_app:
            fehlt.append(_t("fehlt_in_app", plattform=plat, dienst=dienst))
        elif not vom_server:
            fehlt.append(_t("fehlt_server" if hat_server_code else "fehlt_server_ungeprueft", plattform=plat, dienst=dienst))
    return {"zustand": "geprüft", "text": _t("text", teile="; ".join(teile)), "fehlt": fehlt, "zeilen": zeilen}
