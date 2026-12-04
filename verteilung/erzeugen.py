#!/usr/bin/env python3
# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Erzeugt Skill, Claude-Code-Plugin und Gemini-Erweiterung aus einer einzigen Einstellung .

Der Name steht NUR in verteilung/einstellung.json. Wer ihn aendert, ruft
    python3 verteilung/erzeugen.py
auf; die Dateien und der Ordner skills/<name>/ entstehen neu (alte, von diesem Skript erzeugte Skill-Ordner werden entfernt).
    python3 verteilung/erzeugen.py --pruefen
vergleicht nur, ob die Dateien auf der Platte zur Einstellung passen (Exitcode 1 sonst). Nur Standardbibliothek.

Aufbau, so wie er spaeter in die Wurzel des oeffentlichen Repos kommt (Plugin-Wurzel = Marktplatz-Wurzel = Erweiterungs-Wurzel):
    .claude-plugin/plugin.json          Claude-Code-Plugin
    .claude-plugin/marketplace.json     eigener Marktplatz mit genau diesem Plugin (source "./")
    gemini-extension.json, GEMINI.md    Gemini-CLI-Erweiterung
    skills/<name>/SKILL.md              der Skill (offener Agent-Skills-Standard), von allen dreien benutzt
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

HIER = Path(__file__).resolve().parent
# Im privaten Repo liegen die erzeugten Dateien neben dem Skript (verteilung/). Im oeffentlichen Repo liegt das Skript in
# verteilung/ und die erzeugten Dateien in der Wurzel (dort liegt auch die LICENSE).
WURZEL = HIER.parent if HIER.name == "verteilung" and (HIER.parent / "LICENSE").is_file() else HIER
MARKE = "Erzeugt von verteilung/erzeugen.py"
RESERVIERT_PRAEFIX = ("claude-", "anthropic-", "anthropics-", "cc-plugin-", "claudeai-")
RESERVIERT_NAMEN = {
    "claude-code-marketplace", "claude-code-plugins", "claude-plugins-official", "anthropic-marketplace", "anthropic-plugins",
    "agent-skills", "anthropic-agent-skills", "life-sciences", "knowledge-work-plugins", "claude-for-legal",
    "claude-for-financial-services", "financial-services-plugins", "first-party-plugins", "claude-tag-plugins", "claude-community",
    "claude-plugins-community", "healthcare", "anthropic-plugin-directory", "claude-plugin-directory", "inline", "builtin",
    "skills-dir", "synced", "claude-plugin-test"}


def einstellung_lesen(pfad: Path | None = None) -> dict:
    e = json.loads((pfad or HIER / "einstellung.json").read_text(encoding="utf-8"))
    name = e["name"]
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) or len(name) > 64:
        raise ValueError("name: nur Kleinbuchstaben, Ziffern und einzelne Bindestriche, höchstens 64 Zeichen")
    if name.startswith(RESERVIERT_PRAEFIX) or name in RESERVIERT_NAMEN:
        raise ValueError(f"name {name!r} ist für Anthropic reserviert")
    if e["marktplatz"] in RESERVIERT_NAMEN or e["marktplatz"].startswith(RESERVIERT_PRAEFIX):
        raise ValueError(f"marktplatz {e['marktplatz']!r} ist für Anthropic reserviert")
    return e


def _fuellen(text: str, e: dict) -> str:
    werte = {"NAME": e["name"], "ANZEIGE": e["anzeige"], "VERSION": e["version"], "AUTOR": e["autor"], "LIZENZ": e["lizenz"], "LIZENZ_TEXT": e.get("lizenz_text", e["lizenz"]), "REPO": e["repo"],
              "VAR": e["name"].upper().replace("-", "_")}
    for k, v in werte.items():
        text = text.replace(f"@@{k}@@", v)
    rest = re.findall(r"@@\w+@@", text)
    if rest:
        raise ValueError("nicht ersetzt: " + ", ".join(sorted(set(rest))))
    return text


def _json(d: dict) -> str:
    return json.dumps(d, ensure_ascii=False, indent=2) + "\n"


def dateien(e: dict) -> dict:
    """Relativer Pfad -> Inhalt, alles, was erzeugt wird."""
    n = e["name"]
    plugin = {"name": n, "version": e["version"],
              "description": e["kurz_en"] + ". " + e["kurz_de"] + ".",
              "author": {"name": e["autor"]}, "homepage": f"https://github.com/{e['repo']}",
              "repository": f"https://github.com/{e['repo']}", "license": e["lizenz"],
              "keywords": ["security", "sicherheit", "audit", "secrets", "dependencies", "skill"]}
    if e.get("symbol"):   # AP-SEC9f Teil A5: Feld `icon` (nur plugin.json; Marktplatz und Gemini kennen kein Symbol)
        plugin["icon"] = e["symbol"]
    markt = {"name": e["marktplatz"], "description": e["kurz_en"], "owner": {"name": e["autor"]},
             "plugins": [{"name": n, "source": "./", "description": e["kurz_en"], "version": e["version"],
                          "category": "security", "tags": ["security", "audit"], "license": e["lizenz"]}]}
    # AP-SEC9h: gemini-extension.json hat kein Feld fuer die Lizenz; die Galerie liest die LICENSE im Repo.
    gemini = {"name": n, "version": e["version"], "description": e["kurz_en"], "contextFileName": "GEMINI.md"}
    return {
        ".claude-plugin/plugin.json": _json(plugin),
        ".claude-plugin/marketplace.json": _json(markt),
        "gemini-extension.json": _json(gemini),
        "GEMINI.md": _fuellen((HIER / "vorlagen" / "GEMINI.md.tpl").read_text(encoding="utf-8"), e),
        f"skills/{n}/SKILL.md": _fuellen((HIER / "vorlagen" / "SKILL.md.tpl").read_text(encoding="utf-8"), e),
    }


def alte_skill_ordner(e: dict) -> list:
    out = []
    sk = WURZEL / "skills"
    for d in sorted(sk.iterdir()) if sk.is_dir() else []:
        f = d / "SKILL.md"
        if d.is_dir() and d.name != e["name"] and f.is_file() and MARKE in f.read_text(encoding="utf-8"):
            out.append(d)
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    e = einstellung_lesen()
    soll = dateien(e)
    if "--pruefen" in argv:
        fehler = [p for p, t in soll.items() if not (WURZEL / p).is_file() or (WURZEL / p).read_text(encoding="utf-8") != t]
        fehler += [f"{d.relative_to(WURZEL)} (alter Name)" for d in alte_skill_ordner(e)]
        for p in fehler:
            print("passt nicht zur Einstellung:", p)
        print("OK" if not fehler else "Bitte `python3 verteilung/erzeugen.py` ausführen.")
        return 1 if fehler else 0
    for d in alte_skill_ordner(e):
        shutil.rmtree(d)
    for p, t in soll.items():
        z = WURZEL / p
        z.parent.mkdir(parents=True, exist_ok=True)
        z.write_text(t, encoding="utf-8")
        print("geschrieben:", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
