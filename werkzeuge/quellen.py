# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Drei Wege hinein (AP-SEC7a): lokaler Ordner, beliebiger Git-Dienst, nur Website oder App.

Dieses Modul kopiert einen lokalen Ordner in die Pruefkopie (nur lesend am Original), prueft
Git-Adressen und legt bei Bedarf eine minimale Einstellungsdatei an. Es enthaelt keine Projektdaten.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import shutil
import stat
from pathlib import Path

import sprache

# Grosse erzeugte Ordner: werden nicht kopiert und im Bericht genannt.
AUSGELASSEN_ORDNER = {"node_modules", "build", ".gradle", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache",
                      ".tox", "dist", "target", "DerivedData", "Pods", ".next", ".nuxt", ".dart_tool", ".idea", ".git"}
GROSSE_DATEI = 25 * 1024 * 1024
SCHLUESSELDATEIEN = (".jks", ".keystore", ".p12", ".pfx")   # Schluesselspeicher: nie kopieren
NAME = re.compile(r"[A-Za-z0-9_.-]+")
PROJEKT = re.compile(r"[a-z0-9][a-z0-9-]*")
GIT_ADRESSE = re.compile(r"(https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9_./~%+-]+|(?:ssh)://[A-Za-z0-9_.@-]+(:\d+)?/[A-Za-z0-9_./~-]+"
                         r"|[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:[A-Za-z0-9_./~-]+|file:///[A-Za-z0-9_./ -]+)")


def adresse_pruefen(adresse: str) -> str:
    """Prueft eine Git-Adresse. Erlaubt: https, ssh (auch scp-Form git@host:pfad) und file:/// (Tests, lokale Ablage).
    Zugangsdaten in der Adresse (https://nutzer:passwort@...) sind verboten. Gibt die Adresse zurueck."""
    a = (adresse or "").strip()
    if not a or a.startswith("-") or not GIT_ADRESSE.fullmatch(a):
        raise ValueError(sprache.t("quellen.adresse_nicht_erlaubt", adresse=repr(adresse)))
    if re.match(r"https://[^/]*@", a):
        raise ValueError(sprache.t("quellen.zugangsdaten"))
    if ".." in a.split("://", 1)[-1].split("/"):
        raise ValueError(sprache.t("quellen.punkte"))
    return a


def name_aus_adresse(adresse: str) -> str:
    n = re.sub(r"\.git$", "", adresse.rstrip("/").replace(":", "/").split("/")[-1]) or "repo"
    n = re.sub(r"[^A-Za-z0-9_.-]", "-", n).lstrip(".-") or "repo"
    return n


def name_aus_ordner(ordner: Path) -> str:
    n = re.sub(r"[^A-Za-z0-9_.-]", "-", Path(ordner).resolve().name).lstrip(".-")
    return n or "ordner"


def projekt_name_pruefen(name: str) -> None:
    if not PROJEKT.fullmatch(name or ""):
        raise ValueError(sprache.t("quellen.projektname"))


def ordner_kopieren(quelle: Path, ziel: Path) -> dict:
    """Kopiert `quelle` nach `ziel`. Am Original wird nichts geaendert. Ausgelassen werden grosse erzeugte
    Ordner, Verknuepfungen, sehr grosse Dateien und Schluesselspeicher; alles steht im Ergebnis."""
    quelle = Path(quelle).resolve()
    if not quelle.is_dir():
        raise ValueError(sprache.t("quellen.ordner_fehlt", pfad=quelle))
    ziel.mkdir(parents=True, exist_ok=True)
    ausgelassen: dict = {}       # Ordnername -> Anzahl
    verknuepfungen = grosse = schluessel = dateien = 0
    grosse_namen, schluessel_namen = [], []
    for wurzel, ordner, files in os.walk(quelle, followlinks=False):
        rel = Path(wurzel).relative_to(quelle)
        bleiben = []
        for d in sorted(ordner):
            p = Path(wurzel) / d
            if p.is_symlink():
                verknuepfungen += 1
            elif d in AUSGELASSEN_ORDNER or d.endswith(".egg-info"):
                ausgelassen[d] = ausgelassen.get(d, 0) + 1
            else:
                bleiben.append(d)
        ordner[:] = bleiben
        (ziel / rel).mkdir(parents=True, exist_ok=True)
        for f in sorted(files):
            p = Path(wurzel) / f
            try:
                st = p.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                verknuepfungen += 1
                continue
            if f.lower().endswith(SCHLUESSELDATEIEN):
                schluessel += 1
                schluessel_namen.append(str(rel / f))
                continue
            if st.st_size > GROSSE_DATEI:
                grosse += 1
                grosse_namen.append(str(rel / f))
                continue
            shutil.copyfile(p, ziel / rel / f)
            dateien += 1
    jetzt = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    return {"dateien": dateien, "ausgelassen_ordner": ausgelassen, "verknuepfungen": verknuepfungen,
            "grosse_dateien": grosse, "grosse_namen": grosse_namen[:10],
            "schluesseldateien": schluessel, "schluessel_namen": schluessel_namen[:10], "zeit": jetzt}


def ordner_text(r: dict) -> list:
    """Saetze fuer den Anhang 'Wie geprueft' zu einem kopierten Ordner (in der gewählten Sprache)."""
    k = r.get("kopie") or {}
    z = [sprache.t("quellen.kopiert", n=k.get("dateien", 0), ordner=r.get("ordner"), zeit=k.get("zeit", "?")[:16].replace("T", " "))]
    if k.get("ausgelassen_ordner"):
        z.append(sprache.t("quellen.ausgelassen", liste=", ".join(f"`{n}` ({c}x)" for n, c in sorted(k["ausgelassen_ordner"].items()))))
    if k.get("grosse_dateien"):
        z.append(sprache.t("quellen.gross", n=k["grosse_dateien"], liste=", ".join(f"`{n}`" for n in k["grosse_namen"][:3])))
    if k.get("schluesseldateien"):
        z.append(sprache.t("quellen.schluessel", n=k["schluesseldateien"]))
    if k.get("verknuepfungen"):
        z.append(sprache.t("quellen.verknuepfungen", n=k["verknuepfungen"]))
    return z


def minimale_konfig(projekt: str, repos: list, websites: list, app: str | None, eigene: bool, heute: str) -> str:
    """Text der minimalen Einstellungsdatei. Keine Schluessel, keine Zugangsdaten."""
    z = [sprache.t("quellen.konfig_kopf", heute=heute), sprache.t("quellen.konfig_hand"),
         f"projekt: {projekt}", f"kurzname: {re.sub(r'[^A-Za-z0-9]', '', projekt.title()) or projekt}",
         f"pl: {_yaml_text(sprache.t('quellen.konfig_pl'))}", "strenge: normal"]
    if repos:
        z.append("repos:")
        for r in repos:
            z.append(f"  - name: {r['name']}")
            for k in ("github", "git", "ordner", "zweig"):
                if r.get(k):
                    z.append(f"    {k}: {_yaml_text(r[k])}")
        z.append("opengrep_regeln: [auto]   " + sprache.t("quellen.konfig_regeln"))
    if websites:
        z.append("websites:")
        z += [f"  - {w}" for w in websites]
        z.append(f"eigene_domains_bestaetigt: {'true' if eigene else 'false'}   " + sprache.t("quellen.konfig_domains"))
    if app:
        z += ["release_bundle:", f"  pfad: {_yaml_text(app)}"]
    return "\n".join(z) + "\n"


def _yaml_text(s: str) -> str:
    s = str(s)
    return s if re.fullmatch(r"[A-Za-z0-9_./@:~-]+", s) else '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def hostnamen_aus(eingaben: list) -> list:
    """Macht aus Eingaben wie https://Beispiel.example/pfad saubere Hostnamen. ValueError bei Ungueltigem."""
    out = []
    for e in eingaben or []:
        h = re.sub(r"^https?://", "", str(e).strip().lower()).split("/")[0].split("?")[0].rstrip(".")
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", h):
            raise ValueError(sprache.t("quellen.hostname", eingabe=repr(e)))
        if h not in out:
            out.append(h)
    return out
