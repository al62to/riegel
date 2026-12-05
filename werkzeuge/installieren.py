# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Richtet das Sicherheits-Werkzeug mit einem Befehl ein (AP-SEC8a). Nur Standardbibliothek.

Aufruf:  werkzeuge/installieren            (einrichten oder Vorhandenes prüfen)
         werkzeuge/deinstallieren          (nur den eigenen Benutzerordner entfernen)

Was passiert:
 1. Voraussetzungen prüfen (Python 3.10 oder neuer mit venv, git, freier Platz) und in einfacher Sprache sagen,
    was fehlt und wie man es bekommt.
 2. Betriebssystem und Prozessor erkennen (macOS und Linux, arm64 und x86_64) und die passenden Dateien der
    festen Versionen aus werkzeuge/pruefsummen_alle.txt laden. Jede Datei wird gegen ihre Prüfsumme geprüft;
    bei Abweichung Abbruch, die Datei wird gelöscht und nicht benutzt.
 3. ASH und GuardDog in eigenen Python-Umgebungen einrichten (alle Abhängigkeiten mit Hash gesperrt,
    nur fertige Pakete, keine Bau-Skripte fremder Pakete). Ist nur ein Python über 3.13 da, wird dafür ein festes
    Python 3.13 von GitHub geladen (python-build-standalone, Prüfsumme), nur in den eigenen Benutzerordner.
 4. Alles liegt in einem eigenen Benutzerordner (Standard ~/.sicherheit-werkzeug, oder $SICHERHEIT_HOME).
    Kein sudo, nichts in Systemordnern, nichts an vorhandenen Programmen geändert.
 5. Ein zweiter Aufruf erkennt Vorhandenes und prüft nur die Prüfsummen (lädt nichts neu, wenn alles stimmt).

Windows: nur über WSL2 (Linux unter Windows); dort gilt der Linux-Weg unverändert.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))   # eigenes Modul regelsaetze (nur Standardbibliothek beim Import)
import regelsaetze  # noqa: E402  (freie Regelsätze für Opengrep, AP-SEC9g)
LISTE = HIER / "pruefsummen_alle.txt"
ANFORDERUNGEN = HIER / "anforderungen"
ERLAUBTE_QUELLE = "https://github.com/"
PYTHON_MIN = (3, 10)   # keine obere Grenze (AP-SEC11c): der Installer braucht nur die Standardbibliothek
PYTHON_REIHENFOLGE = ["3.13", "3.12", "3.11", "3.10", "3.14"]   # bevorzugt: 3.13 (getestet), dann 3.12 bis 3.10, dann 3.14; neuere zuletzt
# Höchste Version, für die alle gesperrten Pakete der Werkzeug-Umgebungen fertig gibt (GuardDog: pygit2, yara-python).
# Ist nur ein neueres Python da, lädt installieren ein festes Python 3.13 (Liste: Name python) nur für diese Umgebungen.
WERKZEUG_PYTHON_MAX = (3, 13)
PYTHON_ORDNER = "python-3.13"
PLATZ_MIN = 3 * 1024 ** 3
MARKE = "installiert.json"
WERKZEUGE_BIN = ("betterleaks", "osv-scanner", "zizmor", "opengrep", "hadolint")   # hadolint: AP-SEC9h, GPL-3.0, nur als eigenes Programm


class Abbruch(Exception):
    """Klare Meldung für den Menschen; code 2 = Voraussetzung fehlt, 3 = Prüfsumme, 4 = sonst."""

    def __init__(self, text: str, code: int = 4):
        super().__init__(text)
        self.code = code


def say(text: str = "") -> None:
    print(text, flush=True)


# ---------------------------------------------------------------- Plattform und Liste

def plattform() -> str:
    if sys.platform.startswith("win"):
        raise Abbruch("Windows wird in Version 0.1 nur über WSL2 unterstützt (Linux unter Windows).\n"
                      "  So geht es: PowerShell als Administrator öffnen, `wsl --install -d Ubuntu` eingeben, neu starten,\n"
                      "  dann in der Ubuntu-Eingabeaufforderung dieses Werkzeug genauso einrichten wie unter Linux.", 2)
    if sys.platform == "darwin":
        os_name = "darwin"
    elif sys.platform.startswith("linux"):
        os_name = "linux"
    else:
        raise Abbruch(f"Dieses Betriebssystem ({sys.platform}) wird nicht unterstützt. Unterstützt: macOS und Linux.", 2)
    m = platform.machine().lower()
    if m in ("arm64", "aarch64"):
        cpu = "arm64"
    elif m in ("x86_64", "amd64"):
        cpu = "x86_64"
    else:
        raise Abbruch(f"Dieser Prozessor ({m}) wird nicht unterstützt. Unterstützt: arm64 und x86_64.", 2)
    return f"{os_name}-{cpu}"


def liste_lesen(pfad: Path) -> list:
    if not pfad.is_file():
        raise Abbruch(f"Die Liste der Prüfsummen fehlt: {pfad}. Das Werkzeug ist unvollständig.", 3)
    out = []
    for z in pfad.read_text(encoding="utf-8").splitlines():
        if not z.strip() or z.startswith("#"):
            continue
        t = [x.strip() for x in z.split("|")]
        if len(t) < 7:
            raise Abbruch(f"Die Liste der Prüfsummen ist beschädigt (Zeile: {z[:60]})", 3)
        out.append(dict(summe=t[0], name=t[1], version=t[2], plattform=t[3], art=t[4], quelle=t[5], ziel=t[6]))
    return out


def finden(liste: list, name: str, art: str, plat: str) -> dict:
    for e in liste:
        if e["name"] == name and e["art"] == art and e["plattform"] in (plat, "alle"):
            return e
    raise Abbruch(f"In der Liste der Prüfsummen fehlt: {name} ({art}) für {plat}. Diese Plattform wird für {name} nicht angeboten.", 2)


def sha256_datei(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- Voraussetzungen

def python_finden() -> tuple:
    """Gibt (Pfad, Version) eines passenden Python zurück oder (None, Hinweis)."""
    kandidaten = [f"python{v}" for v in PYTHON_REIHENFOLGE] + ["python3", "python"]
    kandidaten_pfade = []
    for k in kandidaten:
        p = shutil.which(k)
        if p and p not in kandidaten_pfade:
            kandidaten_pfade.append(p)
    # Alle python3.N im PATH, auch neuere Versionen (ohne feste Liste, AP-SEC11c)
    for ordner in os.environ.get("PATH", "").split(os.pathsep):
        try:
            namen = sorted(os.listdir(ordner or "."))
        except OSError:
            continue
        for n in namen:
            if re.fullmatch(r"python3\.\d+", n):
                p = shutil.which(n, path=ordner or ".")
                if p and p not in kandidaten_pfade:
                    kandidaten_pfade.append(p)
    if sys.executable and sys.executable not in kandidaten_pfade:
        kandidaten_pfade.append(sys.executable)
    zu_alt = []
    ohne_venv = []
    beste = None
    for p in kandidaten_pfade:
        r = subprocess.run([p, "-c", "import sys;print('%d.%d'%sys.version_info[:2])"], capture_output=True, text=True)
        if r.returncode != 0:
            continue
        v = tuple(int(x) for x in r.stdout.strip().split("."))
        if v < PYTHON_MIN:
            zu_alt.append(f"{p} ist Version {v[0]}.{v[1]}")
            continue
        if subprocess.run([p, "-c", "import venv, ensurepip"], capture_output=True).returncode != 0:
            ohne_venv.append(p)
            continue
        rang = PYTHON_REIHENFOLGE.index(f"{v[0]}.{v[1]}") if f"{v[0]}.{v[1]}" in PYTHON_REIHENFOLGE else 99
        if beste is None or rang < beste[0]:
            beste = (rang, p, f"{v[0]}.{v[1]}")
    if beste:
        return beste[1], beste[2]
    if ohne_venv:
        return None, (f"Python ist da ({ohne_venv[0]}), aber ohne das Zusatzpaket „venv“.\n"
                      "  Linux (Ubuntu, Debian): `sudo apt install python3-venv` (ein Administrator muss das einmal tun).")
    return None, ("Es fehlt Python ab Version 3.10" + (f" (gefunden: {'; '.join(zu_alt)})" if zu_alt else "") + ".\n"
                  "  macOS: `brew install python@3.13` (Homebrew, https://brew.sh) oder der Installer von https://www.python.org/downloads/.\n"
                  "  Linux (Ubuntu, Debian): `sudo apt install python3 python3-venv`.")


def voraussetzungen(ziel: Path) -> str:
    """Prüft alles und gibt den Pfad des Python zurück. Bei Mängeln: eine Meldung mit allen Punkten."""
    fehlt = []
    py, info = python_finden()
    if not py:
        fehlt.append(info)
    if not shutil.which("git"):
        fehlt.append("Es fehlt git.\n  macOS: `xcode-select --install` oder `brew install git`.\n"
                     "  Linux (Ubuntu, Debian): `sudo apt install git`.")
    probe = ziel
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    frei = shutil.disk_usage(probe).free
    if frei < PLATZ_MIN:
        fehlt.append(f"Zu wenig freier Platz: {frei // 1024 ** 2} MB frei, gebraucht werden etwa {PLATZ_MIN // 1024 ** 3} GB.")
    if fehlt:
        raise Abbruch("Es fehlt noch etwas, bevor es losgehen kann:\n\n" + "\n\n".join("- " + f for f in fehlt), 2)
    return py


# ---------------------------------------------------------------- Laden und Prüfen

def laden(url: str, ziel_datei: Path, erwartet: str, arbeit: Path) -> None:
    """Lädt url, prüft SHA-256 gegen erwartet. Bei Abweichung wird alles gelöscht und abgebrochen."""
    if not url.startswith(ERLAUBTE_QUELLE):
        raise Abbruch(f"Quelle nicht erlaubt (nur {ERLAUBTE_QUELLE}): {url}", 3)
    arbeit.mkdir(parents=True, exist_ok=True)
    teil = arbeit / (ziel_datei.name + ".teil")
    h = hashlib.sha256()
    letzter = None
    for versuch in range(3):
        try:
            h = hashlib.sha256()
            req = urllib.request.Request(url, headers={"User-Agent": "sicherheit-werkzeug-installieren"})
            with urllib.request.urlopen(req, timeout=60) as r, open(teil, "wb") as f:
                for block in iter(lambda: r.read(1 << 20), b""):
                    f.write(block)
                    h.update(block)
            letzter = None
            break
        except Exception as e:  # noqa: BLE001
            letzter = e
            time.sleep(2 * (versuch + 1))
    if letzter is not None:
        teil.unlink(missing_ok=True)
        raise Abbruch(f"Download nicht möglich: {url}\n  ({type(letzter).__name__}). Internetverbindung prüfen und noch einmal starten.", 4)
    if h.hexdigest() != erwartet:
        teil.unlink(missing_ok=True)
        raise Abbruch(f"ABBRUCH: Die Prüfsumme stimmt nicht für {ziel_datei.name}.\n"
                      f"  Erwartet:  {erwartet}\n  Bekommen:  {h.hexdigest()}\n"
                      "  Die Datei wurde gelöscht und wird nicht benutzt. Es wurde nichts weiter installiert.\n"
                      "  Das kann eine veränderte oder beschädigte Datei sein. Bitte nicht umgehen; später noch einmal versuchen\n"
                      "  und das Problem melden, wenn es bleibt.", 3)
    os.replace(teil, ziel_datei)


def ausfuehrbar(p: Path) -> None:
    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def binaer_einrichten(ziel: Path, liste: list, plat: str, name: str, bericht: dict) -> None:
    bin_ = ziel / "bin"
    bin_.mkdir(parents=True, exist_ok=True)
    arten = {e["art"] for e in liste if e["name"] == name}
    ziel_datei = bin_ / name
    if "archiv" in arten:
        arch = finden(liste, name, "archiv", plat)
        erwartet = finden(liste, name, "binaer", plat)["summe"]
    else:
        arch = finden(liste, name, "datei", plat)
        erwartet = arch["summe"]
    version = arch["version"]
    if ziel_datei.is_file() and sha256_datei(ziel_datei) == erwartet:
        say(f"  {name} {version}: vorhanden, Prüfsumme stimmt.")
        bericht[name] = {"version": version, "sha256": erwartet, "neu": False}
        return
    if ziel_datei.exists():
        say(f"  {name}: vorhandene Datei weicht ab, wird neu geladen und geprüft.")
        ziel_datei.unlink()
    say(f"  {name} {version}: wird geladen und geprüft …")
    arbeit = ziel / ".laden"
    if "archiv" in arten:
        tmp = arbeit / Path(arch["quelle"]).name
        laden(arch["quelle"], tmp, arch["summe"], arbeit)
        with tarfile.open(tmp) as t:
            m = t.getmember(arch["ziel"])
            if not m.isfile() or "/" in m.name or ".." in m.name:
                raise Abbruch(f"Archiv von {name} hat eine unerwartete Form.", 3)
            roh = arbeit / (name + ".roh")
            with t.extractfile(m) as q, open(roh, "wb") as f:
                shutil.copyfileobj(q, f)
        tmp.unlink()
        if sha256_datei(roh) != erwartet:
            roh.unlink()
            raise Abbruch(f"ABBRUCH: Die entpackte Datei von {name} hat nicht die erwartete Prüfsumme. Nichts wurde benutzt.", 3)
        os.replace(roh, ziel_datei)
    else:
        laden(arch["quelle"], ziel_datei, erwartet, arbeit)
    ausfuehrbar(ziel_datei)
    bericht[name] = {"version": version, "sha256": erwartet, "neu": True}


def git_einrichten(ziel: Path, liste: list, name: str, ordner: str, dateien: list, bericht: dict, extra=None) -> Path:
    """Holt ein Repo mit festem Commit. extra(pfad) -> bool prüft zusätzlich (zum Beispiel die Summe über den Inhalt)."""
    e = finden(liste, name, "git", "alle")
    pfad = ziel / ordner
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")

    def git(*a, cwd=None):
        return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, env=env)

    def stimmt() -> bool:
        if not (pfad / ".git").exists():
            return False
        r = git("rev-parse", "HEAD", cwd=pfad)
        if r.returncode != 0 or r.stdout.strip() != e["summe"]:
            return False
        for d in dateien:
            f = finden(liste, d["name"], "git-datei", "alle")
            if not (pfad / f["quelle"]).is_file() or sha256_datei(pfad / f["quelle"]) != f["summe"]:
                return False
        return extra is None or extra(pfad)

    if stimmt():
        say(f"  {name} {e['version']}: vorhanden, Commit und Dateien stimmen.")
        bericht[name] = {"version": e["version"], "commit": e["summe"], "neu": False}
        return pfad
    say(f"  {name} {e['version']}: wird von GitHub geholt (fester Commit {e['summe'][:8]}) …")
    if pfad.exists():
        shutil.rmtree(pfad)
    pfad.mkdir(parents=True)
    for schritt in (["init", "-q"], ["remote", "add", "origin", e["quelle"]],
                    ["fetch", "-q", "--depth", "1", "origin", e["summe"]], ["checkout", "-q", "--detach", "FETCH_HEAD"]):
        r = git(*schritt, cwd=pfad)
        if r.returncode != 0:
            shutil.rmtree(pfad, ignore_errors=True)
            raise Abbruch(f"git {schritt[0]} für {name} fehlgeschlagen: {(r.stderr or '').strip()[:200]}", 4)
    if not stimmt():
        shutil.rmtree(pfad, ignore_errors=True)
        raise Abbruch(f"ABBRUCH: {name} hat nicht den erwarteten Commit oder die erwartete Datei-Prüfsumme. Nichts wurde benutzt.", 3)
    bericht[name] = {"version": e["version"], "commit": e["summe"], "neu": True}
    return pfad


def regel_inhalt_stimmt(pfad: Path, liste: list, name: str) -> bool:
    """Summe über die Regeldateien eines freien Satzes wie in pruefsummen_alle.txt (Art regeln)."""
    e = finden(liste, f"regeln-{name}", "regeln", "alle")
    try:
        return regelsaetze.inhalt_summe(pfad, regelsaetze.ordner_von(e))[0] == e["summe"]
    except regelsaetze.RegelFehler:
        return False


def pip_umgebung() -> dict:
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "PATH", "LANG", "LC_ALL", "TMPDIR", "USER", "SSL_CERT_FILE", "SSL_CERT_DIR",
                                                          "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy")}
    env.update(PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1", PIP_INDEX_URL="https://pypi.org/simple",
               PIP_CONFIG_FILE=os.devnull, PYTHONNOUSERSITE="1")
    return env


def pip_version(venv: Path, paket: str):
    py = venv / "bin" / "python"
    if not py.is_file():
        return None
    r = subprocess.run([str(py), "-m", "pip", "show", paket], capture_output=True, text=True, env=pip_umgebung())
    if r.returncode != 0:
        return None
    for z in r.stdout.splitlines():
        if z.startswith("Version:"):
            return z.split(":", 1)[1].strip()
    return None


def venv_einrichten(ziel: Path, py: str, ordner: str, paket: str, version: str, schritte: list, bericht: dict, nach=None) -> None:
    venv = ziel / ordner
    if pip_version(venv, paket) == version:
        say(f"  {paket} {version} ({ordner}): vorhanden.")
        bericht[paket] = {"version": version, "neu": False}
        return
    say(f"  {paket} {version}: eigene Python-Umgebung {ordner} wird eingerichtet (Pakete mit Hash gesperrt) …")
    if venv.exists():
        shutil.rmtree(venv)
    r = subprocess.run([py, "-m", "venv", str(venv)], capture_output=True, text=True)
    if r.returncode != 0:
        raise Abbruch(f"Python-Umgebung konnte nicht angelegt werden: {(r.stderr or '').strip()[:200]}", 4)
    vpy = str(venv / "bin" / "python")
    for s in schritte:
        r = subprocess.run([vpy, "-m", "pip", "install", "-q", *s], capture_output=True, text=True, env=pip_umgebung(), timeout=3600)
        if r.returncode != 0:
            shutil.rmtree(venv, ignore_errors=True)
            letzte = [z for z in ((r.stdout or "") + "\n" + (r.stderr or "")).splitlines() if z.strip()][-4:]
            raise Abbruch(f"Installation von {paket} ist fehlgeschlagen:\n  " + "\n  ".join(letzte), 4)
    if pip_version(venv, paket) != version:
        shutil.rmtree(venv, ignore_errors=True)
        raise Abbruch(f"{paket} hat nach der Installation nicht die erwartete Version {version}.", 3)
    bericht[paket] = {"version": version, "neu": True}


# ---------------------------------------------------------------- Python für die Werkzeug-Umgebungen (AP-SEC11b)

def python_version(py: str) -> tuple:
    r = subprocess.run([py, "-c", "import sys;print('%d.%d.%d'%sys.version_info[:3])"], capture_output=True, text=True)
    if r.returncode != 0:
        return ()
    return tuple(int(x) for x in r.stdout.strip().split("."))


def python_wahl_satz(py: str, eigenes: str | None) -> str:
    """AP-SEC12b Teil C2: Ein Satz, warum der Installer ein anderes Python nimmt als das eigene `python3`. Leer, wenn gleich."""
    if not eigenes:
        return ""
    gewaehlt, eigen = python_version(py), python_version(eigenes)
    if not gewaehlt or not eigen or gewaehlt == eigen:
        return ""
    g, e = ".".join(map(str, gewaehlt[:2])), ".".join(map(str, eigen))
    return (f"Python {g} nur für die Werkzeuge, weil einige Prüfprogramme (zum Beispiel GuardDog) für neuere Python-Versionen "
            f"noch keine fertigen Pakete haben und {g} damit getestet ist; dein python3 ({e}) bleibt unverändert und wird nicht angefasst.")


def werkzeug_python(ziel: Path, liste: list, plat: str, py: str, bericht: dict) -> str:
    """Python für venv-ash und venv-guarddog. Bis 3.13 das gefundene, sonst ein festes 3.13 aus der Liste (geprüft)."""
    if python_version(py)[:2] <= WERKZEUG_PYTHON_MAX:
        return py
    e = finden(liste, "python", "archiv", plat)
    ordner = ziel / PYTHON_ORDNER
    exe = ordner / e["ziel"]
    marke = ordner / "archiv.sha256"
    erwartet_v = tuple(int(x) for x in e["version"].split("+")[0].split("."))
    if marke.is_file() and marke.read_text().strip() == e["summe"] and exe.is_file() and python_version(str(exe)) == erwartet_v:
        say(f"  Python {e['version']} für die Werkzeuge: vorhanden, Prüfsumme stimmt.")
        bericht["python"] = {"version": e["version"], "sha256": e["summe"], "neu": False}
        return str(exe)
    v = ".".join(map(str, python_version(py)[:2]))
    say(f"  Python {v} ist zu neu für GuardDog (es fehlen fertige Pakete). Ein festes Python {e['version'].split('+')[0]}")
    say(f"  nur für die Werkzeuge wird geladen und geprüft (python-build-standalone, etwa 25 MB, nur in {ordner.name}/) …")
    arbeit = ziel / ".laden"
    tmp = arbeit / Path(e["quelle"]).name
    laden(e["quelle"], tmp, e["summe"], arbeit)
    roh = arbeit / "python-roh"
    shutil.rmtree(roh, ignore_errors=True)
    roh.mkdir(parents=True)
    with tarfile.open(tmp) as t:
        for m in t.getmembers():
            ziel_link = (Path(m.name).parent / m.linkname) if m.issym() else Path(m.linkname or ".")
            if (m.name.startswith("/") or ".." in Path(m.name).parts or not (m.name == "python" or m.name.startswith("python/"))
                    or m.isdev() or ((m.issym() or m.islnk()) and (m.linkname.startswith("/")
                                                                   or os.path.normpath(ziel_link).startswith("..")))):
                shutil.rmtree(roh, ignore_errors=True)
                raise Abbruch("Das Archiv von Python hat eine unerwartete Form. Nichts wurde benutzt.", 3)
        if hasattr(tarfile, "data_filter"):
            t.extractall(roh, filter="data")
        else:   # altes Python ohne Filter: Namen und Verweise sind oben geprüft
            t.extractall(roh)
    tmp.unlink()
    if python_version(str(roh / e["ziel"])) != erwartet_v:
        shutil.rmtree(roh, ignore_errors=True)
        raise Abbruch(f"Das geladene Python startet nicht oder hat nicht die Version {e['version']}. Nichts wurde benutzt.", 4)
    shutil.rmtree(ordner, ignore_errors=True)
    os.replace(roh, ordner)
    marke.write_text(e["summe"] + "\n", encoding="utf-8")
    for alt in ("venv-ash", "venv-guarddog"):   # Umgebungen eines anderen Python neu anlegen
        shutil.rmtree(ziel / alt, ignore_errors=True)
    bericht["python"] = {"version": e["version"], "sha256": e["summe"], "neu": True}
    return str(exe)


def browser_da() -> bool:
    if os.environ.get("SICHERHEIT_CHROME"):
        return True
    fest = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"]
    return any(os.access(p, os.X_OK) for p in fest) or any(shutil.which(n) for n in
                                                          ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"))


def zusatz_hinweise(plat: str) -> list:
    """Dinge, die einzelne Teile brauchen und die der Rechner (noch) nicht hat. Keine Pflicht für den Anfang."""
    h = []
    if not shutil.which("dig"):
        h.append("dig fehlt: ohne dig laufen die DNS-Prüfungen und der TLS-Test für Websites und Server nicht"
                 + (" (Linux: `sudo apt install dnsutils`)." if plat.startswith("linux") else "."))
    if not shutil.which("hexdump"):
        h.append("hexdump fehlt: der TLS-Test für Websites braucht es" + (" (Linux: `sudo apt install bsdextrautils`)." if plat.startswith("linux") else "."))
    if not shutil.which("openssl"):
        h.append("openssl fehlt: der TLS-Test für Websites braucht es (Linux: `sudo apt install openssl`).")
    if not browser_da():
        h.append("Kein Chrome oder Chromium: es gibt dann nur die HTML-Datei, kein PDF. Die HTML-Datei lässt sich im Browser mit „Drucken“ "
                 "und „Als PDF sichern“ selbst als PDF speichern.")
    if not java_da():
        h.append("Kein Java: nur für bundletool nötig, die Grundstufe kommt ohne aus.")
    return h


def docker_zustand(pfad: str | None = None) -> tuple:
    """AP-SEC12a Teil D: Läuft der Docker-Dienst wirklich? Gibt (Zustand, colima da) zurück; Zustand ist "laeuft"
    (`docker info` antwortet), "aus" (Programm da, Dienst antwortet nicht) oder "fehlt" (kein Programm `docker`).
    Das Programm allein reicht nicht: ohne laufenden Dienst gibt es kein MobSF."""
    colima = bool(shutil.which("colima", path=pfad))
    docker = shutil.which("docker", path=pfad)
    if not docker:
        return "fehlt", colima
    try:
        ok = subprocess.run([docker, "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    return ("laeuft" if ok else "aus"), colima


def docker_da() -> bool:
    return docker_zustand()[0] == "laeuft"


def stufen_hinweis(plat: str, zustand: tuple | None = None) -> list:
    """Am Ende der Installation: welche Stufe man bekommt (AP-SEC8b, AP-SEC12a Teil D). Drei Fälle mit klarer Meldung."""
    z, colima = zustand or docker_zustand()
    if z == "laeuft":
        return ["Stufe: volle Stufe möglich. Der Docker-Dienst läuft (`docker info` antwortet), die App-Prüfung mit MobSF läuft mit."]
    if z == "aus" and colima:
        return ["",
                "Stufe: volle Stufe möglich. Docker ist installiert, der Dienst läuft gerade nicht (`docker info` antwortet nicht).",
                "Das ist in Ordnung: Riegel startet colima beim App-Lauf selbst und beendet es danach wieder.",
                "Von Hand starten (zum Beispiel zum Ausprobieren): `colima start`."]
    if z == "aus":
        wie = ("Docker Desktop öffnen (`open -a Docker`)" if plat.startswith("darwin")
               else "`sudo systemctl start docker`")
        return ["",
                "Stufe: im Moment Grundstufe. Docker ist installiert, der Dienst läuft aber nicht (`docker info` antwortet nicht).",
                "Riegel startet Docker Desktop oder den Docker-Dienst nicht selbst. Zum Starten: " + wie + ".",
                "Danach nichts weiter einstellen; der nächste Lauf erkennt Docker selbst. Mehr dazu: werkzeuge/ANLEITUNG.md, Abschnitt „Stufen“."]
    wie = ("macOS: `brew install colima docker` (oder Docker Desktop von https://www.docker.com/)." if plat.startswith("darwin")
           else "Linux: https://docs.docker.com/engine/install/ (Ubuntu zum Beispiel `sudo apt install docker.io`).")
    return ["",
            "Docker nicht gefunden. Du bekommst die Grundstufe: Code, Website, Server und eine leichte App-Prüfung.",
            "Für die volle App-Prüfung (MobSF) Docker installieren: " + wie,
            "Danach nichts weiter einstellen; der nächste Lauf erkennt Docker selbst. Mehr dazu: werkzeuge/ANLEITUNG.md, Abschnitt „Stufen“."]


def java_da() -> bool:
    j = shutil.which("java")
    return bool(j) and subprocess.run([j, "-version"], capture_output=True).returncode == 0


# ---------------------------------------------------------------- Ablauf

def einrichten(ziel: Path, liste_pfad: Path) -> int:
    start = time.time()
    plat = plattform()
    say(f"Plattform: {plat}. Zielordner: {ziel}")
    liste = liste_lesen(liste_pfad)
    py = voraussetzungen(ziel)
    say(f"Voraussetzungen in Ordnung (Python {subprocess.run([py, '-c', 'import sys;print(sys.version.split()[0])'], capture_output=True, text=True).stdout.strip()}, git, Platz).")
    satz = python_wahl_satz(py, shutil.which("python3"))
    if satz:
        say(satz)
    ziel.mkdir(parents=True, exist_ok=True)
    os.chmod(ziel, 0o700)
    bericht: dict = {}
    say("Programme:")
    for n in WERKZEUGE_BIN:
        binaer_einrichten(ziel, liste, plat, n, bericht)
    jar = None
    if java_da():
        bt = finden(liste, "bundletool", "datei", plat)
        jar = ziel / "bin" / "bundletool-all.jar"
        bt_neu = not (jar.is_file() and sha256_datei(jar) == bt["summe"])
        if not bt_neu:
            say(f"  bundletool {bt['version']}: vorhanden, Prüfsumme stimmt.")
        else:
            say(f"  bundletool {bt['version']} (Java ist da): wird geladen und geprüft …")
            laden(bt["quelle"], jar, bt["summe"], ziel / ".laden")
        bericht["bundletool"] = {"version": bt["version"], "sha256": bt["summe"], "neu": bt_neu}  # AP-SEC9i: Anzeige
    else:
        say("  bundletool: übersprungen, Java fehlt. Es entfällt nur das Zusammensetzen einer APK aus einem Android-Bundle;")
        say("              die Grundstufe liest das Manifest trotzdem direkt (Java gibt es z. B. mit `brew install openjdk` oder `sudo apt install default-jre`).")
    say("Quellen von GitHub (fester Commit):")
    git_einrichten(ziel, liste, "ash", "ash-src", [{"name": "ash-uv.lock"}], bericht)
    git_einrichten(ziel, liste, "testssl", "testssl", [{"name": "testssl.sh"}], bericht)
    say("Freie Regelsätze für Opengrep (fester Commit, Prüfsumme über den Inhalt; nicht mitgeliefert, nur hier geladen):")
    for n in regelsaetze.SAETZE:
        git_einrichten(ziel, liste, f"regeln-{n}", f"regeln/{n}", [], bericht, extra=lambda pfad, n=n: regel_inhalt_stimmt(pfad, liste, n))
    say("Python-Umgebungen:")
    py = werkzeug_python(ziel, liste, plat, py, bericht)
    a = finden(liste, "ash", "git", "alle")
    venv_einrichten(ziel, py, "venv-ash", "automated-security-helper", a["version"], [
        ["--require-hashes", "--only-binary=:all:", "--no-deps", "-r", str(ANFORDERUNGEN / "ash.txt")],
        ["--require-hashes", "--only-binary=:all:", "--no-deps", "-r", str(ANFORDERUNGEN / "ash_bau.txt")],
        ["--no-deps", "--no-build-isolation", "--no-index", str(ziel / "ash-src")]], bericht)
    venv_einrichten(ziel, py, "venv-guarddog", "guarddog", "3.2.0", [
        ["--require-hashes", "--only-binary=:all:", "--no-deps", "-r", str(ANFORDERUNGEN / "guarddog.txt")]], bericht)
    # Prüfsummen, die werkzeuge/pruefen vor jedem Einsatz prüft (Format wie werkzeuge/pruefsummen.txt)
    zeilen = ["# Von werkzeuge/installieren geschrieben (AP-SEC8a). Format: <Summe> <Name> <Pfad>",
              f"{finden(liste, 'betterleaks', 'binaer', plat)['summe']}  betterleaks-1.10.1  {ziel / 'bin' / 'betterleaks'}",
              f"{finden(liste, 'testssl.sh', 'git-datei', 'alle')['summe']}  testssl.sh-3.2.5  {ziel / 'testssl' / 'testssl.sh'}",
              f"{finden(liste, 'hadolint', 'datei', plat)['summe']}  hadolint-2.15.1  {ziel / 'bin' / 'hadolint'}"]
    if jar:
        zeilen.append(f"{finden(liste, 'bundletool', 'datei', plat)['summe']}  bundletool-1.18.3  {jar}")
    zeilen.append(f"{finden(liste, 'mobsf', 'abbild', 'alle')['summe']}  mobsf-4.6.9  opensecurity/mobile-security-framework-mobsf")
    (ziel / "pruefsummen.txt").write_text("\n".join(zeilen) + "\n", encoding="utf-8")
    shutil.rmtree(ziel / ".laden", ignore_errors=True)
    (ziel / MARKE).write_text(json.dumps({
        "plattform": plat, "python": py, "datum": dt.datetime.now().isoformat(timespec="seconds"),
        "liste_sha256": sha256_datei(liste_pfad), "teile": bericht}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    neu = [n for n, v in bericht.items() if v.get("neu")]
    say()
    say("Fertig. Installiert (alles im Ordner " + str(ziel) + "):")
    for n, v in bericht.items():
        say(f"  - {n} {v['version']}" + ("" if v.get("neu") else " (schon vorhanden, Prüfsumme stimmt)"))
    say(f"Dauer: {int(time.time() - start)} Sekunden." + (" Nichts neu geladen." if not neu else ""))
    for zeile in stufen_hinweis(plat):
        say(zeile)
    zus = zusatz_hinweise(plat)
    if zus:
        say()
        say("Gut zu wissen (nichts davon ist für den Anfang nötig):")
        for z in zus:
            say("  - " + z)
    say()
    say("Jetzt prüfen, zum Beispiel den Ordner, in dem du gerade arbeitest:")
    say(f"  {HIER / 'pruefen'} meine-app --ordner .")
    say("Oder ein öffentliches Repo:  werkzeuge/pruefen name --git https://github.com/BESITZER/NAME")
    return 0


def entfernen(ziel: Path, ja: bool) -> int:
    if not ziel.exists():
        say(f"Nichts zu entfernen: {ziel} gibt es nicht.")
        return 0
    echt = ziel.resolve()
    if echt in (Path.home().resolve(), Path("/"), Path(echt.anchor)) or not (echt / MARKE).is_file():
        raise Abbruch(f"Nicht entfernt: {ziel} ist kein Ordner dieses Werkzeugs (die Datei {MARKE} fehlt).\n"
                      "  Aus Vorsicht wird nur ein Ordner gelöscht, den `installieren` angelegt hat.", 4)
    groesse = sum(f.stat().st_size for f in echt.rglob("*") if f.is_file() and not f.is_symlink())
    say(f"Es wird nur dieser Ordner entfernt: {echt} ({groesse // 1024 ** 2} MB). Sonst nichts.")
    if not ja:
        if not sys.stdin.isatty():
            raise Abbruch("Zum Entfernen ohne Rückfrage `--ja` angeben.", 4)
        if input("Wirklich entfernen? (j/N) ").strip().lower() not in ("j", "ja"):
            say("Abgebrochen, nichts entfernt.")
            return 0
    shutil.rmtree(echt)
    say("Entfernt.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="installieren", description="Richtet das Sicherheits-Werkzeug mit einem Befehl ein "
                                 "(ohne Administratorrechte, alles in einem eigenen Benutzerordner).")
    ap.add_argument("--ziel", type=Path, help="Zielordner (Standard: $SICHERHEIT_HOME oder ~/.sicherheit-werkzeug)")
    ap.add_argument("--liste", type=Path, default=LISTE, help="Liste der Prüfsummen (nur für Tests ändern)")
    ap.add_argument("--entfernen", action="store_true", help="den eigenen Benutzerordner des Werkzeugs entfernen (siehe deinstallieren)")
    ap.add_argument("--ja", action="store_true", help="mit --entfernen: ohne Rückfrage")
    a = ap.parse_args(argv)
    ziel = a.ziel or Path(os.environ.get("SICHERHEIT_HOME") or (Path.home() / ".sicherheit-werkzeug"))
    ziel = ziel.expanduser().absolute()
    try:
        if a.entfernen:
            return entfernen(ziel, a.ja)
        return einrichten(ziel, a.liste)
    except Abbruch as e:
        print("\n" + str(e), file=sys.stderr)
        return e.code
    except KeyboardInterrupt:
        print("\nAbgebrochen.", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
