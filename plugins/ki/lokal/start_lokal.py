# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Startgeruest fuer eine lokale Kopie eines KI-Servers (Vorlage, AP-SEC5c Teil C; Vorbild AP-SEC5b).

Ohne Schluessel, ohne Projektdaten: alle Werte stehen in konfig/<projekt>.yaml unter `lokal_kopie`.
Nur Standardbibliothek. Zwei Schritte:

  1. vorbereiten (mit werkzeuge/venv-ash/bin/python, liest YAML):
       python -I plugins/ki/lokal/start_lokal.py vorbereiten <projekt> [--kopie ORDNER]
     Prueft die Regeln, schreibt Test-Einstellungen mit eigener leerer Datenbank nach roh/<projekt>/lokal/ und
     die Startdatei start.json (ohne Schluessel).
  2. starten (mit dem Python der Server-Kopie, in dem der Server laeuft):
       <kopie>/.venv/bin/python -I plugins/ki/lokal/start_lokal.py starten roh/<projekt>/lokal/start.json
     Holt den Schluessel zur Laufzeit aus dem macOS-Schluesselbund (nur im Speicher, nie in Datei oder Umgebung),
     setzt einen zufaelligen Pfeffer je Start, ersetzt Play Integrity durch eine Attrappe (nur bei 127.0.0.1),
     sperrt alle Verbindungen nach aussen ausser zu den erlaubten Zielen (kein ntfy) und startet den Server
     nur auf 127.0.0.1.

Regeln: Host ist immer genau 127.0.0.1. Gestartet wird nur nach Alis Ja zu Budget und Testschluessel.
"""

from __future__ import annotations

import argparse
import importlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path

HOST = "127.0.0.1"
HIER = Path(__file__).resolve().parent
BASIS = HIER.parent.parent.parent
# schluesselaehnliche Werte (wie plugins/ki/steckbrief.py); in lokal_kopie darf so etwas nie stehen
GEHEIM = re.compile(r"sk-[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
                    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:ntfy\.sh/\S+)")


class Verweigert(SystemExit):
    pass


def regeln_pruefen(lk: dict) -> None:
    """Wirft Verweigert, wenn die Einstellung gegen eine Regel verstoesst."""
    if not isinstance(lk, dict):
        raise Verweigert("lokal_kopie fehlt in der Einstellungsdatei.")
    if lk.get("host", HOST) != HOST:
        raise Verweigert(f"Host muss genau {HOST} sein (nicht {lk.get('host')!r}).")
    port = lk.get("port")
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise Verweigert("port muss eine Zahl zwischen 1024 und 65535 sein.")
    for z in lk.get("erlaubte_ziele") or []:
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", str(z)) or "ntfy" in str(z):
            raise Verweigert(f"erlaubtes Ziel nicht zulaessig: {z!r} (nur feste Rechnernamen, kein ntfy).")
    sb = lk.get("schluesselbund") or {}
    if not sb.get("dienst"):
        raise Verweigert("schluesselbund.dienst fehlt (Name des Eintrags im Schluesselbund, nicht der Schluessel).")
    if GEHEIM.search(json.dumps(lk, ensure_ascii=False)):
        raise Verweigert("In lokal_kopie steht etwas, das wie ein Schluessel aussieht. Schluessel nur im Schluesselbund.")


def attrappe_erlaubt(host: str) -> bool:
    return host == HOST


def _setzen(d: dict, punktpfad: str, wert) -> None:
    teile = punktpfad.split(".")
    for t in teile[:-1]:
        d = d.setdefault(t, {})
    d[teile[-1]] = wert


def vorbereiten(projekt: str, lk: dict, kopie: Path, ziel: Path) -> Path:
    """Schreibt ziel/einstellungen.json (Test-Einstellungen) und ziel/start.json. Gibt den Pfad von start.json zurueck."""
    regeln_pruefen(lk)
    kopie = kopie.resolve()
    if not kopie.is_dir():
        raise Verweigert(f"Kopie fehlt: {kopie} (erst frische Kopie von main nach roh/ holen).")
    e = lk.get("einstellungen") or {}
    vorlage = json.loads((kopie / e["vorlage"]).read_text(encoding="utf-8")) if e.get("vorlage") else {}
    if ziel.exists():
        shutil.rmtree(ziel)
    (ziel / "daten").mkdir(parents=True)
    os.chmod(ziel, 0o700)
    for name, rel in (e.get("pfade_relativ") or {}).items():
        _setzen(vorlage, f"pfade.{name}", str(kopie / rel))
    if e.get("datenbank"):
        _setzen(vorlage, e["datenbank"], str(ziel / "daten" / "test.db"))        # eigene leere Datenbank
    for name in e.get("pfade_lokal") or []:
        _setzen(vorlage, name, str(ziel / "daten" / name.split(".")[-1]))
    for k, v in (e.get("ueberschreiben") or {}).items():
        _setzen(vorlage, k, v)
    eins = ziel / "einstellungen.json"
    eins.write_text(json.dumps(vorlage, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    start = {"projekt": projekt, "host": HOST, "port": lk["port"], "arbeitsordner": str(kopie / lk.get("arbeitsordner", ".")),
             "app_fabrik": lk["app_fabrik"], "schluesselbund": lk["schluesselbund"], "geheimnisse": lk.get("geheimnisse") or {},
             "attrappe_integrity": lk.get("attrappe_integrity"), "einstellungen_variable": e.get("variable"),
             "einstellungen": str(eins), "erlaubte_ziele": list(lk.get("erlaubte_ziele") or []),
             "umgebung_entfernen": list(lk.get("umgebung_entfernen") or [])}
    pfad = ziel / "start.json"
    pfad.write_text(json.dumps(start, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return pfad


# ---------------------------------------------------------------- Laufzeit (im Python der Server-Kopie)

def schluessel_holen(dienst: str, konto: str | None, ausfuehren=subprocess.run) -> str:
    """Liest den Schluessel aus dem macOS-Schluesselbund. Der Wert bleibt im Speicher und wird nie ausgegeben."""
    cmd = ["/usr/bin/security", "find-generic-password", "-s", dienst, "-w"] + (["-a", konto] if konto else [])
    r = ausfuehren(cmd, capture_output=True, text=True, timeout=30)
    wert = (r.stdout or "").strip()
    if r.returncode != 0 or not wert:
        raise Verweigert(f"Kein Eintrag „{dienst}“ im Schluesselbund (Testschluessel fehlt oder Zugriff verweigert).")
    return wert


def laden(ziel: str):
    """'modul:Name.attribut' -> Objekt."""
    modul, _, attr = ziel.partition(":")
    obj = importlib.import_module(modul)
    for t in attr.split("."):
        obj = getattr(obj, t)
    return obj


def einhaengen(ziel: str, ersatz) -> None:
    modul, _, attr = ziel.partition(":")
    teile = attr.split(".")
    besitzer = importlib.import_module(modul)
    for t in teile[:-1]:
        besitzer = getattr(besitzer, t)
    getattr(besitzer, teile[-1])                  # muss es geben, sonst Fehler statt stillem Neuanlegen
    setattr(besitzer, teile[-1], ersatz)


def ausgangssperre(erlaubte_ziele: list):
    """Erlaubt Verbindungen nur zu 127.0.0.1/::1 und zu den genannten Rechnern. Gibt eine Funktion zum Aufheben zurueck."""
    erlaubt_namen = {z.lower() for z in erlaubte_ziele} | {"localhost"}
    erlaubt_ip = set()
    alt_gai, alt_connect, alt_cc = socket.getaddrinfo, socket.socket.connect, socket.create_connection

    def ip_ok(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip.split("%")[0]).is_loopback or ip in erlaubt_ip
        except ValueError:
            return False

    def getaddrinfo(host, *a, **k):
        h = (host.decode() if isinstance(host, bytes) else str(host or "")).lower()
        if h not in erlaubt_namen and not ip_ok(h):
            raise PermissionError(f"Ausgangssperre: {h} ist kein erlaubtes Ziel")
        res = alt_gai(host, *a, **k)
        erlaubt_ip.update(r[4][0] for r in res)
        return res

    def connect(self, adresse):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not ip_ok(str(adresse[0])):
            raise PermissionError(f"Ausgangssperre: Verbindung zu {adresse[0]} nicht erlaubt")
        return alt_connect(self, adresse)

    socket.getaddrinfo, socket.socket.connect = getaddrinfo, connect

    def aufheben():
        socket.getaddrinfo, socket.socket.connect, socket.create_connection = alt_gai, alt_connect, alt_cc
    return aufheben


def starten(start_pfad: Path) -> None:
    s = json.loads(start_pfad.read_text(encoding="utf-8"))
    regeln_pruefen({**s, "einstellungen": None})
    if s["host"] != HOST:
        raise Verweigert(f"Host muss {HOST} sein.")
    for v in ["CREDENTIALS_DIRECTORY"] + s.get("umgebung_entfernen", []):   # keine echten Geheimnisse des Betriebs
        os.environ.pop(v, None)
    if s.get("einstellungen_variable"):
        os.environ[s["einstellungen_variable"]] = s["einstellungen"]           # nur ein Pfad, kein Geheimnis
    os.chdir(s["arbeitsordner"])
    sys.path.insert(0, s["arbeitsordner"])
    g = s.get("geheimnisse") or {}
    werte = {}
    if g.get("schluessel_name"):
        werte[g["schluessel_name"]] = schluessel_holen(s["schluesselbund"]["dienst"], s["schluesselbund"].get("konto"))
    if g.get("pfeffer_name"):
        werte[g["pfeffer_name"]] = secrets.token_hex(32)                      # neu je Start
    if g.get("funktion"):
        einhaengen(g["funktion"], lambda self, name: werte.get(name))         # alles andere (zum Beispiel ntfy) bleibt leer
    a = s.get("attrappe_integrity")
    if a:
        if not attrappe_erlaubt(s["host"]):
            raise Verweigert("Attrappe fuer Play Integrity nur bei 127.0.0.1.")
        urteil = laden(a["urteil_klasse"])
        einhaengen(a["funktion"], lambda self, body, kopf: urteil(a.get("stufe", "voll")))
    ausgangssperre(s.get("erlaubte_ziele") or [])
    app = laden(s["app_fabrik"])()
    import uvicorn
    print(f"Lokale Kopie {s['projekt']} auf http://{HOST}:{s['port']} (nur dieser Rechner). Beenden mit Strg+C.", flush=True)
    uvicorn.run(app, host=HOST, port=int(s["port"]), log_level="warning")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="start_lokal", description="Lokale Kopie eines KI-Servers vorbereiten oder starten (nur 127.0.0.1).")
    sub = ap.add_subparsers(dest="schritt", required=True)
    v = sub.add_parser("vorbereiten")
    v.add_argument("projekt")
    v.add_argument("--kopie", type=Path, help="Ordner der frischen Kopie (Standard roh/<projekt>/repos/<repo>)")
    st = sub.add_parser("starten")
    st.add_argument("start_json", type=Path)
    a = ap.parse_args(argv)
    if a.schritt == "vorbereiten":
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", a.projekt):
            raise Verweigert("Projektname nur aus Kleinbuchstaben, Ziffern und Bindestrich.")
        import yaml
        konfig = yaml.safe_load((BASIS / "konfig" / f"{a.projekt}.yaml").read_text(encoding="utf-8")) or {}
        lk = konfig.get("lokal_kopie")
        regeln_pruefen(lk)
        kopie = a.kopie or BASIS / "roh" / a.projekt / "repos" / lk["repo"]
        pfad = vorbereiten(a.projekt, lk, kopie, BASIS / "roh" / a.projekt / "lokal")
        print(f"Vorbereitet: {pfad.relative_to(BASIS)}. Starten (nur nach Alis Ja):")
        print(f"  {kopie}/.venv/bin/python -I {Path(__file__).relative_to(BASIS)} starten {pfad.relative_to(BASIS)}")
        return 0
    starten(a.start_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
