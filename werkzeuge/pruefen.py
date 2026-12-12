# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Ein Befehl: prueft ein Projekt anhand von konfig/<projekt>.yaml, ganz ohne KI.

Teile (Option --teile, Standard alle): code, aussen (Websites und Server, nur passiv), app (MobSF,
nur bei geaendertem Release), ki (KI-Stellen-Erkenner: findet Modellaufrufe und fuellt die Pruefliste
Prompt-Riegel aus, soweit ohne Verstehen des Codes moeglich; nur Muster, kein Netz, keine Anfrage an ein Modell).
`--teile ki` allein holt nur die Kopien, schreibt die KI-Karte nach berichte/<projekt>/<datum>_ki_karte.md und
.json und beruehrt weder Befundliste noch Gesamtbericht.

Ablauf:
 1. Nur wenn eingeschaltet (--belegt-ordner oder `belegt_ordner` in der lokalen Einstellung konfig/lokal.yaml):
    Belegt-Zettel und Warteliste lesen (gemeinsam genutzter Rechner). Belegt: in die Warteliste eintragen und
    abbrechen. Standard: aus, ohne Meldung (AP-SEC12a).
 2. Einstellungsdatei konfig/<projekt>.yaml lesen.
 3. Je Repo eine frische flache Kopie des Hauptzweigs von GitHub nach roh/<projekt>/
    holen, Commit-Kennungen merken.
 4. ASH mit den eigenen Plugins (Betterleaks, OSV-Scanner), zizmor und Opengrep; danach GuardDog und hadolint (Dockerfiles).
 4a. Websites und Server nur passiv (plugins/aussen), nur mit `eigene_domains_bestaetigt: true`.
 4b. App mit MobSF ohne Netz, nur wenn sich der Fingerabdruck des Bundles geaendert hat (plugins/app).
 5. Ergebnisse zusammenfuehren, Doppelungen entfernen, mit berichte/<projekt>/befunde.json
    abgleichen (behoben / weiter offen / neu).
 6. Bericht als Markdown, HTML und PDF (Vorlage plugins/bericht_vorlage) und Weitergabe-Datei.
 7. Aufraeumen: roh/<projekt>/ loeschen, eigene Zeile im Belegt-Zettel entfernen (falls eingeschaltet).

Keine KI-Pruefung, kein Wochenlimit. Werte von Schluesseln erscheinen nirgends: die
Plugins geben sie nicht weiter, und Code-Ausschnitte von ASH werden nicht gelesen.
Dieser Code enthaelt keine Projektdaten; alles Projektbezogene steht in konfig/ und
berichte/.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml  # aus der ASH-Umgebung

WERKZEUGE = Path(__file__).resolve().parent
BASIS = WERKZEUGE.parent



_BETTERLEAKS_TEXT = re.compile(r"^Möglicher Schlüssel der Art (\S+) \(Wert geschwärzt, nicht im Bericht\)\.$")


def eigener_text(text: str) -> str:
    """Meldung eines eigenen ASH-Plugins in der Berichtssprache (AP-SEC9e). Das Betterleaks-Plugin schreibt deutsch in SARIF."""
    m = _BETTERLEAKS_TEXT.match(text)
    return T("bericht.betterleaks_text", regel=m.group(1)) if m else text

def werkzeug_wurzel() -> Path:
    """Ordner mit bin/, venv-ash/ und testssl/: $SICHERHEIT_HOME, sonst der Benutzerordner von `installieren`
    (~/.sicherheit-werkzeug, wenn er eingerichtet ist), sonst werkzeuge/ (von Hand eingerichtete Umgebung)."""
    e = os.environ.get("SICHERHEIT_HOME")
    if e:
        return Path(e).expanduser()
    h = Path.home() / ".sicherheit-werkzeug"
    return h if (h / "venv-ash" / "bin" / "python").exists() else WERKZEUGE


WURZEL = werkzeug_wurzel()
BIN = WURZEL / "bin"
VENV_BIN = WURZEL / "venv-ash" / "bin"
PLUGINS = BASIS / "plugins" / "ash"
sys.path.insert(0, str(WERKZEUGE))   # eigene Module (einordnung, quellen); mit -I wird der Skript-Ordner nicht automatisch gesucht
sys.path.insert(0, str(BASIS / "plugins" / "aussen"))
sys.path.insert(0, str(BASIS / "plugins" / "app"))
sys.path.insert(0, str(BASIS / "plugins" / "ki"))
sys.path.insert(0, str(BASIS / "plugins" / "github"))
sys.path.insert(0, str(BASIS / "plugins" / "bericht_vorlage"))
import pruefung_aussen  # noqa: E402  (eigener Teil, nur Standardbibliothek)
import pruefung_app  # noqa: E402
import pruefung_ios  # noqa: E402  (iPhone-Pruefung, AP-SECF1)
import ki_stellen  # noqa: E402  (eigener Teil, nur Standardbibliothek)
import steckbrief  # noqa: E402  (Einrichtungs-Assistent, AP-SEC5c)
import eigene_faelle  # noqa: E402  (Auftrag und Pruefer fuer eigene Faelle, AP-SEC5c)
import einordnung  # noqa: E402  (automatische Einordnung von Laerm, AP-SEC7a)
import aufgaben  # noqa: E402  (Aufgabendatei ohne KI, AP-SEC9f)
import regelsaetze  # noqa: E402  (freie Regelsätze für Opengrep, AP-SEC9g)
import pruefung_github  # noqa: E402  (GitHub-Einstellungen nur lesen, AP-SEC7a)
import bauen as vorlage_bauen  # noqa: E402  (Berichtsvorlage; hier nur die Browser-Suche fuer das PDF)
import quellen  # noqa: E402  (drei Wege hinein: Ordner, Git-Adresse, nur Website/App; AP-SEC7a)
import werkzeugstatus  # noqa: E402  (kein stiller Ausfall: gelaufen, uebersprungen, ausgefallen; AP-SEC8b)
import erklaerungen  # noqa: E402  (Erklaerungs-Bausteine fuer Befund-Karten, AP-SEC9b)
import sprache  # noqa: E402  (Deutsch und Englisch, AP-SEC9e)
import pakete  # noqa: E402  (verdaechtige Pakete mit GuardDog, AP-SEC9b)
import fehlalarme  # noqa: E402  (Liste bekannter Fehlalarme, AP-SEC14a und AP-SEC14f)
import dockerdateien  # noqa: E402  (Dockerfiles mit hadolint, AP-SEC9h)
import echtheit  # noqa: E402  (Echtheitspruefung der App, nur Muster, AP-SEC9b)
import kosten  # noqa: E402  (Kosten "Schlimmster Tag", AP-SEC9b)
import nur_debug  # noqa: E402  (Log-Zeilen nur in Testversionen, AP-SEC13b)

PRUEFSUMMEN = (WURZEL / "pruefsummen.txt") if (WURZEL / "pruefsummen.txt").exists() else WERKZEUGE / "pruefsummen.txt"
STANDARD_EINORDNUNG = BASIS / "konfig" / "standard_einordnung.yaml"
# Basis der GitHub-Adressen. Nur fuer Tests aenderbar (file:///...), sonst immer GitHub.
GITHUB_BASIS = os.environ.get("SICHERHEIT_GITHUB_BASIS") or "https://github.com/"
TESTSSL = WURZEL / "testssl" / "testssl.sh"
TEILE = ("code", "aussen", "app", "ki", "github")
LAUF_HINWEIS = {"code-ki": "bericht.lauf_hinweis.code_ki", "konto": "bericht.lauf_hinweis.konto"}   # Schlüssel der Sprachdatei
VORLAGE = BASIS / "plugins" / "bericht_vorlage" / "bauen.py"
SCANNER = ["betterleaks", "osv-scanner", "zizmor", "opengrep"]
REGEL_ABH_FEHLERHAFT = "riegel-abhaengigkeitsliste-fehlerhaft"   # Befund des OSV-Plugins (AP-SEC13b)
GELAUFEN = {"PASSED", "FAILED"}
SCHWERE_ASH = {"CRITICAL": "kritisch", "HIGH": "hoch", "MEDIUM": "mittel", "LOW": "niedrig", "INFO": "hinweis"}
RANG = {"kritisch": 4, "hoch": 3, "mittel": 2, "niedrig": 1, "hinweis": 0}
WERKZEUG_ANZEIGE = {"betterleaks": "Betterleaks", "osv-scanner": "OSV-Scanner", "zizmor": "zizmor", "opengrep": "Opengrep", "hadolint": "hadolint",
                    "header": "Abruf (Header)", "sri": "Abruf (Subresource Integrity)", "umleitung": "Abruf (HTTP)",
                    "zertifikat": "TLS-Handshake (Zertifikat)", "testssl": "testssl.sh", "dns-cname": "DNS (CNAME)",
                    "dns-spf": "DNS (SPF)", "dns-dmarc": "DNS (DMARC)", "dns-caa": "DNS (CAA)", "rdap": "RDAP",
                    "mobsf": "MobSF", "betterleaks-bundle": "Betterleaks (App-Paket)", "guarddog": "GuardDog",
                    "manifest-pruefung": "Manifest-Prüfung (App)", "ios-pruefung": "iPhone-Prüfung", "betterleaks-ios": "Betterleaks (iPhone)",
                    "mobsf-ios": "MobSF (iPhone)", "ios-ablauf": "Ablauf Profil und Zertifikat (iPhone)",
                    "schluesseldatei": "Riegel (Schlüsselspeicher)"}
# Werkzeuge mit eigenen, deutschen Texten (die anderen liefern englische Werkzeugtexte, im Bericht gekennzeichnet)
EIGENE_WERKZEUGE = {"betterleaks", "betterleaks-bundle", "betterleaks-ios", "header", "sri", "umleitung", "zertifikat", "dns-cname",
                    "dns-spf", "dns-dmarc", "dns-caa", "rdap", "manifest-pruefung", "ios-pruefung", "ios-ablauf", "guarddog",
                    "schluesseldatei"}
# Ordner, die die Werkzeuge von selbst auslassen (Anhang "Wie geprüft"). Opengrep: SEMGREP_DEFAULT_IGNORES von ASH; Betterleaks: konfig/betterleaks_lauf.toml.
AUSGELASSEN_OPENGREP = ["node_modules", "build", "dist", "vendor", ".env", ".venv", ".tox", ".npm", ".yarn", "test", "tests"]
AUSGELASSEN_BETTERLEAKS = ["node_modules", ".gradle", ".git"]


def meldung(text: str) -> None:
    print(text, flush=True)


ZUSAMMENGELEGT = "zusammengelegt"   # Status einer Karte, die mit einer älteren Kennung zusammengelegt ist (AP-SEC14b Teil D3)
AUSLASS_WERKZEUGE = ("osv-scanner", "guarddog")   # Werkzeuge, für die ein ausgelassener Ordner gilt (AP-SEC14b Teil C)


class RepoMap(dict):
    """Repos nach Namen, ohne Groß- und Kleinschreibung (AP-SEC14b Teil D3): ``beispiel-app`` und ``Beispiel-App`` sind dasselbe Repo."""

    def _k(self, name):
        if dict.__contains__(self, name) or not isinstance(name, str):
            return name
        klein = name.lower()
        return next((k for k in self if isinstance(k, str) and k.lower() == klein), name)

    def get(self, name, default=None):
        return dict.get(self, self._k(name), default)

    def __getitem__(self, name):
        return dict.__getitem__(self, self._k(name))

    def __contains__(self, name):
        return dict.__contains__(self, self._k(name))


def auslassen_lesen(konfig: dict) -> dict:
    """Je Repo die Ordner, die nur für die Abhängigkeitsprüfung ausgelassen sind (AP-SEC14b Teil C): {repo (klein): [{pfad, grund}]}.
    Ohne Grund oder mit unbrauchbarem Pfad bricht Riegel mit klarer Meldung ab."""
    out: dict = {}
    for r in konfig.get("repos") or []:
        liste = r.get("abhaengigkeiten_auslassen")
        if liste is None:
            continue
        name = str(r.get("name") or "?")
        if not isinstance(liste, list):
            raise SystemExit(T("konsole.auslassen_form", repo=name))
        for e in liste:
            roh_pfad = str(e.get("pfad") or "").strip() if isinstance(e, dict) else ""
            pfad = roh_pfad.rstrip("/") if roh_pfad.startswith("/") is False else roh_pfad   # ein führender "/" bleibt, damit er abgelehnt wird
            grund = str(e.get("grund") or "").strip() if isinstance(e, dict) else ""
            if not pfad or Path(pfad).is_absolute() or ".." in Path(pfad).parts:
                raise SystemExit(T("konsole.auslassen_pfad", repo=name, pfad=pfad or "?"))
            if not grund:
                raise SystemExit(T("konsole.auslassen_ohne_grund", repo=name, pfad=pfad))
            out.setdefault(name.lower(), []).append({"pfad": pfad, "grund": grund})
    return out


def ordner_grund(datei: str, eintraege: list) -> str | None:
    """Grund, wenn ``datei`` in einem der ausgelassenen Ordner liegt, sonst None."""
    d = str(datei or "").strip("/")
    for e in eintraege or []:
        if d == e["pfad"] or d.startswith(e["pfad"] + "/"):
            return e["grund"]
    return None


def _quelle_schluessel(r: dict) -> tuple | None:
    """Kennung der Quelle eines Repo-Eintrags (lokaler Ordner oder Git-Adresse), zum Vergleichen; None, wenn keine."""
    try:
        if r.get("ordner"):
            return ("ordner", str(Path(str(r["ordner"])).expanduser().resolve()))
        for k in ("git", "github"):
            if r.get(k):
                a = str(r[k]).strip().rstrip("/")
                a = a[:-4] if a.endswith(".git") else a
                if k == "github":
                    a = f"{GITHUB_BASIS}{a}"
                return ("git", a.lower())
    except (OSError, RuntimeError):
        return None
    return None


def cli_repo_ergaenzen(cli_repo: dict, konfig_repos: list | None) -> tuple:
    """Repo von der Kommandozeile (``--ordner``, ``--git``) mit den Angaben der Einstellungsdatei (AP-SEC14c Teil A).

    Die Kommandozeile ersetzt die Code-Quelle der Einstellungsdatei, darf aber ihre Regeln für dasselbe Repo nicht verlieren:
    ``abhaengigkeiten_auslassen`` (immer) und ``ausschluss`` (wenn die Kommandozeile keinen nennt). Dasselbe Repo heißt: gleicher
    Name ohne Groß- und Kleinschreibung, gleicher lokaler Ordner oder gleiche Git-Adresse. Gibt (Repo, übernommene Felder) zurück."""
    schluessel = _quelle_schluessel(cli_repo)
    name = str(cli_repo.get("name") or "").lower()
    for r in konfig_repos or []:
        if not isinstance(r, dict):
            continue
        gleich = (name and str(r.get("name") or "").lower() == name) or (schluessel is not None and _quelle_schluessel(r) == schluessel)
        if not gleich:
            continue
        neu, felder = dict(cli_repo), []
        if r.get("abhaengigkeiten_auslassen") is not None:
            neu["abhaengigkeiten_auslassen"] = r["abhaengigkeiten_auslassen"]
            felder.append("abhaengigkeiten_auslassen")
        if r.get("ausschluss") and not cli_repo.get("ausschluss") and "ordner" in cli_repo:
            neu["ausschluss"] = r["ausschluss"]
            felder.append("ausschluss")
        return neu, felder
    return cli_repo, []


def ausschluss_unwirksam(laeufe: dict, funde: list, auslassen: dict) -> list:
    """Selbstkontrolle (AP-SEC14c Teil A): Dateien unter einem Pfad aus ``abhaengigkeiten_auslassen``, die OSV-Scanner oder GuardDog
    trotzdem gelesen haben (Liste der gelesenen Abhängigkeitsdateien, Funde). Gibt sortierte Paare (Repo, Datei) zurück; leer = alles gut."""
    gefunden = set()
    for name, lauf in (laeufe or {}).items():
        eintraege = (auslassen or {}).get(str(name).lower()) or []
        if not eintraege:
            continue
        for e in (lauf or {}).get("abhaengigkeiten") or []:
            if ordner_grund(e.get("pfad"), eintraege) is not None:
                gefunden.add((str(name), str(e["pfad"])))
    for f in funde or []:
        eintraege = (auslassen or {}).get(str(f.get("repo") or "").lower()) or []
        if eintraege and f.get("werkzeug") in AUSLASS_WERKZEUGE and f.get("datei") and ordner_grund(f["datei"], eintraege) is not None:
            gefunden.add((str(f["repo"]), str(f["datei"])))
    return sorted(gefunden)


def ausschluss_hinweise(unwirksam: list) -> list:
    """Eigener Hinweis „Ausschluss nicht wirksam: …“ (ohne Einfluss auf die Note); leer, wenn nichts unwirksam war."""
    if not unwirksam:
        return []
    liste = ", ".join(f"`{n}`: `{d}`" for n, d in unwirksam[:10]) + (" …" if len(unwirksam) > 10 else "")
    return [{"id": "L2", "titel": T("bericht.auslassen_unwirksam_titel"),
             "text": [T("bericht.auslassen_unwirksam_text", liste=liste)]}]


def muster_ausgelassen(muster: list, auslassen: dict) -> str | None:
    """Grund, wenn alle Muster einer Karte Dateien in ausgelassenen Ordnern der Abhängigkeitsprüfung betreffen (nur OSV-Scanner
    und GuardDog); sonst None. Funde anderer Werkzeuge (Betterleaks, Opengrep) bleiben normale Funde."""
    gruende = []
    for m in muster or []:
        if m.get("werkzeug") not in AUSLASS_WERKZEUGE or not m.get("datei"):
            return None
        g = ordner_grund(m["datei"], (auslassen or {}).get(str(m.get("repo") or "").lower()))
        if g is None:
            return None
        gruende.append(g)
    return gruende[0] if gruende else None


def _id_nr(b: dict) -> int:
    m = re.fullmatch(r"X(\d+)", str(b.get("id")))
    return int(m.group(1)) if m else 10 ** 9


def _fund_schluessel(b: dict) -> tuple:
    """Schlüssel eines Fundes ohne Groß- und Kleinschreibung des Repo-Namens (AP-SEC14b Teil D3)."""
    muster = sorted(json.dumps({k: (v.lower() if k == "repo" and isinstance(v, str) else v) for k, v in m.items()},
                               sort_keys=True, ensure_ascii=False) for m in b.get("muster") or [])
    stellen = sorted(json.dumps([s.get("datei"), s.get("zeile"), s.get("werkzeug"), s.get("regel")], ensure_ascii=False)
                     for s in b.get("stellen") or [])
    return (str(b.get("repo") or "").lower(), b.get("baustein"), str(b.get("paket") or "").lower(), str(b.get("version") or ""),
            b.get("art", "befund"), tuple(muster), tuple(stellen))


def kennungen_zusammenlegen(liste: dict, heute: str = "", lauf_name: str = "") -> list:
    """Legt Karten zusammen, die sich nur in der Groß- und Kleinschreibung des Repo-Namens unterscheiden (AP-SEC14b Teil D3).
    Die ältere Kennung bleibt, die neuere bekommt den Status ``zusammengelegt`` und ``zusammengelegt_mit``; nichts wird gelöscht.
    Nur bei gleichem Stand (neu und offen zählen als gleich). Gibt [(ältere, neuere)] zurück."""
    gruppen: dict = {}
    for b in liste.get("befunde", []):
        if b.get("status") == ZUSAMMENGELEGT or not b.get("muster"):
            continue
        gruppen.setdefault(_fund_schluessel(b), []).append(b)
    paare = []
    stand = lambda b: "offen" if b.get("status") in ("neu", "offen") else b.get("status")   # noqa: E731
    for g in gruppen.values():
        g = sorted(g, key=_id_nr)
        if len(g) < 2:
            continue
        alt = g[0]
        for neu in g[1:]:
            if neu.get("repo") == alt.get("repo") or stand(neu) != stand(alt):
                continue   # gleiche Schreibweise (kein Fall dieser Regel) oder verschiedener Stand: nie still zusammenlegen
            neu["status"] = ZUSAMMENGELEGT
            neu["zusammengelegt_mit"] = alt["id"]
            neu["zusammengelegt_am"] = heute
            neu.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.zusammengelegt", id=alt["id"], lauf=lauf_name)})
            paare.append((alt["id"], neu["id"]))
    return paare


# ---------------------------------------------------------------- Texte (AP-SEC9e): alle Nutzertexte aus konfig/erklaerungen/teile/pruefen.<sprache>.yaml

T = sprache.t
ANZ = sprache.anz


def schwere_text(s) -> str:
    """Anzeige einer Schwere (Kennwert bleibt deutsch): „hoch“ bzw. „high“."""
    return (sprache.roh("bericht.schwere") or {}).get(s, s) if s else s


def riegel_version() -> str:
    """Version aus verteilung/einstellung.json (eine Quelle fuer Plugin, Marktplatz, Gemini, Skill und Bericht)."""
    try:
        return json.loads((Path(__file__).resolve().parent.parent / "verteilung" / "einstellung.json").read_text(encoding="utf-8"))["version"]
    except (OSError, ValueError, KeyError):
        return "?"


def status_text(s, erstmals=None, heute=None) -> str:
    """Anzeige eines Status. AP-SEC10a A1: "offen" mit erstmals == heute heisst "weiter offen (heute zuerst gefunden)"."""
    if s == "offen" and erstmals and erstmals == (heute or dt.date.today().isoformat()):
        return sprache.t("bericht.status_heute_zuerst")
    return (sprache.roh("bericht.status") or {}).get(s, s) if s else s


def zustand_text(s) -> str:
    return (sprache.roh("bericht.zustand") or {}).get(s, s) if s else s


def bereich_text(b) -> str:
    """Anzeige eines Bereichs der Übersicht (Kennwert bleibt deutsch, wird im Code verglichen)."""
    return (sprache.roh("bericht.bereich") or {}).get(b, b) if b else b


def werkzeug_name(w: str) -> str:
    return (sprache.roh("bericht.werkzeugname") or {}).get(w) or WERKZEUG_ANZEIGE.get(w, w)


# ---------------------------------------------------------------- Belegt-Zettel

class Belegt:
    """Belegt-Zettel und Warteliste für einen gemeinsam genutzten Rechner.

    Zeilenformat: <Projekt> | <Auftrag> | <Lauf> (Ende ca. HH:MM) | Start <JJJJ-MM-TT HH:MM> | PID <PID>
    """

    def __init__(self, ordner: Path | None, name: str, auftrag: str, minuten: int, wer: str | None = None):
        self.ordner = ordner
        self.wer = wer   # AP-SEC14e: Name des eigenen Eintrags (Option --wer), sonst zählt nur die PID-Kette
        self.name = name
        self.auftrag = auftrag
        self.minuten = minuten
        self.zeile = None

    @property
    def eingeschaltet(self) -> bool:
        """Nur mit ausdrücklicher Einstellung (AP-SEC12a): --belegt-ordner oder `belegt_ordner` in konfig/lokal.yaml."""
        return self.ordner is not None

    @property
    def aktiv(self) -> bool:
        return self.eingeschaltet and (self.ordner / "mac_belegt.txt").exists()

    @staticmethod
    def _lebt(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    @staticmethod
    def _eintraege(pfad: Path):
        if not pfad.exists():
            return []
        out = []
        for z in pfad.read_text(encoding="utf-8").splitlines():
            if not z.strip() or z.lstrip().startswith("#"):   # AP-SEC13a: Kommentarzeilen (Kopf der Liste) sind kein Eintrag
                continue
            teile = [t.strip() for t in z.split("|")]
            m = re.search(r"PID\s+(\d+)", z)
            s = re.search(r"Start\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2})", z)
            out.append({"zeile": z, "projekt": teile[0] if teile else "", "pid": int(m.group(1)) if m else None,
                        "start": s.group(1) if s else ""})
        return out

    @staticmethod
    def _eltern(pid: int) -> int | None:
        """Elternprozess über `ps -o ppid=` (AP-SEC14e Teil B). Unbekannt: None."""
        try:
            r = subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
            return int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else None
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    def _vorfahren(self) -> set[int]:
        """Eigene PID und alle Vorfahren (Elternkette bis PID 1)."""
        kette, pid = set(), os.getpid()
        while pid and pid > 1 and pid not in kette and len(kette) < 64:
            kette.add(pid)
            pid = self._eltern(pid)
        return kette

    def _eigen(self, e: dict, kette: set[int]) -> bool:
        """AP-SEC14e Teil B: Eintrag der eigenen Sitzung (PID eigen oder Vorfahre; mit --wer muss auch der Name passen)."""
        if e["pid"] is None or e["pid"] not in kette:
            return False
        return not self.wer or e["projekt"] == self.wer

    def _fremd_aktiv(self, pfad: Path):
        kette = self._vorfahren()
        return [e for e in self._eintraege(pfad)
                if e["zeile"] != self.zeile and not self._eigen(e, kette)
                and (e["pid"] is None or self._lebt(e["pid"]))]

    def _neue_zeile(self, lauf: str) -> str:
        jetzt = dt.datetime.now()
        ende = (jetzt + dt.timedelta(minutes=self.minuten)).strftime("%H:%M")
        return (f"{self.name} | {self.auftrag} | {lauf} (Ende ca. {ende}) | "
                f"Start {jetzt.strftime('%Y-%m-%d %H:%M')} | PID {os.getpid()}")

    def _anhaengen(self, pfad: Path, zeile: str) -> None:
        with open(pfad, "a", encoding="utf-8") as f:
            f.write(zeile + "\n")

    def _entfernen(self, pfad: Path, zeile: str) -> None:
        if not pfad.exists():
            return
        rest = [z for z in pfad.read_text(encoding="utf-8").splitlines() if z != zeile]
        inhalt = ("\n".join(rest) + "\n") if rest else ""
        fd, tmp = tempfile.mkstemp(dir=pfad.parent, prefix=".pruefen_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(inhalt)
        os.chmod(tmp, pfad.stat().st_mode & 0o777)
        os.replace(tmp, pfad)

    def belegen(self) -> None:
        if not self.eingeschaltet:
            return   # Standard: kein gemeinsamer Rechner, keine Datei, keine Meldung (AP-SEC12a)
        if not self.aktiv:
            meldung(T("konsole.belegt_fehlt", pfad=self.ordner / "mac_belegt.txt"))
            return
        belegt = self.ordner / "mac_belegt.txt"
        warte = self.ordner / "mac_warteliste.txt"
        fremd = self._fremd_aktiv(belegt)
        wartend = [e for e in self._fremd_aktiv(warte) if not e["zeile"].startswith(self.name + " ")]
        if fremd or wartend:
            wl = self._neue_zeile("wartet auf den Mac für Code-Prüfung")
            self._anhaengen(warte, wl)
            wer = "; ".join(e["zeile"] for e in (fremd or wartend))
            raise SystemExit(T("konsole.belegt_abbruch", wer=wer, zeile=wl))
        self.zeile = self._neue_zeile("Code-Prüfung")
        self._anhaengen(belegt, self.zeile)
        # Gegen gleichzeitigen Start: 10 Sekunden warten und neu lesen.
        time.sleep(10)
        for e in self._fremd_aktiv(belegt):
            if e["start"] and e["start"] <= self.zeile.split("Start ")[1][:16]:
                self.freigeben()
                raise SystemExit(T("konsole.belegt_gleichzeitig", zeile=e["zeile"]))
        meldung(T("konsole.belegt_ok"))

    def freigeben(self) -> None:
        if self.aktiv and self.zeile:
            self._entfernen(self.ordner / "mac_belegt.txt", self.zeile)
            self.zeile = None


LOKAL_EINSTELLUNG = BASIS / "konfig" / "lokal.yaml"   # nur auf dem eigenen Rechner, nie im Repo (.gitignore), AP-SEC12a


def lokale_einstellung(pfad: Path | None = None) -> dict:
    """Lokale, nicht veröffentlichte Einstellung (konfig/lokal.yaml). Fehlt sie: leer. Ungültig: Abbruch mit klarer Meldung."""
    pfad = pfad or LOKAL_EINSTELLUNG
    if not pfad.is_file():
        return {}
    try:
        d = yaml.safe_load(pfad.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise SystemExit(T("konsole.lokal_fehler", datei=pfad.name, fehler=type(e).__name__))
    if not isinstance(d, dict):
        raise SystemExit(T("konsole.lokal_fehler", datei=pfad.name, fehler="kein Abschnitt"))
    return d


def belegt_ordner_waehlen(cli: Path | None, lokal: dict | None = None) -> Path | None:
    """Ordner des Belegt-Zettels: Option --belegt-ordner, sonst `belegt_ordner` der lokalen Einstellung, sonst None (aus)."""
    if cli is not None:
        return Path(cli).expanduser()
    wert = (lokal if lokal is not None else lokale_einstellung()).get("belegt_ordner")
    return Path(str(wert)).expanduser() if wert else None


# ---------------------------------------------------------------- Hilfen

def ausfuehren(cmd, **kw) -> subprocess.CompletedProcess:
    env = kw.pop("env", None) or os.environ.copy()
    return subprocess.run(cmd, capture_output=True, text=True, env=env, **kw)


def umgebung() -> dict:
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "LANG", "LC_ALL", "USER", "LOGNAME", "TMPDIR", "SHELL", "TERM", "SSH_AUTH_SOCK")}
    env["PATH"] = os.pathsep.join([str(BIN), str(VENV_BIN), "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/opt/homebrew/bin", "/usr/local/bin"])
    env["PYTHONPATH"] = str(PLUGINS)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes"   # nie nach Passwort fragen (Git-Adressen per ssh)
    return env


def werkzeug_version(name: str, env: dict) -> str:
    args = {"betterleaks": ["--version"], "osv-scanner": ["--version"], "zizmor": ["--version"],
            "opengrep": ["--version"], "ash": ["--version"], "guarddog": ["--version"], "hadolint": ["--version"]}[name]
    prog = str(WURZEL / "venv-guarddog" / "bin" / "guarddog") if name == "guarddog" else name
    try:
        r = ausfuehren([prog] + args, env=env)
    except OSError:   # Werkzeug fehlt: kein Absturz; der Lauf meldet es spaeter als ausgefallen (AP-SEC8b)
        return T("bericht.version_fehlt")
    text = (r.stdout or r.stderr or "").strip().splitlines()
    zeile = text[0] if text else T("bericht.version_unbekannt")
    m = re.search(r"v?(\d+\.\d+\.\d+)", zeile)
    return m.group(1) if m else zeile[:40]


def sha256(pfad: Path) -> str:
    h = hashlib.sha256()
    with open(pfad, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def pruefsummen_lesen() -> dict:
    """Liest werkzeuge/pruefsummen.txt: feste SHA-256 bzw. Digest je Werkzeug."""
    out = {}
    if not PRUEFSUMMEN.exists():
        return out
    for z in PRUEFSUMMEN.read_text(encoding="utf-8").splitlines():
        if not z.strip() or z.startswith("#"):
            continue
        teile = z.split()
        if len(teile) < 3:
            continue
        wert, name, pfad = teile[0], teile[1], teile[2]
        kurz = name.split("-")[0].replace(".sh", "")
        out[kurz] = wert
        if kurz == "bundletool":
            out["bundletool_pfad"] = pfad
    return out


def kurzname(konfig: dict, slug: str) -> str:
    k = konfig.get("kurzname") or re.sub(r"[^A-Za-z0-9]", "", str(konfig.get("projekt") or slug))
    return k or slug


def datum_anzeige(d: str) -> str:
    """Datum für Nutzertexte: deutsch 03.12.2026, englisch 2026-12-03 (sprache.datum)."""
    return sprache.datum(d)


# ---------------------------------------------------------------- Schritte

def kopien_holen(konfig: dict, ziel: Path, env: dict) -> list:
    """Holt je Eintrag in `repos` eine Pruefkopie: `github` (BESITZER/NAME), `git` (Adresse eines beliebigen
    Git-Dienstes) oder `ordner` (lokaler Ordner, wird kopiert). Am Original wird nichts geaendert."""
    repos = []
    for r in konfig.get("repos") or []:
        name = r.get("name")
        quellen_felder = [k for k in ("github", "git", "ordner") if r.get(k)]
        if not name or not re.fullmatch(r"[A-Za-z0-9_.-]+", str(name)) or len(quellen_felder) != 1:
            raise SystemExit(T("konsole.konfig_quelle", r=repr(r)))
        art = quellen_felder[0]
        zweig = r.get("zweig") or ("main" if art == "github" else None)
        ordner = ziel / "repos" / name
        if art == "ordner":
            ausschluss = r.get("ausschluss") or []
            if isinstance(ausschluss, str):
                ausschluss = [ausschluss]
            try:
                # AP-SEC12a Teil B: erst planen und melden (Anzahl, Größe), über der Grenze anhalten, dann kopieren
                plan = quellen.ordner_plan(Path(str(r["ordner"])).expanduser(), [str(x) for x in ausschluss])
                meldung(T("konsole.ordner_plan", name=name, dateien=ANZ("konsole.dateien", len(plan["dateien"])),
                          groesse=quellen.groesse_text(plan["bytes"]),
                          git=ANZ("konsole.ordner_git_ignoriert", plan["ignoriert"]) if plan["git"] else T("konsole.ordner_kein_git")))
                kopie = quellen.ordner_kopieren(plan["quelle"], ordner, plan=plan)
            except quellen.ZuGross as e:
                raise SystemExit(str(e))
            except ValueError as e:
                meldung(T("konsole.kopie_fehlgeschlagen", name=name, fehler=e))
                repos.append({"name": name, "ordner": str(r["ordner"]), "quelle": "ordner", "ok": False})
                continue
            os.chmod(ordner, 0o700)
            # Opengrep prueft nur Dateien, die git kennt (und die Kopie liegt in einem git-Ordner, in dem roh/ ignoriert wird):
            # darum die Kopie zu einem eigenen, leeren git-Ordner machen und alles vormerken (nichts wird festgeschrieben).
            for cmd in (["git", "init", "-q", "--template="], ["git", "-c", "core.hooksPath=/dev/null", "add", "-A"]):
                ausfuehren(cmd, env=env, cwd=str(ordner), timeout=300)
            eintrag = {"name": name, "ordner": str(Path(str(r["ordner"])).expanduser().resolve()), "quelle": "ordner", "zweig": None,
                       "ok": True, "pfad": ordner, "commit": "", "commit_kurz": T("bericht.commit_lokal"), "commit_zeit": kopie["zeit"],
                       "kopie": kopie, "eigene_ash_konfig": any((ordner / x).exists() for x in (".ash", ".ash.yaml", ".ash.yml", "ash.yaml")),
                       "schluessel_versioniert": kopie["schluessel_versioniert"], "schluessel_lokal": kopie["schluessel_lokal"]}
            repos.append(eintrag)
            meldung(ANZ("konsole.ordner_kopiert", kopie["dateien"], name=name, ausgelassen=(
                T("konsole.ausgelassen", liste=", ".join(sorted(kopie["ausgelassen_ordner"]))) if kopie["ausgelassen_ordner"] else "")))
            if kopie["schluessel_versioniert"]:
                meldung(ANZ("konsole.schluessel_versioniert", len(kopie["schluessel_versioniert"])))
            if kopie["schluessel_lokal"]:
                meldung(ANZ("konsole.schluessel_lokal", len(kopie["schluessel_lokal"])))
            continue
        if art == "github":
            gh = r["github"]
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", gh):
                raise SystemExit(T("konsole.konfig_github", r=repr(r)))
            adresse = f"{GITHUB_BASIS}{gh}.git"
        else:
            try:
                adresse = quellen.adresse_pruefen(r["git"])
            except ValueError as e:
                raise SystemExit(T("konsole.konfig_fehler", fehler=e))
        if zweig is not None and not re.fullmatch(r"[A-Za-z0-9_./-]+", str(zweig)) or str(zweig or "").startswith("-"):
            raise SystemExit(T("konsole.konfig_zweig", zweig=repr(zweig)))
        datei_erlaubt = "always" if adresse.startswith("file://") else "never"
        cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", f"protocol.file.allow={datei_erlaubt}", "clone",
               "--depth", "1"] + (["--branch", zweig] if zweig else []) + ["--single-branch", "--no-tags", "--quiet",
               "--", adresse, str(ordner)]
        lauf = ausfuehren(cmd, env=env, timeout=600)
        if lauf.returncode != 0:
            meldung(T("konsole.kopie_fehlgeschlagen", name=name, fehler=lauf.stderr.strip()[:200]))
            repos.append({"name": name, art: r[art], "zweig": zweig, "quelle": art, "ok": False})
            continue
        if not zweig:
            zweig = ausfuehren(["git", "-C", str(ordner), "rev-parse", "--abbrev-ref", "HEAD"], env=env).stdout.strip() or "HEAD"
        commit = ausfuehren(["git", "-C", str(ordner), "rev-parse", "HEAD"], env=env).stdout.strip()
        zeit = ausfuehren(["git", "-C", str(ordner), "log", "-1", "--format=%cI"], env=env).stdout.strip()
        eigene_ash = any((ordner / p).exists() for p in (".ash", ".ash.yaml", ".ash.yml", "ash.yaml"))
        # AP-SEC12a Teil C: Schlüsselspeicher in der frischen Kopie sind versioniert; aus der Kopie nehmen (nie lesen), Befund wie im Ordner-Weg
        schluessel = quellen.schluessel_aus_kopie(ordner)
        eintrag = {"name": name, "zweig": zweig, "ok": True, "pfad": ordner, "quelle": art,
                   "commit": commit, "commit_kurz": commit[:7], "commit_zeit": zeit, "eigene_ash_konfig": eigene_ash,
                   "schluessel_versioniert": schluessel, "schluessel_lokal": []}
        eintrag[art] = r[art]
        repos.append(eintrag)
        meldung(f"  {name}: {zweig} @ {commit[:7]}")
    return repos


def regelsaetze_waehlen(angabe) -> tuple[list, bool]:
    """Welche freien Regelsätze laufen (AP-SEC9g). Leer oder `auto`: alle. Namen aus regelsaetze.SAETZE: nur diese.
    Alte Angaben `p/<name>` (Semgrep-Regeln, nicht mehr geladen) zählen wie `auto`. Gibt (Namen, alte Angabe da) zurück."""
    werte = [str(x).strip() for x in (angabe if isinstance(angabe, list) else ([angabe] if angabe else []))]
    alt = any(w.startswith("p/") for w in werte)
    namen = []
    for w in werte:
        if w == "auto" or w.startswith("p/"):
            namen += [n for n in regelsaetze.SAETZE if n not in namen]
        elif w in regelsaetze.SAETZE:
            if w not in namen:
                namen.append(w)
        else:
            raise SystemExit(T("konsole.konfig_regelsatz", satz=repr(w), erlaubt=", ".join(["auto"] + list(regelsaetze.SAETZE))))
    return (namen or list(regelsaetze.SAETZE)), alt


def regelsaetze_laden(namen: list, ziel: Path) -> tuple[list, str]:
    """Prüft die installierten freien Sätze (fester Commit, Summe über den Inhalt) und kopiert die Regeldateien nach ziel.
    Gibt (Sätze, Fehlertext) zurück; bei einem Fehler läuft Opengrep nicht (Grund im Bericht)."""
    ziel.mkdir(parents=True, exist_ok=True)
    try:
        liste = regelsaetze.liste_lesen(WERKZEUGE / "pruefsummen_alle.txt")
        regeln = regelsaetze.vorbereiten(WURZEL, ziel, liste, namen)
        regelsaetze.eigene_kopieren(ziel)   # AP-SEC14h: eigene Regeln laufen immer mit
        return regeln, ""
    except (regelsaetze.RegelFehler, OSError) as e:
        shutil.rmtree(ziel, ignore_errors=True)
        return [], str(e)


def betreiber_konfig(ordner: Path, projekt: str, regel_ordner: Path | None, bl_konfig: Path | None,
                     auslassen: list | None = None, dateiname: str = "ash.yaml") -> Path:
    """ASH-Konfig der Betreiber-Stufe: muss außerhalb jedes git-Ordners liegen. ``auslassen``: Ordner, die der OSV-Scanner nicht
    liest (AP-SEC14b Teil C)."""
    scanners: dict = {"zizmor": {"options": {"persona": "auditor"}}}
    if auslassen:
        scanners["osv-scanner"] = {"options": {"auslassen": [str(x) for x in auslassen]}}
    if regel_ordner is not None:
        scanners["opengrep"] = {"options": {"config": str(regel_ordner)}}
    if bl_konfig is not None:
        scanners["betterleaks"] = {"options": {"config_datei": str(bl_konfig)}}
    pfad = ordner / dateiname
    pfad.write_text(yaml.safe_dump({"project_name": projekt, "scanners": scanners}, allow_unicode=True), encoding="utf-8")
    return pfad


def ash_laufen(repo: dict, ausgabe: Path, konfig_datei: Path, env: dict, log: Path, scanner: list | None = None) -> dict:
    cmd = ["ash", "scan", "--mode", "local", "--source-dir", str(repo["pfad"]), "--output-dir", str(ausgabe),
           "--config", str(konfig_datei), "--ash-plugin-modules", "sicherheit_ash_plugins",
           "--scanners", ",".join(scanner or SCANNER), "--no-progress", "--simple"]
    lauf = ausfuehren(cmd, env=env, timeout=3600)
    log.write_text(lauf.stdout + "\n" + lauf.stderr, encoding="utf-8")
    os.chmod(log, 0o600)
    agg = ausgabe / "ash_aggregated_results.json"
    flat = ausgabe / "reports" / "ash.flat.json"
    status = {}
    funde = []
    if agg.exists():
        a = json.loads(agg.read_text(encoding="utf-8"))
        for n in SCANNER:
            s = (a.get("scanner_results") or {}).get(n) or {}
            status[n] = s.get("status") or "FEHLT"
    if flat.exists():
        for f in json.loads(flat.read_text(encoding="utf-8")).get("findings") or []:
            if f.get("is_suppressed"):
                continue
            try:
                props = json.loads(f.get("properties") or "{}")
            except ValueError:
                props = {}
            # Bewusst NICHT gelesen: code_snippet, raw_data (koennten Dateiinhalte enthalten).
            funde.append({
                "repo": repo["name"],
                "werkzeug": f.get("scanner") or "",
                "regel": f.get("rule_id") or "",
                "datei": f.get("file_path") or "",
                "zeile": f.get("line_start"),
                "zeile_ende": f.get("line_end"),
                "schwere": SCHWERE_ASH.get(str(f.get("severity") or "").upper(), "mittel"),
                "ash_schwere": str(f.get("severity") or "").upper(),
                "text": (f.get("description") or f.get("title") or "")[:400],
                "paket": props.get("paket"),
                "version": props.get("version"),
                "festgelegt": props.get("festgelegt"),
                "behoben_ab": props.get("behoben_ab"),
                "konfigurationen": props.get("konfigurationen") or [],
                "nur_bauen": bool(props.get("nur_bauen")),
                # AP-SEC13b: nur bei „Abhängigkeitsliste fehlerhaft“; der Inhalt geht nur in HTML und PDF, nie in die Weitergabe
                "zeileninhalt": props.get("zeileninhalt"),
                "getrennt": bool(props.get("getrennt")),
                "abh_nicht_geprueft": bool(props.get("nicht_geprueft")),
            })
    erg = {"exit": lauf.returncode, "status": status, "funde": funde, "abhaengigkeiten": abhaengigkeiten_lesen(ausgabe)}
    erg["ausfall"], erg["ausfall_ash"] = ausfallgruende_lesen(ausgabe, agg, status, lauf, [repo.get("pfad")])   # AP-SEC14b Teil B
    # AP-SEC8b: Opengrep kann mit Teilfehlern "fertig" melden (Absturz, Zeitgrenze). Das Feld "errors" wird gelesen,
    # damit ein halber Lauf nie wie ein ganzer aussieht. Syntaxfehler einzelner Dateien sind nur ein Hinweis.
    for p in sorted((ausgabe / "scanners" / "opengrep").glob("**/*.json")) if (ausgabe / "scanners" / "opengrep").is_dir() else []:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        if isinstance(d, dict) and "errors" in d and "results" in d:
            e = werkzeugstatus.opengrep_fehler_lesen(d)
            erg["opengrep_syntax"] = e["syntax"]
            if e["fatal"] and status.get("opengrep") in GELAUFEN:
                status["opengrep"] = "TEILWEISE"
                erg["opengrep_fatal"] = ANZ("bericht.opengrep_fatal", len(e["fatal"]), arten=", ".join(sorted(set(e["fatal"]))))
            break
    return erg


def protokoll_lesen(ordner: Path, grenze: int = 256 * 1024) -> str:
    """Text der Fehlerprotokolle (``*.stderr.log``) unter ``ordner``; Links werden nicht gefolgt, je Datei höchstens ``grenze`` Byte."""
    text = ""
    for p in sorted(ordner.rglob("*.stderr.log")) if ordner.is_dir() else []:
        try:
            if p.is_symlink() or not p.is_file():
                continue
            with open(p, "rb") as h:
                text += h.read(grenze).decode("utf-8", errors="replace") + "\n"
        except OSError:
            continue
    return text


def ausfallgruende_lesen(ausgabe: Path, agg: Path, status: dict, lauf, baeume: list) -> tuple:
    """Grund je ausgefallenem Werkzeug (AP-SEC14b Teil B): letzte aussagekräftige Zeile des Fehlerprotokolls oder Rückgabewert
    mit kurzer Erklärung, bereinigt (höchstens 200 Zeichen, ``~``, keine Pfade außerhalb des Baums, Geheimnisse maskiert).
    Zweiter Wert: Grund des ASH-Aufrufs selbst, wenn keine Ergebnisdatei da ist."""
    baeume = [b for b in baeume if b]
    codes = {}
    if agg.exists():
        try:
            codes = {n: (s or {}).get("exit_code") for n, s in (json.loads(agg.read_text(encoding="utf-8")).get("scanner_results") or {}).items()}
        except (OSError, ValueError, AttributeError):
            codes = {}
    ausfall = {}
    for n, s in status.items():
        if s in GELAUFEN or s == "SKIPPED":
            continue
        ausfall[n] = werkzeugstatus.ausfallgrund(protokoll_lesen(ausgabe / "scanners" / n), codes.get(n), baeume)
    ash_grund = ""
    if not agg.exists():
        ash_grund = werkzeugstatus.ausfallgrund(getattr(lauf, "stderr", "") or getattr(lauf, "stdout", ""), getattr(lauf, "returncode", None), baeume)
    return ausfall, ash_grund


def abhaengigkeiten_lesen(ausgabe: Path) -> list:
    """Liste der vom OSV-Scanner gelesenen Abhängigkeitsdateien (Plugin-Datei abhaengigkeiten.json, AP-SEC13a)."""
    liste: dict = {}
    for p in sorted(ausgabe.rglob("abhaengigkeiten.json")) if ausgabe.is_dir() else []:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for e in d if isinstance(d, list) else []:
            if isinstance(e, dict) and e.get("pfad"):
                liste.setdefault(str(e["pfad"]), e)
    return [liste[k] for k in sorted(liste)]


_LOG_REGEL = re.compile(r"(^|[._\-])(android_|kotlin_|ios_)*(log|logs|logging|logger|nslog|os_log)([._\-]|$)", re.I)


def ist_log_fund(f: dict, erkl: dict | None = None) -> bool:
    """Opengrep-Fund zu Log-Ausgaben (Befund-Art og_app_log oder eine Regel, die nach Logs benannt ist), AP-SEC13b."""
    if f.get("werkzeug") != "opengrep":
        return False
    return erklaerungen.art_fuer(f, erkl) == "og_app_log" or bool(_LOG_REGEL.search(str(f.get("regel") or "").rsplit(".", 1)[-1]))


def nur_test_markieren(funde: list, repos: dict) -> None:
    """Setzt bei Log-Funden ``nur_test`` (AP-SEC13b Teil B): nur in Testversionen (Debug-Zweig, ``#if DEBUG``, R8-Regel)
    oder R8-Regel vorhanden, aber im Release aus. Die Schwere bleibt immer gleich."""
    erkl = erklaerungen.laden()
    cache: dict = {}
    for f in funde:
        f.pop("nur_test", None)
        if not f.get("zeile") or not f.get("datei") or not ist_log_fund(f, erkl):
            continue
        r = (repos or {}).get(f.get("repo")) or {}
        if not r.get("pfad"):
            continue
        h = nur_debug.hinweis(Path(r["pfad"]), f["datei"], f["zeile"], cache)
        if h:
            f["nur_test"] = dict(h, datei=f["datei"])


def nur_test_daten(g: list) -> list:
    """Einträge ``nur_test`` einer Fundgruppe, je Stelle einmal, sortiert."""
    out = {}
    for f in g:
        if f.get("nur_test"):
            out[(f["nur_test"]["datei"], int(f["nur_test"]["zeile"]))] = f["nur_test"]
    return [out[k] for k in sorted(out)]


def nur_test_satz(eintraege: list) -> str:
    """Hinweis „nur in Testversionen (im Release entfernt)“ mit Grund je Stelle, bzw. warum er nicht gilt (AP-SEC13b)."""
    if not eintraege:
        return ""
    weg, aus = [], []
    for e in eintraege:
        werte = {k: e.get(k) for k in ("datei", "zeile", "bedingung_zeile", "methode", "regel_datei", "regel_zeile", "build_datei", "build_zeile")}
        if e.get("grund") == "r8_aus":
            build = (T("bericht.nur_test.build_aus", datei=e["build_datei"], zeile=e["build_zeile"]) if e.get("build_zeile")
                     else T("bericht.nur_test.build_fehlt"))
            aus.append(T("bericht.nur_test.r8_aus", build=build, **werte))
        elif e.get("entfernt"):
            weg.append(T("bericht.nur_test.grund_" + str(e["grund"]), **werte))
    teile = []
    if weg:
        teile.append(T("bericht.nur_test.entfernt", stellen="; ".join(weg)))
    teile += aus
    return " ".join(teile + [T("bericht.nur_test.schwere")])


def osv_konfig_satz(g: list) -> str:
    """Satz zu den Gradle-Konfigurationen eines Pakets (AP-SEC13a); leer, wenn kein Fund aus einer Gradle-Lockfile stammt."""
    konf = []
    for f in g:
        for k in f.get("konfigurationen") or []:
            if k not in konf:
                konf.append(k)
    if not konf:
        return ""
    satz = T("bericht.beleg_osv_konfig", liste=", ".join(f"`{k}`" for k in konf[:12]) + (" …" if len(konf) > 12 else ""))
    if all(f.get("nur_bauen") for f in g):
        satz += " " + T("bericht.beleg_osv_nur_bauen")
    return satz


def abh_stand(e: dict) -> str:
    """Stand einer Abhängigkeitsdatei in einfachen Worten (AP-SEC13b): geprüft, teilweise geprüft oder nicht geprüft mit Grund.
    Nie der Inhalt einer Zeile."""
    if e.get("nicht_geprueft"):
        schluessel = str(e.get("grund") or "unbekannt")
        if schluessel == "aufloesung" and not e.get("aufloesung_paket"):
            schluessel = "aufloesung_allgemein"   # AP-SEC14b: die Auflösung scheiterte, ohne dass ein Paket genannt wird (zum Beispiel widersprüchliche Versionen)
        grund = T("bericht.abh_grund." + schluessel, detail=e.get("detail") or "?", paket=e.get("aufloesung_paket") or "?")
        return T("bericht.abh_stand.nicht_geprueft", grund=grund)
    if e.get("ohne_aufloesung"):   # AP-SEC14b: gelesen, aber ohne die Aufloesung der Abhaengigkeiten (nur festgelegte Versionen)
        return T("bericht.abh_stand.ohne_aufloesung" if e.get("aufloesung_paket") else "bericht.abh_stand.ohne_aufloesung_allgemein",
                 paket=e.get("aufloesung_paket") or "?")
    getrennt = e.get("getrennte_zeilen") or []
    weg = [z for z in e.get("fehlerhafte_zeilen") or [] if z not in getrennt]
    if weg:
        return ANZ("bericht.abh_stand.teilweise", len(weg), zeilen=", ".join(str(z) for z in weg[:12]) + (" …" if len(weg) > 12 else ""))
    if getrennt:
        return T("bericht.abh_stand.getrennt", zeilen=", ".join(str(z) for z in getrennt[:12]) + (" …" if len(getrennt) > 12 else ""))
    return T("bericht.abh_stand.geprueft")


def abh_nicht_geprueft(laeufe: dict) -> list:
    """(Repo, Datei, Grund) aller Abhängigkeitsdateien, die gefunden, aber nicht geprüft wurden (AP-SEC13b)."""
    return [(name, e["pfad"], abh_stand(e)) for name in sorted(laeufe)
            for e in (laeufe[name] or {}).get("abhaengigkeiten") or [] if e.get("nicht_geprueft")]


def abh_tabelle(laeufe: dict) -> list:
    """Zeilen der Tabelle der Abhängigkeitsdateien: Repo, Datei, Art, Pakete, Stand (Bericht und Weitergabe)."""
    zeilen = []
    for name in sorted(laeufe):
        for e in (laeufe[name] or {}).get("abhaengigkeiten") or []:
            art = ", ".join(e.get("oekosysteme") or []) or "?"
            if e.get("gradle"):
                art += f" ({T('bericht.anhang.abh_gradle')})"
            zeilen.append([f"`{name}`", f"`{e['pfad']}`", art, str(e.get("pakete", 0)), abh_stand(e)])
    return zeilen


def abhaengigkeiten_anhang(laeufe: dict) -> dict | None:
    """Anhang „Gelesene Abhängigkeitsdateien“: Repo, Pfad, Art, Anzahl Pakete, Stand (AP-SEC13a, Stand seit AP-SEC13b)."""
    zeilen = abh_tabelle(laeufe)
    if not zeilen:
        return None
    return {"titel": T("bericht.anhang.abhaengigkeiten"), "tabelle": {"kopf": sprache.roh("bericht.anhang.abh_kopf"), "zeilen": zeilen},
            "text": [T("bericht.anhang.abh_text")]}


def abh_fehlerhaft_beleg(g: list) -> tuple:
    """Beleg und Zeileninhalte der Karte „Abhängigkeitsliste fehlerhaft“ (AP-SEC13b). Der Beleg nennt Datei, Zeilen und
    Anzahl, nie den Inhalt; die Inhalte gehen getrennt zurück (nur für HTML und PDF)."""
    zeilen = sorted({int(f["zeile"]) for f in g if str(f.get("zeile") or "").isdigit()})
    dateien = sorted({f["datei"] for f in g if f.get("datei")})
    getrennt = sorted({int(f["zeile"]) for f in g if f.get("getrennt") and str(f.get("zeile") or "").isdigit()})
    uebersprungen = [z for z in zeilen if z not in getrennt]
    beleg = ANZ("bericht.beleg_abh_fehlerhaft", len(zeilen), datei=", ".join(f"`{d}`" for d in dateien),
                zeilen=", ".join(str(z) for z in zeilen), uebersprungen=len(uebersprungen))
    if getrennt:
        beleg += " " + T("bericht.beleg_abh_getrennt", zeilen=", ".join(str(z) for z in getrennt))
    if any(f.get("abh_nicht_geprueft") for f in g):
        beleg += " " + T("bericht.beleg_abh_nichts_lesbar")
    inhalte = []
    for f in sorted(g, key=lambda x: int(x["zeile"]) if str(x.get("zeile") or "").isdigit() else 0):
        if f.get("zeileninhalt"):
            eintrag = T("bericht.abh_zeileninhalt", zeile=f.get("zeile"), inhalt=str(f["zeileninhalt"]).replace("`", "'"))
            if eintrag not in inhalte:
                inhalte.append(eintrag)
    return beleg, inhalte


DEPENDABOT_DATEIEN = (".github/dependabot.yml", ".github/dependabot.yaml")
ZIZMOR_SCHWERE = {"high": "hoch", "medium": "mittel", "low": "niedrig", "informational": "hinweis", "unknown": "mittel"}


def zizmor_funde_lesen(daten, repo: str, datei: str) -> list:
    """zizmor-Ausgabe (--format json) in Funde wie aus ASH: Regel `zizmor/<Kennung>`, Zeile 1-basiert."""
    out = []
    for z in daten if isinstance(daten, list) else []:
        orte = [o for o in z.get("locations") or [] if (o.get("symbolic") or {}).get("kind", "Primary") == "Primary"] or z.get("locations") or []
        ort = ((orte[0].get("concrete") or {}).get("location") or {}) if orte else {}
        start = (ort.get("start_point") or {}).get("row")
        ende = (ort.get("end_point") or {}).get("row")
        schwere = str((z.get("determinations") or {}).get("severity") or "unknown").lower()
        out.append({"repo": repo, "werkzeug": "zizmor", "regel": f"zizmor/{z.get('ident') or ''}", "datei": datei,
                    "zeile": start + 1 if isinstance(start, int) else None, "zeile_ende": ende + 1 if isinstance(ende, int) else None,
                    "schwere": ZIZMOR_SCHWERE.get(schwere, "mittel"), "text": str(z.get("desc") or "")[:400],
                    "paket": None, "version": None, "festgelegt": None, "behoben_ab": None})
    return out


def dependabot_laufen(repo: dict, env: dict, programm: Path | None = None) -> tuple[str | None, list]:
    """AP-SEC9g2 Teil D1: ASH gibt zizmor nur GitHub-Abläufe, nicht `.github/dependabot.yml`. Hier läuft zizmor zusätzlich
    auf dieser Datei (zum Beispiel Prüfung `dependabot-cooldown`: Wartezeit vor neuen Versionen). Ohne Netz (--offline).
    Gibt (Status, Funde) zurück; Status None = keine Datei, PASSED/FAILED = gelaufen, FEHLER = zizmor ist ausgefallen."""
    pfad = Path(repo["pfad"])
    dateien = [d for d in DEPENDABOT_DATEIEN if (pfad / d).is_file()]
    if not dateien:
        return None, []
    programm = programm or BIN / "zizmor"
    funde = []
    for d in dateien:
        try:
            lauf = ausfuehren([str(programm), "--offline", "--persona", "auditor", "--format", "json", "--", d],
                              env=env, cwd=str(pfad), timeout=300)
        except (OSError, subprocess.TimeoutExpired):
            return "FEHLER", funde
        # zizmor: 0 = ohne Funde, 10 bis 14 = mit Funden (nach Schwere), alles andere = Fehler
        if lauf.returncode != 0 and not 10 <= lauf.returncode <= 14:
            return "FEHLER", funde
        try:
            funde += zizmor_funde_lesen(json.loads(lauf.stdout or "[]"), repo["name"], d)
        except ValueError:
            return "FEHLER", funde
    return ("FAILED" if funde else "PASSED"), funde


def doppelungen_entfernen(funde: list) -> list:
    gesehen, out = set(), []
    for f in funde:
        k = (f["repo"], f["werkzeug"], f["regel"], f["datei"], f["zeile"], f.get("paket"))
        if k not in gesehen:
            gesehen.add(k)
            out.append(f)
    return out


# ---------------------------------------------------------------- Abgleich

def passt(muster: dict, f: dict) -> bool:
    if muster.get("typ") == "datei_fehlt":
        return False
    if muster.get("repo") and str(muster["repo"]).lower() != str(f["repo"]).lower():   # AP-SEC14b Teil D3: ohne Groß- und Kleinschreibung
        return False
    if muster.get("werkzeug") and muster["werkzeug"] != f["werkzeug"]:
        return False
    if muster.get("regel") and not re.search(muster["regel"], f["regel"] or ""):
        return False
    if muster.get("datei") and not fnmatch.fnmatch(f["datei"] or "", muster["datei"]):
        return False
    if muster.get("paket") and (f.get("paket") or "").lower() != muster["paket"].lower():
        return False
    if muster.get("version") and str(f.get("version") or "") != str(muster["version"]):
        return False   # Einordnung eines Pakets gilt nur für die gelesene Version (neue Version: neu prüfen)
    if "festgelegt" in muster and bool(f.get("festgelegt")) != bool(muster["festgelegt"]):
        return False
    if muster.get("zeile") and str(f.get("zeile")) != str(muster["zeile"]):
        return False
    return True


def hand_passt(muster: dict, f: dict, repos: dict, umstellen: bool, art: dict) -> bool:
    """Hand-Einordnung (AP-SEC7b): gilt fuer Fund in einer Code-Kopie nur, wenn Regel, Datei UND Fingerabdruck der Stelle
    stimmen (`fingerabdruck`: Liste im Muster). Passt nur das alte Muster, aber nicht der Fingerabdruck, erscheint der Fund
    als "neu pruefen". Mit `umstellen` wird der Fingerabdruck der heutigen Stelle in das Muster geschrieben (Umstellung
    alter Datei-Einordnungen; ein Muster mit `zeile` stellt nur diese Zeile um). Funde ohne Datei und Zeile (Websites,
    Server, App) haben keine Fundstelle in einer Datei und gelten wie bisher."""
    if not passt(muster, f):
        return False
    if not einordnung.ist_code_stelle(f, repos):
        return True
    if muster.get("paket") and muster.get("version") and not f.get("zeile"):
        return True   # Paket-Fund (GuardDog, OSV) ohne Zeile: Name und Version sind die genaue Stelle (AP-SEC9b)
    fp = einordnung.fingerabdruck(f, repos)
    if fp is None:
        return False   # Stelle nicht lesbar: im Zweifel Befund
    bekannt = [str(x) for x in muster.get("fingerabdruck") or []]
    if fp in bekannt:
        return True
    gestellt = art.setdefault("muster_ids", set())
    if umstellen and (not bekannt or id(muster) in gestellt):   # nur Eintraege ohne Fingerabdruck; mehrere Treffer je Eintrag
        gestellt.add(id(muster))
        muster["fingerabdruck"] = bekannt + [fp]
        art["umgestellt"] = art.get("umgestellt", 0) + 1
        return True
    f["neu_pruefen"] = T("bericht.hand_andere_stelle")
    return False


def app_name(repo: str) -> str:
    """Anzeigename fuer App-Funde: app:ios = iPhone-App, sonst Android-App."""
    return T("bericht.app_name.ios") if repo == "app:ios" else T("bericht.app_name.android")


def abgedeckt(muster: dict, repos: dict, laeufe: dict) -> bool:
    name = muster.get("repo") or ""
    if name.startswith(("aussen:", "app:")):
        # Website-, Server- und App-Teile: das zustaendige Werkzeug muss fuer dieses Ziel gelaufen sein.
        st = (laeufe.get(name) or {}).get("status") or {}
        w = muster.get("werkzeug")
        return (st.get(w) in GELAUFEN) if w else bool(st) and all(v in GELAUFEN for v in st.values())
    r = repos.get(name)
    if not r or not r.get("ok"):
        return False
    if muster.get("typ") == "datei_fehlt":
        return True
    w = muster.get("werkzeug")
    st = (laeufe.get(r["name"]) or {}).get("status") or {}
    return (st.get(w) in GELAUFEN) if w else all(st.get(x) in GELAUFEN for x in SCANNER)


def datei_fehlt_treffer(muster: dict, repos: dict) -> bool:
    r = repos.get(muster.get("repo"))
    return bool(r and r.get("ok") and not (r["pfad"] / muster["datei"]).exists())


AUSSEN = "aussen:"


def aussen_fp(f: dict) -> str | None:
    """AP-SEC12b F2: Fingerabdruck eines Außen-Funds = Ziel (Domain oder Host), Werkzeug und Regel. Damit wird eine Karte je
    Ziel geführt (zum Beispiel DMARC bei zwei Domains: eine behoben, eine offen). Lesbar, ohne Geheimnis (Ziel steht schon im Muster)."""
    repo = str(f.get("repo") or "")
    if not repo.startswith(AUSSEN):
        return None
    return "|".join(["aussen", repo[len(AUSSEN):], str(f.get("werkzeug") or ""), str(f.get("regel") or "")])


def aussen_stellen(b: dict, muster: list, treffer: list, laeufe: dict, vorher: str | None, heute: str, lauf_name: str,
                   aenderungen: dict) -> None:
    """AP-SEC12b F2: Stand je Ziel (`stellen_stand`: {ziel: offen|behoben}) für Karten mit Außen-Mustern.

    Ein Ziel ist offen, wenn heute ein Fund für dieses Ziel passt; behoben, wenn die Prüfung für dieses Ziel gelaufen ist
    und nichts passt; sonst (nicht geprüft) bleibt der alte Stand. Ältere Karten (vor AP-SEC12b, ohne `stellen_stand`) gelten
    beim ersten Lauf für jedes Ziel ihrer Muster als offen, wenn die Karte offen war. Neu behobene Ziele einer weiter offenen
    Karte stehen in aenderungen["stellen_behoben"], die übrigen offenen Ziele dieser Karte in aenderungen["stellen_offen"]."""
    alt = b.get("stellen_stand") or {}
    ziele = {str(m["repo"])[len(AUSSEN):] for m in muster if str(m.get("repo") or "").startswith(AUSSEN)}
    ziele |= {str(f["repo"])[len(AUSSEN):] for f in treffer if str(f.get("repo") or "").startswith(AUSSEN)}
    ziele |= set(alt)
    if not ziele:
        return
    stand = {}
    for z in sorted(ziele):
        if any(f.get("repo") == AUSSEN + z for f in treffer):
            stand[z] = "offen"
            continue
        ms = [dict(m, repo=AUSSEN + z) for m in muster
              if m.get("typ") != "datei_fehlt" and (m.get("repo") == AUSSEN + z or not m.get("repo"))]
        if ms and all(abgedeckt(m, {}, laeufe) for m in ms):
            stand[z] = "behoben"
        elif z in alt:
            stand[z] = alt[z]
    b["stellen_stand"] = stand
    if b.get("status") not in ("neu", "offen"):
        return   # ganze Karte behoben oder akzeptiert: steht schon in den Änderungen der Karte
    war_offen = (lambda z: alt.get(z) == "offen") if alt else (lambda z: vorher in ("neu", "offen"))
    neu_behoben = [z for z, s in stand.items() if s == "behoben" and war_offen(z)]
    for z in neu_behoben:
        aenderungen.setdefault("stellen_behoben", []).append((b["id"], z))
        b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.stelle_behoben", ziel=z, lauf=lauf_name)})
    if neu_behoben:
        aenderungen.setdefault("stellen_offen", []).extend((b["id"], z) for z, s in stand.items() if s == "offen")


def stellen_je_karte(aend: dict) -> dict:
    """AP-SEC12b F2: {id: (behobene Ziele, weiter offene Ziele)} für Karten, die nur an einem Teil ihrer Ziele behoben sind."""
    out: dict = {}
    for schl, i in (("stellen_behoben", 0), ("stellen_offen", 1)):
        for kid, ziel in aend.get(schl) or []:
            out.setdefault(kid, ([], []))[i].append(ziel)
    return out


def behoben_ids(aend: dict, code: bool = False) -> list:
    """Behobene Karten und behobene Ziele einer weiter offenen Karte (AP-SEC12b F2), zum Beispiel `M3 (beispiel-eins.example)`."""
    q = "`" if code else ""
    return list(aend["behoben"]) + [f"{i} ({', '.join(q + z + q for z in b)})" for i, (b, _) in stellen_je_karte(aend).items() if b]


GUARDDOG_BAUSTEINE = {"verdaechtiges_paket", "paket_schwaches_signal", "paket_bekannt", "paket_bekannt_eindeutig", "paket_fehlalarm_bekannt"}
FEHLALARM_BAUSTEIN = "paket_fehlalarm_bekannt"   # AP-SEC14a Teil B
DATEI_FEHLALARM_BAUSTEIN = "datei_fehlalarm_bekannt"   # AP-SEC14f Teil A (Betterleaks, Opengrep)
STELLEN_MAX = 3   # AP-SEC14a Teil A: je Regel höchstens so viele Fundstellen, dann „und N weitere“
SIGNAL_NAME = ("schwach", "eindeutig", "doppeldeutig", "stark", "beleg")   # Anzeige: bericht.signal.<klasse>


def signal_name(k: str) -> str:
    return (sprache.roh("bericht.signal") or {}).get(k, k)


def guarddog_stellen(g: list) -> tuple:
    """AP-SEC14a Teil A: Fundstellen im Paket je Regel. Gibt (beleg_teile, ausschnitte, kurz) zurück: Text mit Datei und Zeile je Regel
    (für Beleg, Weitergabe und Fix-Auftrag), Zeilen mit Datei, Zeile und Ausschnitt (nur für den HTML- und PDF-Bericht) und eine
    kurze Aufzählung für den Fix-Auftrag. Je Regel die ersten STELLEN_MAX Stellen, der Rest als „und N weitere“."""
    je: dict = {}
    for f in g:
        for st in f.get("stellen_im_paket") or []:
            if st not in je.setdefault(f["regel"], []):
                je[f["regel"]].append(st)
    teile, ausschnitte, kurz = [], [], []
    for regel in sorted(je):
        stellen = je[regel]
        mehr = len(stellen) - STELLEN_MAX
        rest = " " + T("bericht.guarddog_weitere", n=mehr) if mehr > 0 else ""
        nur = ", ".join(f"`{pakete.stelle_text(x)}`" for x in stellen[:STELLEN_MAX]) + rest
        teile.append(T("bericht.guarddog_stellen", regel=regel, stellen=nur))
        kurz.append(nur if len(je) == 1 else f"{regel}: {nur}")
        for x in stellen[:STELLEN_MAX]:
            snip = str(x.get("ausschnitt") or "").replace("`", "'").replace("**", "* *")
            ausschnitte.append(T("bericht.guarddog_ausschnitt", regel=regel, stelle=pakete.stelle_text(x), ausschnitt=snip)
                               if snip else T("bericht.guarddog_ohne_ausschnitt", regel=regel, stelle=pakete.stelle_text(x)))
        if mehr > 0:
            ausschnitte.append(T("bericht.guarddog_ausschnitt_weitere", regel=regel, n=mehr))
    return teile, ausschnitte, "; ".join(kurz)


def guarddog_einstufen(g: list) -> dict:
    """Einstufung einer GuardDog-Karte aus den Funden eines Pakets (AP-SEC9c Teil A, AP-SEC9d Teil A; Regeln in pakete.py
    und konfig/standard_einordnung.yaml): nur schwach = Hinweis; doppeldeutig = Befund hoch, bei bekanntem Paket Hinweis;
    eindeutig = immer Befund hoch (bei bekanntem Paket mit eigenem Text); Beleg = Befund."""
    erst = g[0]
    hoch = any(f["schwere"] != "hinweis" for f in g)
    bekannt = next((f["bekannt"] for f in g if isinstance(f.get("bekannt"), dict)), None)
    regeln = sorted({(f["regel"], f.get("signal") or "stark") for f in g})
    beleg = T("bericht.guarddog_beleg", paket=f"{erst.get('paket')} {erst.get('version') or ''}".rstrip(),
              regeln=", ".join(f"`{r}` ({signal_name(k)})" for r, k in regeln))
    for r, grund in sorted({(f["regel"], f["ausnahme"]) for f in g if f.get("ausnahme")}):
        beleg += " " + T("bericht.guarddog_ausnahme", regel=r, grund=grund)   # Nachtrag AP-SEC9d
    stellen_teile, ausschnitte, stellen_kurz = guarddog_stellen(g)   # AP-SEC14a Teil A
    if stellen_teile:
        beleg += " " + " ".join(stellen_teile)
    if bekannt:
        beleg += " " + bekannt["text"][0].upper() + bekannt["text"][1:] + "."
    klassen = {k for _, k in regeln}
    fehlalarm = g[0].get("bekannter_fehlalarm") if all(f.get("bekannter_fehlalarm") for f in g) else None   # AP-SEC14a Teil B
    abweichung = next((f["neu_pruefen_fertig"] for f in g if f.get("neu_pruefen_fertig")), None)
    if fehlalarm:
        baustein = FEHLALARM_BAUSTEIN
        beleg += " " + T("bericht.guarddog_fehlalarm", id=fehlalarm["id"], pruefer=fehlalarm["pruefer"], datum=fehlalarm["geprueft"])
    elif hoch and bekannt and bekannt.get("ja") and "beleg" not in klassen and klassen & {"eindeutig", "stark"}:
        baustein = "paket_bekannt_eindeutig"   # AP-SEC9d: bekannt, aber eindeutiges Schadsignal; bleibt Befund hoch
    elif hoch:
        baustein = "verdaechtiges_paket"
    elif bekannt and bekannt.get("ja"):
        baustein = "paket_bekannt"
    else:
        baustein = "paket_schwaches_signal"
    return {"schwere": "hoch" if hoch else "niedrig", "art": "befund" if hoch else "hinweis", "baustein": baustein,
            "beleg": beleg, "bekannt_text": (bekannt or {}).get("text"), "version": erst.get("version"),
            "ausschnitte": ausschnitte, "fundstellen_kurz": stellen_kurz, "fehlalarm": fehlalarm, "abweichung": abweichung}


def abgleichen(liste: dict, funde: list, repos: dict, laeufe: dict, heute: str, lauf_name: str,
               einordnung_regeln: list | None = None, einordnung_einstellung: dict | None = None,
               hand_einordnung: bool = True, hand_umstellen: bool = False, projekt: str = "", auslassen: dict | None = None) -> dict:
    zugeordnet = set()
    repos = RepoMap(repos or {})   # AP-SEC14b Teil D3: Repo-Name ohne Groß- und Kleinschreibung
    aenderungen = {"behoben": [], "weiter_offen": [], "neu": [], "nicht_geprueft": [], "widerspruch_pl": [],
                   "fehlalarme": [], "braucht_ki": [], "braucht_konto": [], "auto_eingeordnet": [], "neu_pruefen": [],
                   "hand_umgestellt": [], "umgestuft": [], "bekannte_fehlalarme": [], "auslassen_akzeptiert": []}

    nur_test_markieren(funde, repos)   # AP-SEC13b Teil B

    def nicht_geprueft(b):
        art = b.get("pruefung")
        ziel = {"code-ki": "braucht_ki", "konto": "braucht_konto"}.get(art, "nicht_geprueft")
        aenderungen[ziel].append(b["id"])
        b["lauf_hinweis"] = T(LAUF_HINWEIS.get(art, "bericht.lauf_hinweis.nicht_geprueft"))

    for b in liste.get("befunde", []):
        b.pop("lauf_hinweis", None)
        if b.get("status") == ZUSAMMENGELEGT:   # AP-SEC14b Teil D3: geführt unter der älteren Kennung, nimmt nicht mehr am Abgleich teil
            b["in_diesem_lauf"] = False
            continue
        muster = b.get("muster") or []
        if not b.get("in_code_lauf", bool(muster)) or not muster:
            b["in_diesem_lauf"] = False
            if b.get("status") in ("neu", "offen"):
                nicht_geprueft(b)
            continue
        if b.get("baustein") in GUARDDOG_BAUSTEINE and b.get("paket"):
            for m in muster:   # ältere GuardDog-Karten (AP-SEC9b): Muster gilt nur für dieses Paket
                if m.get("werkzeug") == "guarddog":
                    m.setdefault("paket", b["paket"])
        treffer = []
        for i, f in enumerate(funde):
            if any(passt(m, f) for m in muster):
                treffer.append(f)
                zugeordnet.add(i)
        # AP-SEC14b Teil C: Ordner nur für die Abhängigkeitsprüfung ausgelassen. Die Funde daraus gelten als akzeptiert (zählen nicht
        # zur Note, bleiben sichtbar) und nie als behoben, auch wenn das Werkzeug sie nicht mehr meldet.
        grund_aus = muster_ausgelassen(muster, auslassen)
        if grund_aus and not treffer and (b.get("status") in ("neu", "offen") or (b.get("status") == "akzeptiert" and b.get("auslassen_akzeptiert"))):
            war = b.get("status")
            b["in_diesem_lauf"] = True
            b["status"] = "akzeptiert"
            b.setdefault("akzeptiert_am", heute)
            b["begruendung_akzeptiert"] = T("bericht.auslassen.begruendung", grund=grund_aus)
            b["auslassen_akzeptiert"] = True
            b["lauf_treffer"] = 0
            if war != "akzeptiert":
                b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.auslassen", lauf=lauf_name)})
                aenderungen["auslassen_akzeptiert"].append(b["id"])
            else:
                aenderungen.setdefault("akzeptiert", []).append(b["id"])
            continue
        if treffer and b.get("baustein") in GUARDDOG_BAUSTEINE and all(f["werkzeug"] == "guarddog" for f in treffer):
            e = guarddog_einstufen(treffer)   # AP-SEC9c: dieselben Regeln wie für neue Karten
            fa_wechsel = FEHLALARM_BAUSTEIN in (e["baustein"], b.get("baustein"))   # AP-SEC14a: Fehlalarm ist keine Umstufung der Schwere
            if (e["art"], e["schwere"]) != (b.get("art", "befund"), b.get("schwere")) or (not fa_wechsel and e["baustein"] != b.get("baustein")):
                art_t = T("bericht.verlauf.art_hinweis") if e["art"] == "hinweis" else T("bericht.verlauf.art_befund", schwere=schwere_text(e["schwere"]))
                b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.umgestuft", art=art_t, lauf=lauf_name)})
                aenderungen["umgestuft"].append(b["id"])
            for k in ("schwere", "art", "baustein", "beleg", "bekannt_text", "version"):
                b[k] = e[k]
            b["fundstellen_kurz"] = e["fundstellen_kurz"]
            if e["ausschnitte"]:
                aenderungen.setdefault("ausschnitte", {})[b["id"]] = e["ausschnitte"]   # nur für den HTML- und PDF-Bericht
            b["titel"] = titel_mit_app(b, erklaerungen.texte(b, projekt)["titel"])
        if treffer and all(f["werkzeug"] == "osv-scanner" for f in treffer) and (satz := osv_konfig_satz(treffer)):
            # AP-SEC13a: ältere Karten bekommen den Satz zu den Gradle-Konfigurationen einmal dazu (in beiden Sprachen erkannt)
            if not any(x in str(b.get("beleg") or "") for x in ("Konfigurationen in der Lockfile", "Configurations in the lockfile")):
                b["beleg"] = (str(b.get("beleg") or "") + " " + satz).strip()
        if treffer and any(ist_log_fund(f) for f in treffer):
            if (nt := nur_test_daten(treffer)):   # AP-SEC13b Teil B: jedes Mal neu (Code kann sich ändern)
                b["nur_test"] = nt
            else:
                b.pop("nur_test", None)
        if treffer and all(f["werkzeug"] == "osv-scanner" and f["regel"] == REGEL_ABH_FEHLERHAFT for f in treffer):
            b["beleg"], inhalte = abh_fehlerhaft_beleg(treffer)   # AP-SEC13b: Zeilen können sich ändern
            if inhalte:
                aenderungen.setdefault("zeileninhalt", {})[b["id"]] = inhalte
        fehlt = any(m.get("typ") == "datei_fehlt" and datei_fehlt_treffer(m, repos) for m in muster)
        alle_abgedeckt = all(abgedeckt(m, repos, laeufe) for m in muster)
        b["in_diesem_lauf"] = alle_abgedeckt
        vorher = b.get("status")
        if treffer or fehlt:
            b["zuletzt"] = heute
            b["lauf_treffer"] = len(treffer) + (1 if fehlt else 0)
            fps = [einordnung.fingerabdruck(f, repos) for f in treffer if einordnung.ist_code_stelle(f, repos)]
            fps += [x for f in treffer if (x := aussen_fp(f))]   # AP-SEC12b F2: Außen-Funde mit Ziel im Fingerabdruck
            if fps:
                b["stellen_fp"] = sorted({x for x in fps if x})
            fa_alle = bool(treffer) and not fehlt and all(f.get("bekannter_fehlalarm") for f in treffer)   # AP-SEC14a Teil B
            abw = next((f["neu_pruefen_fertig"] for f in treffer if f.get("neu_pruefen_fertig")), None)
            if fa_alle and (vorher in ("neu", "offen") or (vorher == "akzeptiert" and b.get("fehlalarm_bekannt"))):
                # Bekannter Fehlalarm: zählt nicht zur Note, bleibt sichtbar (Status „akzeptiert“ mit Begründung der Liste)
                fa = treffer[0]["bekannter_fehlalarm"]
                if vorher != "akzeptiert":
                    b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.fehlalarm", id=fa["id"], lauf=lauf_name)})
                b["status"] = "akzeptiert"
                b.setdefault("akzeptiert_am", heute)
                b["begruendung_akzeptiert"] = fehlalarm_karte_text(fa)
                b["fehlalarm_bekannt"] = fa
                if fa.get("art") == "datei" and b.get("baustein") != DATEI_FEHLALARM_BAUSTEIN:   # AP-SEC14f Teil A: Karte heißt „bekannter Fehlalarm“
                    b["baustein_vorher"] = b.get("baustein")
                    b["baustein"] = DATEI_FEHLALARM_BAUSTEIN
                    b["titel"] = titel_mit_app(b, erklaerungen.texte(b, projekt)["titel"])
                b.pop("neu_pruefen", None)
                aenderungen["bekannte_fehlalarme"].append(b["id"])
            elif vorher in ("neu", "offen"):
                # AP-SEC10a A1: auch am selben Tag heisst ein schon gefundener Befund "weiter offen" (Anzeige: heute zuerst gefunden)
                b["status"] = "offen"
                if abw:   # AP-SEC14a: früher als Fehlalarm bekannt, jetzt abweichend
                    b["neu_pruefen"] = abw
                    aenderungen["neu_pruefen"].append(b["id"])
                aenderungen["weiter_offen"].append(b["id"])
            elif vorher == "akzeptiert" and b.get("fehlalarm_bekannt"):
                # AP-SEC14a Teil B: der Eintrag der Liste passt nicht mehr (Version, Prüfsumme, Stelle, Regel): nie still weiter akzeptiert
                b["status"] = "offen"
                b["neu_pruefen"] = abw or T("fehlalarme.neu_pruefen", gruende=T("fehlalarme.abw_unbekannt"))
                b.pop("fehlalarm_bekannt", None)
                if b.get("baustein") == DATEI_FEHLALARM_BAUSTEIN:   # AP-SEC14f Teil A: wieder die eigentliche Befund-Art
                    b["baustein"] = b.pop("baustein_vorher", None) or "allgemein"
                    b["titel"] = titel_mit_app(b, erklaerungen.texte(b, projekt)["titel"])
                b.pop("begruendung_akzeptiert", None)
                b.pop("akzeptiert_am", None)
                b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.fehlalarm_aufgehoben", lauf=lauf_name)})
                aenderungen["neu_pruefen"].append(b["id"])
                aenderungen["weiter_offen"].append(b["id"])
            elif vorher == "akzeptiert":
                # AP-SEC9b Teil D: Akzeptiert gilt nur für die Stellen von damals (Fingerabdruck). Neue oder geänderte Stelle: neu prüfen.
                bekannt = set(b.get("akzeptiert_fp") or [])
                aus_fps = {x for x in fps if x and x.startswith("aussen|")}
                if aus_fps and not any(str(x).startswith("aussen|") for x in bekannt):
                    # AP-SEC12b F2: vor AP-SEC12b akzeptiert (ohne Ziel-Fingerabdruck): heutige Ziele einmal übernehmen statt neu prüfen
                    bekannt |= aus_fps
                    b["akzeptiert_fp"] = sorted(bekannt)
                if fps and (None in fps or not set(fps) <= bekannt):
                    b["status"] = "offen"
                    b["neu_pruefen"] = T("bericht.neu_pruefen_akzeptiert")
                    b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.akzeptieren_aufgehoben", lauf=lauf_name)})
                    aenderungen["neu_pruefen"].append(b["id"])
                    aenderungen["weiter_offen"].append(b["id"])
                else:
                    aenderungen.setdefault("akzeptiert", []).append(b["id"])
            elif vorher == "behoben" and extern_gueltig(b):
                # AP-SEC12b Teil F3: extern bestätigt (Fix nur in einer Konsole sichtbar): das Werkzeug sieht die Stelle weiter,
                # der Befund bleibt behoben, solange Beleg und Datum da sind.
                aenderungen.setdefault("extern_bestaetigt", []).append(b["id"])
            elif vorher == "behoben":
                b["status"] = "offen"
                b.pop("behoben_am", None)
                b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.wieder", lauf=lauf_name)})
                aenderungen["neu"].append(b["id"])
            if b.get("pl_meldet_behoben"):
                aenderungen["widerspruch_pl"].append(b["id"])
        elif alle_abgedeckt:
            b["lauf_treffer"] = 0
            if vorher in ("neu", "offen"):
                b["status"] = "behoben"
                b["behoben_am"] = heute
                b["behoben_beleg"] = T("bericht.behoben_beleg", lauf=lauf_name)
                b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.behoben", lauf=lauf_name)})
                aenderungen["behoben"].append(b["id"])
        else:
            b["in_diesem_lauf"] = False
            if vorher in ("neu", "offen"):
                nicht_geprueft(b)
        aussen_stellen(b, muster, treffer, laeufe, vorher, heute, lauf_name, aenderungen)   # AP-SEC12b F2: Stand je Domain

    for k in (liste.get("kein_befund", []) if hand_einordnung else []):
        n = 0
        art = {}
        for i, f in enumerate(funde):
            if i in zugeordnet:
                continue
            if any(hand_passt(m, f, repos, hand_umstellen, art) for m in k.get("muster") or []):
                zugeordnet.add(i)
                n += 1
        k["lauf_treffer"] = n
        if n:
            aenderungen["fehlalarme"].append((k.get("ort"), n))
        if hand_umstellen and k.get("muster"):
            aenderungen["hand_umgestellt"].append((k.get("ort"), art.get("umgestellt", 0)))

    # Standard-Einordnung (AP-SEC7a): nach den bekannten Befunden und der Hand-Liste des Projekts, vor den neuen Funden.
    if einordnung_regeln:
        rest = [i for i in range(len(funde)) if i not in zugeordnet]
        register = liste.setdefault("auto_stellen", {})
        uebrig, ein = einordnung.einordnen([funde[i] for i in rest], einordnung_regeln, einordnung_einstellung, repos, register)
        bleibt = {id(f) for f in uebrig}
        zugeordnet.update(i for i in rest if id(funde[i]) not in bleibt)
        aenderungen["auto_eingeordnet"] = ein

    # Neue Funde (AP-SEC9b): gleiche Befund-Art im selben Repo oder Ziel = eine Karte mit Liste der Stellen
    # (auch wenn mehrere Werkzeuge dieselbe Stelle melden). Abhängigkeiten: eine Karte je Paket.
    # Unbekannte Regeln: eine Karte je Werkzeug und Regel, mit dem Originaltext des Werkzeugs.
    neue = [f for i, f in enumerate(funde) if i not in zugeordnet]
    erkl = erklaerungen.laden()
    gruppen: dict = {}
    for f in neue:
        art_k = erklaerungen.art_fuer(f, erkl)
        f["_art"] = art_k
        hinweis = f["schwere"] == "hinweis"
        if f["werkzeug"] == "osv-scanner" and f["regel"] == REGEL_ABH_FEHLERHAFT:
            k = (str(f["repo"]).lower(), "abh_fehlerhaft", f["datei"])   # AP-SEC13b: eine Karte je Datei
        elif f["werkzeug"] == "osv-scanner":
            k = (str(f["repo"]).lower(), "paket", (f.get("paket") or "").lower(), bool(f.get("festgelegt")))
        elif f["werkzeug"] == "guarddog":
            k = (str(f["repo"]).lower(), "guarddog", (f.get("paket") or "").lower(), hinweis)
        elif f.get("bekannter_fehlalarm"):   # AP-SEC14f Teil A: eigene Karte, nie mit echten Funden vermischt
            k = (str(f["repo"]).lower(), "fehlalarm", f["bekannter_fehlalarm"]["id"], f["datei"])
        elif art_k != "allgemein":
            k = (str(f["repo"]).lower(), art_k, hinweis)
        else:
            k = (str(f["repo"]).lower(), f["werkzeug"], f["regel"], hinweis)
        gruppen.setdefault(k, []).append(f)
    nr = max([int(m.group(1)) for b in liste.get("befunde", []) if (m := re.fullmatch(r"X(\d+)", str(b.get("id"))))] + [0])
    for g in gruppen.values():
        nr += 1
        schwere = max((f["schwere"] for f in g), key=lambda s: RANG[s])
        erst = g[0]
        werkzeuge = sorted({werkzeug_name(f["werkzeug"]) for f in g})
        stellen = []
        for f in sorted(g, key=lambda x: (x["datei"] or "", int(x["zeile"]) if str(x.get("zeile") or "").isdigit() else 0)):
            st = {"repo": f["repo"], "datei": f["datei"], "zeile": f.get("zeile"), "werkzeug": f["werkzeug"], "regel": f["regel"],
                  "werkzeug_anzeige": werkzeug_name(f["werkzeug"])}
            fp = einordnung.fingerabdruck(f, repos) if einordnung.ist_code_stelle(f, repos) else aussen_fp(f)
            if fp:
                st["fp"] = fp
            if st not in stellen:
                stellen.append(st)
        muster = [{"repo": f["repo"], "werkzeug": f["werkzeug"], "regel": "^" + re.escape(f["regel"]) + "$", "datei": f["datei"]}
                  | ({"paket": f["paket"]} if f["werkzeug"] == "guarddog" and f.get("paket") else {})
                  for f in {(x["werkzeug"], x["regel"], x["datei"]): x for x in g}.values()]
        art = "hinweis" if schwere == "hinweis" else "befund"
        baustein = erst["_art"]
        gd = guarddog_einstufen(g) if erst["werkzeug"] == "guarddog" else None
        if gd:
            baustein = gd["baustein"]
        regeln = sorted({f["regel"] for f in g})
        eigene_texte = erst["werkzeug"] in EIGENE_WERKZEUGE
        zeileninhalt: list = []
        if erst["werkzeug"] == "osv-scanner" and erst["regel"] == REGEL_ABH_FEHLERHAFT:
            behoben_ab = []
            beleg, zeileninhalt = abh_fehlerhaft_beleg(g)
            art, schwere = "befund", "niedrig"
        elif erst["werkzeug"] == "osv-scanner":
            kennungen = sorted({f["regel"] for f in g})
            behoben_ab = sorted({v for f in g for v in (f.get("behoben_ab") or [])})
            n = len(kennungen)
            beleg = ANZ("bericht.beleg_osv", n, kennungen=", ".join(kennungen[:8]) + (" …" if n > 8 else ""),
                        ab=", ".join(behoben_ab) or T("bericht.version_unbekannt"))
            muster = [{"repo": erst["repo"], "werkzeug": "osv-scanner", "datei": d, "paket": erst.get("paket"),
                       "festgelegt": bool(erst.get("festgelegt"))} for d in sorted({f["datei"] for f in g})]
            art = "befund" if erst.get("festgelegt") else "hinweis"
            if art == "hinweis":
                schwere = "niedrig"
            if (satz := osv_konfig_satz(g)):   # AP-SEC13a: Konfigurationen aus der Gradle-Lockfile
                beleg += " " + satz
        else:
            behoben_ab = []
            beleg = T("bericht.beleg_regel", werkzeuge=", ".join(werkzeuge),
                      regeln=", ".join(f"`{r}`" for r in regeln[:6]) + (" …" if len(regeln) > 6 else ""), stellen=ANZ("bericht.stellen", len(stellen)))
            if eigene_texte:
                beleg += " " + "; ".join(sorted({eigener_text(f["text"]) for f in g if f.get("text")}))[:600]
            if schwere == "hinweis":
                schwere = "niedrig"
            if gd:
                schwere, art, beleg = gd["schwere"], gd["art"], gd["beleg"]
        zeilen = sorted({f["zeile"] for f in g if f.get("zeile")}, key=lambda z: int(z) if str(z).isdigit() else 0)
        neu_pruefen = sorted({f["neu_pruefen"] for f in g if f.get("neu_pruefen")})
        fa_hinweis = sorted({f["neu_pruefen_fertig"] for f in g if f.get("neu_pruefen_fertig")})   # AP-SEC14a Teil B
        if erst["repo"].startswith("aussen:"):
            ort = T("bericht.ort_aussen", ziele=", ".join(sorted({f"`{f['datei']}`" for f in g})))
        elif erst["repo"].startswith("app:"):
            ort = T("bericht.ort_app", app=app_name(erst["repo"]), orte=erklaerungen.orte_kurz(stellen))
        else:
            ort = f"`{erst['repo']}`: " + erklaerungen.orte_kurz(stellen)
        eintrag = {
            "id": f"X{nr}", "schwere": schwere, "art": art, "status": "neu", "auto": True,
            "baustein": baustein, "stellen": stellen, "repo": erst["repo"],
            "ziel": erst["datei"] if erst["repo"].startswith(("aussen:", "app:")) else erst["repo"],
            "paket": erst.get("paket"), "version": erst.get("version"), "festgelegt": erst.get("festgelegt"), "behoben_ab": behoben_ab,
            "ort": ort, "beleg": beleg, "erstmals": heute, "zuletzt": heute, "quelle": lauf_name,
            "in_code_lauf": True, "in_diesem_lauf": True, "muster": muster, "lauf_treffer": len(g),
            "verlauf": [{"datum": heute, "ereignis": T("bericht.verlauf.neu", lauf=lauf_name)}],
        }
        if gd and gd.get("bekannt_text"):
            eintrag["bekannt_text"] = gd["bekannt_text"]
        if zeileninhalt:
            aenderungen.setdefault("zeileninhalt", {})[eintrag["id"]] = zeileninhalt
        if (nt := nur_test_daten(g)):
            eintrag["nur_test"] = nt
        if not eigene_texte and erst["werkzeug"] != "osv-scanner":
            eintrag["werkzeugtext"] = "; ".join(sorted({f["text"] for f in g if f.get("text")}))[:600]
        if neu_pruefen or fa_hinweis:
            eintrag["neu_pruefen"] = " ".join(([T("bericht.neu_pruefen_neu", gruende="; ".join(neu_pruefen))] if neu_pruefen else []) + fa_hinweis)
        if gd:   # AP-SEC14a Teil A: Fundstellen im Paket (Datei und Zeile stehen im Beleg, der Ausschnitt nur im HTML- und PDF-Bericht)
            eintrag["fundstellen_kurz"] = gd["fundstellen_kurz"]
            if gd["ausschnitte"]:
                aenderungen.setdefault("ausschnitte", {})[eintrag["id"]] = gd["ausschnitte"]
        # AP-SEC14a Teil B, AP-SEC14f Teil A: bekannter Fehlalarm, sichtbar mit Begründung, zählt nicht zur Note
        fa = gd.get("fehlalarm") if gd else (erst.get("bekannter_fehlalarm") if all(f.get("bekannter_fehlalarm") for f in g) else None)
        if fa:
            if not gd:
                eintrag.update({"baustein_vorher": baustein, "baustein": DATEI_FEHLALARM_BAUSTEIN})
            eintrag.update({"status": "akzeptiert", "akzeptiert_am": heute, "fehlalarm_bekannt": fa,
                            "begruendung_akzeptiert": fehlalarm_karte_text(fa)})
            eintrag["verlauf"] = [{"datum": heute, "ereignis": T("bericht.verlauf.fehlalarm", id=fa["id"], lauf=lauf_name)}]
        eintrag["stellen_fp"] = sorted({x["fp"] for x in stellen if x.get("fp")})
        if erst["repo"].startswith(AUSSEN):
            eintrag["stellen_stand"] = {str(f["repo"])[len(AUSSEN):]: "offen" for f in g}   # AP-SEC12b F2
        eintrag["titel"] = titel_mit_app(eintrag, erklaerungen.texte(eintrag, projekt, erkl)["titel"])
        liste.setdefault("befunde", []).append(eintrag)
        if eintrag.get("fehlalarm_bekannt"):
            aenderungen["bekannte_fehlalarme"].append(eintrag["id"])
        else:
            aenderungen["neu"].append(eintrag["id"])
        if neu_pruefen or fa_hinweis:
            aenderungen["neu_pruefen"].append(eintrag["id"])
    return aenderungen


# ---------------------------------------------------------------- Bericht

def anz(n: int, einzahl: str, mehrzahl: str) -> str:
    """Richtige Ein- und Mehrzahl (AP-SEC9b Teil E): 1 Stelle, 2 Stellen."""
    return f"{n} {einzahl if n == 1 else mehrzahl}"


def offen(b: dict) -> bool:
    return b.get("status") in ("neu", "offen")


def note_kurz(befunde: list, hoechstens_b: bool = False) -> tuple:
    """Note aus den offenen Befunden. ``hoechstens_b``: Abhängigkeitsdateien wurden gefunden, aber nicht geprüft
    (AP-SEC13b); dann gibt es kein A."""
    note, z = _note_aus_zahlen(befunde)
    if hoechstens_b and note == "A":
        return "B", z
    return note, z


def _note_aus_zahlen(befunde: list) -> tuple:
    z = {s: sum(1 for b in befunde if b.get("art", "befund") == "befund" and offen(b) and b.get("schwere") == s)
         for s in ("kritisch", "hoch", "mittel", "niedrig")}
    if z["kritisch"] >= 2:
        return "E", z
    if z["kritisch"] == 1 or z["hoch"] >= 3:
        return "D", z
    if z["hoch"] >= 1:
        return "C", z
    if z["mittel"] >= 3:
        return "B", z
    return "A", z


def titel_mit_app(b: dict, titel: str) -> str:
    """Funde aus der App-Datei heißen "Android-App: …" bzw. "iPhone-App: …" (wie vor AP-SEC9b)."""
    repo = str(b.get("repo") or "")
    if repo.startswith("app:"):
        vorn = app_name(repo) + ": "
        return titel if titel.startswith(vorn) else vorn + titel
    return titel


def baustein_ergaenzen(b: dict, erkl: dict | None = None) -> None:
    """Ältere automatische Karten (vor AP-SEC9b) bekommen nachträglich ihre Befund-Art aus dem Muster. Karten mit dem
    allgemeinen Baustein bekommen einen eigenen, sobald es ihn gibt (AP-SEC9c, zum Beispiel `dependabot_wartezeit`)."""
    if (b.get("baustein") not in (None, "", "allgemein")) or not (b.get("auto") or re.fullmatch(r"X\d+", str(b.get("id")))):
        return
    m = (b.get("muster") or [{}])[0]
    regel = re.sub(r"\\(.)", r"\1", str(m.get("regel") or "").strip("^$"))
    art = erklaerungen.art_fuer({"werkzeug": m.get("werkzeug"), "regel": regel, "festgelegt": m.get("festgelegt")}, erkl)
    if b.get("baustein") == "allgemein" and art == "allgemein":
        return
    b["baustein"] = art
    b.setdefault("repo", m.get("repo"))
    b.setdefault("paket", m.get("paket"))
    if not b.get("stellen") and m.get("datei"):
        b["stellen"] = [{"repo": x.get("repo"), "datei": x.get("datei"), "werkzeug": x.get("werkzeug"),
                         "regel": re.sub(r"\\(.)", r"\1", str(x.get("regel") or "").strip("^$")) or None}
                        for x in b.get("muster") or [] if x.get("datei")]


def extern_gueltig(b: dict) -> bool:
    """AP-SEC12b Teil F3: Status „extern bestätigt“ gilt nur mit den Pflichtfeldern Beleg und Datum (JJJJ-MM-TT)."""
    e = b.get("extern_bestaetigt")
    return (b.get("status") == "behoben" and isinstance(e, dict) and len(str(e.get("beleg") or "").strip()) >= 10
            and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(e.get("datum") or ""))))


def fuer_vorlage(b: dict, projekt: str = "") -> dict:
    felder = ["id", "titel", "schwere", "status", "ort", "beleg", "risiko", "vorschlag", "aufwand", "fix_auftrag",
              "behoben_am", "behoben_von", "wie_behoben", "erstmals", "zuletzt", "quelle", "begruendung_akzeptiert",
              "in_diesem_lauf", "lauf_hinweis", "werkzeugtext", "neu_pruefen", "text"]
    d = {k: b[k] for k in felder if k in b and b[k] not in (None, "")}
    if b.get("nur_test") and (satz := nur_test_satz(b["nur_test"])):   # AP-SEC13b Teil B, beim Beleg
        d["beleg"] = (str(d.get("beleg") or "") + " " + satz).strip()
    # AP-SEC9b Teil B: automatische Karten bekommen Titel, "Was kann passieren", "Was tun", Aufwand und Fix-Auftrag aus den Bausteinen.
    # Von Hand geschriebene Texte (alte N- oder M-Karten) bleiben, wie sie sind.
    if b.get("auto") or b.get("baustein"):
        baustein_ergaenzen(b)
        t = erklaerungen.texte(b, projekt)
        for k in ("risiko", "vorschlag", "aufwand", "fix_auftrag"):
            if not b.get(k):
                d[k] = t[k]
        if not b.get("titel_hand"):
            d["titel"] = titel_mit_app(b, t["titel"])
        d["kleingedruckt"] = t["kleingedruckt"] + (" " + T("bericht.kleingedruckt_meldung" if t.get("meldung") else "bericht.kleingedruckt_allgemein")
                                                   if t["allgemein"] else "")
    if extern_gueltig(b):
        e = b["extern_bestaetigt"]
        d["titel"] = d.get("titel", b.get("titel", "")) + T("bericht.extern_marke")
        d["wie_behoben"] = T("bericht.extern_wie", datum=datum_anzeige(e["datum"]), beleg=e["beleg"])
        d.setdefault("behoben_von", b.get("behoben_von") or T("bericht.behoben_von_unbekannt"))
    elif b.get("status") == "behoben":
        d.setdefault("behoben_von", b.get("behoben_von") or T("bericht.behoben_von_unbekannt"))
        wie = b.get("wie_behoben") or ""
        if b.get("behoben_beleg"):
            wie = (wie + " " if wie else "") + b["behoben_beleg"] + "."
        if wie:
            d["wie_behoben"] = wie
    if b.get("status") == "akzeptiert" and b.get("fehlalarm_bekannt"):
        d["begruendung_akzeptiert"] = b.get("begruendung_akzeptiert") or fehlalarm_karte_text(b["fehlalarm_bekannt"])
    elif b.get("status") == "akzeptiert" and b.get("akzeptiert_am"):
        d["begruendung_akzeptiert"] = T("bericht.akzeptiert_am", begruendung=b.get("begruendung_akzeptiert") or T("bericht.ohne_begruendung"),
                                        datum=datum_anzeige(b["akzeptiert_am"]))
    if b.get("in_diesem_lauf") is False and b.get("status") != "behoben":
        d["ort"] = (d.get("ort", "") + f" ({b.get('lauf_hinweis') or T('bericht.lauf_hinweis.nicht_geprueft')})").strip()
    return d


def fehlalarm_karte_text(fa: dict) -> str:
    """Begründung der Karte „bekannter Fehlalarm“ (Eintrag der Liste konfig/bekannte_fehlalarme.yaml)."""
    return T("fehlalarme.karte", id=fa["id"], begruendung=fa["begruendung"], pruefer=fa["pruefer"], datum=fa["geprueft"])


def zeileninhalt_dazu(d: dict, aend: dict) -> dict:
    """AP-SEC13b: Inhalt nicht lesbarer Zeilen einer Abhängigkeitsliste, nur für den HTML- und PDF-Bericht
    (die Weitergabe und das Markdown nehmen nur ihre festen Felder)."""
    inhalte = (aend.get("zeileninhalt") or {}).get(d.get("id"))
    if inhalte:
        d["zeileninhalt"] = inhalte
    if (a := (aend.get("ausschnitte") or {}).get(d.get("id"))):   # AP-SEC14a Teil A: Fundstellen mit Ausschnitt, nur HTML und PDF
        d["ausschnitte"] = a
    return d


def repo_stand(r: dict) -> str:
    """Prüfstand eines Repos für den Bericht, je nach Quelle."""
    if r.get("quelle") == "ordner":
        zeit = (r.get("commit_zeit") or "?")[:16].replace("T", " ")
        return T("bericht.stand_ordner", name=r["name"], ordner=r.get("ordner"), zeit=zeit)
    if r.get("quelle") == "git":
        return T("bericht.stand_git", name=r["name"], zweig=r.get("zweig"), commit=r.get("commit_kurz", "-"))
    return T("bericht.stand_github", name=r["name"], zweig=r.get("zweig"), commit=r.get("commit_kurz", "-"))


def quellen_satz(repos: list) -> str:
    teile = []
    if any(r.get("quelle", "github") == "github" for r in repos):
        teile.append(T("bericht.quelle_github"))
    if any(r.get("quelle") == "git" for r in repos):
        teile.append(T("bericht.quelle_git"))
    if any(r.get("quelle") == "ordner" for r in repos):
        teile.append(T("bericht.quelle_ordner"))
    return f" {T('allgemein.und')} ".join(teile) + "." if teile else T("bericht.quelle_keine")


def satz_offen(z: dict, hinweise: int = 0) -> str:
    """Satz zur Note mit Ein- und Mehrzahl (AP-SEC9c Teil D2): „Offen: 0 kritische und 1 hoher Befund.“

    AP-SEC14b Teil D2: Ist gar nichts offen, steht „Keine offenen Befunde.“. Sind nur mittlere, niedrige oder Hinweise offen,
    nennt der Satz sie („Kein kritischer oder hoher Befund offen; offen sind noch 3 weitere (2 mittel, 1 niedrig) und 1 Hinweis.“),
    statt „keine offenen“ zu behaupten."""
    k, h = z["kritisch"], z["hoch"]
    if k == 0 and h == 0:
        stufen = [(w, int(z.get(w) or 0)) for w in ("mittel", "niedrig")]
        weitere = sum(n for _, n in stufen)
        hinweise = int(hinweise or 0)
        if not weitere and not hinweise:
            return T("bericht.offen_keine")
        teile = []
        if weitere:
            teile.append(ANZ("bericht.offen_weitere", weitere, teile=", ".join(T(f"bericht.offen_stufe.{w}", n=n) for w, n in stufen if n)))
        if hinweise:
            teile.append(ANZ("bericht.offen_hinweise", hinweise))
        return T("bericht.offen_rest_eins" if weitere + hinweise == 1 else "bericht.offen_rest_mehr",
                 was=f" {T('allgemein.und')} ".join(teile))
    return T("bericht.offen_satz", kritisch=ANZ("bericht.offen_kritisch", k), hoch=ANZ("bericht.offen_hoch", h))


ID_MUSTER = re.compile(r"([A-Za-z]+)(\d+)")


def ids_kurz(ids: list) -> str:
    """X1, X2, X3, X4, X7 -> „X1 bis X4, X7“ (Folgen ab drei Kennungen)."""
    teile, folge = [], []

    def schliessen():
        teile.extend([T("bericht.ids_folge", von=folge[0], bis=folge[-1])] if len(folge) >= 3 else folge)

    for i in map(str, ids):
        m = ID_MUSTER.fullmatch(i)
        v = ID_MUSTER.fullmatch(folge[-1]) if folge else None
        if m and v and m.group(1) == v.group(1) and int(m.group(2)) == int(v.group(2)) + 1:
            folge.append(i)
            continue
        schliessen()
        folge = [i]
    schliessen()
    return ", ".join(teile)


def satz_neu(neu_ids: list, liste: dict) -> str:
    """Kurzfassung trennt Befunde und Hinweise (AP-SEC9c Teil C3): „Neu: 6 Befunde (X1 bis X6) und 1 Hinweis (X7).“"""
    art = {b["id"]: b.get("art", "befund") for b in liste.get("befunde") or []}
    bef = [i for i in neu_ids if art.get(i, "befund") != "hinweis"]
    hin = [i for i in neu_ids if art.get(i) == "hinweis"]
    teile = ([f"{ANZ('bericht.befunde', len(bef))} ({ids_kurz(bef)})"] if bef else []) \
        + ([f"{ANZ('bericht.hinweise', len(hin))} ({ids_kurz(hin)})"] if hin else [])
    return T("bericht.neu_satz", teile=f" {T('allgemein.und')} ".join(teile)) if teile else T("bericht.neu_keine")


ANGEGEBEN_NAME = ("Website", "Server", "Android-App", "iPhone-App")   # Anzeige: bericht.angegeben.<Bereich>


def angegeben_name(b: str) -> str:
    return T(f"bericht.angegeben.{b}")


def angegeben(uebers: list | None) -> list:
    """Bereiche außer Code, für die ein Ziel angegeben war (aus der Übersicht, eine Quelle)."""
    return [x["bereich"] for x in uebers or [] if x["bereich"] in ANGEGEBEN_NAME and x["zustand"] != werkzeugstatus.NICHT_VORHANDEN
            and not werkzeugstatus.NICHT_ANGEGEBEN.match(x.get("text") or "")]


def aufzaehlen(teile: list) -> str:
    """„a und b“, „a, b und c“ (englisch „and“), über sprache.aufzaehlen."""
    return sprache.aufzaehlen(list(teile))


APP_LEICHT = ("Android-Bundle", "iPhone-Archiv")   # Anzeige: bericht.app_leicht.<Plattform>, Name: bericht.app_plattform.<Plattform>


def app_plattformen(app: dict | None, konfig: dict, extra: dict) -> list:
    """Eingestellte App-Plattformen: [(Name, Ergebnis oder None, Bereich der Übersicht)]. Nur iPhone: kein Android (AP-SEC9c Teil D7)."""
    if app is None:
        return []
    out = []
    for name, schl, x, bereich in (("Android-Bundle", "release_bundle", "app_android", "Android-App"),
                                   ("iPhone-Archiv", "release_ios", "app_ios", "iPhone-App")):
        if konfig.get(schl):
            out.append((name, extra[x] if x in extra else app, bereich))
    return out


def guarddog_wie_text() -> str:
    """Einstufung der Paket-Funde für „Wie geprüft“, mit den Grenzen aus konfig/standard_einordnung.yaml (eine Quelle)."""
    g = pakete.einstellung_laden()["bekannt"]
    return T("bericht.guarddog_wie", jahre=g["mindest_jahre"], versionen=g["mindest_versionen"],
             dienste=", ".join(g["quell_repo_dienste"]), tage=g["version_mindest_tage"])


def entfallen_saetze(extra: dict, gh: dict | None, uebers: list | None) -> list:
    """„Entfallen (kein Fehler)“ im Anhang: jeder Teil einmal, GitHub mit dem Grund aus der Übersicht (AP-SEC9c Teil C2)."""
    out = list(extra.get("entfallen") or [])
    if "github" in (extra.get("teile") or set()) and gh is None and uebers:
        g = werkzeugstatus.gruende_fuer(uebers, ["GitHub-Einstellungen"])
        if g:
            out.append(T("bericht.entfallen_github", grund=g))
    return out


def stufe_daten(stufe: dict | None, mit_app: bool) -> dict | None:
    """Kennzeichen "Grundstufe" oder "volle Stufe" neben der Note (AP-SEC8b). Ohne Docker gibt es die leichte App-Pruefung."""
    if not stufe:
        return None
    if stufe.get("mit_docker"):
        return {"name": T("bericht.stufe.voll_name"), "voll": True,
                "text": T("bericht.stufe.voll_text") + ("" if mit_app else T("bericht.stufe.voll_ohne_app"))}
    return {"name": T("bericht.stufe.grund_name"), "voll": False,
            "text": T("bericht.stufe.grund_text", app=T("bericht.stufe.grund_mit_app") if mit_app else T("bericht.stufe.grund_ohne_app"))}


def bericht_daten(liste: dict, konfig: dict, repos: list, laeufe: dict, aend: dict, regeln: list,
                  versionen: dict, heute: str, lauf_name: str, extra: dict | None = None) -> dict:
    extra = extra or {"teile": set(TEILE)}
    teile_lauf = extra.get("teile") or set()
    aussen = extra.get("aussen")
    app = extra.get("app")
    ki = extra.get("ki")
    gh = extra.get("github")
    befunde = [b for b in liste["befunde"] if b.get("art", "befund") == "befund"]
    hinweise = [b for b in liste["befunde"] if b.get("art") == "hinweis"]
    abh_offen = abh_nicht_geprueft(laeufe)
    note, z = note_kurz(liste["befunde"], bool(abh_offen))
    zs = extra.get("werkzeugstatus") or {"zeilen": [], "ausgefallen": [], "uebersprungen": [], "unvollstaendig": False}
    n_offen = sum(1 for b in befunde if offen(b))
    uebers = extra.get("uebersicht")
    keine = T("bericht.anhang.keine")

    def ids(liste_ids) -> str:
        return ", ".join(liste_ids)

    def code_ziele(xs) -> str:
        return ", ".join(f"`{x}`" for x in xs)

    teile = [satz_offen(z, sum(1 for b in hinweise if offen(b)))]
    if behoben_ids(aend):
        teile.append(T("bericht.kurz.behoben", ids=ids(behoben_ids(aend, True))))
    teile.append(satz_neu(list(aend["neu"]), liste))
    # Angegeben war (ohne Code): nur das nennen (AP-SEC9c Teil D6)
    ang = [angegeben_name(b) for b in angegeben(uebers)] if uebers else [T("bericht.angegeben_alle")]
    ang_text = aufzaehlen(ang) if ang else T("bericht.angegeben_nichts")
    n_aus = len(zs["ausgefallen"])
    unv_kurz = [ANZ("bericht.kurz.unvollstaendig", n_aus)] if zs["unvollstaendig"] else []
    # AP-SEC14b Teil D2: sind nur Hinweise offen, nennt die Liste diese; „Keine offenen Befunde“ steht schon im Satz davor und wird nicht wiederholt
    offene_liste = [b for b in (befunde if n_offen else hinweise) if offen(b)]
    kurz = unv_kurz + ([T("bericht.kurz.code_nicht_geprueft", ziele=ang_text)] if extra.get("code_nicht_geprueft") else []) + [
        " ".join(teile),
    ] + ([T("bericht.kurz.offen_liste" if n_offen else "bericht.kurz.offen_hinweise_liste", n=len(offene_liste),
            liste=", ".join(T("bericht.kurz.offen_eintrag", id=b["id"], schwere=schwere_text(b.get("schwere") or "niedrig")) for b in offene_liste))]
         if offene_liste else [])
    if abh_offen:
        # AP-SEC13b: nichts still weglassen; ohne diese Dateien gibt es höchstens Note B
        kurz.append(ANZ("bericht.kurz.abh_nicht_geprueft", len(abh_offen), liste="; ".join(f"`{p}` ({g})" for _, p, g in abh_offen))
                    + (" " + T("bericht.kurz.abh_deckel") if _note_aus_zahlen(liste["befunde"])[0] == "A" else ""))
    if "code" in teile_lauf:
        # Nachtrag AP-SEC9d: nur Bereiche, die in der Übersicht „geprüft“ sind (ein ausgefallenes Werkzeug fehlt hier)
        bereiche = (werkzeugstatus.code_bereiche_geprueft(uebers) if uebers is not None
                    else [w for _, w in werkzeugstatus.CODE_SATZ])
        wo = ANZ("bericht.kurz.code_wo", len(repos), liste=", ".join(
            T("bericht.kurz.code_repo", name=r["name"], commit=r.get("commit_kurz", T("bericht.commit_fehlt"))) for r in repos))
        kurz.append(T("bericht.kurz.code", bereiche=aufzaehlen(bereiche), wo=wo) if bereiche
                    else T("bericht.kurz.code_keiner", wo=wo))
    if aussen is not None:
        nicht_gelaufen = T("bericht.kurz.nicht_gelaufen", liste="; ".join(aussen["fehler"])) if aussen.get("fehler") else ""
        if aussen.get("uebersprungen"):
            if not aussen.get("nichts_angegeben"):   # nur nennen, was angegeben war (AP-SEC9c Teil D6)
                ber = [b for b in ("Website", "Server") if b in angegeben(uebers)] or ["Website", "Server"]
                grund = werkzeugstatus.gruende_fuer(uebers, ber) or aussen["uebersprungen"]
                kurz.append(T("bericht.kurz.nicht_geprueft", bereiche=aufzaehlen([bereich_text(b) for b in ber]), grund=grund))
        else:
            z = aussen.get("ziele") or {}
            if aussen.get("lokal") and not [x for x in z.get("websites", []) + z.get("server", []) if x not in aussen["lokal"]]:
                kurz.append(T("bericht.kurz.website_lokal", ziele=code_ziele(aussen["lokal"])) + nicht_gelaufen)
            else:
                kurz.append(T("bericht.kurz.aussen", ziele=code_ziele(z.get("websites", []) + z.get("server", [])),
                              domains=code_ziele(z.get("domains", []))) + nicht_gelaufen)
    stufe = extra.get("stufe") or {}
    app_plattf = app_plattformen(app, konfig, extra)
    app_lief = [(n, e) for n, e, _ in app_plattf if e is not None and not e.get("uebersprungen")]
    if app_lief and stufe and not stufe.get("mit_docker"):
        # nur, wenn die App wirklich lief: der Stufe-Text nennt nur, was gelaufen ist (AP-SEC9b), und nur die Plattform, die lief (AP-SEC9c)
        kurz.append(T("bericht.kurz.stufe_grund", grund=stufe.get("grund"), was="; ".join(T(f"bericht.app_leicht.{n}") for n, _ in app_lief)))
    if stufe and stufe.get("browser") is False:
        kurz.append(T("bericht.kurz.kein_pdf"))
    if app is not None:
        if app_lief:
            def lauf_art(e):   # „Release geändert“ nur, wenn es einen früheren App-Lauf gibt (AP-SEC9c Teil D7)
                return {True: T("bericht.kurz.app_erste"), False: T("bericht.kurz.app_geaendert")}.get(e.get("erster_lauf"), "")
            plattf = aufzaehlen([T(f"bericht.app_plattform.{n}") + lauf_art(e) for n, e in app_lief])
            kurz.append(T("bericht.kurz.app_voll" if stufe.get("mit_docker", True) else "bericht.kurz.app_grund", plattformen=plattf)
                        + (T("bericht.kurz.fehler", liste="; ".join(app["fehler"])) if app.get("fehler") else ""))
        nicht = [b for n, e, b in app_plattf if e is None or e.get("uebersprungen")]
        if nicht:
            grund = werkzeugstatus.gruende_fuer(uebers, nicht) or app.get("uebersprungen") or ""
            if grund:
                kurz.append(T("bericht.kurz.nicht_geprueft", bereiche=aufzaehlen([bereich_text(b) for b in nicht]), grund=grund.rstrip(".")))
    if ki is not None:
        kk = ki["karte"]
        n_offen_ki = sum(1 for st in kk["stellen"] for r in ki_stellen.RIEGEL
                         if st["riegel"][r]["zustand"] == ki_stellen.NUR_CLAUDE)
        kurz.append(T("bericht.kurz.ki", stellen=ANZ("bericht.kurz.ki_stellen", len(kk["stellen"])),
                      punkte=ANZ("bericht.kurz.ki_punkte", n_offen_ki)))
    if aend.get("app_unveraendert"):
        kurz.append(T("bericht.kurz.app_unveraendert", datum=datum_anzeige(app["unveraendert_seit"]), ids=ids(aend["app_unveraendert"])))
    if aend.get("braucht_ki"):
        kurz.append(T("bericht.kurz.braucht_ki", ids=ids(aend["braucht_ki"])))
    if aend.get("braucht_konto"):
        kurz.append(T("bericht.kurz.braucht_konto", ids=ids(aend["braucht_konto"])))
    if gh is not None:
        aus_n = len(gh["hinweise"])
        kurz.append(T("bericht.kurz.github", beispiel=T("bericht.kurz.github_beispiel") if gh.get("attrappe") else "",
                      repos=ANZ("bericht.kurz.github_repos", len(gh["ergebnisse"])),
                      stand=ANZ("bericht.kurz.github_aus", aus_n) if aus_n else T("bericht.kurz.github_alle_an"),
                      fehler=T("bericht.kurz.nicht_lesbar", liste="; ".join(gh["fehler"])) if gh["fehler"] else ""))
    if aend.get("neu_pruefen"):
        kurz.append(T("bericht.kurz.neu_pruefen", ids=ids(aend["neu_pruefen"])))
    if aend.get("umgestuft"):
        art_von = {b["id"]: b.get("art", "befund") for b in liste["befunde"]}
        kurz.append(T("bericht.kurz.umgestuft", liste=", ".join(
            T("bericht.kurz.umgestuft_eintrag", id=i, art=T("bericht.kurz.art_hinweis") if art_von.get(i) == "hinweis" else T("bericht.kurz.art_befund"))
            for i in aend["umgestuft"])))
    if aend.get("auto_eingeordnet"):
        kurz.append(T("bericht.kurz.auto", meldungen=ANZ("bericht.kurz.meldungen", len(aend["auto_eingeordnet"]))))
    fa_ids = [b["id"] for b in liste["befunde"] if b.get("status") == "akzeptiert" and b.get("fehlalarm_bekannt")]
    if fa_ids:   # AP-SEC14a Teil B
        kurz.append(T("bericht.kurz.fehlalarm_bekannt", ids=ids(fa_ids)))
    akz_ids = [b["id"] for b in befunde if b.get("status") == "akzeptiert" and not b.get("fehlalarm_bekannt")]
    if akz_ids:
        kurz.append(T("bericht.kurz.akzeptiert", ids=ids(akz_ids)))
    kosten_x = extra.get("kosten")
    if kosten_x and kosten_x.get("zustand") != "nicht vorhanden" and kosten_x.get("kennzahl") is not None:
        k0 = kosten_x["text"][0]
        kurz.append(k0 if k0.startswith("**") else T("bericht.kurz.kosten", text=k0))   # nicht doppelt fett
    if aend.get("auslassen_akzeptiert"):   # AP-SEC14b Teil C
        kurz.append(T("bericht.kurz.auslassen_akzeptiert", ids=ids(aend["auslassen_akzeptiert"])))
    if aend.get("zusammengelegt"):   # AP-SEC14b Teil D3
        kurz.append(T("bericht.kurz.zusammengelegt", paare=", ".join(f"{neu} {T('bericht.kurz.mit')} {alt}" for alt, neu in aend["zusammengelegt"])))
    if aend["nicht_geprueft"]:
        kurz.append(T("bericht.kurz.nicht_in_lauf", ids=ids(aend["nicht_geprueft"])))
    if aend["widerspruch_pl"]:
        kurz.append(T("bericht.kurz.widerspruch", ids=ids(aend["widerspruch_pl"])))
    werkzeuge = [[T("bericht.werkzeuge.ash"), versionen.get("ash", "?")]] + [
        [T("bericht.werkzeuge.eigenes_plugin", name=werkzeug_name(w)) if w in ("betterleaks", "osv-scanner") else werkzeug_name(w),
         versionen.get(w, "?")] for w in SCANNER]
    if versionen.get("guarddog"):
        werkzeuge.append([T("bericht.werkzeuge.guarddog"), versionen["guarddog"]])
    if versionen.get("hadolint"):
        werkzeuge.append([T("bericht.werkzeuge.hadolint"), versionen["hadolint"]])
    werkzeuge += [[T("bericht.werkzeuge.regeln", satz=r.get("titel") or r["satz"], lizenz=r.get("lizenz") or "?"),
                   T("bericht.werkzeuge.sha", version=r.get("version") or "?", commit=(r.get("commit") or "?")[:7], wert=r["sha256"][:12])]
                  for r in regeln]
    if "code" not in teile_lauf:
        werkzeuge = []
    nur_lokal = bool(aussen is not None and aussen.get("lokal") and not (aussen.get("ziele") or {}).get("domains"))
    if aussen is not None and not aussen.get("uebersprungen") and not nur_lokal:
        werkzeuge += [[T("bericht.werkzeuge.testssl"), "3.2.5"], [T("bericht.werkzeuge.dig"), "macOS"],
                      [T("bericht.werkzeuge.rdap"), "–"]]
    if nur_lokal:
        werkzeuge += [[T("bericht.werkzeuge.urllib"), "–"]]
    if app is not None:
        werkzeuge += [list(w) for w in app.get("werkzeuge") or []]
    if ki is not None:
        werkzeuge += [[T("bericht.werkzeuge.ki"), "0.1.0"]]
    if gh is not None:
        werkzeuge += [[T("bericht.werkzeuge.gh"), "–"]]
    pruefstand = "; ".join(repo_stand(r) for r in repos) \
        or T("bericht.pruefstand_ohne_code", ziele=ang_text)
    code_saetze = sprache.liste("bericht.wie.code", saetze=", ".join(r.get("titel") or r["satz"] for r in regeln) or "–", max=pakete.MAX_PAKETE,
                                guarddog=guarddog_wie_text())
    wie = [T("bericht.wie.quelle", lauf=lauf_name, quellen=quellen_satz(repos))] + code_saetze
    if "code" not in teile_lauf:
        wie = [T("bericht.wie.code_keine_quelle" if extra.get("code_nicht_geprueft") else "bericht.wie.code_nicht_gelaufen", lauf=lauf_name)]
    for r in repos:
        if r.get("quelle") == "ordner" and r.get("ok"):
            wie += quellen.ordner_text(r)
    if nur_lokal:
        wie.append(T("bericht.wie.lokal", ziele=code_ziele(aussen["lokal"])))
    elif aussen is not None and not aussen.get("uebersprungen"):
        wie.append(T("bericht.wie.aussen"))
    if app_lief:
        voll = (extra.get("stufe") or {"mit_docker": True}).get("mit_docker")
        namen = [n for n, _ in app_lief]
        if not voll:
            wie.append(T("bericht.wie.app_grund", teile="; ".join(T(f"bericht.wie.app_grund_teil.{n}") for n in namen)))
        else:
            wie.append(T("bericht.wie.app_voll", teile="; ".join(T(f"bericht.wie.app_voll_teil.{n}") for n in namen)))
    if gh is not None:
        wie.append(T("bericht.wie.github"))
    if ki is not None:
        wie.append(T("bericht.wie.ki"))
    if "code" in teile_lauf:
        wie.append(T("bericht.wie.ausgelassen", opengrep=", ".join(AUSGELASSEN_OPENGREP), betterleaks=", ".join(AUSGELASSEN_BETTERLEAKS)))
        for r in repos:   # AP-SEC14b Teil C: Ordner nur für die Abhängigkeitsprüfung ausgelassen, mit Grund
            for e in r.get("abhaengigkeiten_auslassen_gruende") or []:
                wie.append(T("bericht.wie.ausgelassen_abh", repo=r["name"], pfad=e["pfad"], grund=e["grund"]))
        wie.append(T("bericht.wie.einordnung"))
    wie.append(T("bericht.wie.keine_ki"))
    entf = entfallen_saetze(extra, gh, uebers)
    zaehler = __import__("collections").Counter(e["regel_id"] for e in aend.get("auto_eingeordnet", []))
    anhang = [
        {"titel": T("bericht.anhang.werkzeuge"), "punkte": werkzeugstatus.zeilen_fuer_bericht(zs)},
        {"titel": T("bericht.anhang.wie"), "punkte": wie + ([T("bericht.wie.entfallen", saetze=" ".join(entf))] if entf else [])},
        {"titel": T("bericht.anhang.aenderungen"), "punkte": [
            T("bericht.anhang.behoben", ids=ids(aend["behoben"]) or keine),
            *[T("bericht.anhang.stelle_behoben", id=i, behoben=code_ziele(b), offen=code_ziele(o) or keine)
              for i, (b, o) in stellen_je_karte(aend).items() if b],
            T("bericht.anhang.weiter_offen", ids=ids(aend["weiter_offen"]) or keine),
            T("bericht.anhang.neu", ids=ids(aend["neu"]) or keine),
            T("bericht.anhang.neu_pruefen", ids=ids(aend.get("neu_pruefen", [])) or keine),
            T("bericht.anhang.nicht_geprueft", ids=ids(aend["nicht_geprueft"] + aend.get("app_unveraendert", [])) or keine),
            T("bericht.anhang.braucht_ki", ids=ids(aend.get("braucht_ki", [])) or keine),
            T("bericht.anhang.braucht_konto", ids=ids(aend.get("braucht_konto", [])) or keine),
            *([T("bericht.anhang.hand_umgestellt", liste=", ".join(f"{o} ({n})" for o, n in aend["hand_umgestellt"]))]
              if aend.get("hand_umgestellt") else []),
            T("bericht.anhang.fehlalarme", liste=", ".join(f"{o} ({n})" for o, n in aend["fehlalarme"]) or keine),
            T("bericht.anhang.auto", liste=", ".join(f"{r} ({n})" for r, n in sorted(zaehler.items())) or keine),
        ]},
    ]
    if aussen is not None and aussen.get("zeilen"):
        anhang.append({"titel": T("bericht.anhang.aussen"),
                       "punkte": [f"`{z}`, {p}: {e}" for z, p, e in aussen["zeilen"]]})
    if app is not None and app.get("zeilen"):
        anhang.append({"titel": T("bericht.anhang.app"),
                       "punkte": [f"{p}: {e}" for p, e in app["zeilen"]]
                       + [T("bericht.anhang.aufraeumen", x=x) for x in app.get("aufraeumen") or []]})
    if gh is not None and gh["ergebnisse"]:
        anhang.append({"titel": T("bericht.anhang.github") + (T("bericht.anhang.github_attrappe") if gh.get("attrappe") else ""),
                       "tabelle": gh["tabelle"],
                       "text": [T("bericht.anhang.github_text")]
                       + [f"`{e['repo']}`, {n}: {e['punkte'][k]['detail']}" for e in gh["ergebnisse"] for k, n in pruefung_github.PUNKTE
                          if e["punkte"][k]["detail"] and e["punkte"][k]["zustand"] != pruefung_github.AUS]})
    if (abh := abhaengigkeiten_anhang(laeufe)) is not None:
        anhang.append(abh)
    if ki is not None:
        anhang += ki_stellen.karte_anhang(ki["karte"])
    anhang += extra.get("anhang_extra") or []
    anhang += liste.get("anhang") or []
    h_out = []
    projekt = extra.get("projekt_slug") or konfig.get("projekt") or ""
    for h in hinweise:
        if h.get("auto") or h.get("baustein"):   # AP-SEC9b: automatische Hinweise mit vollen Texten wie eine Befund-Karte
            d = zeileninhalt_dazu(fuer_vorlage(h, projekt), aend)
            d.pop("schwere", None)
            h_out.append(d)
            continue
        text = [h.get("text") or h.get("beleg") or ""]
        if h.get("status") == "behoben":
            text.append(T("bericht.hinweis.erledigt_seit", datum=h.get("behoben_am"),
                          beleg=h.get("behoben_beleg") or h.get("wie_behoben") or "").strip())
        elif h.get("in_diesem_lauf") is False:
            text.append(T("bericht.hinweis.nicht_in_lauf"))
        elif h.get("status") == "neu":
            text.append(T("bericht.hinweis.neu"))
        h_out.append({"id": h["id"], "titel": h["titel"] + (T("bericht.hinweis.erledigt") if h.get("status") == "behoben" else ""),
                      "text": [t for t in text if t]})
    h_out += liste.get("hinweise_fest") or []
    if gh is not None:
        gh_h = pruefung_github.hinweis_texte(gh)
        if gh.get("attrappe"):   # nur Beispiel-Galerie: nie mit einer echten Antwort zu verwechseln
            for h in gh_h:
                h["titel"] = T("bericht.hinweis.attrappe_titel", titel=h["titel"])
                h["text"] = [T("bericht.hinweis.attrappe_text")] + h["text"]
        h_out += gh_h
    h_out += extra.get("zusatz_hinweise") or []
    kz = liste.get("kennzahlen") or {}
    return {
        "sprache": sprache.aktuell(),
        "ui": sprache.roh("vorlage"),
        "titel": T("bericht.titel", projekt=konfig.get("projekt")),
        "projekt": konfig.get("projekt_anzeige") or konfig.get("projekt"),
        "datum": datum_anzeige(heute),
        "pl": lauf_name,
        "ergebnis": (T("bericht.ergebnis_bereich", text=bereich_note_text(extra, werkzeugstatus.note_mit_zusatz(note, zs["unvollstaendig"])),
                       satz=teile[0]) if bereich_note_text(extra, note) else
                     T("bericht.ergebnis", note=werkzeugstatus.note_mit_zusatz(note, zs["unvollstaendig"]),
                       zusatz=T("bericht.ergebnis_ohne_code") if extra.get("code_nicht_geprueft") else "", satz=teile[0])),
        "bereich_note": ({"text": bereich_note_text(extra, werkzeugstatus.note_mit_zusatz(note, zs["unvollstaendig"])),
                          "bereiche": extra.get("note_bereiche"),
                          "kurz": T("bericht.note_bereich_kurz." + "_".join(b for b in ("website", "app") if b in (extra.get("note_bereiche") or [])))}
                         if bereich_note_text(extra, note) else None),
        "unvollstaendig": [werkzeugstatus.anzeige(x) for x in zs["ausgefallen"]],
        "unvollstaendig_satz": T("bericht.unvollstaendig_satz"),
        "stufe": extra.get("stufe_text") or stufe_daten(extra.get("stufe"), app is not None),
        "uebersicht": extra.get("uebersicht"),
        "kurzfassung": kurz,
        "befunde": [zeileninhalt_dazu(fuer_vorlage(b, projekt), aend) for b in befunde],
        "hinweise": h_out,
        "kein_befund": [{k: x[k] for k in ("ort", "werkzeug", "begruendung")} for x in liste.get("kein_befund", [])],
        "kein_befund_auto": einordnung.bericht_eintraege(aend.get("auto_eingeordnet", [])),
        "github_tabelle": gh["tabelle"] if gh is not None and gh["ergebnisse"] else None,
        "ki_karte": ki["karte"] if ki is not None else None,
        "werkzeuge": werkzeuge,
        "pruefstand": pruefstand,
        "bereiche": [bereich_text(b) for b in (["Code", "Abhängigkeiten", "Geheimnisse", "GitHub-Abläufe"] if "code" in teile_lauf else [])
                     + (["Websites", "Server", "Domains und Mail"] if aussen is not None and not aussen.get("uebersprungen") else [])
                     + (["App"] if app is not None and not app.get("uebersprungen") else [])]
        + (liste.get("bereiche_frueher") or []),
        "schlimmster_tag": kosten_x.get("kennzahl") if kosten_x else kz.get("schlimmster_tag"),
        "schlimmster_tag_satz": (kosten_x or {}).get("kennzahl_satz") if kosten_x else None,
        "kosten": (kosten_x["text"] if kosten_x else None) or liste.get("kosten"),
        "anhang": anhang,
        # AP-SEC13b Teil C2: dieselbe Liste der Abhängigkeitsdateien auch in der Weitergabe (ohne Zeileninhalte)
        "abhaengigkeiten": abh_tabelle(laeufe),
        "fuss": liste.get("fuss") or T("bericht.fuss", version=riegel_version()),
    }


ANHANG_LAUF = ("bericht.anhang.aussen", "bericht.anhang.app")   # Anhang-Teile dieses Laufs, die auch ins Markdown kommen


def markdown(daten: dict, aend: dict, liste: dict, repos: list) -> str:
    z = [T("weitergabe.md.titel", titel=daten["titel"], datum=daten["datum"]), "", daten["ergebnis"], ""]
    z += [f"## {T('weitergabe.md.kurzfassung')}", ""] + [f"- {k}" for k in daten["kurzfassung"]] + [""]
    z += [f"## {T('weitergabe.md.pruefstand')}", "", daten["pruefstand"], ""]
    if daten.get("uebersicht"):
        z += [f"## {T('weitergabe.md.wasgeprueft')}", "", T("weitergabe.md.tabellenkopf"), "|---|---|---|"]
        z += [f"| {x.get('bereich_text') or bereich_text(x['bereich'])} | {x.get('zustand_text') or zustand_text(x['zustand'])} | {x['text'].replace('|', '/')} |" for x in daten["uebersicht"]] + [""]
    if daten.get("kosten"):
        z += [f"## {T('weitergabe.md.kosten')}", ""] + [x if x.startswith("- ") else f"{x}" for x in daten["kosten"]] + [""]
    titel_von = {k["id"]: k.get("titel") for k in daten.get("befunde", []) if k.get("id")}
    for titel, filt in ((T("weitergabe.md.offen"), lambda b: offen(b)), (T("weitergabe.md.akzeptiert"), lambda b: b.get("status") == "akzeptiert"),
                        (T("weitergabe.md.behoben"), lambda b: b.get("status") == "behoben")):
        bs = [b for b in liste["befunde"] if b.get("art", "befund") == "befund" and filt(b)]
        z += [f"## {T('weitergabe.md.zahl', titel=titel, n=len(bs))}", ""]
        for b in sorted(bs, key=lambda b: (-RANG.get(b.get("schwere"), 0), b["id"])):
            lauf = "" if b.get("in_diesem_lauf") or b.get("status") == "behoben" else \
                f" ({b.get('lauf_hinweis') or T('bericht.lauf_hinweis.nicht_geprueft')})"
            z.append(f"- **{b['id']}** ({schwere_text(b.get('schwere'))}, {status_text(b.get('status'), b.get('erstmals'))}){lauf}: {titel_von.get(b['id']) or b['titel']}"
                     + (T("weitergabe.md.begruendung", text=b.get("begruendung_akzeptiert")) if b.get("status") == "akzeptiert" else "")
                     + (T("weitergabe.md.extern", datum=datum_anzeige(b["extern_bestaetigt"]["datum"]), beleg=b["extern_bestaetigt"]["beleg"])
                        if extern_gueltig(b) else
                        T("weitergabe.md.behoben_am", datum=b.get("behoben_am")) if b.get("status") == "behoben" else ""))
        z.append("")
    if daten.get("github_tabelle"):
        t = daten["github_tabelle"]
        z += [f"## {T('weitergabe.md.github')}", "", "| " + " | ".join(t["kopf"]) + " |", "|" + "---|" * len(t["kopf"])]
        z += ["| " + " | ".join(r) + " |" for r in t["zeilen"]] + [""]
    auto = daten.get("kein_befund_auto") or []
    z += [f"## {T('weitergabe.md.auto', meldungen=ANZ('weitergabe.md.meldungen', len(aend.get('auto_eingeordnet', []))), stellen=ANZ('weitergabe.md.stellen', len(auto)))}", ""]
    z += [f"- {x['ort']}: {x['werkzeug']}. {x['begruendung']}" for x in auto] or [T("weitergabe.md.keine")]
    z.append("")
    hs = [b for b in liste["befunde"] if b.get("art") == "hinweis"]
    z += [f"## {T('weitergabe.md.hinweise', n=len(hs))}", ""]
    z += [f"- **{h['id']}** ({status_text(h.get('status'), h.get('erstmals'))}): {h['titel']}" for h in hs] + [""]
    lauf_titel = {T(k) for k in ANHANG_LAUF}
    n_lauf = 2 + sum(1 for a in daten["anhang"] if a["titel"] in lauf_titel)
    for a in daten["anhang"][:n_lauf]:
        z += [f"## {a['titel']}", ""] + [f"- {p}" for p in a.get("punkte", [])] + [""]
    if daten.get("ki_karte") is not None:
        z += [ki_stellen.karte_markdown(daten["ki_karte"]), ""]
    return "\n".join(z)


def weitergabe(daten: dict, aend: dict, liste: dict, konfig: dict, heute: str, art: str = "Nachkontrolle") -> str:
    regel = konfig.get("fix_regel") or T("weitergabe.regel")
    nach_id = {b["id"]: b for b in liste["befunde"]}
    karten = {k["id"]: k for k in daten.get("befunde", []) + daten.get("hinweise", []) if isinstance(k, dict) and k.get("id")}
    keine = T("weitergabe.md.keine")

    def karte_md(b: dict) -> list:
        """Dieselben Texte wie im HTML-Bericht (AP-SEC9b Teil B), Fix-Auftrag als Block zum Kopieren."""
        k = karten.get(b["id"], b)
        schwere = schwere_text(b.get("schwere", "hinweis")) if b.get("art", "befund") == "befund" else T("weitergabe.hinweis")
        z = [T("weitergabe.karte_titel", id=b["id"], titel=k.get("titel", b.get("titel", "")), schwere=schwere), ""]
        for feld in ("risiko", "vorschlag", "aufwand", "neu_pruefen", "ort", "beleg", "werkzeugtext"):
            if k.get(feld):
                z.append(f"- {T('weitergabe.feld.' + feld)}: {k[feld]}")
        if k.get("fix_auftrag"):
            z += ["", T("weitergabe.fix_auftrag"), "", "```text", k["fix_auftrag"], "```"]
        if k.get("kleingedruckt"):
            z += ["", f"_{k['kleingedruckt']}_"]
        return z + [""]

    art_t = (sprache.roh("bericht.art") or {}).get(art, art)
    z = [T("weitergabe.titel", projekt=konfig.get("projekt"), art=art_t, datum=datum_anzeige(heute)), "",
         T("weitergabe.von", pl=konfig.get("pl", "PL")),
         "", T("weitergabe.pruefstand", stand=daten["pruefstand"]), "", daten["ergebnis"], ""]
    if daten.get("unvollstaendig"):   # AP-SEC14b Teil B: ausgefallene Werkzeuge mit Grund auch in der Weitergabe
        ui = daten.get("ui") or sprache.roh("vorlage") or {}
        z += [f"> **{ui.get('unvollstaendig_kasten', '')}** {daten.get('unvollstaendig_satz') or ''}".rstrip()]
        z += [f"> - {x}" for x in daten["unvollstaendig"]] + [""]
    z += [f"## {T('weitergabe.bestaetigt')}", ""]
    z += ([f"- **{i}** {nach_id[i]['titel']}" for i in aend["behoben"]]
          + [T("weitergabe.stelle_behoben", id=i, titel=nach_id[i]["titel"], behoben=", ".join(f"`{x}`" for x in b),
               offen=", ".join(f"`{x}`" for x in o) or T("bericht.anhang.keine"))
             for i, (b, o) in stellen_je_karte(aend).items() if b and i in nach_id]) or [keine]
    z += ["", f"## {T('weitergabe.weiter_offen')}", ""]
    if not aend["weiter_offen"]:
        z.append(keine)
    for i in aend["weiter_offen"]:
        z += karte_md(nach_id[i])
    if aend["widerspruch_pl"]:
        z += ["", f"## {T('weitergabe.widerspruch')}", ""]
        z += [T("weitergabe.widerspruch_eintrag", id=i) for i in aend["widerspruch_pl"]]
    z += ["", f"## {T('weitergabe.neu')}", ""]
    neu = [nach_id[i] for i in aend["neu"]]
    if not neu:
        z.append(keine)
    for b in neu:
        z += karte_md(b)
    zusatz = [k for k in daten.get("hinweise", []) if isinstance(k, dict) and re.fullmatch(r"[KE]\d+", str(k.get("id"))) and k.get("fix_auftrag")]
    if zusatz:
        z += ["", f"## {T('weitergabe.zusatz')}", ""]
        for k in zusatz:
            z += karte_md(k)
    akz = [b for b in liste["befunde"] if b.get("status") == "akzeptiert"]
    z += ["", f"## {T('weitergabe.akzeptiert')}", ""]
    z += [f"- **{b['id']}** {karten.get(b['id'], b).get('titel', b.get('titel'))}: {b.get('begruendung_akzeptiert') or T('bericht.ohne_begruendung')}"
          + (T("weitergabe.akzeptiert_am", datum=datum_anzeige(b["akzeptiert_am"])) if b.get("akzeptiert_am") else "") for b in akz] or [keine]
    for schl, titel in (("app_unveraendert", "weitergabe.app_unveraendert"), ("braucht_ki", "weitergabe.braucht_ki"),
                        ("braucht_konto", "weitergabe.braucht_konto")):
        if aend.get(schl):
            z += ["", f"## {T(titel)}", ""]
            z += [f"- **{i}** {nach_id[i]['titel']}" for i in aend[schl]]
    z += ["", f"## {T('weitergabe.nicht_geprueft')}", ""]
    z += [f"- {i}" for i in aend["nicht_geprueft"]] or [keine]
    if daten.get("abhaengigkeiten"):   # AP-SEC13b Teil C2: gelesene Abhängigkeitsdateien, auch „nicht geprüft“ mit Grund
        kopf = sprache.roh("bericht.anhang.abh_kopf")
        z += ["", f"## {T('weitergabe.abhaengigkeiten')}", "", T("bericht.anhang.abh_text"), "",
              "| " + " | ".join(kopf) + " |", "|" + "---|" * len(kopf)]
        z += ["| " + " | ".join(str(x).replace("|", "\\|") for x in zeile) + " |" for zeile in daten["abhaengigkeiten"]]
    z += ["", regel, ""]
    return "\n".join(z)


# ---------------------------------------------------------------- Hauptablauf

def code_teil(konfig: dict, projekt: str, roh: Path, tmp_konfig: Path, env: dict, auslassen: dict | None = None) -> tuple:
    """Code-Teil: frische Kopien, ASH mit Betterleaks, OSV-Scanner, zizmor und Opengrep.
    ``auslassen``: Ordner je Repo (klein geschrieben), die nur für die Abhängigkeitsprüfung ausgelassen sind (AP-SEC14b Teil C)."""
    auslassen = auslassen if auslassen is not None else auslassen_lesen(konfig)
    meldung(T("konsole.kopien_holen", projekt=projekt))
    repos = kopien_holen(konfig, roh, env)
    for r in repos:
        eintraege = auslassen.get(str(r["name"]).lower()) or []
        r["abhaengigkeiten_auslassen"] = [e["pfad"] for e in eintraege]
        r["abhaengigkeiten_auslassen_gruende"] = eintraege
        for e in eintraege:
            meldung(T("konsole.auslassen_hinweis", repo=r["name"], pfad=e["pfad"], grund=e["grund"]))
    # Regeln und Betterleaks-Konfig liegen wie die ASH-Konfig im Wegwerf-Ordner ausserhalb jedes
    # git-Ordners: ASH gibt Dateien aus einem git-Ordner, der die Kopien enthaelt, nicht an die Werkzeuge.
    regel_ordner = tmp_konfig / "regeln"
    saetze, alt = regelsaetze_waehlen(konfig.get("opengrep_regeln"))
    if alt:
        meldung(T("konsole.regeln_alt"))
    regeln, regel_fehler = regelsaetze_laden(saetze, regel_ordner)
    if regel_fehler:
        meldung(T("konsole.regeln_fehler", grund=regel_fehler))
    bl_quelle = BASIS / "konfig" / "betterleaks_lauf.toml"
    bl = None
    if bl_quelle.exists():
        bl = tmp_konfig / "betterleaks_lauf.toml"
        shutil.copyfile(bl_quelle, bl)
    ash_konfig = betreiber_konfig(tmp_konfig, kurzname(konfig, projekt), regel_ordner if regeln else None, bl)
    scanner = SCANNER if regeln else [w for w in SCANNER if w != "opengrep"]
    stufen = regelsaetze.stufen_index(regel_ordner) if regeln else {}
    schwere_zuordnung = opengrep_schwere_laden()
    versionen = {w: werkzeug_version(w, env) for w in SCANNER + ["ash"]}
    laeufe, funde = {}, []
    for r in repos:
        if not r.get("ok"):
            continue
        meldung(T("konsole.ash_lauf", name=r["name"]))
        konfig_r = ash_konfig
        if r.get("abhaengigkeiten_auslassen"):   # eigene ASH-Konfig mit den ausgelassenen Ordnern für den OSV-Scanner
            konfig_r = betreiber_konfig(tmp_konfig, kurzname(konfig, projekt), regel_ordner if regeln else None, bl,
                                        r["abhaengigkeiten_auslassen"], f"ash_{r['name']}.yaml")
        erg = ash_laufen(r, roh / "ash" / r["name"], konfig_r, env, roh / f"ash_{r['name']}.log", scanner)
        if regel_fehler:   # ohne geprüfte Regeln läuft Opengrep nicht (nie mit Standard-Regeln von ASH)
            erg["status"]["opengrep"] = "REGELN"
            erg["opengrep_regelfehler"] = regel_fehler
        opengrep_schwere_setzen(erg["funde"], stufen, schwere_zuordnung)   # AP-SEC9g2 Teil B
        laeufe[r["name"]] = erg
        meldung("  " + ", ".join(f"{werkzeug_name(k)} " + (werkzeugstatus.status_deutsch(v) if v in GELAUFEN or v == "SKIPPED"
                                                           else T("konsole.ausgefallen", status=werkzeugstatus.status_deutsch(v)))
                                 for k, v in erg["status"].items())
                + f"; {ANZ('konsole.funde', len(erg['funde']))}")
        funde += erg["funde"]
        # AP-SEC9g2 Teil D1: zizmor zusätzlich auf .github/dependabot.yml (ASH gibt zizmor nur Abläufe)
        db_status, db_funde = dependabot_laufen(r, env)
        if db_status:
            st = erg["status"].get("zizmor")
            if db_status == "FEHLER":   # kein stiller Ausfall: zizmor gilt dann als ausgefallen (Bericht unvollständig)
                erg["status"]["zizmor"] = "FEHLER"
                erg["zizmor_dependabot_fehler"] = True
            elif st in (None, "SKIPPED") or (st == "PASSED" and db_status == "FAILED"):
                erg["status"]["zizmor"] = db_status
            funde += db_funde
            if db_funde:
                meldung("  " + ANZ("konsole.dependabot_funde", len(db_funde)))
    # Verdächtige Pakete (GuardDog, AP-SEC9b): eigener Schritt nach ASH, im Standardlauf
    meldung(T("konsole.guarddog"))
    gd = pakete.laufen(WURZEL / "venv-guarddog" / "bin" / "guarddog", repos, env, meldung)
    for n, s in gd["status"].items():
        if n in laeufe:
            laeufe[n]["status"]["guarddog"] = s
            if gd["grund"].get(n):
                laeufe[n]["guarddog_grund"] = gd["grund"][n]
    funde += gd["funde"]
    versionen["guarddog"] = werkzeug_version("guarddog", env)
    # Dockerfiles mit hadolint (AP-SEC9h Teil B): eigenes Programm mit geprüfter Summe, nur wenn es Dockerfiles gibt
    if any(dockerdateien.dateien_finden(Path(r["pfad"])) for r in repos if r.get("ok")):
        meldung(T("konsole.docker"))
    dk = dockerdateien.laufen(BIN / "hadolint", repos, env, hadolint_schwere_laden(), pruefsummen_lesen().get("hadolint"), meldung)
    for n, s in dk["status"].items():
        if n in laeufe:
            laeufe[n]["status"]["hadolint"] = s
            if dk["grund"].get(n):
                laeufe[n]["hadolint_grund"] = dk["grund"][n]
    funde += dk["funde"]
    if any(s in GELAUFEN for s in dk["status"].values()):
        versionen["hadolint"] = werkzeug_version("hadolint", env)
    # AP-SEC12a Teil C: versionierte Schlüsselspeicher, gleiche Regel in allen Wegen (nur Name und Pfad)
    for r in repos:
        if r.get("ok") and r["name"] in laeufe:
            sf = schluessel_funde(r)
            laeufe[r["name"]]["status"]["schluesseldatei"] = "FAILED" if sf else "PASSED"
            funde += sf
    funde = doppelungen_entfernen(funde)
    # AP-SEC14f Teil A: bekannte Fehlalarme in Dateien (nur Riegels eigene Liste, nie eine Datei aus dem geprüften Projekt)
    try:
        fehlalarme.dateien_markieren(funde, repos, fehlalarme.dateien_laden())
    except fehlalarme.ListenFehler as e:   # nie still: ohne Liste gilt jeder Fund normal
        meldung(T("konsole.warnung", text=str(e)))
    fehler = [f"{n}: {werkzeug_name(w)} {werkzeugstatus.status_deutsch(s)}" for n, l in laeufe.items() for w, s in l["status"].items()
              if s not in GELAUFEN and s != "SKIPPED"]
    if fehler:
        meldung(T("konsole.warnung_scanner", liste="; ".join(fehler)))

    return repos, regeln, versionen, laeufe, funde



def schluessel_funde(r: dict) -> list:
    """Befund „hoch“ je versionierter Schlüsselspeicher-Datei (AP-SEC12a Teil C). Inhalt wird nie gelesen."""
    return [{"repo": r["name"], "werkzeug": "schluesseldatei", "regel": "schluesselspeicher-im-repo", "datei": d, "zeile": None,
             "zeile_ende": None, "schwere": "hoch", "text": T("bericht.schluessel_text"), "paket": None, "version": None,
             "festgelegt": None, "behoben_ab": None} for d in r.get("schluessel_versioniert") or []]


def schluessel_hinweise(repos: list) -> list:
    """Hinweis (ohne Einfluss auf die Note) für Schlüssel- oder Zertifikatsdateien, die nur lokal liegen (AP-SEC12a Teil C)."""
    lokal = [(r["name"], d) for r in repos if r.get("ok") for d in r.get("schluessel_lokal") or []]
    if not lokal:
        return []
    liste = ", ".join(f"`{n}`: `{d}`" for n, d in lokal[:10]) + (" …" if len(lokal) > 10 else "")
    return [{"id": "L1", "titel": ANZ("bericht.schluessel_lokal_titel", len(lokal)),
             "text": [T("bericht.schluessel_lokal_text", liste=liste)]}]


def note_bereiche(teile: set, konfig: dict, ziele: dict, code_nicht_geprueft: bool) -> list:
    """AP-SEC12b Teil F4: Lauf ohne Code: welche Bereiche die Note trägt (Kennwerte "website", "app"). Leer bei Läufen mit Code."""
    if not code_nicht_geprueft:
        return []
    b = []
    if "aussen" in teile and (ziele.get("websites") or ziele.get("server")):
        b.append("website")
    if "app" in teile and (konfig.get("release_bundle") or konfig.get("release_ios")):
        b.append("app")
    return b


def bereich_note_text(extra: dict, note: str) -> str:
    """„Note für die Website: A, Code nicht geprüft“ (nicht als Gesamtnote). Leer, wenn der Lauf Code enthält."""
    b = extra.get("note_bereiche") or []
    if not b or extra.get("teil_lauf"):
        return ""
    return T("bericht.bereich_note", bereiche=T("bericht.note_bereich." + "_".join(b)), note=note)


def teil_lauf_daten(daten: dict, teile: list, unvollstaendig: bool) -> str:
    """Teil-Lauf (AP-SEC12a Teil F): keine Gesamtnote. Oben im Bericht deutlich „Teil-Lauf: nur … geprüft, keine Note“;
    die Warnung „unvollständig“ bleibt, wenn ein Werkzeug ausgefallen ist. Gibt den Satz zurück."""
    namen = aufzaehlen([T(f"status.teile.{t}") for t in teile])
    text = T("bericht.teil_lauf", teile=namen)
    daten["teil_lauf"] = {"teile": list(teile), "text": text}
    daten["ergebnis"] = text + (" " + T("bericht.teil_lauf_unvollstaendig") if unvollstaendig else "") + " " + T("bericht.teil_lauf_hinweis")
    daten["kurzfassung"] = [text] + list(daten.get("kurzfassung") or [])
    return text


def entfallene_teile(repos: list, laeufe: dict) -> list:
    """Teile, die es bei dieser Quelle nicht gibt: kein Fehler, nur ein Satz im Anhang "Wie geprüft"."""
    # AP-SEC9c Teil C2: GitHub-Einstellungen stehen einmal mit dem Grund aus der Übersicht (entfallen_saetze),
    # fehlende Ablauf-Dateien (zizmor) schon in „Werkzeuge in diesem Lauf“. Hier bleibt nichts doppelt.
    return []


# ---------------------------------------------------------------- AP-SEC9b: Übersicht, Kosten, Echtheit, Hinweise, Akzeptieren, Plakette

PREISE = BASIS / "konfig" / "preise.yaml"
PLAKETTE_ERKLAERUNG = "https://github.com/al62to/riegel/blob/main/PLAKETTE.md"


def app_lage(teile: set, konfig: dict, schluessel: str, erg: dict | None, mit_docker: bool) -> dict | None:
    """Zeile Android-App bzw. iPhone-App der Übersicht. None: keine App eingestellt (die Übersicht entscheidet dann)."""
    if not konfig.get(schluessel):
        return None
    if "app" not in teile:
        return {"zustand": werkzeugstatus.NICHT_GEPRUEFT, "text": T("bericht.app_lage.teil_fehlt")}
    if erg is None:
        return {"zustand": werkzeugstatus.NICHT_GEPRUEFT, "text": T("bericht.app_lage.nicht_gelaufen")}
    if erg.get("uebersprungen"):
        return {"zustand": werkzeugstatus.NICHT_GEPRUEFT, "text": erg["uebersprungen"]}
    if erg.get("fehler"):
        return {"zustand": werkzeugstatus.NICHT_GEPRUEFT, "text": T("bericht.app_lage.ausgefallen", fehler="; ".join(erg["fehler"])[:200])}
    return {"zustand": werkzeugstatus.GEPRUEFT, "text": T("bericht.app_lage.tief") if mit_docker else T("bericht.app_lage.leicht")}


def kosten_einstellung(konfig: dict, projekt: str) -> dict:
    """Abschnitt `kosten:` aus der Einstellungsdatei, ergänzt aus dem Steckbrief (die Einstellungsdatei gilt zuerst)."""
    k = {}
    steck = BASIS / "konfig" / f"{projekt}_steckbrief.yaml"
    if steck.exists():
        k.update((yaml.safe_load(steck.read_text(encoding="utf-8")) or {}).get("kosten") or {})
    k.update(konfig.get("kosten") or {})
    return {"kosten": k}


def ki_hinweise(karte: dict, projekt: str, preise: dict) -> list:
    """Je bezahlter KI-Stelle ohne erkennbare Grenzen ein Hinweis mit Baustein ki_ohne_grenzen und Fix-Auftrag."""
    frei = set(preise.get("kostenlos_anbieter") or [])
    out = []
    for st in karte.get("stellen") or []:
        if st.get("hilfsskript") or st.get("anbieter") in frei:
            continue
        fehlt = [ki_stellen.RIEGEL_NAME[r] for r in ("ausgabegrenze", "laenge", "kostenbremse")
                 if st["riegel"][r]["zustand"] != ki_stellen.VORHANDEN]
        if not fehlt:
            continue
        ort = f"`{st['datei']}:{st['zeile']}`"
        b = {"id": st["id"], "baustein": "ki_ohne_grenzen", "repo": st["repo"], "ziel": f"{st['id']} ({ort})",
             "stellen": [{"repo": st["repo"], "datei": st["datei"], "zeile": st["zeile"], "regel": x} for x in fehlt]}
        t = erklaerungen.texte(b, projekt)
        beleg = "; ".join(f"{ki_stellen.RIEGEL_NAME[r]}: {ki_stellen.ZUSTAND_TEXT[st['riegel'][r]['zustand']]}"
                          + (f" ({st['riegel'][r]['beleg']})" if st["riegel"][r].get("beleg") else "")
                          for r in ("ausgabegrenze", "laenge", "kostenbremse"))
        out.append({"id": st["id"], "titel": t["titel"], "status": "offen",
                    "ort": T("bericht.ki_ort", repo=st["repo"], ort=ort, anbieter=st["anbieter"],
                             modell=T("bericht.ki_modell", modell=st["modell"]) if st.get("modell") else ""), "beleg": beleg,
                    "risiko": t["risiko"], "vorschlag": t["vorschlag"], "aufwand": t["aufwand"], "fix_auftrag": t["fix_auftrag"],
                    "kleingedruckt": T("bericht.ki_kleingedruckt")})
    return out


def echtheit_hinweis(ergebnis: dict, repos: list, projekt: str) -> list:
    if not ergebnis.get("fehlt"):
        return []
    repo = next((r["name"] for r in repos if r.get("ok")), "?")
    b = {"id": "E1", "baustein": "echtheit", "repo": repo, "stellen": [{"regel": x} for x in ergebnis["fehlt"]]}
    b["stellen"] = [{"regel": x} for x in ergebnis["fehlt"]]
    t = erklaerungen.texte(b, projekt)
    return [{"id": "E1", "titel": t["titel"], "status": "offen", "ort": T("bericht.echtheit_ort", repo=repo), "beleg": ergebnis["text"],
             "risiko": t["risiko"], "vorschlag": t["vorschlag"], "aufwand": t["aufwand"], "fix_auftrag": t["fix_auftrag"],
             "kleingedruckt": T("bericht.echtheit_kleingedruckt")}]


def extern_modus(a) -> int:
    """`--extern-bestaetigt KENNUNG "Beleg" DATUM` (AP-SEC12b Teil F3): Fix, der nur in einer Konsole sichtbar ist (zum Beispiel
    eine Schlüssel-Einschränkung beim Anbieter). Zählt wie behoben, im Bericht als „extern bestätigt“ gekennzeichnet. Kein Lauf."""
    kennung, beleg, datum = (x.strip() for x in a.extern_bestaetigt)
    m = re.fullmatch(r"(\d{1,2})\.(\d{1,2})\.(\d{4})", datum)
    if m:
        datum = f"{m.group(3)}-{int(m.group(2)):02d}-{int(m.group(1)):02d}"
    try:
        dt.date.fromisoformat(datum)
    except ValueError:
        print(T("extern.datum", datum=datum), file=sys.stderr)
        return 5
    if len(beleg) < 10:
        print(T("extern.beleg_fehlt", projekt=a.projekt, kennung=kennung), file=sys.stderr)
        return 5
    liste_pfad = BASIS / "berichte" / a.projekt / "befunde.json"
    if not liste_pfad.exists():
        print(T("akzeptieren.keine_liste", projekt=a.projekt), file=sys.stderr)
        return 4
    liste = json.loads(liste_pfad.read_text(encoding="utf-8"))
    b = next((x for x in liste.get("befunde", []) if str(x.get("id")) == kennung), None)
    if b is None:
        print(T("akzeptieren.unbekannt", kennung=kennung, offen=", ".join(x["id"] for x in liste.get("befunde", []) if offen(x))), file=sys.stderr)
        return 4
    if b.get("status") not in ("neu", "offen"):
        print(T("extern.status", kennung=kennung, status=status_text(b.get("status"))), file=sys.stderr)
        return 4
    b["status"] = "behoben"
    b["behoben_am"] = datum
    b["extern_bestaetigt"] = {"beleg": beleg, "datum": datum}
    b.pop("neu_pruefen", None)
    b.setdefault("verlauf", []).append({"datum": a.datum or dt.date.today().isoformat(),
                                        "ereignis": T("bericht.verlauf.extern", beleg=beleg, datum=datum_anzeige(datum))})
    tmp = liste_pfad.with_suffix(".json.neu")
    tmp.write_text(json.dumps(liste, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, liste_pfad)
    meldung(T("extern.ok", kennung=kennung, datum=datum_anzeige(datum), beleg=beleg))
    return 0


def akzeptieren_modus(a) -> int:
    """`--akzeptieren KENNUNG "Begründung"`: Befund bewusst annehmen (AP-SEC9b Teil D). Kein Lauf, nur die Befundliste."""
    kennung, begruendung = a.akzeptieren
    begruendung = begruendung.strip()
    if len(begruendung) < 10:
        print(T("akzeptieren.begruendung_fehlt", projekt=a.projekt, kennung=kennung), file=sys.stderr)
        return 5
    liste_pfad = BASIS / "berichte" / a.projekt / "befunde.json"
    if not liste_pfad.exists():
        print(T("akzeptieren.keine_liste", projekt=a.projekt), file=sys.stderr)
        return 4
    liste = json.loads(liste_pfad.read_text(encoding="utf-8"))
    b = next((x for x in liste.get("befunde", []) if str(x.get("id")) == kennung), None)
    if b is None:
        print(T("akzeptieren.unbekannt", kennung=kennung, offen=", ".join(x["id"] for x in liste.get("befunde", []) if offen(x))), file=sys.stderr)
        return 4
    if b.get("status") not in ("neu", "offen"):
        print(T("akzeptieren.status", kennung=kennung, status=status_text(b.get("status"))), file=sys.stderr)
        return 4
    heute = a.datum or dt.date.today().isoformat()
    b["status"] = "akzeptiert"
    b["begruendung_akzeptiert"] = begruendung
    b["akzeptiert_am"] = heute
    b["akzeptiert_fp"] = list(b.get("stellen_fp") or [])
    b.pop("neu_pruefen", None)
    b.setdefault("verlauf", []).append({"datum": heute, "ereignis": T("bericht.verlauf.akzeptiert", begruendung=begruendung)})
    tmp = liste_pfad.with_suffix(".json.neu")
    tmp.write_text(json.dumps(liste, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, liste_pfad)
    meldung(T("akzeptieren.ok", kennung=kennung, datum=datum_anzeige(heute), begruendung=begruendung))
    meldung(T("akzeptieren.folge_fp") if b["akzeptiert_fp"] else T("akzeptieren.folge_ohne_fp"))
    return 0


# Zeichen der Plakette (AP-SEC9f Teil A6): die Formen aus assets/logo-dunkel.svg unverändert, nur verkleinert (14 Pixel hoch,
# Ausschnitt um die Zeichnung). Weiß #F4F5F7 und Violett #A48FF0 auf #2b1a4a: Kontrast 14,3 und 5,8 zu 1.
PLAKETTE_ZEICHEN = ('<svg x="6" y="4" width="9.33" height="14" viewBox="136 76 240 360" aria-hidden="true">'
                    '<polyline points="156,246 256,96 356,246" fill="none" stroke="#F4F5F7" stroke-width="36" stroke-linecap="round" stroke-linejoin="round"/>'
                    '<line x1="189.3" y1="196" x2="322.7" y2="196" stroke="#F4F5F7" stroke-width="30"/>'
                    '<polyline points="156,266 256,416 356,266" fill="none" stroke="#F4F5F7" stroke-width="36" stroke-linecap="round" stroke-linejoin="round"/>'
                    '<line x1="189.3" y1="316" x2="322.7" y2="316" stroke="#F4F5F7" stroke-width="30"/>'
                    '<rect x="203" y="243" width="106" height="26" rx="13" fill="#A48FF0"/></svg>')
PLAKETTE_ZEICHEN_BREITE = 10   # Zeichen 9,33 breit ab x=6, danach Abstand: Text beginnt bei x=20 statt 10


def plakette_umfang(uebers: list | None) -> str | None:
    """Umfang für die Plakette (AP-SEC9c Teil B): None nur, wenn Code geprüft wurde und kein vorhandener Bereich
    ungeprüft blieb. Sonst "nur Website geprüft" (ohne Code, höchstens zwei Bereiche) oder "7 von 13 Bereichen"
    (dieselbe Zahl wie die Kennzahl „Geprüfte Bereiche“ im Bericht)."""
    if not uebers:
        return None
    gepr = [x["bereich"] for x in uebers if x["zustand"] == werkzeugstatus.GEPRUEFT]
    nicht = [x for x in uebers if x["zustand"] == werkzeugstatus.NICHT_GEPRUEFT]
    if "Code" in gepr and not nicht:
        return None
    if "Code" not in gepr and 0 < len(gepr) <= 2:
        return T("plakette.umfang_nur", bereiche=f" {T('allgemein.und')} ".join((sprache.roh("plakette.bereich") or {}).get(b, b) for b in gepr))
    return T("plakette.umfang_von", n=len(gepr), gesamt=len(uebers))


def plakette_bauen(daten: dict, ziel: Path, heute: str, note: str, stufe: str, unvollstaendig: bool, chrome: str | None,
                   umfang: str | None = None) -> list:
    """Freiwillige Plakette (AP-SEC9b Teil E2, AP-SEC9c Teil B): SVG, PNG und Text. Nie "sicher" oder "zertifiziert";
    bei "unvollständig" keine. Wurde nur ein Teil geprüft, nennt sie den Umfang (siehe plakette_umfang)."""
    if unvollstaendig:
        return []
    ziel.mkdir(parents=True, exist_ok=True)
    datum = datum_anzeige(heute)
    links = T("plakette.links", datum=datum)
    rechts = T("plakette.rechts_umfang", stufe=stufe, umfang=umfang, note=note) if umfang else T("plakette.rechts", stufe=stufe, note=note)
    farbe = {"A": "#1f7a43", "B": "#1f7a43", "C": "#8a6400", "D": "#b4123a", "E": "#b4123a"}.get(note, "#5f5c6b")
    # AP-SEC9f Teil A6: kleines Zeichen links (Form und Maße des Logos, Farben der dunklen Fassung), Text rückt um PLAKETTE_ZEICHEN_BREITE.
    bl, br = 7 * len(links) + 20 + PLAKETTE_ZEICHEN_BREITE, 7 * len(rechts) + 20
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{bl + br}" height="22" role="img" aria-label="{links}: {rechts}">'
           f'<title>{T("plakette.svg_titel", links=links, rechts=rechts, link=PLAKETTE_ERKLAERUNG)}</title>'
           f'<rect width="{bl}" height="22" fill="#2b1a4a"/><rect x="{bl}" width="{br}" height="22" fill="{farbe}"/>'
           f'{PLAKETTE_ZEICHEN}'
           f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
           f'<text x="{10 + PLAKETTE_ZEICHEN_BREITE}" y="15">{links}</text><text x="{bl + 10}" y="15">{rechts}</text></g></svg>\n')
    (ziel / "plakette.svg").write_text(svg, encoding="utf-8")
    text = (T("plakette.text", links=links, rechts=rechts, link=PLAKETTE_ERKLAERUNG,
              markdown=f"[![{links}: {rechts}](plakette.svg)]({PLAKETTE_ERKLAERUNG})")
            + (T("plakette.text_umfang", umfang=umfang) if umfang else ""))
    (ziel / "plakette.txt").write_text(text, encoding="utf-8")
    aus = [ziel / "plakette.svg", ziel / "plakette.txt"]
    if chrome:
        tmp = Path(tempfile.mkdtemp(prefix="plakette_"))
        try:
            h = tmp / "p.html"
            h.write_text(f'<!DOCTYPE html><html><body style="margin:0;background:transparent">{svg}</body></html>', encoding="utf-8")
            png = ziel / "plakette.png"
            vorlage_bauen.chrome([f"--screenshot={png}", f"--window-size={bl + br},22", "--default-background-color=00000000",
                                  "file://" + str(h)], str(tmp / "prof"))
            if png.exists():
                aus.append(png)
        except Exception as e:   # PNG ist Zugabe; SVG und Text reichen
            meldung(T("plakette.png_fehlt", fehler=type(e).__name__))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return aus


def opengrep_schwere_laden() -> dict:
    """Schwere-Zuordnung der Opengrep-Regeln (AP-SEC9g2 Teil B) aus konfig/standard_einordnung.yaml, geprüft.
    Fehlt der Abschnitt, gilt die feste Zuordnung ERROR hoch, WARNING mittel, INFO niedrig ohne Kritisch-Liste."""
    d = yaml.safe_load(STANDARD_EINORDNUNG.read_text(encoding="utf-8")) if STANDARD_EINORDNUNG.exists() else None
    z = (d or {}).get("opengrep_schwere")
    if not z:
        z = {"saetze": {n: {"ERROR": "hoch", "WARNING": "mittel", "INFO": "niedrig"} for n in regelsaetze.SAETZE}}
    return regelsaetze.schwere_zuordnung_pruefen(z)


def hadolint_schwere_laden() -> dict:
    """Schwere der hadolint-Funde (AP-SEC9h Teil B) aus konfig/standard_einordnung.yaml, Abschnitt `hadolint_schwere`, geprüft.
    Fehlt er: error mittel, warning niedrig, info und style Hinweis, ohne Ausnahmen."""
    d = yaml.safe_load(STANDARD_EINORDNUNG.read_text(encoding="utf-8")) if STANDARD_EINORDNUNG.exists() else None
    return dockerdateien.zuordnung_pruefen((d or {}).get("hadolint_schwere"))


def opengrep_schwere_setzen(funde: list, index: dict, zuordnung: dict) -> None:
    """Setzt die Schwere der Opengrep-Funde nach der Zuordnung je Regelsatz (ERROR allein ergibt nie kritisch)."""
    for f in funde:
        if f.get("werkzeug") == "opengrep":
            f["schwere"], f["schwere_herkunft"] = regelsaetze.schwere_fuer(f.get("regel"), f.get("ash_schwere") or "", index, zuordnung,
                                                                         f.get("datei") or "")


def standard_regeln_laden() -> list:
    """Liest konfig/standard_einordnung.yaml und prueft die Sicherheitsgrenzen. Fehlt die Datei: keine Einordnung."""
    if not STANDARD_EINORDNUNG.exists():
        return []
    return einordnung.regeln_pruefen(yaml.safe_load(STANDARD_EINORDNUNG.read_text(encoding="utf-8")) or {})


def steckbrief_modus(a) -> int:
    """AP-SEC5c: Einrichtungs-Assistent, Auftrag fuer eigene Faelle, Pruefer. Kein grosser Lauf, daher kein Belegt-Eintrag."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", a.projekt):
        print(T("einrichten_befehl.name"), file=sys.stderr)
        return 5
    konfig_ordner = BASIS / "konfig"
    konfig_pfad = konfig_ordner / f"{a.projekt}.yaml"
    konfig = (yaml.safe_load(konfig_pfad.read_text(encoding="utf-8")) or {}) if konfig_pfad.exists() else {}
    berichte = BASIS / "berichte" / a.projekt
    steck_pfad = konfig_ordner / f"{a.projekt}_steckbrief.yaml"
    if a.auftrag_faelle or a.faelle_pruefen:
        if steckbrief.status_lesen(steck_pfad) != "bestaetigt":
            print(T("einrichten_befehl.kein_steckbrief", datei=steck_pfad.name, projekt=a.projekt), file=sys.stderr)
            return 4
        st = yaml.safe_load(steck_pfad.read_text(encoding="utf-8")) or {}
        if a.auftrag_faelle:
            k = json.loads((BASIS / "plugins" / "ki" / "katalog" / "katalog.json").read_text(encoding="utf-8"))
            berichte.mkdir(parents=True, exist_ok=True)
            ziel = berichte / "auftrag_angriffsfaelle.md"
            ziel.write_text(eigene_faelle.auftrag_text(st, k).replace("<projekt>", a.projekt), encoding="utf-8")
            meldung(T("einrichten_befehl.auftrag", pfad=ziel.relative_to(BASIS), projekt=a.projekt))
        if a.faelle_pruefen:
            datei = konfig_ordner / f"{a.projekt}_eigene_faelle.json"
            if not datei.exists():
                print(T("einrichten_befehl.datei_fehlt", datei=datei.name), file=sys.stderr)
                return 4
            erg = eigene_faelle.datei_pruefen(datei.read_text(encoding="utf-8"), st)
            for f in erg["fehler"]:
                meldung(T("einrichten_befehl.fehler", text=f))
            for h in erg["hinweise"]:
                meldung(T("einrichten_befehl.hinweis", text=h))
            if erg["daten"] is None:
                meldung(T("einrichten_befehl.nicht_lesbar"))
                return 3
            tmp = datei.with_suffix(".json.neu")
            tmp.write_text(json.dumps(erg["daten"], ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
            os.replace(tmp, datei)
            z = erg["zahl"]
            meldung(T("einrichten_befehl.geprueft", gueltig=z["gueltig"], abgelehnt=z["abgelehnt"], freigegeben=z["freigegeben"],
                      harmlos=z["harmlos"]))
            return 0 if erg["ok"] else 3
        return 0
    # Einrichten
    env = umgebung()
    roh = BASIS / "roh" / a.projekt
    try:
        if a.lokal:
            repos = [{"name": p.name, "ok": p.is_dir(), "pfad": p.resolve(), "commit_kurz": "lokal"} for p in a.lokal]
        else:
            liste = [{"name": r.split("/")[-1], "github": r} for r in a.repo] or konfig.get("repos") or []
            if not liste:
                print(T("einrichten_befehl.keine_repos", projekt=a.projekt), file=sys.stderr)
                return 5
            if roh.exists():
                shutil.rmtree(roh)
            roh.mkdir(parents=True)
            os.chmod(roh, 0o700)
            meldung(T("konsole.kopien_holen", projekt=a.projekt))
            repos = kopien_holen({"repos": liste}, roh, env)
        hat_terminal = sys.stdin.isatty() and sys.stdout.isatty()
        steckbrief.einrichten(a.projekt, konfig, repos, ja=a.ja, ki_erzwingen=a.ki, hat_terminal=hat_terminal,
                              ausgabe=meldung, konfig_ordner=konfig_ordner, heute=a.datum)
        return 0
    finally:
        if not a.behalten and roh.exists():
            shutil.rmtree(roh, ignore_errors=True)


def konfig_vorab(projekt: str) -> dict:
    """Einstellungsdatei nur für die Wahl der Sprache (AP-SEC9e); ungültiger Name oder Fehler: leer."""
    try:
        quellen.projekt_name_pruefen(projekt)
        p = BASIS / "konfig" / f"{projekt}.yaml"
        return (yaml.safe_load(p.read_text(encoding="utf-8")) or {}) if p.exists() else {}
    except Exception:
        return {}


def sprache_vorab(argv: list) -> str:
    """Sprache für die Hilfe und Fehler von argparse, vor parse_args (AP-SEC9e): --sprache aus argv, sonst `sprache:` der
    Einstellungsdatei des ersten Arguments ohne Strich, sonst LC_ALL/LANG."""
    wahl = None
    for i, x in enumerate(argv):
        if x == "--sprache" and i + 1 < len(argv):
            wahl = argv[i + 1]
        elif x.startswith("--sprache="):
            wahl = x.split("=", 1)[1]
    projekt = next((x for x in argv if not x.startswith("-")), None)
    return sprache.waehlen(wahl, konfig_vorab(projekt) if projekt and not sprache.gueltig(wahl) else None)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    sprache.setzen(sprache_vorab(argv))
    H = lambda k: T("hilfe." + k)  # noqa: E731
    ap = argparse.ArgumentParser(prog="pruefen", description=H("beschreibung"))
    ap.add_argument("projekt", help=H("projekt"))
    ap.add_argument("--datum", help=H("datum"))
    ap.add_argument("--lauf-name", help=H("lauf_name"))
    ap.add_argument("--downloads", type=Path, help=H("downloads"))
    ap.add_argument("--kein-pdf", action="store_true", help=H("kein_pdf"))
    ap.add_argument("--ohne-docker", action="store_true", help=H("ohne_docker"))
    ap.add_argument("--teile", default=",".join(TEILE), help=H("teile"))
    ap.add_argument("--ohne-hand-einordnung", action="store_true", help=H("ohne_hand_einordnung"))
    ap.add_argument("--hand-umstellen", action="store_true", help=H("hand_umstellen"))
    ap.add_argument("--behalten", action="store_true", help=H("behalten"))
    ap.add_argument("--akzeptieren", nargs=2, metavar=(H("akzeptieren_kennung"), H("akzeptieren_begruendung")), help=H("akzeptieren"))
    ap.add_argument("--extern-bestaetigt", nargs=3, metavar=(H("akzeptieren_kennung"), H("extern_beleg"), H("extern_datum")),
                    help=H("extern_bestaetigt"))
    ap.add_argument("--plakette", action="store_true", help=H("plakette"))
    ap.add_argument("--belegt-ordner", "--mac-ordner", dest="belegt_ordner", type=Path, default=None, metavar=H("ordner_meta"),
                    help=H("belegt_ordner"))
    ap.add_argument("--belegt-name", "--mac-name", dest="belegt_name", default=None, help=H("belegt_name"))
    ap.add_argument("--wer", default=None, help=H("wer"))
    w = ap.add_argument_group(H("wege"))
    w.add_argument("--ordner", type=Path, metavar=H("pfad_meta"), help=H("ordner"))
    w.add_argument("--ausschluss", action="append", default=[], metavar=H("muster_meta"), help=H("ausschluss"))
    w.add_argument("--git", metavar=H("adresse_meta"), help=H("git"))
    w.add_argument("--zweig", help=H("zweig"))
    w.add_argument("--website", action="append", default=[], metavar="HOST", help=H("website"))
    w.add_argument("--eigene-domains", action="store_true", help=H("eigene_domains"))
    w.add_argument("--app", type=Path, metavar=H("datei_meta"), help=H("app"))
    w.add_argument("--funde-json", type=Path, metavar=H("pfad_meta"), help=H("funde_json"))
    g = ap.add_argument_group(H("steckbrief"))
    g.add_argument("--einrichten", action="store_true", help=H("einrichten"))
    g.add_argument("--ki", action="store_true", help=H("ki"))
    g.add_argument("--ja", action="store_true", help=H("ja"))
    g.add_argument("--repo", action="append", default=[], metavar=H("repo_meta"), help=H("repo"))
    g.add_argument("--lokal", action="append", default=[], type=Path, metavar=H("lokal_meta"), help=H("lokal"))
    g.add_argument("--auftrag-faelle", action="store_true", help=H("auftrag_faelle"))
    g.add_argument("--faelle-pruefen", action="store_true", help=H("faelle_pruefen"))
    ap.add_argument("--sprache", choices=sprache.SPRACHEN, help=H("sprache"))
    a = ap.parse_args(argv)
    sprache.setzen(sprache.waehlen(a.sprache, konfig_vorab(a.projekt)), umgebung=True)
    if a.einrichten or a.auftrag_faelle or a.faelle_pruefen:
        return steckbrief_modus(a)
    if a.akzeptieren:
        try:
            quellen.projekt_name_pruefen(a.projekt)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 5
        return akzeptieren_modus(a)
    if a.extern_bestaetigt:
        try:
            quellen.projekt_name_pruefen(a.projekt)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 5
        return extern_modus(a)

    teile_lauf = {t.strip() for t in a.teile.split(",") if t.strip()}
    if not teile_lauf or teile_lauf - set(TEILE):
        print(T("konsole.teile", teile=", ".join(TEILE)), file=sys.stderr)
        return 5
    # AP-SEC12a Teil F: Teil-Lauf (--teile mit nur einem Teil der Teile): eigener Bericht, keine Gesamtnote, keine Plakette;
    # der letzte volle Bericht bleibt unverändert.
    teil_lauf = sorted(teile_lauf, key=TEILE.index) if teile_lauf != set(TEILE) else None
    try:
        quellen.projekt_name_pruefen(a.projekt)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 5
    if a.ordner and a.git:
        print(T("konsole.ordner_git"), file=sys.stderr)
        return 5
    if a.zweig and not a.git:
        print(T("konsole.zweig"), file=sys.stderr)
        return 5
    if a.ausschluss and not a.ordner:
        print(T("konsole.ausschluss_ohne_ordner"), file=sys.stderr)
        return 5
    try:
        cli_repo = None
        if a.ordner:
            if not a.ordner.expanduser().is_dir():
                print(T("konsole.ordner_fehlt", pfad=a.ordner), file=sys.stderr)
                return 5
            cli_repo = {"name": quellen.name_aus_ordner(a.ordner), "ordner": str(a.ordner.expanduser().resolve())}
            if a.ausschluss:
                cli_repo["ausschluss"] = list(a.ausschluss)
        elif a.git:
            cli_repo = {"name": quellen.name_aus_adresse(a.git), "git": quellen.adresse_pruefen(a.git)}
            if a.zweig:
                cli_repo["zweig"] = a.zweig
        cli_lokal = [w for w in a.website if pruefung_aussen.LOKAL.fullmatch(str(w).strip().lower().removeprefix("http://").rstrip("/"))]
        cli_websites = quellen.hostnamen_aus([w for w in a.website if w not in cli_lokal])
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 5
    app_art = None
    if a.app:   # AP-SEC12b Teil A: .aab und .apk (Android), .ipa und .xcarchive (iPhone)
        if not a.app.expanduser().exists():
            print(T("konsole.datei_fehlt", pfad=a.app), file=sys.stderr)
            return 5
        app_art = quellen.app_art(a.app.expanduser())
        if app_art is None:
            print(T("konsole.app_endung", pfad=a.app), file=sys.stderr)
            return 5
    konfig_pfad = BASIS / "konfig" / f"{a.projekt}.yaml"
    jetzt = dt.datetime.now()
    heute = a.datum or jetzt.date().isoformat()
    if not konfig_pfad.exists():
        if not (cli_repo or cli_websites or cli_lokal or a.app):
            print(T("konsole.konfig_fehlt", projekt=a.projekt), file=sys.stderr)
            return 5
        # AP-SEC12b Teil C1: vorher sagen, wo die Datei entsteht und warum
        meldung(T("konsole.konfig_anlegen", projekt=a.projekt, pfad=konfig_pfad))
        konfig_pfad.write_text(quellen.minimale_konfig(a.projekt, [cli_repo] if cli_repo else [], cli_websites,
                                                       str(a.app.expanduser().resolve()) if a.app else None,
                                                       a.eigene_domains, heute), encoding="utf-8")
        meldung(T("konsole.konfig_angelegt", projekt=a.projekt))
    konfig = yaml.safe_load(konfig_pfad.read_text(encoding="utf-8")) or {}
    # Angaben auf der Kommandozeile gelten nur fuer diesen Lauf und ersetzen die Code-Quelle der Einstellungsdatei.
    if cli_repo:
        # AP-SEC14c Teil A: Regeln der Einstellungsdatei für dasselbe Repo (Ausschluss, ausgelassene Ordner) bleiben erhalten
        cli_repo, uebernommen = cli_repo_ergaenzen(cli_repo, konfig.get("repos"))
        if uebernommen:
            meldung(T("konsole.konfig_uebernommen", repo=cli_repo["name"], projekt=a.projekt, felder=", ".join(f"`{x}`" for x in uebernommen)))
        konfig["repos"] = [cli_repo]
    auslassen = auslassen_lesen(konfig)   # AP-SEC14b Teil C: ohne Grund bricht der Lauf hier ab, bevor etwas geholt wird
    if cli_lokal:   # Website auf dem eigenen Rechner (127.0.0.1:PORT): nur Header und fremde Skripte
        konfig["lokale_websites"] = sorted(set(cli_lokal) | {str(x) for x in konfig.get("lokale_websites") or []})
    if cli_websites:
        konfig["websites"] = sorted(set(cli_websites) | {str(x) for x in konfig.get("websites") or [] if isinstance(x, str)})
        if a.eigene_domains:
            konfig["eigene_domains_bestaetigt"] = True
    if a.app and app_art == "ios":
        konfig["release_ios"] = {"archiv": str(a.app.expanduser().resolve()), "version": "unbekannt", "build": "unbekannt"}
    elif a.app:
        konfig["release_bundle"] = {"pfad": str(a.app.expanduser().resolve()), "version": "unbekannt", "paket": "unbekannt"}
    # Teile, die ohne Code-Quelle oder ohne Ziel nicht gehen, entfallen ohne Fehlermeldung (Anhang "Wie geprüft").
    entfallen = []
    hat_repos = bool(konfig.get("repos"))
    if not hat_repos:
        weg = [T(text) for t, text in (("code", "bericht.entfallen_code"), ("ki", "bericht.entfallen_ki")) if t in teile_lauf]
        teile_lauf -= {"code", "ki"}
        if weg:
            entfallen.append(ANZ("bericht.entfallen_satz", len(weg), teile=f" {T('allgemein.und')} ".join(weg)))
    if not teile_lauf:
        print(T("konsole.nichts"), file=sys.stderr)
        return 5
    code_nicht_geprueft = not hat_repos
    # AP-SEC12b Teil B: GitHub-Teil auch bei --ordner und --git, wenn die Adresse (origin) auf GitHub zeigt; sonst beim Start sagen, warum nicht
    gh_ziele, gh_ohne = quellen.github_ziele(konfig) if "github" in teile_lauf else ([], [])
    for gh, herkunft in gh_ziele:
        if herkunft in ("git", "origin"):
            meldung(T(f"konsole.github_aus_{herkunft}", repo=gh))
    for name, grund in gh_ohne:
        meldung(T(f"konsole.github_ohne_{grund}", name=name, projekt=a.projekt))
    roh = BASIS / "roh" / a.projekt
    berichte = BASIS / "berichte" / a.projekt
    berichte.mkdir(parents=True, exist_ok=True)
    liste_pfad = berichte / "befunde.json"
    lauf_name = a.lauf_name or T("bericht.lauf_name", datum=datum_anzeige(heute))
    lokal = lokale_einstellung()
    belegt = Belegt(belegt_ordner_waehlen(a.belegt_ordner, lokal), a.belegt_name or str(lokal.get("belegt_name") or BASIS.name),
                    f"pruefen {a.projekt}", 60 if "app" in teile_lauf else 30, wer=a.wer)
    belegt.belegen()
    tmp_konfig = Path(tempfile.mkdtemp(prefix="pruefen_ash_"))  # außerhalb jedes git-Ordners
    try:
        env = umgebung()
        if roh.exists():
            shutil.rmtree(roh)
        roh.mkdir(parents=True)
        os.chmod(roh, 0o700)
        repos, regeln, versionen, laeufe, funde = [], [], {}, {}, []
        unwirksam: list = []
        if "code" in teile_lauf:
            repos, regeln, versionen, laeufe, funde = code_teil(konfig, a.projekt, roh, tmp_konfig, env, auslassen)
            unwirksam = ausschluss_unwirksam(laeufe, funde, auslassen)   # AP-SEC14c Teil A: nie abbrechen, aber sofort melden
            if unwirksam:
                meldung(T("konsole.auslassen_unwirksam", liste="; ".join(f"{n}: {d}" for n, d in unwirksam[:10])))

        ki = None
        if "ki" in teile_lauf:
            if "code" not in teile_lauf:
                meldung(T("konsole.kopien_holen", projekt=a.projekt))
                repos = kopien_holen(konfig, roh, env)
            meldung(T("konsole.ki"))
            ki = ki_stellen.pruefen(konfig, repos, meldung)
            for z in ki["zeilen"]:
                meldung("  " + " | ".join(str(x) for x in z))
            if teile_lauf == {"ki"}:
                stempel = quellen.lauf_stempel(berichte, heute, jetzt)
                md = berichte / f"{stempel}_ki_karte.md"
                md.write_text(ki_stellen.karte_markdown(ki["karte"], T("bericht.ki_karte_titel", projekt=konfig.get("projekt"), datum=datum_anzeige(heute))),
                              encoding="utf-8")
                (berichte / f"{stempel}_ki_karte.json").write_text(json.dumps(ki["karte"], ensure_ascii=False, indent=1) + "\n",
                                                                    encoding="utf-8")
                meldung(T("konsole.ki_fertig", stellen=ANZ("konsole.ki_stellen", len(ki["karte"]["stellen"]))))
                meldung(f"  {md.relative_to(BASIS)}")
                return 0

        aussen = app = app_android = app_ios = None
        pruefsummen = pruefsummen_lesen()
        if "aussen" in teile_lauf:
            meldung(T("konsole.aussen"))
            try:
                aussen = pruefung_aussen.pruefen(konfig, roh / "aussen", TESTSSL, pruefsummen.get("testssl"),
                                                 openssl=shutil.which("openssl", path=env["PATH"]), meldung=meldung)
            except ValueError as e:
                raise SystemExit(T("konsole.einstellungsdatei", fehler=e))
            if aussen.get("uebersprungen"):
                meldung("  " + aussen["uebersprungen"])
            for k, v in aussen["status"].items():
                laeufe[k] = {"status": v}
            funde += aussen["funde"]
            for f in aussen.get("fehler") or []:
                meldung(T("konsole.warnung", text=f))
        mit_docker, docker_grund = pruefung_app.docker_stufe(env, a.ohne_docker)
        stufe = {"mit_docker": mit_docker, "grund": docker_grund,
                 "browser": bool(vorlage_bauen.chrome_finden()) if not a.kein_pdf else None}
        if "app" in teile_lauf:
            meldung(T("konsole.app_voll") if mit_docker else T("konsole.app_grund", grund=docker_grund))
            bl_quelle = BASIS / "konfig" / "betterleaks_lauf.toml"
            app = app_android = pruefung_app.pruefen(konfig, berichte, roh, pruefsummen, BIN / "betterleaks",
                                                     bl_quelle if bl_quelle.exists() else None, heute, lauf_name, meldung=meldung, mobsf=mit_docker)
            if konfig.get("release_ios"):   # iPhone (AP-SECF1): eigene Pruefung, gleiche Form wie Android
                ios = app_ios = pruefung_ios.pruefen(konfig, berichte, roh, pruefsummen, BIN / "betterleaks",
                                                     bl_quelle if bl_quelle.exists() else None, heute, lauf_name, meldung=meldung, mobsf=mit_docker)
                if app.get("uebersprungen") and "release_bundle" in app["uebersprungen"] and not konfig.get("release_bundle"):
                    app = ios   # nur iPhone konfiguriert
                else:
                    app = pruefung_ios.zusammenfuehren(app, ios)
            meldung("  " + (app.get("uebersprungen") or ANZ("konsole.funde", len(app["funde"]))))
            for k, v in app["status"].items():
                laeufe[k] = {"status": v}
            funde += app["funde"]
            for f in app.get("fehler") or []:
                meldung(T("konsole.warnung", text=f))

        github = None
        if "github" in teile_lauf:
            gh_repos = [z for z, _ in gh_ziele]
            attrappe = os.environ.get("SICHERHEIT_GITHUB_ATTRAPPE")
            if attrappe and konfig.get("github_einstellungen"):
                # Nur für das Beispiel (Galerie, Variante 3): erfundene Antworten aus einer Datei statt `gh api`, im Bericht gekennzeichnet.
                antworten = json.loads(Path(attrappe).read_text(encoding="utf-8"))
                meldung(T("konsole.github_attrappe"))
                github = pruefung_github.pruefen([str(x) for x in konfig["github_einstellungen"]],
                                                 aufruf=lambda pfad: tuple(antworten.get(pfad) or (404, None)), meldung=meldung)
                github["attrappe"] = True
                gh_repos = []
            if gh_repos:
                meldung(T("konsole.github"))
                github = pruefung_github.pruefen(gh_repos, meldung=meldung)
                for f in github["fehler"]:
                    meldung(T("konsole.warnung", text=f))

        # Kein stiller Ausfall (AP-SEC8b): je Werkzeug gelaufen, uebersprungen oder ausgefallen
        wstatus = werkzeugstatus.zusammenfassung(werkzeugstatus.sammeln(
            teile_lauf, repos, laeufe, aussen, app, github, ki, SCANNER, mit_docker, docker_grund))
        if wstatus["unvollstaendig"]:
            meldung("")
            meldung(T("konsole.unvollstaendig"))
            for x in wstatus["ausgefallen"]:
                meldung("  - " + werkzeugstatus.anzeige(x))

        liste = json.loads(liste_pfad.read_text(encoding="utf-8")) if liste_pfad.exists() else {"befunde": [], "kein_befund": []}
        zusammengelegt = kennungen_zusammenlegen(liste, heute, lauf_name)   # AP-SEC14b Teil D3: nur die Schreibweise des Repo-Namens war anders
        for alt, neu in zusammengelegt:
            meldung(T("konsole.zusammengelegt", neu=neu, alt=alt))
        funde_roh = list(funde)
        try:
            regeln_ein = standard_regeln_laden()
        except einordnung.RegelFehler as e:
            raise SystemExit(T("konsole.standard_einordnung", fehler=e))
        aend = abgleichen(liste, funde, {r["name"]: r for r in repos}, laeufe, heute, lauf_name,
                          einordnung_regeln=regeln_ein, einordnung_einstellung=konfig.get("einordnung") or {},
                          hand_einordnung=not a.ohne_hand_einordnung, hand_umstellen=a.hand_umstellen, projekt=a.projekt,
                          auslassen=auslassen)
        aend["zusammengelegt"] = zusammengelegt
        erkl = erklaerungen.laden()
        for b in liste["befunde"]:
            baustein_ergaenzen(b, erkl)

        # AP-SEC9b: Echtheitsprüfung, Kosten "Schlimmster Tag", Übersicht "Was geprüft wurde" und Stufe (nur was wirklich lief)
        preise = yaml.safe_load(PREISE.read_text(encoding="utf-8")) if PREISE.exists() else {}
        ok_repos = [r for r in repos if r.get("ok")]
        if ok_repos:
            e_such = echtheit.suchen(ok_repos)
            e_erg = echtheit.bewerten(e_such, e_such["hat_server"])
        else:
            e_such = {"hat_android": False, "hat_ios": False}
            e_erg = {"zustand": werkzeugstatus.NICHT_GEPRUEFT, "text": T("bericht.echtheit_kein_code") if not hat_repos else T("bericht.echtheit_teile"),
                     "fehlt": [], "zeilen": []}
        if ki is not None:
            kosten_erg = kosten.berechnen(ki["karte"], kosten_einstellung(konfig, a.projekt), preise)
        else:
            kosten_erg = {"zustand": werkzeugstatus.NICHT_GEPRUEFT, "kennzahl": None,
                          "kennzahl_satz": T("bericht.kosten_ki_fehlt") if hat_repos else T("bericht.kosten_kein_code"),
                          "text": [T("bericht.kosten_text_ki") if hat_repos else T("bericht.kosten_text_code")],
                          "fehlt": [], "wert": None}
        ziele = pruefung_aussen.ziele_aus_konfig(konfig) if (konfig.get("websites") or konfig.get("server")) else {"websites": [], "server": []}
        ziele["websites"] = pruefung_aussen.lokale_ziele(konfig) + ziele["websites"]
        quelle_art = (ok_repos[0].get("quelle") or "github") if ok_repos else ("keine" if not hat_repos else
                                                                              (konfig["repos"][0].get("ordner") and "ordner") or (konfig["repos"][0].get("git") and "git") or "github")
        lage = {"teile": teile_lauf, "quelle": quelle_art, "hat_code": hat_repos, "hat_android": e_such["hat_android"], "hat_ios": e_such["hat_ios"],
                "websites": ziele["websites"], "server": ziele["server"], "aussen": aussen,
                "app_android": app_lage(teile_lauf, konfig, "release_bundle", app_android, mit_docker),
                "app_ios": app_lage(teile_lauf, konfig, "release_ios", app_ios, mit_docker),
                "github": github, "github_attrappe": bool(github and github.get("attrappe")),
                "ki": len(ki["karte"]["stellen"]) if ki is not None else None,
                "kosten": {"zustand": kosten_erg["zustand"], "text": kosten_erg.get("kennzahl_satz") if kosten_erg.get("kennzahl") is None or kosten_erg.get("art") == kosten.ART_KEINE
                           else T("bericht.kosten_uebersicht", wert=kosten_erg["kennzahl"], satz=kosten_erg["kennzahl_satz"])},
                "echtheit": {"zustand": e_erg["zustand"], "text": e_erg["text"]},
                "mit_docker": mit_docker, "docker_grund": docker_grund}
        uebers = werkzeugstatus.uebersicht(wstatus, lage)
        werkzeugstatus.gruende_angleichen(wstatus, uebers)   # eine Quelle für den Grund (AP-SEC9c Teil C1)
        stufe_t = werkzeugstatus.stufe_text(lage, uebers)
        zusatz = (ki_hinweise(ki["karte"], a.projekt, preise) if ki is not None else []) + echtheit_hinweis(e_erg, repos, a.projekt) \
            + (schluessel_hinweise(repos) if "code" in teile_lauf else []) + ausschluss_hinweise(unwirksam)
        if a.hand_umstellen:
            for ort, n in aend["hand_umgestellt"]:
                meldung(T("konsole.umgestellt", stellen=ANZ("konsole.stellen", n), ort=ort))
        if app is not None and app.get("unveraendert_seit"):
            app_ids = {b["id"] for b in liste["befunde"] if any(str(m.get("repo") or "").startswith("app:") for m in b.get("muster") or [])
                       or b.get("pruefung") == "app"}
            aend["app_unveraendert"] = [i for i in aend["nicht_geprueft"] if i in app_ids]
            aend["nicht_geprueft"] = [i for i in aend["nicht_geprueft"] if i not in app_ids]
            for b in liste["befunde"]:
                if b["id"] in aend["app_unveraendert"]:
                    b["lauf_hinweis"] = T("bericht.lauf_hinweis.app_unveraendert", datum=datum_anzeige(app["unveraendert_seit"]))
        liste["letzter_lauf"] = {"datum": heute, "name": lauf_name, "teile": sorted(teile_lauf), "teil_lauf": bool(teil_lauf),
                                 "auto_eingeordnet": dict(sorted(__import__("collections").Counter(
                                     e["regel_id"] for e in aend.get("auto_eingeordnet", [])).items())),
                                 "neu_pruefen": aend.get("neu_pruefen", []),
                                 "bekannte_fehlalarme": aend.get("bekannte_fehlalarme", []),
                                 "commits": {r["name"]: r.get("commit_kurz") for r in repos},
                                 "unvollstaendig": [werkzeugstatus.anzeige(x) for x in wstatus["ausgefallen"]],
                                 "stufe": "volle Stufe" if mit_docker else "Grundstufe",
                                 "status": {n: l["status"] for n, l in laeufe.items()}}
        for b in liste["befunde"]:
            b.pop("lauf_treffer", None)
        if a.funde_json:   # Roh-Funde ohne Werte (Ort, Regel, Schwere) und die automatisch eingeordneten
            a.funde_json.write_text(json.dumps({"funde": [{k: f.get(k) for k in ("repo", "werkzeug", "regel", "datei", "zeile", "schwere", "paket", "version")}
                                                          for f in funde_roh],
                                                "auto_eingeordnet": aend.get("auto_eingeordnet", [])}, ensure_ascii=False, indent=1) + "\n",
                                    encoding="utf-8")
        tmp = liste_pfad.with_suffix(".json.neu")
        tmp.write_text(json.dumps(liste, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        os.replace(tmp, liste_pfad)

        extra = {"teile": teile_lauf, "aussen": aussen, "app": app, "app_android": app_android, "app_ios": app_ios, "ki": ki, "github": github, "entfallen": entfallen + entfallene_teile(repos, laeufe), "stufe": stufe,
                 "code_nicht_geprueft": code_nicht_geprueft, "werkzeugstatus": wstatus, "uebersicht": uebers, "stufe_text": stufe_t,
                 "kosten": kosten_erg, "zusatz_hinweise": zusatz, "projekt_slug": a.projekt, "teil_lauf": bool(teil_lauf),
                 "note_bereiche": note_bereiche(teile_lauf, konfig, ziele, code_nicht_geprueft)}
        if e_erg.get("zeilen"):
            extra.setdefault("anhang_extra", []).append({"titel": T("bericht.anhang.echtheit"), "punkte": [f"{x}: {y}" for x, y in e_erg["zeilen"]]})
        # AP-SEC14f Teil C: alle Dateien eines Laufs tragen Datum und Uhrzeit, ein zweiter Lauf am selben Tag überschreibt nichts
        stempel = quellen.lauf_stempel(berichte, heute, jetzt)
        if ki is not None:
            (berichte / f"{stempel}_ki_karte.json").write_text(json.dumps(ki["karte"], ensure_ascii=False, indent=1) + "\n",
                                                                encoding="utf-8")
        # Zusammengelegte Karten (AP-SEC14b Teil D3) bleiben in befunde.json, erscheinen aber nicht im Bericht
        liste_b = dict(liste, befunde=[b for b in liste["befunde"] if b.get("status") != ZUSAMMENGELEGT])
        daten = bericht_daten(liste_b, konfig, repos, laeufe, aend, regeln, versionen, heute, lauf_name, extra)
        kurz = kurzname(konfig, a.projekt)
        art = "Gesamtlauf" if teile_lauf == set(TEILE) else "Nachkontrolle"
        zusatz_name = ""
        if teil_lauf:
            teil_text = teil_lauf_daten(daten, teil_lauf, wstatus["unvollstaendig"])
            art = "Teil-Lauf"
            zusatz_name = "_teil-" + "-".join(teil_lauf)
        daten_pfad = berichte / f"bericht_daten_{stempel}{zusatz_name}_pruefen.json"
        daten_pfad.write_text(json.dumps(daten, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        md = berichte / f"{stempel}{zusatz_name}_pruefen.md"
        md.write_text(markdown(daten, aend, liste_b, repos), encoding="utf-8")
        wg = berichte / f"Befunde_{kurz}_{art}_{stempel}{zusatz_name}.md"
        wg.write_text(weitergabe(daten, aend, liste_b, konfig, heute, art), encoding="utf-8")
        html_aus = berichte / f"Sicherheitsbericht_{kurz}{zusatz_name}_{stempel}.html"
        pdf_aus = berichte / f"Sicherheitsbericht_{kurz}{zusatz_name}_{stempel}.pdf"
        # Die Vorlage braucht nur die Standardbibliothek.
        py = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
        cmd = [py, "-I", str(VORLAGE), str(daten_pfad), "--html", str(html_aus)]
        if not a.kein_pdf:
            cmd += ["--pdf", str(pdf_aus)]
        bau = ausfuehren(cmd, env=env, timeout=300)
        if bau.returncode != 0:
            meldung(T("konsole.bauen_fehler", text=(bau.stderr or bau.stdout)[-500:]))
        # AP-SEC9f Teil C: Liste zum Abhaken für Nutzer ohne KI; nur aus vollen Läufen (ein Teil-Lauf lässt sie unverändert)
        aufg = aufgaben.schreiben(daten, a.projekt, berichte) if not teil_lauf else None
        ausgaben = [md, wg, html_aus] + ([pdf_aus] if not a.kein_pdf and pdf_aus.exists() else []) + ([aufg] if aufg else [])
        if a.downloads:
            a.downloads.mkdir(parents=True, exist_ok=True)
            for p in (html_aus, pdf_aus, wg, aufg):
                if p and p.exists():
                    shutil.copy2(p, a.downloads / p.name)
        note, _ = note_kurz(liste_b["befunde"], bool(abh_nicht_geprueft(laeufe)))
        if teil_lauf:
            if a.plakette:
                meldung(T("plakette.teil_lauf"))
            meldung("")
            meldung(T("konsole.fertig_teil", text=teil_text, behoben=", ".join(behoben_ids(aend)) or "-", neu=", ".join(aend["neu"]) or "-",
                      offen=", ".join(aend["weiter_offen"]) or "-"))
            for p in ausgaben:
                meldung(f"  {p.relative_to(BASIS) if p.is_relative_to(BASIS) else p}")
            return 0
        if a.plakette:
            if wstatus["unvollstaendig"]:
                meldung(T("plakette.keine"))
            else:
                stufe_k = "volle Stufe" if mit_docker else "Grundstufe"   # Kennwert; Anzeige auf der Plakette: plakette.stufe.<Kennwert>
                ausgaben += plakette_bauen(daten, berichte / "plakette", heute, note, T(f"plakette.stufe.{stufe_k}"),
                                           False, vorlage_bauen.chrome_finden(), plakette_umfang(uebers))
        meldung("")
        bnote = bereich_note_text(extra, werkzeugstatus.note_mit_zusatz(note, wstatus["unvollstaendig"]))
        meldung(T("konsole.fertig_bereich" if bnote else "konsole.fertig", note=werkzeugstatus.note_mit_zusatz(note, wstatus["unvollstaendig"]),
                  text=bnote,
                  stufe=T("bericht.stufe.voll_name") if mit_docker else T("bericht.stufe.grund_name"),
                  behoben=", ".join(behoben_ids(aend)) or "-", neu=", ".join(aend["neu"]) or "-", offen=", ".join(aend["weiter_offen"]) or "-"))
        for p in ausgaben:
            meldung(f"  {p.relative_to(BASIS) if p.is_relative_to(BASIS) else p}")
        return 0
    finally:
        shutil.rmtree(tmp_konfig, ignore_errors=True)
        if not a.behalten and roh.exists():
            shutil.rmtree(roh, ignore_errors=True)
        belegt.freigeben()


if __name__ == "__main__":
    sys.exit(main())
