# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Freie Regelsätze für Opengrep (AP-SEC9g).

Riegel lädt keine Semgrep-Regeln mehr (deren Lizenz schränkt Nutzung und Weitergabe ein). Stattdessen holt
`werkzeuge/installieren` diese Sätze mit festem Commit von GitHub; `werkzeuge/pruefen` prüft vor jedem Lauf die
Prüfsumme über den Inhalt und lädt nur echte Regeldateien (YAML mit `rules:`), keine Test- oder Ablauf-Dateien.

Commit und Inhalts-Summe stehen nur in `werkzeuge/pruefsummen_alle.txt` (eine Quelle für Installer und Prüfung):
  <Commit> | regeln-<name> | <Version> | alle | git    | <Repo-Adresse> | regeln/<name>
  <SHA-256>| regeln-<name> | <Version> | alle | regeln | <Ordner, mit Komma getrennt> | Summe über den Inhalt

Inhalts-Summe: SHA-256 über die Zeilen "<SHA-256 der Datei>  <Pfad>\\n", sortiert nach Pfad, für alle .yml/.yaml
unter den Ordnern (ohne Ordner, die mit einem Punkt beginnen, und ohne test/tests). Die Regeldateien werden nicht
mitgeliefert; jeder Nutzer lädt sie selbst von der Quelle.
"""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

# Reihenfolge = Reihenfolge im Bericht
SAETZE = {
    "patched": {
        "titel": "patched-codes/semgrep-rules",
        "adresse": "https://github.com/patched-codes/semgrep-rules",
        "lizenz": "MIT (Regeln aus GitLab SAST, MIT) und Apache-2.0 (Regeln aus gosec)",
        "lizenz_kurz": "MIT, Apache-2.0",
        "sprachen": "Python, Java, JavaScript, TypeScript, Go, C#, Scala",
        # Opengrep 2.1 kann das Muster `(...) => true;` für C# nicht lesen; eine solche Regel lässt den ganzen Lauf scheitern.
        "ohne_regeln": {"csharp_crypto_rule-CertificateValidationDisabled"},
    },
    "mobsfscan": {
        "titel": "MobSF/mobsfscan",
        "adresse": "https://github.com/MobSF/mobsfscan",
        "lizenz": "LGPL-3.0",
        "lizenz_kurz": "LGPL-3.0",
        "sprachen": "Kotlin, Java (Android), Swift (iPhone)",
    },
    "njsscan": {
        "titel": "ajinabraham/njsscan",
        "adresse": "https://github.com/ajinabraham/njsscan",
        "lizenz": "LGPL-3.0",
        "lizenz_kurz": "LGPL-3.0",
        "sprachen": "JavaScript (Node.js)",
    },
}
ENDUNGEN = (".yml", ".yaml")
# AP-SEC14h: eigene Regeln von Riegel, mitgeliefert. Sie laufen immer zusätzlich zu den freien Sätzen.
EIGEN = "riegel"
EIGENE_REGELN = Path(__file__).resolve().parent.parent / "plugins" / "ash" / "regeln"
EIGENE_SCHWERE = {"ERROR": "hoch", "WARNING": "mittel", "INFO": "niedrig"}
AUSLASSEN = {"test", "tests"}


class RegelFehler(Exception):
    """Ein Satz fehlt oder hat nicht die erwartete Prüfsumme."""


def eintraege(liste: list, name: str) -> tuple[dict, dict]:
    """(git-Eintrag, regeln-Eintrag) aus der gelesenen Prüfsummenliste (Felder wie installieren.liste_lesen)."""
    git = [e for e in liste if e["name"] == f"regeln-{name}" and e["art"] == "git"]
    inh = [e for e in liste if e["name"] == f"regeln-{name}" and e["art"] == "regeln"]
    if len(git) != 1 or len(inh) != 1:
        raise RegelFehler(f"regeln-{name}: Eintrag in der Prüfsummenliste fehlt")
    return git[0], inh[0]


def ordner_von(eintrag: dict) -> list[str]:
    return [o.strip() for o in eintrag["quelle"].split(",") if o.strip()]


def dateien(pfad: Path, ordner: list[str]) -> list[tuple[str, Path]]:
    """Alle YAML-Dateien unter den Ordnern (relativ zu pfad), sortiert; ohne Punkt-Ordner und Testordner."""
    out = []
    for o in ordner:
        start = pfad / o
        if o in (".", ""):
            start = pfad
        if not start.is_dir():
            raise RegelFehler(f"Ordner fehlt: {start}")
        for w, ds, fs in os.walk(start, followlinks=False):
            ds[:] = sorted(d for d in ds if not d.startswith(".") and d not in AUSLASSEN)
            for f in sorted(fs):
                if f.endswith(ENDUNGEN) and not f.startswith("."):
                    p = Path(w) / f
                    if p.is_symlink():
                        continue
                    out.append((p.relative_to(pfad).as_posix(), p))
    return sorted(set(out))


def inhalt_summe(pfad: Path, ordner: list[str]) -> tuple[str, int]:
    """(SHA-256 über den Inhalt, Zahl der Dateien)."""
    h = hashlib.sha256()
    ds = dateien(pfad, ordner)
    for rel, p in ds:
        h.update(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {rel}\n".encode("utf-8"))
    return h.hexdigest(), len(ds)


def ist_regeldatei(p: Path) -> int:
    """Zahl der Regeln, wenn die Datei eine Opengrep-Regeldatei ist (oberster Schlüssel `rules:` als Liste), sonst 0."""
    d = _laden(p)
    return sum(1 for r in d["rules"] if isinstance(r, dict) and r.get("id")) if d else 0


def _laden(p: Path) -> dict | None:
    import yaml  # erst hier: der Installer läuft ohne PyYAML
    try:
        d = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError):
        return None
    return d if isinstance(d, dict) and isinstance(d.get("rules"), list) else None


def _kopieren(p: Path, z: Path, ohne: set) -> tuple[int, list]:
    """Kopiert eine Regeldatei; Regeln aus `ohne` werden herausgenommen (Rest unverändert im Inhalt).
    Gibt (Zahl der Regeln, ausgelassene Kennungen) zurück."""
    d = _laden(p)
    if not d:
        return 0, []
    regeln = [r for r in d["rules"] if isinstance(r, dict) and r.get("id")]
    raus = [r["id"] for r in regeln if r["id"] in ohne]
    z.parent.mkdir(parents=True, exist_ok=True)
    if raus:
        import yaml
        d = dict(d, rules=[r for r in d["rules"] if not (isinstance(r, dict) and r.get("id") in ohne)])
        z.write_text(yaml.safe_dump(d, allow_unicode=True, sort_keys=False), encoding="utf-8")
    else:
        shutil.copyfile(p, z)
    return len(regeln) - len(raus), raus


def vorbereiten(wurzel: Path, ziel: Path, liste: list, namen: list | None = None) -> list[dict]:
    """Prüft jeden Satz (Commit-Datei und Inhalts-Summe) und kopiert nur die Regeldateien nach ziel/<name>/.
    Gibt je Satz {satz, titel, version, commit, sha256, lizenz, adresse, regeln, dateien} zurück.
    RegelFehler, wenn ein Satz fehlt oder nicht stimmt (dann läuft Opengrep nicht)."""
    out = []
    for name in namen or list(SAETZE):
        if name not in SAETZE:
            raise RegelFehler(f"unbekannter Regelsatz: {name!r} (bekannt: {', '.join(SAETZE)})")
        git, inh = eintraege(liste, name)
        pfad = wurzel / "regeln" / name
        if not pfad.is_dir():
            raise RegelFehler(f"regeln-{name} fehlt in {pfad} (werkzeuge/installieren einrichten)")
        kopf = _kopf(pfad)
        if kopf and kopf != git["summe"]:
            raise RegelFehler(f"regeln-{name}: Commit {kopf[:12]} statt {git['summe'][:12]}")
        summe, _n = inhalt_summe(pfad, ordner_von(inh))
        if summe != inh["summe"]:
            raise RegelFehler(f"regeln-{name}: Prüfsumme des Inhalts stimmt nicht")
        m = SAETZE[name]
        regeln = dateien_n = 0
        ausgelassen: list = []
        for rel, p in dateien(pfad, ordner_von(inh)):
            n, raus = _kopieren(p, ziel / name / rel, set(m.get("ohne_regeln") or ()))
            ausgelassen += raus
            if n:
                regeln += n
                dateien_n += 1
            elif raus:   # Datei hatte nur ausgelassene Regeln
                (ziel / name / rel).unlink(missing_ok=True)
        out.append({"satz": name, "titel": m["titel"], "version": git["version"], "commit": git["summe"], "sha256": summe,
                    "lizenz": m["lizenz_kurz"], "adresse": m["adresse"], "regeln": regeln, "dateien": dateien_n,
                    "ausgelassen": sorted(ausgelassen)})
    return out


def eigene_kopieren(ziel: Path, quelle: Path = EIGENE_REGELN) -> int:
    """Kopiert die eigenen Regeldateien nach ziel/riegel/ und gibt die Zahl der Regeln zurück. RegelFehler, wenn keine da ist."""
    n = sum(_kopieren(p, ziel / EIGEN / p.name, set())[0] for p in sorted(quelle.glob("*")) if p.suffix in ENDUNGEN)
    if not n:
        raise RegelFehler(f"eigene Regeln fehlen in {quelle}")
    return n


def _kopf(pfad: Path) -> str | None:
    """Commit aus .git/HEAD (ohne git aufzurufen); None, wenn es kein Git-Ordner ist."""
    head = pfad / ".git" / "HEAD"
    if not head.is_file():
        return None
    t = head.read_text(encoding="utf-8").strip()
    if t.startswith("ref:"):
        ref = pfad / ".git" / t[4:].strip()
        return ref.read_text(encoding="utf-8").strip() if ref.is_file() else None
    return t


def liste_lesen(pfad: Path) -> list[dict]:
    """Liest werkzeuge/pruefsummen_alle.txt (gleiches Format wie installieren.liste_lesen, nur Standardbibliothek)."""
    out = []
    for z in pfad.read_text(encoding="utf-8").splitlines():
        if not z.strip() or z.startswith("#"):
            continue
        t = [x.strip() for x in z.split("|")]
        if len(t) < 7:
            raise RegelFehler(f"Prüfsummenliste beschädigt (Zeile: {z[:60]})")
        out.append(dict(summe=t[0], name=t[1], version=t[2], plattform=t[3], art=t[4], quelle=t[5], ziel=t[6]))
    return out


# ---------------------------------------------------------------- Schwere (AP-SEC9g2 Teil B)
SCHWEREN = ("niedrig", "mittel", "hoch", "kritisch")
ASH_SCHWERE = {"CRITICAL": "hoch", "HIGH": "hoch", "MEDIUM": "mittel", "LOW": "niedrig", "INFO": "hinweis"}   # nie über hoch


class SchwereFehler(ValueError):
    """Die Schwere-Zuordnung in konfig/standard_einordnung.yaml ist unvollständig oder falsch."""


def schwere_zuordnung_pruefen(daten: dict | None) -> dict:
    """Prüft den Abschnitt `opengrep_schwere`. Jeder Satz braucht ERROR, WARNING und INFO; keine Stufe darf direkt
    "kritisch" ergeben. Kritisch nur über die Liste `kritisch` (je Eintrag Satz, Regel, Begründung)."""
    d = daten or {}
    saetze = d.get("saetze") or {}
    for name in SAETZE:
        z = saetze.get(name)
        if not isinstance(z, dict) or set(z) != {"ERROR", "WARNING", "INFO"}:
            raise SchwereFehler(f"opengrep_schwere: Satz {name} braucht genau ERROR, WARNING und INFO")
        for stufe, s in z.items():
            if s not in SCHWEREN[:3]:
                raise SchwereFehler(f"opengrep_schwere: {name} {stufe} = {s!r} (erlaubt: niedrig, mittel, hoch; kritisch nur über die Liste)")
    for e in d.get("kritisch") or []:
        if not (e.get("satz") in SAETZE and e.get("regel") and e.get("begruendung")):
            raise SchwereFehler(f"opengrep_schwere.kritisch: Satz, Regel und Begründung nötig: {e!r}")
    for e in d.get("regeln") or []:
        erlaubt = ("hinweis",) + SCHWEREN[:3]
        if not (e.get("satz") in SAETZE and e.get("regel") and e.get("begruendung") and e.get("schwere") in erlaubt):
            raise SchwereFehler(f"opengrep_schwere.regeln: Satz, Regel, Schwere (hinweis bis hoch) und Begründung nötig: {e!r}")
        if "datei" in e and not (isinstance(e["datei"], list) and e["datei"] and all(isinstance(x, str) and x.strip("*/") for x in e["datei"])):
            raise SchwereFehler(f"opengrep_schwere.regeln: Dateimuster als Liste, nicht leer und nicht nur *: {e!r}")
    return d


def stufen_index(ordner: Path) -> dict:
    """{Regelkennung: (Satz, Stufe)} aus den geladenen Regeldateien unter ordner/<satz>/ (Stufe = Feld severity)."""
    index: dict = {}
    for name in (*SAETZE, EIGEN):
        wurzel = Path(ordner) / name
        if not wurzel.is_dir():
            continue
        for p in sorted(wurzel.rglob("*")):
            if p.suffix not in ENDUNGEN or not p.is_file():
                continue
            d = _laden(p)
            for r in (d or {}).get("rules") or []:
                if isinstance(r, dict) and r.get("id"):
                    index.setdefault(str(r["id"]), (name, str(r.get("severity") or "").upper()))
    return index


def datei_passt(muster: str, pfad: str) -> bool:
    """Wie einordnung.datei_passt: `*` steht auch für Ordner; `**/` am Anfang heißt in beliebiger Tiefe."""
    import fnmatch
    pfad = (pfad or "").lstrip("./")
    m = muster.replace("/**", "/*")
    if m.startswith("**/"):
        return fnmatch.fnmatchcase(pfad, m[3:]) or fnmatch.fnmatchcase(pfad, "*/" + m[3:])
    return fnmatch.fnmatchcase(pfad, m)


def schwere_fuer(regel: str, ash_schwere: str, index: dict, zuordnung: dict, datei: str = "") -> tuple[str, str]:
    """Schwere eines Opengrep-Funds in Riegel: (Schwere, Herkunft). Herkunft: kritisch-liste, regel, satz, ash.
    Ein Eintrag in `regeln` mit `datei` gilt nur für passende Dateien (zum Beispiel Test- und Hilfsskripte)."""
    kurz = str(regel or "").split(".")[-1]
    treffer = index.get(regel) or index.get(kurz)
    if treffer:
        satz, stufe = treffer
        for e in zuordnung.get("kritisch") or []:
            if e["satz"] == satz and e["regel"] == kurz:
                return "kritisch", "kritisch-liste"
        for e in zuordnung.get("regeln") or []:
            if e["satz"] == satz and e["regel"] == kurz and (not e.get("datei") or any(datei_passt(m, datei) for m in e["datei"])):
                return e["schwere"], "regel"
        s = (EIGENE_SCHWERE if satz == EIGEN else (zuordnung.get("saetze") or {}).get(satz) or {}).get(stufe)
        if s:
            return s, "satz"
    return ASH_SCHWERE.get(str(ash_schwere or "").upper(), "mittel"), "ash"
