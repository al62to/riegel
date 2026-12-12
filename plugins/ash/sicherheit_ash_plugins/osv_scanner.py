# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""ASH-Scanner-Plugin fuer den OSV-Scanner (bekannte Luecken in Abhaengigkeiten).

Wichtige Regel (Lehre aus der Praxis): Der OSV-Scanner loest nicht festgelegte
Anforderungen (zum Beispiel ``paket>=1.0`` oder Abhaengigkeiten von Abhaengigkeiten
in einer ``requirements.txt`` ohne Sperre) selbst auf und nimmt dabei Versionen an,
die auf dem echten System gar nicht installiert sein muessen. Deshalb:

- Funde aus **festgelegten** Quellen (Sperrdateien wie ``package-lock.json``,
  ``uv.lock``, ``poetry.lock`` oder Zeilen ``paket==version`` in einer
  ``requirements``-Datei) sind Befunde, Schwere nach CVSS der OSV-Datenbank.
- Funde, die nur beim Aufloesen entstehen, sind **Hinweise** (Schwere INFO) mit dem
  Vermerk "angenommene Version, nicht belegt".

Gradle-Lockfiles (AP-SEC13a): ``gradle.lockfile`` und ``buildscript-gradle.lockfile`` findet
der OSV-Scanner selbst. Dateien mit der Endung ``.lockfile`` und eigenem Namen, deren Inhalt
dem Gradle-Format entspricht (``gruppe:name:version=konfigurationen``), werden ihm mit
``-L gradle.lockfile:<pfad>`` ausdruecklich uebergeben. Bei jedem Fund aus einer Gradle-Lockfile
stehen die Konfigurationen dabei; kommt das Paket nur in Bau- oder Werkzeug-Konfigurationen vor,
ist das vermerkt (``nur_bauen``), die Schwere bleibt. Daneben schreibt das Plugin eine Liste aller
gelesenen Abhaengigkeitsdateien (Pfad, Oekosysteme, Anzahl Pakete) nach ``abhaengigkeiten.json``.

Nichts still verwerfen (AP-SEC13b): Fehlerhafte Zeilen einer Gradle-Lockfile werden uebersprungen, der Rest wird
normal geprueft (ueber eine bereinigte Kopie im privaten Ergebnisordner). Zwei Eintraege ohne Zeilenumbruch werden
getrennt und beide geprueft, wenn das eindeutig geht. Jede fehlerhafte Zeile ergibt einen niedrigen Befund
``riegel-abhaengigkeitsliste-fehlerhaft`` (Datei und Zeile; der Inhalt der Zeile steht nur in den Eigenschaften).
Jede Abhaengigkeitsdatei, die der OSV-Scanner gefunden, aber nicht gelesen hat (Meldung ``Error during extraction``
im Fehlerprotokoll), steht in ``abhaengigkeiten.json`` als "nicht geprueft" mit Grund.

Nicht aufloesbare Pakete (AP-SEC14b): Nennt eine requirements- oder pom-Datei ein Paket, das es oeffentlich nicht gibt
(zum Beispiel ein eigenes, nicht oeffentliches Paket), scheitert beim OSV-Scanner die Aufloesung der Abhaengigkeiten. Er
beendet sich dann mit Rueckgabewert 127, wenn er sonst nichts findet (bei einem Fund mit 1), schreibt die Ergebnisdatei
aber vollstaendig. ASH liest 127 sonst als "Werkzeug nicht gestartet". Regel hier: Ist die Ergebnisdatei gueltiges JSON und
nennt das Protokoll Lesefehler (``Error during extraction``), zaehlt der Lauf als gelaufen. Die betroffenen Dateien
werden danach ein zweites Mal mit ``--no-resolve`` geprueft (nur festgelegte Versionen): Gelingt das, stehen sie als
"geprueft, ohne Aufloesung" in der Liste (Grund: Paket oeffentlich nicht gefunden), sonst als "nicht geprueft".
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Annotated, Any, ClassVar, Dict, List, Literal, Optional, Tuple

from pydantic import Field

from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.core.enums import ScannerToolType
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.scanned_tree import (
    TreeInputRefused,
    open_in_scanned_tree,
)

from sicherheit_ash_plugins._gemeinsam import (
    leere_rohdatei,
    ort,
    privater_ordner,
    rohdatei_loeschen,
    sarif,
)

NAME = "osv-scanner"
VERMERK_ANGENOMMEN = "angenommene Version, nicht belegt"
ABHAENGIGKEITEN_DATEI = "abhaengigkeiten.json"

# --------------------------------------------------------------- Gradle-Lockfiles (AP-SEC13a)

GRADLE_STANDARD = ("gradle.lockfile", "buildscript-gradle.lockfile")   # erkennt der OSV-Scanner selbst
GRADLE_MAX_BYTES = 5 * 1024 * 1024
_GRADLE_ZEILE = re.compile(r"^([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^=\s:]+)=([A-Za-z0-9_,\-]*)$")
_GRADLE_LEER = re.compile(r"^empty=[A-Za-z0-9_,\-]*$")
# Ordner, die beim Suchen nach Lockfiles nie betreten werden (Verwaltung, nie Teil der App).
_NIE_BETRETEN = {".git", ".hg", ".svn"}
# Werkzeug- und Bau-Konfigurationen: Pakete daraus laufen nicht in der App mit.
_WERKZEUG_ANFANG = ("kotlincompiler", "kotlinnative", "kotlinklib", "kotlinbuildtools", "kotlinscriptdef", "kotlinbouncycastle",
                    "swiftexport", "kapt", "ksp", "lint", "detekt", "ktlint", "jacoco", "androidjdkimage", "spotless",
                    "dokka", "protobuf", "kover", "classpath")


def ist_gradle_lockfile_name(pfad: str) -> bool:
    return Path(pfad).name.lower().endswith(".lockfile")


REGEL_FEHLERHAFT = "riegel-abhaengigkeitsliste-fehlerhaft"
ZEILENINHALT_MAX = 200
_GRADLE_ANFANG = re.compile(r"[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+:[^=\s:]+=")
_KONF_NAME = re.compile(r"^[A-Za-z0-9_\-]+$")


def _konf_liste(text: str) -> Optional[List[str]]:
    """``a,b,c`` -> [a, b, c]; leer -> []; None, wenn ein Name nicht passt."""
    if not text:
        return []
    teile = text.split(",")
    return teile if all(_KONF_NAME.match(t) for t in teile) else None


def _zerlegungen(rest: str, bekannte: set, tiefe: int = 0, grenze: int = 3) -> List[List[tuple]]:
    """Alle Zerlegungen von ``rest`` in Eintraege ``g:n:v=konf`` ohne Trennzeichen (hoechstens ``grenze`` Stueck zaehlen).

    Der vordere Eintrag braucht mindestens eine Konfiguration, und die letzte (die direkt an die naechste Gruppe
    stoesst) muss in ``bekannte`` stehen (aus den gueltigen Zeilen derselben Datei); nur so ist die Grenze zwischen
    Konfiguration und naechster Gruppe bestimmbar.
    """
    m = _GRADLE_ANFANG.match(rest)
    if not m or tiefe > 50:
        return []
    kopf = rest[:m.end() - 1]
    g, n, v = kopf.split(":", 2)
    nach = rest[m.end():]
    out: List[List[tuple]] = []
    ganz = _konf_liste(nach)
    if ganz is not None:
        out.append([(g, n, v, ganz)])
    for k in range(1, len(nach)):
        if len(out) >= grenze:
            break
        konf_text, weiter = nach[:k], nach[k:]
        if konf_text.endswith(","):
            continue
        konf = _konf_liste(konf_text)
        if not konf or konf[-1] not in bekannte or not _GRADLE_ANFANG.match(weiter):
            continue
        for z in _zerlegungen(weiter, bekannte, tiefe + 1, grenze):
            out.append([(g, n, v, konf)] + z)
            if len(out) >= grenze:
                break
    return out


def zusammengeklebt_trennen(zeile: str, bekannte: set) -> Optional[List[tuple]]:
    """Trennt eine Zeile mit mehreren Eintraegen ohne Zeilenumbruch, aber nur, wenn genau eine Zerlegung moeglich ist."""
    if not bekannte or zeile.count("=") < 2:
        return None
    z = [x for x in _zerlegungen(zeile, bekannte) if len(x) >= 2]
    return z[0] if len(z) == 1 else None


def gradle_lesen(text: str) -> Dict[str, Any]:
    """Liest eine Gradle-Lockfile tolerant (AP-SEC13b).

    Rueckgabe: ``eintraege`` [(zeile, gruppe, name, version, [konfigurationen])], ``leer`` (Konfigurationen der Zeile
    ``empty=``), ``fehler`` [{"zeile", "inhalt", "getrennt"}] und ``kopf`` (Kopfkommentar von Gradle vorhanden).
    Fehlerhaft ist jede Zeile, die nicht ``gruppe:name:version=konfigurationen`` ist (Kommentare, Leerzeilen und
    ``empty=`` ausgenommen). Lassen sich zwei Eintraege eindeutig trennen, stehen beide in ``eintraege`` und die
    Zeile trotzdem in ``fehler`` (mit ``getrennt``).
    """
    eintraege: List[tuple] = []
    leer: List[str] = []
    roh_fehler: List[Tuple[int, str]] = []
    kopf = False
    for nr, zeile in enumerate(text.splitlines(), start=1):
        z = zeile.strip()
        if not z:
            continue
        if z.startswith("#"):
            kopf = kopf or "gradle" in z.lower()
            continue
        if _GRADLE_LEER.match(z):
            leer += [k for k in z[len("empty="):].split(",") if k]
            continue
        m = _GRADLE_ZEILE.match(z)
        if m:
            eintraege.append((nr, m.group(1), m.group(2), m.group(3), [k for k in m.group(4).split(",") if k]))
        else:
            roh_fehler.append((nr, z))
    bekannte = {k for e in eintraege for k in e[4]} | set(leer)
    fehler = []
    for nr, z in roh_fehler:
        teile = zusammengeklebt_trennen(z, bekannte)
        if teile:
            eintraege += [(nr, g, n, v, konf) for g, n, v, konf in teile]
        fehler.append({"zeile": nr, "inhalt": z[:ZEILENINHALT_MAX] + (" …" if len(z) > ZEILENINHALT_MAX else ""),
                       "getrennt": bool(teile)})
    eintraege.sort(key=lambda e: e[0])
    return {"eintraege": eintraege, "leer": leer, "fehler": fehler, "kopf": kopf}


def gradle_konfigurationen(text: str) -> Optional[Dict[str, List[str]]]:
    """``gruppe:name`` -> Konfigurationen, oder None, wenn keine Paketzeile lesbar ist.

    Seit AP-SEC13b tolerant: fehlerhafte Zeilen werden uebersprungen (siehe ``gradle_lesen``).
    """
    pakete: Dict[str, List[str]] = {}
    for _, g, n, _, konf_liste in gradle_lesen(text)["eintraege"]:
        konf = pakete.setdefault(f"{g}:{n}", [])
        for k in konf_liste:
            if k not in konf:
                konf.append(k)
    return pakete or None


def ist_gradle_inhalt(lesung: Dict[str, Any]) -> bool:
    """Eine Datei ``*.lockfile`` mit eigenem Namen gilt als Gradle-Lockfile, wenn mindestens ein Eintrag lesbar ist
    oder der Kopfkommentar von Gradle dasteht (dann auch, wenn alle Zeilen fehlerhaft sind)."""
    return bool(lesung["eintraege"]) or (lesung["kopf"] and bool(lesung["fehler"]))


def gradle_bereinigt(lesung: Dict[str, Any]) -> str:
    """Text einer bereinigten Lockfile: nur gueltige und eindeutig getrennte Eintraege, dazu ``empty=``."""
    z = ["# Bereinigte Kopie von Riegel (AP-SEC13b): fehlerhafte Zeilen weggelassen."]
    z += [f"{g}:{n}:{v}={','.join(k)}" for _, g, n, v, k in lesung["eintraege"]]
    z.append("empty=" + ",".join(lesung["leer"]))
    return "\n".join(z) + "\n"


def ist_bau_konfiguration(name: str) -> bool:
    """True fuer Konfigurationen, die nur beim Bauen gebraucht werden (Compiler, Plugins, Werkzeuge).

    Bewusst vorsichtig: ``…RuntimeClasspath`` und ``…CompileClasspath`` (auch Tests) gelten nie als reine Bau-Konfiguration.
    """
    n = name.lower()
    if "runtimeclasspath" in n or "compileclasspath" in n or n.endswith(("runtimeelements", "apielements")):
        return False
    return n.startswith(_WERKZEUG_ANFANG) or n.endswith(("resolvable", "classpath"))


def nur_bauen(konfigurationen: List[str]) -> bool:
    return bool(konfigurationen) and all(ist_bau_konfiguration(k) for k in konfigurationen)


def gradle_lockfiles(wurzel: Path, auslassen: List[Path] | None = None) -> List[Tuple[Path, Dict[str, Any]]]:
    """Alle Gradle-Lockfiles unter ``wurzel`` (Standardnamen und eigene Namen mit Gradle-Inhalt), je mit Lesung.

    Ohne Links, ohne .git und ohne die Ordner in ``auslassen``.
    """
    raus = {Path(os.path.realpath(p)) for p in (auslassen or [])}
    gefunden: List[Tuple[Path, Dict[str, Any]]] = []
    for ordner, unter, dateien in os.walk(wurzel, followlinks=False):
        unter[:] = sorted(u for u in unter if u not in _NIE_BETRETEN and Path(os.path.realpath(Path(ordner) / u)) not in raus)
        for d in sorted(dateien):
            if not d.lower().endswith(".lockfile"):
                continue
            p = Path(ordner) / d
            try:
                if p.is_symlink() or not p.is_file() or p.stat().st_size > GRADLE_MAX_BYTES:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lesung = gradle_lesen(text)
            if d.lower() in GRADLE_STANDARD or ist_gradle_inhalt(lesung):
                gefunden.append((p, lesung))
    return gefunden


def eigene_gradle_lockfiles(wurzel: Path, auslassen: List[Path] | None = None) -> List[Path]:
    """Dateien ``*.lockfile`` mit eigenem Namen und Gradle-Inhalt unter ``wurzel`` (ohne Links, ohne .git)."""
    return [p for p, _ in gradle_lockfiles(wurzel, auslassen) if p.name.lower() not in GRADLE_STANDARD]


# Zeilen im Fehlerprotokoll des OSV-Scanners (--verbosity info), AP-SEC13b
_OSV_GELESEN = re.compile(r"^Scanned (.+) file and found (\d+) packages?$")
_OSV_FEHLER = re.compile(r"^Error during extraction: \(extracting as ([^)]+)\) (.+?): (.+)$")
# AP-SEC14b: Aufloesung scheitert ("failed resolution for <pfad>: package System(7):<name>: not found")
_OSV_AUFLOESUNG = re.compile(r"^failed resolution for (.+?): (.+)$")
_AUFLOESUNG_VOR = "failed resolution for "
_PAKET_NICHT_GEFUNDEN = re.compile(r"\bpackage (?:[A-Za-z]+\(\d+\):)?(\S+?): not found\b")
# Leser des OSV-Scanners -> Typ fuer ``-L typ:pfad``
LESER_TYP = {"transitivedependency/requirements": "requirements.txt", "transitivedependency/pomxml": "pom.xml"}


def lockfile_typ(leser: str, pfad: str) -> Optional[str]:
    """Typ fuer ``-L typ:pfad`` aus dem Leser im Protokoll, sonst aus dem Dateinamen; None, wenn unbekannt."""
    if leser in LESER_TYP:
        return LESER_TYP[leser]
    name = Path(pfad).name.lower()
    if _ist_requirements(pfad):
        return "requirements.txt"
    if name == "pom.xml":
        return "pom.xml"
    return None


def _aufloesung_eintrag(pfad: str, rest: str, leser: str = "") -> dict:
    treffer = _PAKET_NICHT_GEFUNDEN.search(rest)
    meldung = rest.replace(pfad, "…")
    return {"leser": leser, "paket": treffer.group(1) if treffer else "", "meldung": meldung[:200]}


def osv_protokoll_lesen(text: str) -> Dict[str, Any]:
    """Liest aus dem Fehlerprotokoll des OSV-Scanners, welche Dateien gelesen wurden und welche nicht.

    ``gelesen``: Pfad -> Anzahl Pakete; ``fehler``: Pfad -> (Leser, Meldung ohne Pfad). Meldungen ohne Datei (zum
    Beispiel zur Datenbank, Leser ``vulnmatch/...``) zaehlen nicht.
    AP-SEC14b: ``aufloesung``: Pfad -> {"leser", "paket", "meldung"} fuer Dateien, deren Aufloesung scheiterte (steht
    nicht zugleich in ``fehler``); ``lesefehler``: Zahl der Zeilen ``Error during extraction`` mit Datei.
    """
    gelesen: Dict[str, int] = {}
    fehler: Dict[str, Tuple[str, str]] = {}
    aufloesung: Dict[str, dict] = {}
    lesefehler = 0
    for zeile in (text or "").splitlines():
        z = zeile.strip()
        m = _OSV_GELESEN.match(z)
        if m:
            gelesen[m.group(1)] = int(m.group(2))
            continue
        m = _OSV_FEHLER.match(z)
        if m and not m.group(1).startswith("vulnmatch"):
            lesefehler += 1
            pfad = m.group(2)
            if pfad.startswith(_AUFLOESUNG_VOR):
                pfad = pfad[len(_AUFLOESUNG_VOR):]
                aufloesung[pfad] = _aufloesung_eintrag(pfad, m.group(3), m.group(1))
                continue
            meldung = m.group(3).replace(pfad, "…").replace("/" + pfad, "…")
            fehler[pfad] = (m.group(1), meldung[:200])
            continue
        m = _OSV_AUFLOESUNG.match(z)
        if m:
            pfad = m.group(1)
            if pfad not in aufloesung:
                aufloesung[pfad] = _aufloesung_eintrag(pfad, m.group(2))
    return {"gelesen": gelesen, "fehler": fehler, "aufloesung": aufloesung, "lesefehler": lesefehler}


def _pfad_im_baum(pfad: str, wurzel: Optional[Path], cwd: Optional[Path] = None) -> Optional[str]:
    """Pfad aus einer Meldung des OSV-Scanners -> Pfad relativ zu ``wurzel`` (oder der Pfad selbst ohne Wurzel).

    Der OSV-Scanner schreibt absolute Pfade manchmal ohne fuehrenden Schraegstrich."""
    if wurzel is None:
        return pfad
    basis = os.path.realpath(wurzel)
    kandidaten = [pfad] if os.path.isabs(pfad) else ["/" + pfad] + ([str(cwd / pfad)] if cwd else [])
    for k in kandidaten:
        echt = os.path.realpath(k)
        if echt == basis or echt.startswith(basis + os.sep):
            return os.path.relpath(echt, basis)
    return None


def abhaengigkeiten_liste(daten: Any, wurzel: Optional[Path] = None) -> List[dict]:
    """Alle gelesenen Abhaengigkeitsdateien aus der OSV-Ausgabe (mit ``--all-packages``): Pfad, Art, Anzahl Pakete."""
    liste: Dict[str, dict] = {}
    basis = os.path.realpath(wurzel) if wurzel else None
    for block in (daten or {}).get("results") or []:
        quelle = block.get("source") or {}
        pfad = str(quelle.get("path") or "")
        if not pfad:
            continue
        if basis:
            echt = os.path.realpath(pfad)
            if echt == basis or echt.startswith(basis + os.sep):
                pfad = os.path.relpath(echt, basis)
        pakete = block.get("packages") or []
        oeko = sorted({str((p.get("package") or {}).get("ecosystem") or "") for p in pakete} - {""})
        e = liste.setdefault(pfad, {"pfad": pfad, "art": str(quelle.get("type") or ""), "oekosysteme": [], "pakete": 0,
                                    "gradle": ist_gradle_lockfile_name(pfad)})
        e["pakete"] += len({((p.get("package") or {}).get("name"), (p.get("package") or {}).get("version")) for p in pakete})
        e["oekosysteme"] = sorted(set(e["oekosysteme"]) | set(oeko))
    return sorted(liste.values(), key=lambda e: e["pfad"])


def abhaengigkeiten_gesamt(daten: Any, wurzel: Optional[Path], protokoll: Dict[str, Any],
                           gradle_fehler: Dict[str, Dict[str, Any]], uebergeben: List[str] | None = None,
                           cwd: Optional[Path] = None, zweiter: Optional[Dict[str, dict]] = None) -> List[dict]:
    """Liste aller gefundenen Abhaengigkeitsdateien fuer den Bericht und die Weitergabe (AP-SEC13b).

    Aus der OSV-Ausgabe (mit Paketen), dazu Dateien, die der OSV-Scanner gelesen hat, ohne ein Paket zu finden
    (0 Pakete), und Dateien, die er gefunden, aber nicht gelesen hat (``nicht_geprueft`` mit ``grund`` und ``detail``).
    ``gradle_fehler``: relativer Pfad -> Lesung der Gradle-Lockfile mit fehlerhaften Zeilen.
    AP-SEC14b: ``zweiter``: relativer Pfad -> {"gelesen": bool, "pakete": n} aus dem zweiten Versuch mit ``--no-resolve``
    fuer Dateien, deren Aufloesung scheiterte (``protokoll["aufloesung"]``). Gelesen: "geprueft, ohne Aufloesung"
    (``ohne_aufloesung``); sonst "nicht geprueft" mit Grund ``aufloesung``.
    """
    liste = {e["pfad"]: e for e in abhaengigkeiten_liste(daten, wurzel)}
    for pfad, n in (protokoll.get("gelesen") or {}).items():
        rel = _pfad_im_baum(pfad, wurzel, cwd)
        if rel is not None and rel not in liste:
            liste[rel] = {"pfad": rel, "art": "lockfile", "oekosysteme": [], "pakete": n, "gradle": ist_gradle_lockfile_name(rel)}
    for pfad, (leser, meldung) in (protokoll.get("fehler") or {}).items():
        rel = _pfad_im_baum(pfad, wurzel, cwd)
        if rel is None:
            continue
        e = liste.setdefault(rel, {"pfad": rel, "art": "lockfile", "oekosysteme": [], "pakete": 0,
                                   "gradle": ist_gradle_lockfile_name(rel)})
        if not e.get("pakete"):
            e["nicht_geprueft"] = True
            e["grund"] = "lesefehler"
            e["detail"] = f"{leser}: {meldung}"
    for pfad, info in (protokoll.get("aufloesung") or {}).items():
        rel = _pfad_im_baum(pfad, wurzel, cwd)
        if rel is None:
            continue
        e = liste.setdefault(rel, {"pfad": rel, "art": "lockfile", "oekosysteme": [], "pakete": 0,
                                   "gradle": ist_gradle_lockfile_name(rel)})
        z = (zweiter or {}).get(rel) or {}
        e["aufloesung_paket"] = info.get("paket") or ""
        if z.get("gelesen"):
            e["ohne_aufloesung"] = True
            if z.get("pakete") and not e.get("pakete"):
                e["pakete"] = z["pakete"]
            e.pop("nicht_geprueft", None)
            e.pop("grund", None)
            e.pop("detail", None)
        else:
            e["nicht_geprueft"] = True
            e["grund"] = "aufloesung"
            e["detail"] = info.get("meldung") or ""
    for rel, lesung in sorted(gradle_fehler.items()):
        e = liste.setdefault(rel, {"pfad": rel, "art": "lockfile", "oekosysteme": ["Maven"], "pakete": 0, "gradle": True})
        e["fehlerhafte_zeilen"] = [f["zeile"] for f in lesung["fehler"]]
        e["getrennte_zeilen"] = [f["zeile"] for f in lesung["fehler"] if f["getrennt"]]
        if not lesung["eintraege"]:
            e["nicht_geprueft"] = True
            e["grund"] = "keine_zeile"
    for rel in uebergeben or []:
        if rel not in liste:
            liste[rel] = {"pfad": rel, "art": "lockfile", "oekosysteme": [], "pakete": 0, "gradle": ist_gradle_lockfile_name(rel),
                          "nicht_geprueft": True, "grund": "unbekannt"}
    return sorted(liste.values(), key=lambda e: e["pfad"])


def fehlerhaft_ergebnisse(gradle_fehler: Dict[str, Dict[str, Any]], wurzel: Optional[Path]) -> Tuple[dict, List[dict]]:
    """Ein niedriger Befund je fehlerhafter Zeile einer Gradle-Lockfile (AP-SEC13b). Der Inhalt der Zeile steht nur in
    der Eigenschaft ``zeileninhalt`` (fuer HTML und PDF), nie im Meldungstext."""
    ergebnisse: List[dict] = []
    for rel, lesung in sorted(gradle_fehler.items()):
        uri = str(Path(wurzel) / rel) if wurzel else rel
        n = len(lesung["fehler"])
        for f in lesung["fehler"]:
            text = (f"Abhängigkeitsliste fehlerhaft: Zeile {f['zeile']} nicht lesbar ({n} fehlerhafte Zeilen in der Datei). "
                    "Die Pakete darin wurden nicht auf Lücken geprüft.")
            if f["getrennt"]:
                text = (f"Abhängigkeitsliste fehlerhaft: Zeile {f['zeile']} enthält mehrere Einträge ohne Zeilenumbruch; "
                        "Riegel hat sie getrennt und alle geprüft.")
            ergebnisse.append({
                "ruleId": REGEL_FEHLERHAFT,
                "level": "note",
                "message": {"text": text},
                "locations": [ort(uri, f["zeile"])],
                "properties": {"issue_severity": "LOW", "tags": ["abhaengigkeit", "abhaengigkeitsliste-fehlerhaft"],
                               "zeileninhalt": f["inhalt"], "getrennt": f["getrennt"], "fehlerhafte_zeilen": n,
                               "nicht_geprueft": not lesung["eintraege"]},
            })
    regel = {"name": REGEL_FEHLERHAFT, "shortDescription": {"text": "Abhängigkeitsliste fehlerhaft"}} if ergebnisse else None
    return ({REGEL_FEHLERHAFT: regel} if regel else {}), ergebnisse


def schwere_aus_cvss(wert: Any) -> str:
    """CVSS-Zahl der OSV-Gruppe -> Schwere in ASH. Ohne Zahl: MEDIUM."""
    try:
        zahl = float(str(wert).strip())
    except (TypeError, ValueError):
        return "MEDIUM"
    if zahl >= 9.0:
        return "CRITICAL"
    if zahl >= 7.0:
        return "HIGH"
    if zahl >= 4.0:
        return "MEDIUM"
    if zahl > 0:
        return "LOW"
    return "MEDIUM"


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirements_zeilen(text: str) -> Dict[str, Tuple[int, str]]:
    """Paketname (normalisiert) -> (Zeile, Version) fuer Zeilen ``name==version``."""
    gefunden: Dict[str, Tuple[int, str]] = {}
    for nr, zeile in enumerate(text.splitlines(), start=1):
        rein = zeile.split("#", 1)[0].strip().rstrip("\\").strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([A-Za-z0-9._+!-]+)", rein)
        if m:
            gefunden.setdefault(_norm(m.group(1)), (nr, m.group(3)))
    return gefunden


def _ist_requirements(pfad: str) -> bool:
    name = Path(pfad).name.lower()
    return name.endswith(".txt") and "requirement" in name or name.endswith(".in")


def _behoben_ab(vuln: dict, paket: str) -> List[str]:
    versionen: List[str] = []
    for betr in vuln.get("affected") or []:
        if _norm(str((betr.get("package") or {}).get("name", ""))) != _norm(paket):
            continue
        for bereich in betr.get("ranges") or []:
            if str(bereich.get("type") or "").upper() == "GIT":
                continue   # Commit-Kennungen sind keine Versionen (AP-SEC9b: nicht in "behoben ab")
            for ereignis in bereich.get("events") or []:
                if "fixed" in ereignis and ereignis["fixed"] not in versionen:
                    versionen.append(str(ereignis["fixed"]))
    return versionen


def osv_zu_sarif(daten: Any, datei_lesen=None) -> dict:
    """Setzt die JSON-Ausgabe des OSV-Scanners in SARIF um.

    ``datei_lesen(pfad) -> str | None`` liefert den Text einer requirements-Datei, um
    zu pruefen, ob ein Paket dort mit ``==`` festgelegt ist.
    """
    regeln: dict = {}
    ergebnisse: List[dict] = []
    texte: Dict[str, Dict[str, Tuple[int, str]]] = {}
    gradle: Dict[str, Dict[str, List[str]]] = {}
    for quelle_block in (daten or {}).get("results") or []:
        quelle = quelle_block.get("source") or {}
        pfad = str(quelle.get("path") or "")
        art = str(quelle.get("type") or "")
        for p in quelle_block.get("packages") or []:
            paket = p.get("package") or {}
            name = str(paket.get("name") or "?")
            version = str(paket.get("version") or "?")
            oeko = str(paket.get("ecosystem") or "")
            zeile: Optional[int] = None
            festgelegt = art == "lockfile"
            if festgelegt and _ist_requirements(pfad):
                if pfad not in texte:
                    text = datei_lesen(pfad) if datei_lesen else None
                    texte[pfad] = requirements_zeilen(text) if text is not None else {}
                treffer = texte[pfad].get(_norm(name))
                if treffer is None:
                    festgelegt = False
                else:
                    zeile = treffer[0]
            konfigurationen: List[str] = []
            if art == "lockfile" and ist_gradle_lockfile_name(pfad) and p.get("vulnerabilities"):
                if pfad not in gradle:
                    text = datei_lesen(pfad) if datei_lesen else None
                    gradle[pfad] = (gradle_konfigurationen(text) or {}) if text is not None else {}
                konfigurationen = gradle[pfad].get(name, [])
            vulns = {v.get("id"): v for v in p.get("vulnerabilities") or []}
            for gruppe in p.get("groups") or [{"ids": [i]} for i in vulns]:
                ids = [i for i in gruppe.get("ids") or [] if i]
                if not ids:
                    continue
                haupt = sorted(ids, key=lambda i: (not i.startswith("GHSA"), i))[0]
                v = next((vulns[i] for i in ids if i in vulns), {})
                behoben = []
                for i in ids:
                    for x in _behoben_ab(vulns.get(i, {}), name):
                        if x not in behoben:
                            behoben.append(x)
                cvss = gruppe.get("max_severity")
                schwere = schwere_aus_cvss(cvss) if festgelegt else "INFO"
                titel = str(v.get("summary") or "").strip()
                text = f"{name} {version} ({oeko}): {haupt}"
                if titel:
                    text += f" - {titel}"
                text += ". Behoben ab " + (", ".join(behoben) if behoben else "unbekannt") + "."
                if cvss:
                    text += f" CVSS {cvss}."
                if not festgelegt:
                    text += f" Hinweis: {VERMERK_ANGENOMMEN} (Version beim Auflösen nicht festgelegter Anforderungen angenommen)."
                if konfigurationen:
                    text += " Konfigurationen: " + ", ".join(konfigurationen) + "."
                    if nur_bauen(konfigurationen):
                        text += " Nur beim Bauen, nicht in der laufenden App."
                regeln.setdefault(
                    haupt,
                    {
                        "name": haupt,
                        "shortDescription": {"text": titel or haupt},
                        "helpUri": f"https://osv.dev/vulnerability/{haupt}",
                    },
                )
                ergebnisse.append(
                    {
                        "ruleId": haupt,
                        "level": "note" if not festgelegt else (
                            "error" if schwere in ("CRITICAL", "HIGH") else "warning"),
                        "message": {"text": text},
                        "locations": [ort(pfad, zeile)],
                        "properties": {
                            "issue_severity": schwere,
                            "tags": ["abhaengigkeit", "festgelegt" if festgelegt else "angenommene-version"],
                            "paket": name,
                            "version": version,
                            "oekosystem": oeko,
                            "behoben_ab": behoben,
                            "kennungen": sorted(ids),
                            "cvss": cvss,
                            "festgelegt": festgelegt,
                            "konfigurationen": konfigurationen,
                            "nur_bauen": nur_bauen(konfigurationen),
                        },
                    }
                )
    return sarif(NAME, regeln, ergebnisse)


class OsvOptions(ScannerOptionsBase):
    aufloesen: Annotated[
        bool,
        Field(description="Nicht festgelegte Anforderungen aufloesen (Funde daraus nur als Hinweis)"),
    ] = True
    auslassen: Annotated[
        List[str],
        Field(description="Ordner (relativ zum Scan-Ordner), die der OSV-Scanner nicht liest (AP-SEC14b)"),
    ] = []


class OsvConfig(ScannerPluginConfigBase):
    name: Literal["osv-scanner"] = NAME
    enabled: bool = True
    options: OsvOptions = OsvOptions()


@ash_scanner_plugin
class OsvScanner(ScannerPluginBase[OsvConfig]):
    """OSV-Scanner ``scan source -r`` ueber den Scan-Ordner."""

    command: str = "osv-scanner"
    tool_type: ScannerToolType = ScannerToolType.SCA
    python_only: ClassVar[bool | None] = False
    # Paketnamen und Versionen gehen an osv.dev und deps.dev, sonst nichts.
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements(network=True)

    def model_post_init(self, context):
        if self.config is None:
            self.config = OsvConfig()
        super().model_post_init(context)

    def _execute_scan(
        self,
        target: Path,
        target_type: Literal["source", "converted"],
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[dict]]:
        ordner = privater_ordner(self.results_dir / target_type)
        roh = leere_rohdatei(ordner / "osv.roh.json")
        self._wurzel = Path(target).absolute()
        args = [
            self.command,
            "scan",
            "source",
            "-r",
            # Sonst beachtet OSV die .gitignore eines Eltern-Ordners.
            "--no-ignore",
            "--allow-no-lockfiles",
            # Alle Pakete in der Ausgabe, fuer die Liste der gelesenen Abhaengigkeitsdateien (AP-SEC13a).
            "--all-packages",
            "--format",
            "json",
            "--output-file",
            roh.as_posix(),
            "--verbosity",
            # info: das Protokoll nennt jede gelesene Datei; so faellt eine nicht gelesene auf (AP-SEC13b).
            "info",
        ]
        if not self.config.options.aufloesen:
            args.append("--no-resolve")
        if self._scanner_offline():
            args += ["--offline-vulnerabilities"]
        innen_liste = [Path(target) / innen for innen in self._ash_output_dirs_inside(target)]
        # AP-SEC14b: Ordner, die nur fuer die Abhaengigkeitspruefung ausgelassen sind (Grund steht in der Projekt-Konfiguration)
        for rel in self.config.options.auslassen or []:
            teile = Path(str(rel)).parts
            if not teile or Path(str(rel)).is_absolute() or ".." in teile:
                continue   # nur Ordner innerhalb des Scan-Ordners
            innen_liste.append(Path(target) / Path(*teile))
        for innen in innen_liste:
            args += ["--x-exclude", innen.as_posix()]
        self._roh = roh
        # AP-SEC13a: Gradle-Lockfiles mit eigenem Namen erkennt OSV nicht selbst, deshalb ausdruecklich uebergeben.
        # AP-SEC13b: Hat eine Gradle-Lockfile fehlerhafte Zeilen, bekommt OSV eine bereinigte Kopie (im privaten
        # Ergebnisordner); die Ergebnisse der Originaldatei werden spaeter durch die der Kopie ersetzt.
        self._ordner = ordner
        self._ersatz: Dict[str, str] = {}
        self._gradle_fehler: Dict[str, Dict[str, Any]] = {}
        self._uebergeben: List[str] = []
        ersatz_ordner = None
        for lf, lesung in gradle_lockfiles(self._wurzel, innen_liste):
            rel = os.path.relpath(lf, self._wurzel)
            eigen = lf.name.lower() not in GRADLE_STANDARD
            if lesung["fehler"]:
                self._gradle_fehler[rel] = lesung
                if not lesung["eintraege"]:
                    continue   # nichts lesbar: "nicht geprueft" in der Liste, Befund je Zeile
                if ersatz_ordner is None:
                    ersatz_ordner = privater_ordner(ordner / "gradle_bereinigt")
                kopie = ersatz_ordner / f"{len(self._ersatz) + 1}.lockfile"
                fd = os.open(kopie, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as h:
                    h.write(gradle_bereinigt(lesung))
                self._ersatz[os.path.realpath(kopie)] = str(lf)
                args += ["-L", "gradle.lockfile:" + kopie.as_posix()]
            elif eigen:
                args += ["-L", "gradle.lockfile:" + lf.as_posix()]
                self._uebergeben.append(rel)
        args.append(self._wurzel.as_posix())
        return args, roh, None

    def _ersatz_einsetzen(self, daten: Any) -> Any:
        """Ergebnisse der bereinigten Kopien bekommen den Pfad der Originaldatei; OSVs eigene (unvollstaendige) Lesung
        der Originaldatei faellt weg (AP-SEC13b)."""
        ersatz = getattr(self, "_ersatz", {}) or {}
        if not ersatz or not isinstance(daten, dict):
            return daten
        originale = {os.path.realpath(o) for o in ersatz.values()}
        neu = []
        for block in daten.get("results") or []:
            quelle = block.get("source") or {}
            echt = os.path.realpath(str(quelle.get("path") or ""))
            if echt in ersatz:
                block = dict(block, source=dict(quelle, path=ersatz[echt]))
            elif echt in originale:
                continue
            neu.append(block)
        return dict(daten, results=neu)

    def _protokoll(self) -> Dict[str, Any]:
        """Fehlerprotokoll des OSV-Scanners (von ASH in den Ergebnisordner geschrieben), hoechstens 2 MB."""
        ordner = getattr(self, "_ordner", None)
        if ordner is None:
            return {"gelesen": {}, "fehler": {}, "aufloesung": {}, "lesefehler": 0}
        text = ""
        for log in sorted(Path(ordner).glob("*.stderr.log")):
            try:
                if log.is_symlink() or not log.is_file():
                    continue
                with open(log, "rb") as h:
                    text += h.read(2 * 1024 * 1024).decode("utf-8", errors="replace") + "\n"
            except OSError:
                continue
        prot = osv_protokoll_lesen(text)
        ersatz = getattr(self, "_ersatz", {}) or {}
        originale = {os.path.realpath(o) for o in ersatz.values()}
        for teil in ("gelesen", "fehler", "aufloesung"):
            prot[teil] = {k: v for k, v in prot[teil].items()
                          if os.path.realpath(k if os.path.isabs(k) else "/" + k) not in set(ersatz) | originale}
        return prot

    # ------------------------------------------------------------ Rueckgabewert 127 (AP-SEC14b)

    def _roh_ist_gueltig(self) -> bool:
        """Die Ergebnisdatei des OSV-Scanners ist gueltiges JSON mit der Liste ``results``."""
        roh = getattr(self, "_roh", None)
        if roh is None:
            return False
        try:
            if os.path.islink(roh) or os.path.getsize(roh) > 64 * 1024 * 1024:
                return False
            with open(roh, "rb") as h:
                daten = json.loads(h.read().decode("utf-8"))
        except (OSError, ValueError):
            return False
        return isinstance(daten, dict) and isinstance(daten.get("results"), list)

    def _record_target_exit_code(self, response: Any) -> None:
        """Rueckgabewert 127 des OSV-Scanners selbst (Aufloesung gescheitert) ist ein Lauf, kein Startfehler.

        ASH liest 127 als "Werkzeug nicht gestartet" (``spawn_failed``). Hier zaehlt 127 nur dann als gelaufen, wenn das
        Werkzeug wirklich gestartet wurde (keine Flagge in der Antwort), die Ergebnisdatei gueltiges JSON ist und das
        Protokoll Lesefehler nennt. Sonst bleibt es ein Ausfall.
        """
        super()._record_target_exit_code(response)
        self._lauf127 = False
        if not isinstance(response, dict) or response.get("returncode") != 127:
            return
        try:
            from automated_security_helper.utils.subprocess_utils import FLAG_ORDER
        except ImportError:   # aeltere ASH-Fassung: nur die bekannte Startfehler-Flagge
            FLAG_ORDER = ("spawn_failed",)
        if any(response.get(f) is True for f in FLAG_ORDER):
            return
        if self._roh_ist_gueltig() and self._protokoll().get("lesefehler", 0) > 0:
            self._lauf127 = True

    def _code_is_accepted(self, code: Optional[int], success_codes: Optional[set] = None) -> bool:
        if code == 127 and getattr(self, "_lauf127", False):
            return True
        return super()._code_is_accepted(code, success_codes)

    def _zweiter_versuch(self, prot: Dict[str, Any], wurzel: Optional[Path], ordner: Path) -> Tuple[List[dict], Dict[str, dict]]:
        """Prueft Dateien, deren Aufloesung scheiterte, noch einmal mit ``--no-resolve`` (nur festgelegte Versionen).

        Rueckgabe: (Ergebnisbloecke der Dateien, relativer Pfad -> {"gelesen": bool, "pakete": n}). Ohne gueltige Datei,
        bei Startfehler oder Zeitgrenze gilt die Datei als nicht gelesen.
        """
        if wurzel is None or not (prot.get("aufloesung") or {}):
            return [], {}
        dateien: Dict[str, Tuple[str, str]] = {}
        for pfad, info in prot["aufloesung"].items():
            rel = _pfad_im_baum(pfad, wurzel, ordner)
            typ = lockfile_typ(info.get("leser") or "", pfad)
            if rel is not None and typ:
                dateien[rel] = (os.path.join(os.path.realpath(wurzel), rel), typ)
        if not dateien:
            return [], {}
        ordner2 = privater_ordner(ordner / "ohne_aufloesung")
        roh2 = leere_rohdatei(ordner2 / "osv.roh.json")
        args = [self.command, "scan", "source", "--no-resolve", "--all-packages", "--format", "json",
                "--output-file", roh2.as_posix(), "--verbosity", "info"]
        if self._scanner_offline():
            args += ["--offline-vulnerabilities"]
        for rel in sorted(dateien):
            absolut, typ = dateien[rel]
            args += ["-L", f"{typ}:{absolut}"]
        stand = {rel: {"gelesen": False, "pakete": 0} for rel in dateien}
        try:
            self._run_subprocess(command=args, results_dir=ordner2, cwd=self._subprocess_cwd(ordner2),
                                 env=None, timeout=self._effective_scan_timeout())
            with open(roh2, "rb") as h:
                daten = json.loads(h.read(64 * 1024 * 1024).decode("utf-8"))
        except Exception:   # noqa: BLE001 (jeder Fehler hier heisst: zweiter Versuch ohne Ergebnis)
            return [], stand
        finally:
            rohdatei_loeschen(roh2)
        if not isinstance(daten, dict) or not isinstance(daten.get("results"), list):
            return [], stand
        text = ""
        for log in sorted(Path(ordner2).glob("*.stderr.log")):
            try:
                if not log.is_symlink() and log.is_file():
                    with open(log, "rb") as h:
                        text += h.read(2 * 1024 * 1024).decode("utf-8", errors="replace") + "\n"
            except OSError:
                continue
        prot2 = osv_protokoll_lesen(text)
        gelesen = {_pfad_im_baum(p, wurzel, ordner2): n for p, n in prot2["gelesen"].items()}
        schlecht = {_pfad_im_baum(p, wurzel, ordner2) for p in list(prot2["fehler"]) + list(prot2["aufloesung"])}
        for rel in stand:
            if rel in gelesen and rel not in schlecht:
                stand[rel] = {"gelesen": True, "pakete": gelesen[rel]}
        bloecke = []
        for block in daten["results"]:
            rel = _pfad_im_baum(str((block.get("source") or {}).get("path") or ""), wurzel, ordner2)
            if rel in stand and stand[rel]["gelesen"]:
                bloecke.append(block)
        return bloecke, stand

    @staticmethod
    def _zweite_einsetzen(daten: Any, bloecke: List[dict], stand: Dict[str, dict], wurzel: Optional[Path], cwd: Path) -> Any:
        """Ergebnisse des ersten Laufs fuer erfolgreich zweitgeprueefte Dateien fallen weg; die des zweiten Laufs kommen dazu."""
        if not bloecke or not isinstance(daten, dict):
            return daten
        ersetzt = {rel for rel, z in stand.items() if z.get("gelesen")}
        neu = [b for b in daten.get("results") or []
               if _pfad_im_baum(str((b.get("source") or {}).get("path") or ""), wurzel, cwd) not in ersetzt]
        return dict(daten, results=neu + list(bloecke))

    def _requirements_lesen(self, pfad: str) -> Optional[str]:
        try:
            with open_in_scanned_tree(Path(pfad), self._wurzel) as h:
                return h.read().decode("utf-8", errors="replace")
        except (TreeInputRefused, OSError, ValueError):
            return None

    def _read_results_file(self, results_file: Path) -> Optional[dict]:
        try:
            roh = super()._read_results_file(results_file)
        finally:
            rohdatei_loeschen(results_file)
            for kopie in getattr(self, "_ersatz", {}) or {}:   # bereinigte Kopien (AP-SEC13b) nach dem Lauf loeschen
                rohdatei_loeschen(Path(kopie))
        if roh is None:
            return None
        roh = self._ersatz_einsetzen(roh)
        wurzel = getattr(self, "_wurzel", None)
        gradle_fehler = getattr(self, "_gradle_fehler", {}) or {}
        # Nicht geprueft wird nur, wer weder in der Ausgabe noch im Protokoll als gelesen steht (AP-SEC13b).
        prot = self._protokoll()
        bloecke, zweiter = self._zweiter_versuch(prot, wurzel, results_file.parent)   # AP-SEC14b
        roh = self._zweite_einsetzen(roh, bloecke, zweiter, wurzel, results_file.parent)
        gelesen_rel = {_pfad_im_baum(p, wurzel, results_file.parent) for p in prot["gelesen"]}
        uebergeben = [r for r in getattr(self, "_uebergeben", []) if r not in gelesen_rel]
        try:
            ziel = results_file.parent / ABHAENGIGKEITEN_DATEI
            fd = os.open(ziel, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as h:
                json.dump(abhaengigkeiten_gesamt(roh, wurzel, prot, gradle_fehler, uebergeben, results_file.parent, zweiter), h,
                          ensure_ascii=False)
        except OSError:
            pass   # die Liste ist nur fuer den Anhang; die Funde gehen trotzdem weiter
        bericht = osv_zu_sarif(roh, self._requirements_lesen)
        regeln, ergebnisse = fehlerhaft_ergebnisse(gradle_fehler, wurzel)
        if ergebnisse:
            treiber = bericht["runs"][0]["tool"]["driver"]
            treiber["rules"] = sorted(treiber["rules"] + [{"id": k, **v} for k, v in regeln.items()], key=lambda r: r["id"])
            bericht["runs"][0]["results"] += ergebnisse
        return bericht


ASH_SCANNERS = [OsvScanner]
