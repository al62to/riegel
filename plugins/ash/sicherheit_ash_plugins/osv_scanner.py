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
"""

from __future__ import annotations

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
                        },
                    }
                )
    return sarif(NAME, regeln, ergebnisse)


class OsvOptions(ScannerOptionsBase):
    aufloesen: Annotated[
        bool,
        Field(description="Nicht festgelegte Anforderungen aufloesen (Funde daraus nur als Hinweis)"),
    ] = True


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
            "--format",
            "json",
            "--output-file",
            roh.as_posix(),
            "--verbosity",
            "error",
        ]
        if not self.config.options.aufloesen:
            args.append("--no-resolve")
        if self._scanner_offline():
            args += ["--offline-vulnerabilities"]
        for innen in self._ash_output_dirs_inside(target):
            args += ["--x-exclude", (Path(target) / innen).as_posix()]
        args.append(self._wurzel.as_posix())
        return args, roh, None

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
        if roh is None:
            return None
        return osv_zu_sarif(roh, self._requirements_lesen)


ASH_SCANNERS = [OsvScanner]
