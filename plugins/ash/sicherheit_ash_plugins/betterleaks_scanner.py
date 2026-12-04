# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""ASH-Scanner-Plugin fuer Betterleaks (Suche nach Schluesseln und Geheimnissen).

Grundsaetze:
- Betterleaks laeuft immer mit Schwaerzung (``--redact=100``) und nie mit
  ``--validation``: kein Schluessel wird an einen Anbieter geschickt.
- Im ASH-Ergebnis stehen nur Datei, Zeile, Art (Regel) und Schwere, nie der Wert,
  nie die Fundstelle (``Match``), nie die Entropie.
- Die Rohausgabe von Betterleaks liegt nur mit Rechten 600 in einem Ordner mit
  Rechten 700 und wird gleich nach dem Einlesen geloescht.
- Ignorier-Dateien und ``betterleaks:allow``-Kommentare des gepruefen Repos werden
  standardmaessig nicht beachtet: das gepruefte Repo soll Funde nicht selbst
  verstecken koennen.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, ClassVar, List, Literal, Optional, Tuple

from pydantic import Field

from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.core.enums import ScannerToolType
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugins.decorators import ash_scanner_plugin
from automated_security_helper.utils.config_trust import (
    LEADS_OUT_OF_THE_TREE,
    operator_path,
)

from sicherheit_ash_plugins._gemeinsam import (
    leere_rohdatei,
    ort,
    privater_ordner,
    rohdatei_loeschen,
    sarif,
)

NAME = "betterleaks"

#: Vertrauen laut Betterleaks -> Schwere in ASH.
SCHWERE_NACH_VERTRAUEN = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def betterleaks_zu_sarif(funde: Any, wurzel: Path) -> dict:
    """Setzt die JSON-Ausgabe von Betterleaks in SARIF um, ohne jeden Wert.

    Aus jedem Fund werden nur ``File``, ``StartLine``, ``RuleID``, ``Description``
    und ``Attributes.confidence`` gelesen. ``Secret``, ``Match``, ``Line``,
    ``Entropy``, ``Fingerprint`` und Autorenangaben werden nicht uebernommen.
    """
    if funde is None:
        funde = []
    if not isinstance(funde, list):
        raise ValueError("Betterleaks-Ausgabe ist keine Liste")
    regeln: dict = {}
    ergebnisse: List[dict] = []
    for f in funde:
        if not isinstance(f, dict):
            continue
        regel = str(f.get("RuleID") or "unbekannt")
        datei = str(f.get("File") or "")
        pfad = Path(datei)
        if datei and not pfad.is_absolute():
            pfad = wurzel / pfad
        zeile = f.get("StartLine")
        vertrauen = str((f.get("Attributes") or {}).get("confidence") or "").lower()
        schwere = SCHWERE_NACH_VERTRAUEN.get(vertrauen, "HIGH")
        beschreibung = str(f.get("Description") or "Möglicher Schlüssel")
        regeln.setdefault(
            regel,
            {
                "name": regel,
                "shortDescription": {"text": f"Möglicher Schlüssel ({regel})"},
                "fullDescription": {"text": beschreibung},
            },
        )
        ergebnisse.append(
            {
                "ruleId": regel,
                "level": "error" if schwere == "HIGH" else "warning",
                "message": {
                    "text": f"Möglicher Schlüssel der Art {regel} (Wert geschwärzt, nicht im Bericht)."
                },
                "locations": [ort(pfad.as_posix(), zeile if isinstance(zeile, int) else None)],
                "properties": {
                    "issue_severity": schwere,
                    "tags": ["geheimnis", f"vertrauen:{vertrauen or 'unbekannt'}"],
                },
            }
        )
    return sarif(NAME, regeln, ergebnisse)


class BetterleaksOptions(ScannerOptionsBase):
    config_datei: Annotated[
        Optional[str],
        Field(description="Betterleaks-Konfig (TOML) des Betreibers, nie aus dem geprueften Repo"),
    ] = None
    max_megabyte: Annotated[
        int, Field(description="Größere Dateien werden übersprungen (0 = keine Grenze)")
    ] = 5
    repo_ausnahmen_beachten: Annotated[
        bool,
        Field(description="betterleaks:allow-Kommentare des Repos beachten (Standard: nein)"),
    ] = False


class BetterleaksConfig(ScannerPluginConfigBase):
    name: Literal["betterleaks"] = NAME
    enabled: bool = True
    options: BetterleaksOptions = BetterleaksOptions()


@ash_scanner_plugin
class BetterleaksScanner(ScannerPluginBase[BetterleaksConfig]):
    """Betterleaks im Verzeichnis-Modus ueber den Scan-Ordner."""

    command: str = "betterleaks"
    tool_type: ScannerToolType = ScannerToolType.SECRETS
    python_only: ClassVar[bool | None] = False

    def model_post_init(self, context):
        if self.config is None:
            self.config = BetterleaksConfig()
        super().model_post_init(context)

    def _konfig_pfad(self) -> Optional[Path]:
        wert = self.config.options.config_datei
        if not wert:
            return None
        gewaehlt = operator_path(
            self.context.config if self.context is not None else None,
            f"scanners.{NAME}.options.config_datei",
            wert,
            self.context.source_dir,
            outside_tree=True,
        )
        if gewaehlt.refusal == LEADS_OUT_OF_THE_TREE or gewaehlt.path is None:
            raise ScannerError(
                "scanners.betterleaks.options.config_datei wurde nicht vom Betreiber gesetzt "
                "oder liegt im geprüften Ordner; Betterleaks läuft nicht."
            )
        if not gewaehlt.path.is_file():
            raise ScannerError("Betterleaks-Konfig nicht gefunden: " + gewaehlt.path.name)
        return gewaehlt.path

    def _execute_scan(
        self,
        target: Path,
        target_type: Literal["source", "converted"],
        global_ignore_paths: List[IgnorePathWithReason],
    ) -> Tuple[List[str], Path, Optional[dict]]:
        ordner = privater_ordner(self.results_dir / target_type)
        roh = leere_rohdatei(ordner / "betterleaks.roh.json")
        # Leerer Ordner fuer Ignorier-Dateien: sonst liest Betterleaks die
        # .betterleaksignore/.gitleaksignore aus dem geprueften Repo.
        leer = privater_ordner(ordner / "keine_ignorier_datei")
        self._wurzel = Path(target).absolute()
        args = [
            self.command,
            "dir",
            "--no-banner",
            "--no-color",
            "--log-level",
            "error",
            "--redact=100",
            "--report-format",
            "json",
            "--report-path",
            roh.as_posix(),
            "--exit-code",
            "1",
            "--gitleaks-ignore-path",
            leer.as_posix(),
        ]
        if self.config.options.max_megabyte and self.config.options.max_megabyte > 0:
            args += ["--max-target-megabytes", str(self.config.options.max_megabyte)]
        if not self.config.options.repo_ausnahmen_beachten:
            args.append("--ignore-gitleaks-allow")
        konfig = self._konfig_pfad()
        if konfig is not None:
            args += ["--config", konfig.as_posix()]
        args.append(self._wurzel.as_posix())
        return args, roh, None

    def _read_results_file(self, results_file: Path) -> Optional[dict]:
        try:
            roh = super()._read_results_file(results_file)
        finally:
            rohdatei_loeschen(results_file)
        if roh is None:
            return None
        return betterleaks_zu_sarif(roh, getattr(self, "_wurzel", Path(".")))


ASH_SCANNERS = [BetterleaksScanner]
