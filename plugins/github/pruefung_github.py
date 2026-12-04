# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""GitHub-Einstellungen lesen (AP-SEC7a Teil C): Geheimnis-Suche, Push-Schutz, Dependabot-Warnungen
und -Sicherheitsupdates, Schutz des Hauptzweigs.

NUR LESEN. Jeder Aufruf ist ein GET ueber die angemeldete GitHub-Kommandozeile (`gh api`); es gibt
keinen Weg, etwas einzuschalten oder zu aendern. Was aus oder fuer das Konto nicht verfuegbar ist,
wird als Hinweis mit Vorschlag vermerkt; das Einschalten entscheidet der Besitzer.
Der Zugangsschluessel von gh wird nie gelesen, gespeichert oder ausgegeben: es werden nur Statuszeile
und wenige Felder der Antwort ausgewertet. Dieser Code enthaelt keine Projektdaten.
Nutzertexte aus der Sprachdatei (werkzeuge/sprache, Abschnitt texte.github). Die Zustaende AN, AUS,
NICHT_VERFUEGBAR, UNBEKANNT sind Kennwerte und bleiben deutsch; angezeigt wird `zustand_anzeige`.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

if str(Path(__file__).resolve().parent.parent.parent / "werkzeuge") not in sys.path:
    sys.path.append(str(Path(__file__).resolve().parent.parent.parent / "werkzeuge"))   # sprache (AP-SEC9e)
import sprache  # noqa: E402

REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
ZWEIG = re.compile(r"[A-Za-z0-9_./-]+")


def _t(schluessel: str, /, **werte) -> str:
    return sprache.t("github." + schluessel, **werte)


class _Punkte(Sequence):
    """Spalten im Bericht als (Kennwert, Anzeige). Die Anzeige kommt bei jedem Zugriff aus der Sprachdatei,
    damit `for k, name in PUNKTE` in der Sprache des Laufs liefert."""

    def __init__(self, kennwerte):
        self._k = tuple(kennwerte)

    def __len__(self):
        return len(self._k)

    def __getitem__(self, i):
        if isinstance(i, slice):
            return [self[j] for j in range(*i.indices(len(self)))]
        return (self._k[i], _t("punkt." + self._k[i]))


# Reihenfolge der Spalten im Bericht
PUNKTE = _Punkte(["geheimnis_suche", "push_schutz", "dependabot_warnungen", "dependabot_updates", "zweig_schutz"])
AN, AUS, NICHT_VERFUEGBAR, UNBEKANNT = "an", "aus", "nicht verfügbar", "unbekannt"
_ZUSTAND_SCHLUESSEL = {AN: "an", AUS: "aus", NICHT_VERFUEGBAR: "nicht_verfuegbar", UNBEKANNT: "unbekannt"}


def zustand_anzeige(zustand: str) -> str:
    """Kennwert (an, aus, nicht verfügbar, unbekannt) in der Sprache des Laufs."""
    k = _ZUSTAND_SCHLUESSEL.get(zustand)
    return _t("zustand." + k) if k else str(zustand)


def vorschlag(punkt: str) -> str:
    return _t("vorschlag." + punkt)


# ---------------------------------------------------------------- Aufruf (nur GET)

def gh_aufruf(pfad: str, timeout: int = 60) -> tuple:
    """Ein einzelner lesender Aufruf `gh api <pfad>`. Gibt (HTTP-Status, JSON oder None) zurueck.
    Der Pfad muss mit repos/ beginnen und enthaelt nur Zeichen aus dem Repo- und Zweig-Namensraum."""
    if not re.fullmatch(r"repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?", pfad) or ".." in pfad:
        raise ValueError(_t("pfad_verboten", pfad=repr(pfad)))
    try:
        r = subprocess.run(["gh", "api", "--method", "GET", "--include", "-H", "Accept: application/vnd.github+json", pfad],
                           capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return 0, None
    kopf, _, rumpf = r.stdout.partition("\r\n\r\n") if "\r\n\r\n" in r.stdout else r.stdout.partition("\n\n")
    m = re.match(r"HTTP/[\d.]+ (\d{3})", kopf)
    status = int(m.group(1)) if m else 0
    try:
        daten = json.loads(rumpf) if rumpf.strip() else None
    except ValueError:
        daten = None
    return status, daten


# ---------------------------------------------------------------- Auswertung (rein, testbar)

def _zustand(status: str | None) -> str:
    return {"enabled": AN, "disabled": AUS}.get(status or "", UNBEKANNT)


def repo_pruefen(repo: str, aufruf=gh_aufruf) -> dict:
    """Liest die fuenf Einstellungen eines Repos. `aufruf(pfad) -> (status, json)` ist austauschbar (Tests)."""
    if not REPO.fullmatch(repo) or any(t.strip(".") == "" for t in repo.split("/")):
        raise ValueError(_t("repo_verboten", repo=repr(repo)))
    out = {k: {"zustand": UNBEKANNT, "detail": ""} for k, _ in PUNKTE}
    st, d = aufruf(f"repos/{repo}")
    if st == 0:
        for v in out.values():
            v["detail"] = _t("keine_antwort")
        return {"repo": repo, "erreichbar": False, "punkte": out}
    if st in (401, 403, 404) or not isinstance(d, dict):
        for v in out.values():
            v["detail"] = _t("nicht_lesbar", status=st)
        return {"repo": repo, "erreichbar": False, "punkte": out}
    zweig = d.get("default_branch") or "main"
    privat = bool(d.get("private"))
    sa = d.get("security_and_analysis")
    if isinstance(sa, dict):
        for schluessel, feld in (("geheimnis_suche", "secret_scanning"), ("push_schutz", "secret_scanning_push_protection"),
                                 ("dependabot_updates", "dependabot_security_updates")):
            sec = sa.get(feld)
            if isinstance(sec, dict):
                out[schluessel] = {"zustand": _zustand(sec.get("status")), "detail": ""}
            else:
                out[schluessel] = {"zustand": NICHT_VERFUEGBAR, "detail": _t("nicht_angeboten")}
    else:
        for schluessel in ("geheimnis_suche", "push_schutz", "dependabot_updates"):
            out[schluessel] = {"zustand": NICHT_VERFUEGBAR,
                               "detail": _t("nicht_gezeigt")}
    # Dependabot-Warnungen: 204 = an, 404 = aus
    st2, _ = aufruf(f"repos/{repo}/vulnerability-alerts")
    if st2 == 204:
        out["dependabot_warnungen"] = {"zustand": AN, "detail": ""}
    elif st2 == 404:
        out["dependabot_warnungen"] = {"zustand": AUS, "detail": ""}
    else:
        out["dependabot_warnungen"] = {"zustand": UNBEKANNT, "detail": _t("keine_berechtigung", status=st2)}
    # Schutz des Hauptzweigs: klassische Regel oder Regelsatz
    if not ZWEIG.fullmatch(zweig) or ".." in zweig:
        out["zweig_schutz"] = {"zustand": UNBEKANNT, "detail": _t("zweigname")}
    else:
        st3, d3 = aufruf(f"repos/{repo}/branches/{zweig}/protection")
        st4, d4 = aufruf(f"repos/{repo}/rules/branches/{zweig}")
        if st3 == 200 and isinstance(d3, dict):
            teile = []
            if d3.get("required_pull_request_reviews") is not None:
                teile.append(_t("pr_noetig"))
            if (d3.get("allow_force_pushes") or {}).get("enabled") is False:
                teile.append(_t("kein_force_push"))
            if (d3.get("allow_deletions") or {}).get("enabled") is False:
                teile.append(_t("keine_loeschung"))
            out["zweig_schutz"] = {"zustand": AN, "detail": _t("zweig", zweig=zweig, text=", ".join(teile) or _t("schutzregel"))}
        elif st4 == 200 and isinstance(d4, list) and d4:
            arten = sorted({str(r.get("type")) for r in d4 if isinstance(r, dict) and r.get("type")})
            out["zweig_schutz"] = {"zustand": AN, "detail": _t("zweig", zweig=zweig, text=_t("regelsatz", arten=", ".join(arten[:5])))}
        elif st3 == 403 and privat:
            out["zweig_schutz"] = {"zustand": NICHT_VERFUEGBAR, "detail": _t("zweig", zweig=zweig, text=_t("tarif"))}
        elif st3 == 404 and (st4 in (200, 404)):
            out["zweig_schutz"] = {"zustand": AUS, "detail": _t("zweig", zweig=zweig, text=_t("weder"))}
        else:
            out["zweig_schutz"] = {"zustand": UNBEKANNT,
                                   "detail": _t("zweig", zweig=zweig, text=_t("keine_berechtigung", status=f"{st3}/{st4}"))}
    return {"repo": repo, "erreichbar": True, "privat": privat, "zweig": zweig, "punkte": out}


def pruefen(repos: list, aufruf=gh_aufruf, meldung=print) -> dict:
    """repos: Liste von BESITZER/NAME. Gibt {ergebnisse, tabelle, hinweise, fehler} fuer den Bericht zurueck."""
    ergebnisse = []
    for r in repos:
        meldung("  " + _t("meldung", repo=r))
        try:
            ergebnisse.append(repo_pruefen(r, aufruf))
        except ValueError as e:
            ergebnisse.append({"repo": r, "erreichbar": False, "punkte": {k: {"zustand": UNBEKANNT, "detail": str(e)} for k, _ in PUNKTE}})
    kopf = [_t("kopf_repo")] + [n for _, n in PUNKTE]
    zeilen = []
    hinweise = []
    for e in ergebnisse:
        zeilen.append([f"`{e['repo']}`"] + [zustand_anzeige(e["punkte"][k]["zustand"]) for k, _ in PUNKTE])
        for k, name in PUNKTE:
            p = e["punkte"][k]
            if p["zustand"] in (AUS, NICHT_VERFUEGBAR):
                hinweise.append({"repo": e["repo"], "punkt": name, "zustand": p["zustand"], "detail": p["detail"],
                                 "vorschlag": vorschlag(k)})
    fehler = [f"{e['repo']}: {next(iter(e['punkte'].values()))['detail']}" for e in ergebnisse if not e.get("erreichbar")]
    return {"ergebnisse": ergebnisse, "tabelle": {"kopf": kopf, "zeilen": zeilen}, "hinweise": hinweise, "fehler": fehler}


def hinweis_texte(erg: dict) -> list:
    """Hinweise fuer den Bericht: ein Eintrag je Repo, nur was aus oder nicht verfuegbar ist, mit Vorschlag. Schaltet nichts ein."""
    je_repo: dict = {}
    for h in erg["hinweise"]:
        je_repo.setdefault(h["repo"], []).append(h)
    out = []
    for i, (repo, hs) in enumerate(je_repo.items(), 1):
        text = [(_t("hinweis_punkt_detail", punkt=h["punkt"], zustand=zustand_anzeige(h["zustand"]), detail=h["detail"]) if h["detail"]
                 else _t("hinweis_punkt", punkt=h["punkt"], zustand=zustand_anzeige(h["zustand"])))
                + _t("hinweis_vorschlag", vorschlag=h["vorschlag"]) for h in hs]
        text.append(_t("nichts_geaendert"))
        out.append({"id": f"G{i}", "titel": _t("titel", repo=repo, liste=", ".join(h["punkt"] for h in hs)), "text": text})
    return out
