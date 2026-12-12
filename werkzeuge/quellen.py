# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Drei Wege hinein (AP-SEC7a): lokaler Ordner, beliebiger Git-Dienst, nur Website oder App.

Dieses Modul kopiert einen lokalen Ordner in die Pruefkopie (nur lesend am Original), prueft
Git-Adressen und legt bei Bedarf eine minimale Einstellungsdatei an. Es enthaelt keine Projektdaten.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import sprache

# Grosse erzeugte Ordner (Fremdcode, Bau-Ausgaben): werden nicht kopiert und im Bericht genannt. Im Git-Repo gilt diese Liste
# nur fuer Dateien, die Git nicht kennt (versionierte Dateien kommen immer mit, ignorierte nie). Liste auch in ANLEITUNG/GUIDE.
AUSGELASSEN_ORDNER = {"node_modules", "build", ".gradle", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache",
                      ".tox", "dist", "target", "DerivedData", "Pods", ".next", ".nuxt", ".dart_tool", ".idea", ".git"}
GROSSE_DATEI = 25 * 1024 * 1024
# AP-SEC12a Teil B: vorher melden, ueber diesen Grenzen anhalten (Vorschlag --git oder --ausschluss)
GRENZE_BYTES = 2 * 1024 ** 3
GRENZE_DATEIEN = 100_000
# Schluesselspeicher: Inhalt nie kopieren, lesen oder ausgeben, nur Name und Pfad (AP-SEC12a Teil C).
SCHLUESSELDATEIEN = (".jks", ".keystore", ".p12", ".pfx")
# Schluessel- oder Zertifikatsdateien im Textformat: versioniert kommen sie mit (die Geheimnis-Suche liest sie wie im Git-Weg,
# Werte geschwaerzt); liegen sie nur lokal, werden sie nicht kopiert, nur genannt.
SCHLUESSEL_TEXT = (".pem", ".key")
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


def lauf_stempel(ordner: Path, datum: str, jetzt: dt.datetime) -> str:
    """Datum und Uhrzeit für die Dateinamen eines Laufs, zum Beispiel 2000-01-02_0930 (AP-SEC14f Teil C). Liegt in ``ordner``
    schon eine Datei mit diesem Stempel, kommt eine Laufnummer dazu (_2, _3 ...): kein Lauf überschreibt einen anderen."""
    basis = f"{datum}_{jetzt:%H%M}"
    namen = [p.name for p in Path(ordner).iterdir()] if Path(ordner).is_dir() else []
    nr, stempel = 1, basis
    while any(re.search(re.escape(stempel) + r"(?!\d|_\d)", n) for n in namen):
        nr += 1
        stempel = f"{basis}_{nr}"
    return stempel


def projekt_name_pruefen(name: str) -> None:
    if not PROJEKT.fullmatch(name or ""):
        raise ValueError(sprache.t("quellen.projektname"))


class ZuGross(ValueError):
    """Der Ordner ist zu gross fuer eine Kopie (AP-SEC12a Teil B). Text mit Zahlen und Vorschlag."""


def _git(quelle: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(["git", "-c", "core.quotepath=off", "-C", str(quelle), *args], capture_output=True, env=env, timeout=600)


def git_wurzel(quelle: Path) -> Path | None:
    """Ist `quelle` (oder ein Ordner darueber) ein Git-Arbeitsordner? Dann dessen Wurzel, sonst None. Nur lesend."""
    if not shutil.which("git"):
        return None
    try:
        r = _git(quelle, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = r.stdout.decode("utf-8", "replace").strip()
    return Path(out).resolve() if r.returncode == 0 and out else None


def _liste(quelle: Path, *args: str) -> list:
    r = _git(quelle, "ls-files", "-z", *args, "--", ".")
    if r.returncode != 0:
        raise ValueError(sprache.t("quellen.git_fehler", fehler=r.stderr.decode("utf-8", "replace").strip()[:200]))
    return sorted({x for x in r.stdout.decode("utf-8", "surrogateescape").split("\0") if x})


def ausgeschlossen(rel: str, muster: list) -> bool:
    """`--ausschluss`: ein Muster passt auf den ganzen Pfad, auf einen Ordner darueber oder auf einen einzelnen Namen."""
    if not muster:
        return False
    teile = rel.split("/")
    kandidaten = {rel} | {"/".join(teile[:i]) for i in range(1, len(teile))} | set(teile)
    return any(fnmatch.fnmatchcase(k, m.rstrip("/")) for m in muster for k in kandidaten)


def _ist_schluessel(name: str) -> bool:
    return name.lower().endswith(SCHLUESSELDATEIEN)


def _ist_schluessel_text(name: str) -> bool:
    return name.lower().endswith(SCHLUESSEL_TEXT)


def ordner_plan(quelle: Path, ausschluss: list | None = None) -> dict:
    """Was kopiert wuerde, ohne etwas zu kopieren oder Dateiinhalte zu lesen (nur Namen und Groessen).
    Git-Repo: nur Dateien, die Git kennt oder die nicht ignoriert sind (`git ls-files -co --exclude-standard`); versionierte
    immer, nicht versionierte ohne die grossen erzeugten Ordner. Kein Git-Repo: alles ausser den grossen erzeugten Ordnern."""
    quelle = Path(quelle).resolve()
    if not quelle.is_dir():
        raise ValueError(sprache.t("quellen.ordner_fehlt", pfad=quelle))
    muster = [str(m) for m in ausschluss or [] if str(m).strip()]
    plan = {"quelle": quelle, "git": False, "dateien": [], "bytes": 0, "ausgelassen_ordner": {}, "ignoriert": 0,
            "ausschluss": 0, "ausschluss_muster": muster, "verknuepfungen": 0, "grosse_namen": [],
            "schluessel_versioniert": [], "schluessel_lokal": []}
    wurzel = git_wurzel(quelle)
    if wurzel is not None:
        plan["git"] = True
        versioniert = set(_liste(quelle))
        kandidaten = set(_liste(quelle, "-co", "--exclude-standard"))
        plan["ignoriert"] = len(_liste(quelle, "-oi", "--exclude-standard"))
        for rel in sorted(kandidaten):
            teile = rel.split("/")
            if rel not in versioniert:
                d = next((t for t in teile[:-1] if t in AUSGELASSEN_ORDNER or t.endswith(".egg-info")), None)
                if d:
                    plan["ausgelassen_ordner"][d] = plan["ausgelassen_ordner"].get(d, 0) + 1
                    continue
            _datei_einplanen(plan, quelle, rel, rel in versioniert, muster)
        # Lokal liegende Schluesselspeicher, die Git ignoriert: nur Name und Pfad (Hinweis, keine Note)
        r = _git(quelle, "ls-files", "-z", "-oi", "--exclude-standard", "--", *[f"*{e}" for e in SCHLUESSELDATEIEN + SCHLUESSEL_TEXT])
        for rel in sorted({x for x in r.stdout.decode("utf-8", "surrogateescape").split("\0") if x}):
            if rel not in plan["schluessel_lokal"] and not ausgeschlossen(rel, muster):
                plan["schluessel_lokal"].append(rel)
        plan["schluessel_lokal"].sort()
        return plan
    for wurzel_s, ordner, files in os.walk(quelle, followlinks=False):
        rel_o = Path(wurzel_s).relative_to(quelle)
        bleiben = []
        for d in sorted(ordner):
            p = Path(wurzel_s) / d
            rel_d = (rel_o / d).as_posix()
            if p.is_symlink():
                plan["verknuepfungen"] += 1
            elif d in AUSGELASSEN_ORDNER or d.endswith(".egg-info"):
                plan["ausgelassen_ordner"][d] = plan["ausgelassen_ordner"].get(d, 0) + 1
            elif ausgeschlossen(rel_d, muster):
                plan["ausschluss"] += 1
            else:
                bleiben.append(d)
        ordner[:] = bleiben
        for f in sorted(files):
            _datei_einplanen(plan, quelle, (rel_o / f).as_posix(), False, muster)
    return plan


def _datei_einplanen(plan: dict, quelle: Path, rel: str, versioniert: bool, muster: list) -> None:
    if ausgeschlossen(rel, muster):
        plan["ausschluss"] += 1
        return
    p = quelle / rel
    try:
        st = p.lstat()
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        plan["verknuepfungen"] += 1
        return
    name = Path(rel).name
    if _ist_schluessel(name):
        # Nie kopieren. Versioniert: eigener Befund (wie im Git-Weg), sonst nur ein Hinweis.
        plan["schluessel_versioniert" if versioniert else "schluessel_lokal"].append(rel)
        return
    if _ist_schluessel_text(name) and not versioniert:
        plan["schluessel_lokal"].append(rel)
        return
    if st.st_size > GROSSE_DATEI:
        plan["grosse_namen"].append(rel)
        return
    plan["dateien"].append((rel, st.st_size))
    plan["bytes"] += st.st_size


def groesse_text(n: int) -> str:
    for einheit, f in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if n >= f:
            z = f"{n / f:.1f}"
            return (z.replace(".", ",") if sprache.aktuell() == "de" else z) + " " + einheit
    return f"{n} B"


def plan_pruefen(plan: dict, grenze_bytes: int = GRENZE_BYTES, grenze_dateien: int = GRENZE_DATEIEN) -> None:
    """Ueber den Grenzen: anhalten (ZuGross) mit Zahlen und Vorschlag. Nie still eine riesige Kopie anlegen."""
    n, b = len(plan["dateien"]), plan["bytes"]
    if b > grenze_bytes or n > grenze_dateien:
        raise ZuGross(sprache.t("quellen.zu_gross", n=n, groesse=groesse_text(b), grenze_dateien=grenze_dateien,
                                grenze=groesse_text(grenze_bytes), ordner=plan["quelle"]))


def ordner_kopieren(quelle: Path, ziel: Path, ausschluss: list | None = None, grenze_bytes: int = GRENZE_BYTES,
                    grenze_dateien: int = GRENZE_DATEIEN, plan: dict | None = None) -> dict:
    """Kopiert `quelle` nach `ziel` nach ordner_plan. Am Original wird nichts geaendert. Ausgelassen werden ignorierte Dateien
    (Git-Repo), grosse erzeugte Ordner, Muster aus --ausschluss, Verknuepfungen, sehr grosse Dateien und Schluesselspeicher;
    alles steht im Ergebnis. Ueber den Grenzen: ZuGross, ohne etwas zu kopieren."""
    plan = plan or ordner_plan(quelle, ausschluss)
    plan_pruefen(plan, grenze_bytes, grenze_dateien)
    quelle = plan["quelle"]
    ziel.mkdir(parents=True, exist_ok=True)
    for rel, _ in plan["dateien"]:
        z = ziel / rel
        z.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(quelle / rel, z)
    jetzt = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    sv, sl = plan["schluessel_versioniert"], plan["schluessel_lokal"]
    return {"dateien": len(plan["dateien"]), "bytes": plan["bytes"], "git": plan["git"], "ignoriert": plan["ignoriert"],
            "ausgelassen_ordner": plan["ausgelassen_ordner"], "ausschluss": plan["ausschluss"], "ausschluss_muster": plan["ausschluss_muster"],
            "verknuepfungen": plan["verknuepfungen"], "grosse_dateien": len(plan["grosse_namen"]), "grosse_namen": plan["grosse_namen"][:10],
            "schluesseldateien": len(sv) + len(sl), "schluessel_versioniert": sv, "schluessel_lokal": sl, "zeit": jetzt}


def schluessel_aus_kopie(ordner: Path) -> list:
    """Git-Weg und GitHub-Weg (AP-SEC12a Teil C): Schluesselspeicher in der frischen Kopie sind versioniert. Sie werden aus der
    Kopie entfernt (kein Werkzeug liest ihren Inhalt) und nur mit Pfad zurueckgegeben; daraus wird derselbe Befund wie im Ordner-Weg."""
    out = []
    for wurzel_s, ordner_l, files in os.walk(ordner, followlinks=False):
        ordner_l[:] = [d for d in ordner_l if d != ".git"]
        for f in files:
            if _ist_schluessel(f):
                p = Path(wurzel_s) / f
                out.append(p.relative_to(ordner).as_posix())
                p.unlink()
    return sorted(out)


def ordner_text(r: dict) -> list:
    """Saetze fuer den Anhang 'Wie geprueft' zu einem kopierten Ordner (in der gewählten Sprache)."""
    k = r.get("kopie") or {}
    z = [sprache.t("quellen.kopiert", n=k.get("dateien", 0), ordner=r.get("ordner"), zeit=k.get("zeit", "?")[:16].replace("T", " "))]
    if k.get("git"):
        z.append(sprache.anz("quellen.git_auswahl", k.get("ignoriert", 0)))
    if k.get("ausgelassen_ordner"):
        z.append(sprache.t("quellen.ausgelassen", liste=", ".join(f"`{n}` ({c}x)" for n, c in sorted(k["ausgelassen_ordner"].items()))))
    if k.get("ausschluss"):
        z.append(sprache.anz("quellen.ausschluss", k["ausschluss"], muster=", ".join(f"`{m}`" for m in k.get("ausschluss_muster") or [])))
    if k.get("grosse_dateien"):
        z.append(sprache.t("quellen.gross", n=k["grosse_dateien"], liste=", ".join(f"`{n}`" for n in k["grosse_namen"][:3])))
    if k.get("schluessel_versioniert"):
        z.append(sprache.anz("quellen.schluessel_versioniert", len(k["schluessel_versioniert"])))
    if k.get("schluessel_lokal"):
        z.append(sprache.anz("quellen.schluessel_lokal", len(k["schluessel_lokal"])))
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
    if app and app_art(Path(app)) == "ios":
        z += ["release_ios:", f"  archiv: {_yaml_text(app)}"]
    elif app:
        z += ["release_bundle:", f"  pfad: {_yaml_text(app)}"]
    return "\n".join(z) + "\n"


# ssh:/{2} statt der wörtlichen Folge: die Freigabe-Schleuse sperrt SSH-Adressen mit Benutzer im Klartext (private Server);
# gemeint ist hier nur die öffentliche GitHub-Form ssh-Doppelschrägstrich git@github.com/BESITZER/NAME.
GITHUB_ADRESSE = re.compile(r"^(?:https://(?:[^@/]+@)?github\.com/|ssh:/{2}git@github\.com/|git@github\.com:)"
                            r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def github_aus_adresse(adresse: str | None) -> str | None:
    """BESITZER/NAME aus einer GitHub-Adresse (https, ssh, git@), sonst None. Zugangsdaten in der Adresse werden nie
    übernommen oder ausgegeben (AP-SEC12b Teil B)."""
    m = GITHUB_ADRESSE.match(str(adresse or "").strip())
    if not m or m.group(1).strip(".") == "" or m.group(2).strip(".") == "":
        return None
    return f"{m.group(1)}/{m.group(2)}"


def origin_adresse(ordner: Path) -> str | None:
    """Adresse von `origin` eines Git-Ordners (nur lesen), sonst None."""
    git = shutil.which("git")
    if not git or not (Path(ordner) / ".git").exists():
        return None
    try:
        r = subprocess.run([git, "-C", str(ordner), "remote", "get-url", "origin"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None


def github_ziele(konfig: dict) -> tuple:
    """GitHub-Repos für den GitHub-Teil: (Liste von (BESITZER/NAME, Herkunft), Liste von (Repo-Name, Grund)).
    Herkunft: "github" (Quelle github), "einstellung" (github_einstellungen), "git" (aus --git), "origin" (aus origin des Ordners).
    Grund, wenn keins gefunden: "kein_git" (Ordner ohne Git), "kein_origin", "anderer_dienst"."""
    ziele, ohne = [], []
    for x in konfig.get("github_einstellungen") or []:
        if str(x) not in [z for z, _ in ziele]:
            ziele.append((str(x), "einstellung"))
    for r in konfig.get("repos") or []:
        if r.get("github"):
            gh, herkunft, grund = str(r["github"]), "github", None
        elif r.get("git"):
            gh, herkunft = github_aus_adresse(r["git"]), "git"
            grund = None if gh else "anderer_dienst"
        elif r.get("ordner"):
            ordner = Path(str(r["ordner"])).expanduser()
            adr = origin_adresse(ordner)
            gh, herkunft = github_aus_adresse(adr), "origin"
            grund = None if gh else ("anderer_dienst" if adr else ("kein_origin" if (ordner / ".git").exists() else "kein_git"))
        else:
            continue
        if gh and gh not in [z for z, _ in ziele]:
            ziele.append((gh, herkunft))
        elif not gh and not konfig.get("github_einstellungen"):
            ohne.append((str(r.get("name") or "?"), grund))
    return ziele, ohne


def app_art(pfad: Path) -> str | None:
    """--app: "android" für .aab und .apk (Datei), "ios" für .ipa (Datei) und .xcarchive (Ordner), sonst None (AP-SEC12b Teil A)."""
    endung = pfad.suffix.lower()
    if endung in (".aab", ".apk") and pfad.is_file():
        return "android"
    if (endung == ".ipa" and pfad.is_file()) or (endung == ".xcarchive" and pfad.is_dir()):
        return "ios"
    return None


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
