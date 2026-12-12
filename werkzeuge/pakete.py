# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Verdächtige Pakete mit GuardDog (AP-SEC9b, Baustein 2; AP-SEC9c Teil A; AP-SEC9d Teil A): direkte Abhängigkeiten aus requirements*.txt (PyPI)
und package.json (npm).

GuardDog lädt jedes genannte Paket von der offiziellen Quelle (PyPI bzw. npm) in einen Wegwerf-Ordner und
prüft es statisch (Muster für Schadcode, Täuschung in den Metadaten). Nichts wird installiert oder ausgeführt.
Die Regeln der Art `capability-*` (das Paket "kann" ins Netz, Dateien lesen ...) bleiben aus: Das tun fast alle
normalen Bibliotheken; sie wären nur Lärm.

Einordnung (AP-SEC9c, AP-SEC9d; eine Quelle: Abschnitt `guarddog` in konfig/standard_einordnung.yaml):
  nur schwache Signale             -> Hinweis (nie Befund, nie "hoch")
  doppeldeutiges Signal            -> Befund (hoch); bei einem bekannten Paket nur Hinweis (auch seriöse Werkzeuge haben es)
  eindeutiges Signal               -> Befund (hoch), IMMER, auch bei bekannten Paketen mit Herkunftsnachweis
  Beleg (Widerspruch in den Daten) -> Befund (hoch), auch bei bekannten Paketen
  unbekannte Regel                 -> wie eindeutig (im Zweifel Befund)
Ein Herkunftsnachweis belegt die Herkunft, nicht die Harmlosigkeit (Ultralytics, Dezember 2024: Schadversionen aus dem
gekaperten eigenen Bau-Ablauf, mit Herkunftsnachweis, luden einen Krypto-Schürfer).
Bekanntes Paket: verbreitet oder lange gepflegt, Quell-Repo angegeben, genau diese Version belegt (siehe
`bekanntes_paket`). Gelesen werden nur GuardDogs eigene Liste der meistgenutzten Pakete und die Paketdaten von
pypi.org bzw. registry.npmjs.org, die GuardDog selbst auch abfragt.

Status je Repo wie bei den ASH-Werkzeugen: PASSED (gelaufen, nichts gefunden), FAILED (gelaufen, mit Fund),
FEHLER (nicht gelaufen), TEILWEISE (ein Teil der Pakete nicht prüfbar), SKIPPED (nichts zu tun, Grund dabei).
Nur Standardbibliothek (plus PyYAML, wenn vorhanden, für die Einstellung).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path
import fehlalarme as fehlalarme_liste
import sprache

WERKZEUG = "guarddog"
EINSTELLUNG = Path(__file__).resolve().parent.parent / "konfig" / "standard_einordnung.yaml"
# Ersatz, falls die Einstellung fehlt (dieselben schwachen Regeln wie in konfig/standard_einordnung.yaml).
SCHWACH_STANDARD = ("threat-runtime-system-info|threat-process-sysinfo|threat-runtime-environment-read|threat-filesystem-read|"
                    "threat-runtime-enumeration|threat-runtime-dynamic-loader|threat-runtime-obfuscation-log-suppress|"
                    "unclaimed_maintainer_email_domain|potentially_compromised_email_domain|bundled_binary").split("|")
BELEG_STANDARD = ["provenance_regression", "metadata_mismatch", "repository_integrity_mismatch", "deceptive_author"]
# Ersatz, falls die Einstellung fehlt: die doppeldeutigen Regeln (alle anderen zählen dann als eindeutig).
DOPPELDEUTIG_STANDARD = ("threat-process-spawn-silent|threat-process-hooks|threat-process-memory|threat-network-outbound-shady-links|"
                         "threat-runtime-obfuscation|threat-runtime-obfuscation-general|threat-runtime-obfuscation-unicode|"
                         "threat-setup-suspicious-imports|typosquatting").split("|")
# Nachtrag AP-SEC9d: Eine doppeldeutige Regel gilt als eindeutig, wenn der Code, den GuardDog zur gemeldeten Stelle
# mitliefert, eines dieser Muster enthält (Ersatz, falls die Einstellung fehlt; gleicher Inhalt wie `eindeutig_wenn`
# in konfig/standard_einordnung.yaml). Fehlt der Code, bleibt die Regel doppeldeutig.
EINDEUTIG_WENN_STANDARD = {"threat-process-memory": [
    {"name": "den Speicher eines anderen Prozesses (/proc/<pid>/mem oder /proc/<pid>/maps)",
     "muster": r"""/proc/(?!self/|thread-self/)[^/\s'"]+/(mem|maps)\b"""},
    {"name": "den Speicher eines anderen Prozesses (/proc/<pid>/mem oder /proc/<pid>/maps)",
     "muster": r"""/proc/['"]\s*\+[^\n]*/(mem|maps)\b"""},
    {"name": "den Speicher eines anderen Prozesses (/proc/<pid>/mem oder /proc/<pid>/maps)",
     "muster": r"""['"]/proc/?['"]\s*,(?!\s*['"](self|thread-self)['"])[^\n]*['"](mem|maps)['"]"""},
    {"name": "den Speicher eines anderen Prozesses (ReadProcessMemory)", "muster": r"\bReadProcessMemory\b"},
    {"name": "den Speicher eines anderen Prozesses (process_vm_readv)", "muster": r"\bprocess_vm_readv\b"}]}
BEKANNT_STANDARD = {"mindest_jahre": 2, "mindest_versionen": 50, "version_mindest_tage": 7,
                    "quell_repo_dienste": ["github.com", "gitlab.com", "codeberg.org", "bitbucket.org"]}
SCHWACH, EINDEUTIG, DOPPELDEUTIG, BELEG = "schwach", "eindeutig", "doppeldeutig", "beleg"
STARK = "stark"   # alte Klasse (AP-SEC9c), nur noch zum Lesen alter Einstellungen und Karten: zählt als eindeutig
MAX_PAKETE = 40          # mehr direkte Abhängigkeiten in einer Datei: übersprungen mit Grund (Laufzeit)
ZEITGRENZE = 1200        # Sekunden je Datei
AUSGELASSEN = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "build", "dist", "vendor", ".gradle",
               "site-packages", "Pods", ".tox", "test", "tests", "beispiele", "examples"}
# Regeln, die nur Fähigkeiten beschreiben (fast jede Bibliothek): aus. Gelesen aus `guarddog pypi verify --help`.
FAEHIGKEIT = re.compile(r"\bcapability-[a-z-]+")


def einstellung_laden(pfad: Path = EINSTELLUNG) -> dict:
    """Liest den Abschnitt `guarddog` der Standard-Einordnung: {"klasse": {regel: schwach|eindeutig|doppeldeutig|beleg},
    "begruendung": {regel: text}, "bekannt": {...Grenzen}}. Fehlt die Datei: eingebaute Liste (gleicher Inhalt)."""
    d = None
    try:
        import yaml  # noqa: PLC0415  (in der Umgebung von pruefen immer da)
        d = (yaml.safe_load(pfad.read_text(encoding="utf-8")) or {}).get("guarddog")
    except (ImportError, OSError):
        d = None
    if not d:
        return {"klasse": {**{r: SCHWACH for r in SCHWACH_STANDARD}, **{r: DOPPELDEUTIG for r in DOPPELDEUTIG_STANDARD},
                           **{r: BELEG for r in BELEG_STANDARD}},
                "begruendung": {}, "bekannt": dict(BEKANNT_STANDARD), "eindeutig_wenn": dict(EINDEUTIG_WENN_STANDARD)}
    klasse, grund, wenn = {}, {}, {}
    # Reihenfolge: eine Regel, die versehentlich in zwei Klassen steht, bekommt die strengere (spätere) Klasse.
    for k, ziel in ((SCHWACH, SCHWACH), (DOPPELDEUTIG, DOPPELDEUTIG), (STARK, EINDEUTIG), (EINDEUTIG, EINDEUTIG), (BELEG, BELEG)):
        for e in d.get(k) or []:
            klasse[str(e["regel"])] = ziel
            grund[str(e["regel"])] = str(e.get("begruendung") or "")
            if ziel == DOPPELDEUTIG and e.get("eindeutig_wenn"):
                wenn[str(e["regel"])] = [{"name": str(m["name"]), "muster": str(m["muster"])} for m in e["eindeutig_wenn"]]
    return {"klasse": klasse, "begruendung": grund, "bekannt": {**BEKANNT_STANDARD, **(d.get("bekanntes_paket") or {})},
            "eindeutig_wenn": wenn}


def klasse_von(regel: str, einst: dict) -> str:
    return einst["klasse"].get(regel, EINDEUTIG)   # unbekannte Regel (neue GuardDog-Version): im Zweifel eindeutig


def stelle_eindeutig(regel: str, treffer, einst: dict) -> str | None:
    """Nachtrag AP-SEC9d: Ausnahme für eine doppeldeutige Regel. Gibt den Grund zurück (Muster und Stelle), wenn der Code,
    den GuardDog zur gemeldeten Stelle mitliefert, ein Muster aus `eindeutig_wenn` enthält; sonst None. Liefert GuardDog
    keinen Code (Metadaten-Regel, älteres Format), bleibt die Regel doppeldeutig. Der Code wird nur durchsucht, nie
    ausgegeben."""
    muster = (einst.get("eindeutig_wenn") or {}).get(regel)
    if not muster or not isinstance(treffer, list):
        return None
    for t in treffer:
        code = t.get("code") if isinstance(t, dict) else None
        if not isinstance(code, str) or not code:
            continue
        for m in muster:
            if re.search(m["muster"], code):
                ort = str(t.get("location") or "").strip()
                return ausnahme_name(m["name"]) + (sprache.t("pakete.stelle", ort=ort) if ort else "")
    return None


def ausnahme_name(name: str) -> str:
    """Name einer Ausnahme (`eindeutig_wenn` in der Einstellung) in der gewählten Sprache: Die Einstellung trägt den deutschen
    Namen; steht er unter texte.pakete.ausnahme_namen, kommt der Text der gewählten Sprache, sonst der Name wie eingetragen."""
    if sprache.aktuell() == "de":
        return name
    for k, v in (sprache.roh("pakete.ausnahme_namen", "de") or {}).items():
        if v == name:
            return sprache.t(f"pakete.ausnahme_namen.{k}")
    return name


def signal_name(klasse: str) -> str:
    """„eindeutiges Signal“, „Beleg“ … bzw. „clear signal“, „evidence“."""
    return (sprache.roh("pakete.signal") or {}).get(klasse) or f"{klasse}es Signal"


def _quelle(oeko: str) -> str:
    return sprache.t("pakete.pypi" if oeko == "pypi" else "pakete.npm")


# ---------------------------------------------------------------- bekanntes Paket (AP-SEC9c Teil A2)

def top_liste(guarddog: Path | None, oeko: str) -> set:
    """GuardDogs eigene Liste der meistgenutzten Pakete (für die Tippfehler-Erkennung, liegt bei GuardDog)."""
    if guarddog is None:
        return set()
    venv = Path(guarddog).resolve().parent.parent
    for p in sorted(venv.glob(f"lib/python*/site-packages/guarddog/analyzer/metadata/resources/top_{oeko}_packages.json")):
        try:
            return {str(x).lower() for x in json.loads(p.read_text(encoding="utf-8")).get("packages") or []}
        except (OSError, ValueError):
            return set()
    return set()


def _zeit(s) -> dt.datetime | None:
    try:
        z = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return z if z.tzinfo else z.replace(tzinfo=dt.timezone.utc)


def _repo_dienst(urls: list, dienste: list) -> str | None:
    for u in urls:
        # Host/Besitzer/Repo irgendwo in der Adresse (https, git+https, git@host:… und ähnliche Formen)
        m = re.search(r"(?:www\.)?([a-z0-9.-]+)[/:]([\w.-]+)/([\w.-]+)", str(u or ""), re.I)
        if m and m.group(1).lower() in dienste:
            return f"{m.group(1).lower()}/{m.group(2)}/{re.sub(r'[.]git$', '', m.group(3))}"
    return None


def paketdaten_npm(daten: dict, version: str) -> dict:
    """Zieht aus dem Dokument von registry.npmjs.org nur, was die Regel braucht."""
    zeiten = daten.get("time") or {}
    v = (daten.get("versions") or {}).get(version) or {}
    repo = v.get("repository") or daten.get("repository")
    repo_url = repo.get("url") if isinstance(repo, dict) else repo
    return {"erste": zeiten.get("created"), "versionen": len(daten.get("versions") or {}), "version_zeit": zeiten.get(version),
            "repo_urls": [repo_url, v.get("homepage")], "nachweis": bool(((v.get("dist") or {}).get("attestations") or {}).get("provenance")),
            "zurueckgezogen": False, "gefunden": bool(v), "pruefsummen": pruefsummen_npm(v)}


def paketdaten_pypi(daten: dict, version: str, nachweis: bool | None = None) -> dict:
    """Zieht aus https://pypi.org/pypi/<name>/json nur, was die Regel braucht."""
    rel = daten.get("releases") or {}
    hochgeladen = [f.get("upload_time_iso_8601") or f.get("upload_time") for fs in rel.values() for f in fs or []]
    dateien = rel.get(version) or []
    info = daten.get("info") or {}
    urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
    return {"erste": min(hochgeladen) if hochgeladen else None, "versionen": sum(1 for fs in rel.values() if fs),
            "version_zeit": min((f.get("upload_time_iso_8601") or f.get("upload_time") for f in dateien), default=None),
            "repo_urls": urls, "nachweis": bool(nachweis), "zurueckgezogen": bool(dateien) and all(f.get("yanked") for f in dateien),
            "gefunden": bool(dateien)}


def bekannt_bewerten(name: str, oeko: str, version: str, pd: dict | None, top: set, grenzen: dict, jetzt: dt.datetime | None = None) -> dict:
    """Wendet die drei Bedingungen an. Gibt {"ja": bool, "text": Begründung in einem Satz} zurück (nie still)."""
    jetzt = jetzt or dt.datetime.now(dt.timezone.utc)
    if not pd or not pd.get("gefunden"):
        return {"ja": False, "text": sprache.t("pakete.nicht_lesbar", quelle=_quelle(oeko), name=name, version=version)}
    erste = _zeit(pd.get("erste")) if pd.get("erste") else None
    jahre = (jetzt - erste).days / 365.25 if erste else 0
    in_top = name.lower() in top
    lang = jahre >= grenzen["mindest_jahre"] and pd.get("versionen", 0) >= grenzen["mindest_versionen"]
    teile, fehlt = [], []
    if in_top:
        teile.append(sprache.t("pakete.in_top"))
    if lang:
        teile.append(sprache.t("pakete.lange", jahr=erste.year, versionen=pd["versionen"]))
    if not (in_top or lang):
        fehlt.append(sprache.t("pakete.nicht_lange", mindest_jahre=grenzen["mindest_jahre"], mindest_versionen=grenzen["mindest_versionen"],
                               jahre=f"{jahre:.1f}", versionen=pd.get("versionen", 0)))
    repo = _repo_dienst(pd.get("repo_urls") or [], [str(x).lower() for x in grenzen["quell_repo_dienste"]])
    if repo:
        teile.append(sprache.t("pakete.repo", repo=repo))
    else:
        fehlt.append(sprache.t("pakete.kein_repo", dienste=", ".join(grenzen["quell_repo_dienste"])))
    vz = _zeit(pd.get("version_zeit")) if pd.get("version_zeit") else None
    tage = (jetzt - vz).days if vz else None
    if pd.get("zurueckgezogen"):
        fehlt.append(sprache.t("pakete.zurueckgezogen", version=version))
    elif pd.get("nachweis"):
        teile.append(sprache.t("pakete.nachweis", version=version))
    elif tage is not None and tage >= grenzen["version_mindest_tage"]:
        teile.append(sprache.t("pakete.alt_genug", version=version, tage=tage))
    else:
        fehlt.append(sprache.t("pakete.zu_jung", version=version, grenze=grenzen["version_mindest_tage"],
                               alter=sprache.anz("pakete.tage", tage if tage is not None else "?")))
    if fehlt:
        return {"ja": False, "text": sprache.t("pakete.bekannt_nein", gruende="; ".join(fehlt))}
    return {"ja": True, "text": sprache.t("pakete.bekannt_ja", gruende=", ".join(teile))}


def _holen(url: str, accept: str = "application/json") -> dict | None:
    if not url.startswith(("https://pypi.org/", "https://registry.npmjs.org/")):   # nur die Dienste, die GuardDog selbst nutzt
        raise ValueError("nur PyPI und npm")
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "riegel-pruefwerkzeug"})
    try:
        with urllib.request.urlopen(req, timeout=60) as a:  # noqa: S310 (feste https-Dienste)
            return json.loads(a.read().decode("utf-8"))
    except (OSError, ValueError):
        return None


def paketdaten_holen(name: str, oeko: str, version: str, holen=_holen) -> dict | None:
    """Liest die öffentlichen Paketdaten (nur PyPI bzw. npm, wie GuardDog). None, wenn nicht lesbar."""
    if oeko == "npm":
        d = holen("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
        return paketdaten_npm(d, version) if d else None
    d = holen(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    if not d:
        return None
    pd = paketdaten_pypi(d, version)
    if pd.get("gefunden"):   # Herkunftsnachweis (PEP 740) steht nur in der einfachen Liste von PyPI
        s = holen(f"https://pypi.org/simple/{urllib.parse.quote(name)}/", "application/vnd.pypi.simple.v1+json") or {}
        dateien = [f for f in s.get("files") or [] if f"-{version}" in str(f.get("filename"))]
        pd["nachweis"] = bool(dateien) and all(f.get("provenance") for f in dateien)
    return pd


def pruefsummen_npm(v: dict) -> list:
    """Prüfsummen der Datei, die GuardDog bei npm lädt (`dist.tarball`): integrity (meist sha512) und shasum (sha1)."""
    dist = (v or {}).get("dist") or {}
    out = []
    for x in (str(dist.get("integrity") or "").split(), [f"sha1:{dist['shasum']}" if dist.get("shasum") else ""]):
        out += [fehlalarme_liste.pruefsumme_norm(y) for y in x if y]
    return [y for y in out if y]


# Endungen, die GuardDog als Archiv liest (guarddog.utils.archives.is_supported_archive, Version 3.2.0)
GD_ENDUNGEN = (".bz2", ".bzip2", ".gz", ".gzip", ".tgz", ".xz", ".zip", ".whl", ".egg")


def pruefsummen_pypi(daten: dict, version: str) -> list:
    """Prüfsumme der Datei, die GuardDog bei PyPI lädt: die erste Datei der Version mit einer Archiv-Endung, in der Reihenfolge von
    https://pypi.org/pypi/<name>/json (so wählt auch GuardDog). Leer, wenn es keine gibt oder PyPI keine Summe nennt."""
    for f in (daten.get("releases") or {}).get(version) or []:
        if str(f.get("filename") or "").endswith(GD_ENDUNGEN):
            d = (f.get("digests") or {}).get("sha256") or ""
            return [fehlalarme_liste.pruefsumme_norm("sha256:" + d)] if d else []
    return []


def pruefsummen_holen(name: str, oeko: str, version: str, holen=None) -> list:
    """Prüfsummen der Datei, die GuardDog prüft (nur PyPI bzw. npm, eine Abfrage). Leer, wenn nicht lesbar."""
    holen = holen or _holen
    if oeko == "npm":
        d = holen("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
        return pruefsummen_npm(((d or {}).get("versions") or {}).get(version) or {})
    d = holen(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    return pruefsummen_pypi(d, version) if d else []


def dateien_finden(wurzel: Path, auslassen=()) -> list:
    """Gibt [(oekosystem, relativer Pfad)] zurück: requirements*.txt (pypi) und package.json (npm).
    ``auslassen`` (AP-SEC14b Teil C): Ordner (relativ zur Wurzel), die nicht durchsucht werden."""
    out = []
    raus = {str(a).strip("/") for a in auslassen or () if str(a).strip("/")}
    for ordner, unter, dateien in os.walk(wurzel):
        rel_ordner = Path(ordner).relative_to(wurzel).as_posix()
        unter[:] = sorted(u for u in unter if u not in AUSGELASSEN and not u.startswith(".")
                          and (u if rel_ordner == "." else f"{rel_ordner}/{u}") not in raus)
        for d in sorted(dateien):
            p = Path(ordner) / d
            rel = p.relative_to(wurzel).as_posix()
            if re.fullmatch(r"requirements[\w.-]*\.txt", d):
                out.append(("pypi", rel))
            elif d == "package.json":
                out.append(("npm", rel))
    return out


def anzahl_pakete(pfad: Path, oeko: str) -> int:
    """Zahl der direkt genannten Pakete (ohne Kommentare, Optionen, Verweise auf andere Dateien)."""
    try:
        text = pfad.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    if oeko == "npm":
        try:
            d = json.loads(text)
        except ValueError:
            return 0
        return sum(len(d.get(k) or {}) for k in ("dependencies", "devDependencies", "optionalDependencies"))
    n = 0
    for z in text.splitlines():
        z = z.split("#", 1)[0].strip()
        if z and not z.startswith("-") and not re.match(r"^(git\+|https?://|\.|/)", z):
            n += 1
    return n


def regeln_aus(guarddog: str, env: dict) -> list:
    try:
        h = subprocess.run([guarddog, "pypi", "verify", "--help"], capture_output=True, text=True, env=env, timeout=120).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return sorted(set(FAEHIGKEIT.findall(h)))


AUSSCHNITT_MAX = 120    # Zeichen je Ausschnitt (AP-SEC14a Teil A)


def ausschnitt_kurz(code, treffer="", grenze: int = AUSSCHNITT_MAX) -> str:
    """Kurzer Ausschnitt zur Fundstelle: Zeilenumbrüche und Mehrfach-Leerzeichen weg, höchstens `grenze` Zeichen. Ist der Code länger,
    wird um die Trefferstelle herum gekürzt (Auslassung mit …)."""
    t = " ".join(str(code or "").split())
    if len(t) <= grenze:
        return t
    m = " ".join(str(treffer or "").split())
    i = t.find(m) if m else -1
    innen = grenze - 2   # Platz für je ein … am Rand
    if i < 0:
        return t[:grenze - 1].rstrip() + "…"
    start = max(0, min(i - (innen - len(m)) // 2, len(t) - innen))
    stueck = t[start:start + innen].strip()
    return ("…" if start > 0 else "") + stueck + ("…" if start + innen < len(t) else "")


def stellen_aus(treffer) -> list:
    """Fundstellen einer Regel aus der GuardDog-Ausgabe: [{"datei", "zeile", "ausschnitt"}], ohne doppelte Stellen. Regeln ohne Datei
    (Metadaten) und Ausgaben in einem anderen Format ergeben eine leere Liste."""
    out, gesehen = [], set()
    if not isinstance(treffer, list):
        return out
    for t in treffer:
        ort = str(t.get("location") or "").strip() if isinstance(t, dict) else ""
        if not ort:
            continue
        datei, _, z = ort.rpartition(":")
        if not datei or not z.isdigit():
            datei, z = ort, ""
        if (datei, z) in gesehen:
            continue
        gesehen.add((datei, z))
        out.append({"datei": datei, "zeile": int(z) if z else None, "ausschnitt": ausschnitt_kurz(t.get("code"), t.get("match"))})
    return out


def stelle_text(s: dict) -> str:
    return f"{s['datei']}:{s['zeile']}" if s.get("zeile") else str(s["datei"])


def ergebnis_lesen(daten, rel: str, repo: str, oeko: str, einst: dict | None = None, bekannt=None,
                   fehlalarme: list | None = None, pruefsumme=None) -> tuple:
    """Übersetzt die JSON-Ausgabe von `guarddog <oeko> verify` in Funde. Gibt (funde, fehler, n_pakete) zurück.

    Je Paket mit Treffern: nur schwache Signale -> "hinweis"; ein Beleg oder ein eindeutiges Signal -> immer "hoch";
    ein doppeldeutiges Signal -> "hoch", außer `bekannt(name, version)` sagt {"ja": True} (dann "hinweis").
    Bei eindeutigen Signalen wird `bekannt` trotzdem gefragt: nur für den passenden Text, nie für die Schwere.
    Jeder Fund trägt Klasse und Begründung mit.

    AP-SEC14a: Jeder Fund trägt außerdem `stellen_im_paket` (Datei, Zeile, kurzer Ausschnitt). `fehlalarme` ist die Liste bekannter
    Fehlalarme (fehlalarme.laden), `pruefsumme(name, version)` gibt die Prüfsummen der Datei zurück, die GuardDog prüft (wird nur
    gefragt, wenn die Liste einen Eintrag für dieses Paket hat). Passt ein Eintrag genau, bekommen alle Funde des Pakets
    `bekannter_fehlalarm`; weicht er ab, bekommen sie `neu_pruefen_fertig` und `fehlalarm_abweichung`."""
    einst = einst or einstellung_laden()
    funde, fehler = [], []
    if not isinstance(daten, list):
        return [], [sprache.t("pakete.ausgabe_nicht_lesbar")], 0
    for e in daten:
        name, version = str(e.get("dependency") or "?"), str(e.get("version") or "")
        r = e.get("result") or {}
        if r.get("errors"):
            fehler.append(f"{name}: " + ", ".join(sorted(r["errors"]))[:120])
        treffer = sorted(k for k, v in (r.get("results") or {}).items() if v)
        if not (r.get("issues") and treffer):
            continue
        klassen = {x: klasse_von(x, einst) for x in treffer}
        ausnahme = {}
        for x in treffer:   # Nachtrag AP-SEC9d: fremder Prozessspeicher an der gemeldeten Stelle = eindeutig
            if klassen[x] == DOPPELDEUTIG:
                g = stelle_eindeutig(x, r["results"][x], einst)
                if g:
                    klassen[x], ausnahme[x] = EINDEUTIG, g
        info = None
        if BELEG in klassen.values():
            schwere = "hoch"
        elif EINDEUTIG in klassen.values():
            # AP-SEC9d: nie herabstufen, auch nicht bei einem bekannten Paket mit Herkunftsnachweis
            info = bekannt(name, version) if bekannt else {"ja": False, "text": sprache.t("pakete.bekannt_nicht_geprueft")}
            schwere = "hoch"
        elif DOPPELDEUTIG in klassen.values():
            info = bekannt(name, version) if bekannt else {"ja": False, "text": sprache.t("pakete.bekannt_nicht_geprueft")}
            schwere = "hinweis" if info.get("ja") else "hoch"
        else:
            schwere = "hinweis"   # nur schwache Signale: auch viele seriöse Bibliotheken
        stellen = {x: stellen_aus(r["results"][x]) for x in treffer}
        fa = {"art": "keiner"}
        if fehlalarme and fehlalarme_liste.kandidaten(fehlalarme, oeko, name):
            summen = pruefsumme(name, version) if pruefsumme else []
            fa = fehlalarme_liste.bewerten(fehlalarme, oeko, name, version, summen,
                                           {x: [stelle_text(s) for s in stellen[x]] for x in treffer})
        for regel in treffer:
            f = {"repo": repo, "werkzeug": WERKZEUG, "regel": regel, "datei": rel, "zeile": None, "zeile_ende": None,
                 "schwere": schwere, "paket": name, "version": version, "festgelegt": None, "behoben_ab": None,
                 "signal": klassen[regel], "stellen_im_paket": stellen[regel],
                 "text": sprache.t("pakete.fund_text", regel=regel, name=name, version=version, oeko=oeko, signal=signal_name(klassen[regel]))}
            if regel in ausnahme:
                f["ausnahme"] = ausnahme[regel]
                f["text"] += sprache.t("pakete.fund_ausnahme", was=ausnahme[regel])
            if info is not None:
                f["bekannt"] = info
            if fa["art"] == "bekannt":
                e = fa["eintrag"]
                f["bekannter_fehlalarm"] = {"id": e["id"], "begruendung": e["begruendung"], "geprueft": e["geprueft"], "pruefer": e["pruefer"]}
            elif fa["art"] == "abweichend":
                f["neu_pruefen_fertig"] = fehlalarme_liste.hinweis_abweichend(fa["gruende"])
                f["fehlalarm_abweichung"] = {"id": fa["eintrag"]["id"], "gruende": fa["gruende"]}
            funde.append(f)
    return funde, fehler, len(daten)


def laufen(guarddog: Path, repos: list, env: dict, meldung=print, holen=None, fehlalarme: list | None = None) -> dict:
    """Prüft je Repo die direkten Abhängigkeiten. Gibt {"status": {repo: S}, "grund": {repo: text}, "funde", "zeilen", "fehler"}.
    `holen` (nur für Tests): Ersatz für den Abruf der Paketdaten von PyPI bzw. npm.
    `fehlalarme` (AP-SEC14a): Liste bekannter Fehlalarme; ohne Angabe wird konfig/bekannte_fehlalarme.yaml gelesen."""
    erg = {"status": {}, "grund": {}, "funde": [], "zeilen": [], "fehler": []}
    einst = einstellung_laden()
    gemerkt: dict = {}
    summen_gemerkt: dict = {}
    if fehlalarme is None:
        try:
            fehlalarme = fehlalarme_liste.laden()
        except fehlalarme_liste.ListenFehler as e:   # nie still: ohne Liste gilt jeder Fund normal, der Grund steht im Lauf
            fehlalarme = []
            erg["fehler"].append(str(e))
            meldung(str(e))

    def pruefsumme_fuer(oeko):
        def holen_summen(name, version):
            k = (oeko, name.lower(), version)
            if k not in summen_gemerkt:
                summen_gemerkt[k] = pruefsummen_holen(name, oeko, version, holen)
            return summen_gemerkt[k]
        return holen_summen

    def bekannt_fuer(oeko):
        top = top_liste(guarddog, oeko)

        def pruefen(name, version):
            k = (oeko, name.lower(), version)
            if k not in gemerkt:
                pd = paketdaten_holen(name, oeko, version, holen or _holen)
                gemerkt[k] = bekannt_bewerten(name, oeko, version, pd, top, einst["bekannt"])
                meldung(f"    {name} {version}: {gemerkt[k]['text']}")
            return gemerkt[k]
        return pruefen
    if not guarddog.exists():
        for r in repos:
            if r.get("ok"):
                erg["status"][r["name"]] = "FEHLER"
                erg["grund"][r["name"]] = sprache.t("pakete.nicht_installiert")
        return erg
    aus = regeln_aus(str(guarddog), env)
    for r in repos:
        if not r.get("ok"):
            continue
        name, wurzel = r["name"], Path(r["pfad"])
        dateien = dateien_finden(wurzel, r.get("abhaengigkeiten_auslassen") or [])
        if not dateien:
            erg["status"][name] = "SKIPPED"
            erg["grund"][name] = sprache.t("pakete.keine_paketdatei")
            continue
        gross = [(o, d, anzahl_pakete(wurzel / d, o)) for o, d in dateien]
        zu_gross = [(o, d, n) for o, d, n in gross if n > MAX_PAKETE]
        laufen_auf = [(o, d, n) for o, d, n in gross if 0 < n <= MAX_PAKETE]
        st, gruende = [], []
        for o, d, n in zu_gross:
            gruende.append(sprache.t("pakete.zu_viele", datei=d, n=n, grenze=MAX_PAKETE))
        for o, d, n in laufen_auf:
            meldung(sprache.t("pakete.meldung_lauf", n=n, repo=name, datei=d, quelle=_quelle(o)))
            cmd = [str(guarddog), "--log-level", "error", o, "verify", (wurzel / d).name, "--output-format", "json"]
            for x in aus:
                cmd += ["-x", x]
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=str((wurzel / d).parent), timeout=ZEITGRENZE)
                daten = json.loads(p.stdout) if p.stdout.strip() else None
            except subprocess.TimeoutExpired:
                st.append("FEHLER")
                gruende.append(sprache.t("pakete.zeitgrenze", datei=d, minuten=ZEITGRENZE // 60))
                continue
            except (OSError, ValueError):
                st.append("FEHLER")
                gruende.append(sprache.t("pakete.keine_antwort", datei=d))
                continue
            funde, fehler, n_lauf = ergebnis_lesen(daten, d, name, o, einst, bekannt_fuer(o), fehlalarme, pruefsumme_fuer(o))
            erg["funde"] += funde
            if fehler and n_lauf and len(fehler) >= n_lauf:
                st.append("FEHLER")
                gruende.append(sprache.t("pakete.kein_paket_pruefbar", datei=d, fehler="; ".join(fehler[:3])))
            elif fehler:   # ein Teil der Pakete nicht prüfbar: nie still, zählt als ausgefallen
                st.append("TEILWEISE")
                gruende.append(sprache.t("pakete.teils_pruefbar", datei=d, fehler_n=len(fehler), n=n_lauf, fehler="; ".join(fehler[:3])))
            else:
                st.append("FAILED" if funde else "PASSED")
            erg["zeilen"].append((name, d, sprache.t("pakete.zeile", n=n_lauf, treffer=len({f["paket"] for f in funde}),
                                                     befund=len({f["paket"] for f in funde if f["schwere"] != "hinweis"}))))
        if not st:
            erg["status"][name] = "SKIPPED"
        elif "FEHLER" in st:
            erg["status"][name] = "FEHLER"
        elif "TEILWEISE" in st:
            erg["status"][name] = "TEILWEISE"
        else:
            erg["status"][name] = "FAILED" if "FAILED" in st else "PASSED"
        if gruende:
            erg["grund"][name] = "; ".join(gruende)
    return erg
