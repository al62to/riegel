# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""iPhone-Pruefung (Teil von werkzeuge/pruefen, Option --teile app), nur bei geaendertem Release.

Eingabe ist ein vorhandenes Xcode-Archiv (release_ios.archiv in der Einstellungsdatei). Es wird NIE gebaut,
nichts signiert, nichts hochgeladen, am Archiv nichts veraendert (nur gelesen und als Kopie nach roh/).

Ablauf:
 1. Fingerabdruck der .app (SHA-256 ueber alle Dateien, Pfad und Inhalt) gegen
    berichte/<projekt>/ios_fingerabdruck.json. Gleich: nichts weiter, "unveraendert seit <Datum>".
 2. .app als Kopie nach roh/, als unsignierte .ipa verpacken (Payload/<Name>.app), Betterleaks ueber die .app
    (Schwaerzung 100 Prozent, nur Regel, Datei, Zeile).
 3. Eigene Pruefungen (ohne Netz, ohne Modell): Info.plist (App Transport Security, URL-Schemata,
    Berechtigungstexte), Entitlements, Datenschutz-Manifest PrivacyInfo.xcprivacy, eingebettete Bibliotheken.
 4. MobSF im Container OHNE Netz (wie plugins/app/pruefung_app.py, dieselbe Docker-Klasse).
 5. Neuer Fingerabdruck erst nach vollstaendigem Lauf.

Funde bekommen repo = "app:ios", damit sie neben den Android-Funden ("app:bundle") laufen.
Nutzertexte aus der Sprachdatei (Abschnitt texte.ios, gemeinsame Zeilen aus texte.app); Kennwerte bleiben.
Dieser Code enthaelt keine Projektdaten.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import secrets
import shutil
import stat
import subprocess
import time
import zipfile
from pathlib import Path

import pruefung_app as pa
import sprache   # pruefung_app legt werkzeuge/ in den Suchpfad

HIER = Path(__file__).resolve().parent
REPO = "app:ios"
SCHWERE_MOBSF = {"high": "mittel", "warning": "niedrig"}
# Datenschutz-Manifest: Kategorien, fuer die Apple einen Grund (Reason) verlangt.
KATEGORIEN = {
    "NSPrivacyAccessedAPICategoryFileTimestamp", "NSPrivacyAccessedAPICategorySystemBootTime",
    "NSPrivacyAccessedAPICategoryDiskSpace", "NSPrivacyAccessedAPICategoryActiveKeyboards",
    "NSPrivacyAccessedAPICategoryUserDefaults",
}
GRUND = re.compile(r"^[A-Z0-9]{1,4}\.[0-9]{1,3}$")        # zum Beispiel CA92.1, E174.1
# Berechtigungsschluessel, die besonders genau hingeschaut werden (nur Hinweis, nie Befund).
HEIKEL = {"NSLocationAlwaysAndWhenInUseUsageDescription", "NSLocationAlwaysUsageDescription",
          "NSContactsUsageDescription", "NSMicrophoneUsageDescription", "NSUserTrackingUsageDescription",
          "NSPhotoLibraryUsageDescription", "NSHealthShareUsageDescription", "NSCalendarsUsageDescription"}


def _t(schluessel: str, /, **werte) -> str:
    return sprache.t("ios." + schluessel, **werte)


def _anz(schluessel: str, n: int, /, **werte) -> str:
    return sprache.anz("ios." + schluessel, n, **werte)


def _fund(werkzeug, regel, datei, zeile, schwere, text) -> dict:
    return {"repo": REPO, "werkzeug": werkzeug, "regel": regel, "datei": datei, "zeile": zeile, "schwere": schwere,
            "text": pa.schwaerzen(text), "paket": None, "version": None, "festgelegt": None, "behoben_ab": None}


# ---------------------------------------------------------------- Info.plist

def info_plist_pruefen(info: dict) -> tuple:
    """Gibt (funde, zeilen). Funde: dict(regel, datei, schwere, text). Nur Namen und Zahlen, nie Werte von Schluesseln."""
    funde, zeilen = [], []
    datei = "Info.plist"

    ats = info.get("NSAppTransportSecurity")
    if not isinstance(ats, dict) or not ats:
        zeilen.append((_t("z_ats"), _t("ats_standard")))
    else:
        teile = []
        if ats.get("NSAllowsArbitraryLoads") is True:
            funde.append({"regel": "ats-alles-erlaubt", "datei": datei, "schwere": "mittel",
                          "text": _t("ats_alles")})
            teile.append(_t("teil_alles"))
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            funde.append({"regel": "ats-webinhalt", "datei": datei, "schwere": "niedrig",
                          "text": _t("ats_web")})
            teile.append(_t("teil_web"))
        if ats.get("NSAllowsLocalNetworking") is True:
            teile.append(_t("teil_lokal"))
        doms = ats.get("NSExceptionDomains")
        if isinstance(doms, dict):
            for name, ausn in sorted(doms.items()):
                if isinstance(ausn, dict) and ausn.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                    funde.append({"regel": "ats-ausnahme-http", "datei": datei, "schwere": "niedrig",
                                  "text": _t("ats_http", name=name)})
            teile.append(_anz("teil_domains", len(doms)))
        zeilen.append((_t("z_ats"), _t("ats_ausnahmen", liste=", ".join(teile) or _t("ats_ohne_wirkung"))))

    schemata = []
    for t in info.get("CFBundleURLTypes") or []:
        if isinstance(t, dict):
            schemata += [str(s) for s in t.get("CFBundleURLSchemes") or []]
    if schemata:
        funde.append({"regel": "url-schema-eigen", "datei": datei, "schwere": "hinweis",
                      "text": _t("url_schema", liste=", ".join(sorted(set(schemata))))})
    zeilen.append((_t("z_schemata"), ", ".join(sorted(set(schemata))) if schemata else _t("keine_eigenen")))
    q = [str(s) for s in info.get("LSApplicationQueriesSchemes") or []]
    zeilen.append((_t("z_fremde_schemata"), ", ".join(q) if q else _t("keine")))

    berech = {k: v for k, v in info.items() if re.fullmatch(r"NS[A-Za-z]+UsageDescription", str(k))}
    for k, v in sorted(berech.items()):
        text = str(v or "").strip()
        if len(text) < 15:
            funde.append({"regel": "berechtigungstext-leer", "datei": datei, "schwere": "niedrig",
                          "text": _t("text_kurz", k=k)})
        if k in HEIKEL:
            funde.append({"regel": "berechtigung-heikel", "datei": datei, "schwere": "hinweis",
                          "text": _t("heikel", k=k)})
    zeilen.append((_t("z_berechtigungstexte"), f"{len(berech)}: " + (", ".join(sorted(berech)) or _t("keine"))))
    if "NSUserTrackingUsageDescription" in info:
        zeilen.append((_t("z_tracking"), _t("tracking_text")))
    hg = [str(x) for x in info.get("UIBackgroundModes") or []]
    zeilen.append((_t("z_hintergrund"), ", ".join(hg) if hg else _t("keine")))
    if "ITSAppUsesNonExemptEncryption" in info:
        zeilen.append((_t("z_export"), _t("export_wert", ja_nein=_t("ja") if info["ITSAppUsesNonExemptEncryption"] else _t("nein"))))
    mo = str(info.get("MinimumOSVersion") or "?")
    zeilen.append((_t("z_min_ios"), mo))
    return funde, zeilen


# ---------------------------------------------------------------- Entitlements

def entitlements_pruefen(ent: dict | None) -> tuple:
    funde, zeilen = [], []
    datei = "Entitlements"
    if not isinstance(ent, dict):
        zeilen.append((_t("z_entitlements"), _t("ent_nicht_lesbar")))
        return funde, zeilen
    if ent.get("get-task-allow") is True:
        funde.append({"regel": "entitlement-get-task-allow", "datei": datei, "schwere": "hoch",
                      "text": _t("get_task_allow")})
    if str(ent.get("aps-environment") or "") == "development":
        funde.append({"regel": "entitlement-push-entwicklung", "datei": datei, "schwere": "mittel",
                      "text": _t("push_entwicklung")})
    for gruppe in ent.get("keychain-access-groups") or []:
        if str(gruppe).endswith("*"):
            funde.append({"regel": "entitlement-keychain-wildcard", "datei": datei, "schwere": "niedrig",
                          "text": _t("keychain_wildcard")})
    doms = [str(d) for d in ent.get("com.apple.developer.associated-domains") or []]
    for d in doms:
        if "*" in d:
            funde.append({"regel": "entitlement-domain-wildcard", "datei": datei, "schwere": "niedrig",
                          "text": _t("domain_wildcard")})
    namen = sorted(str(k) for k in ent)
    zeilen.append((_t("z_entitlements"), f"{len(namen)}: " + (", ".join(namen) or _t("keine"))))
    zeilen.append((_t("z_domains"), ", ".join(doms) if doms else _t("keine")))
    return funde, zeilen


# ---------------------------------------------------------------- Datenschutz-Manifest

def datenschutz_manifest_pruefen(manifest: dict | None) -> tuple:
    funde, zeilen = [], []
    datei = "PrivacyInfo.xcprivacy"
    if not isinstance(manifest, dict):
        funde.append({"regel": "datenschutz-manifest-fehlt", "datei": datei, "schwere": "mittel",
                      "text": _t("ds_fehlt")})
        zeilen.append((_t("z_ds"), _t("nicht_vorhanden")))
        return funde, zeilen
    tracking = manifest.get("NSPrivacyTracking") is True
    domains = [str(d) for d in manifest.get("NSPrivacyTrackingDomains") or []]
    erhoben = manifest.get("NSPrivacyCollectedDataTypes") or []
    api = manifest.get("NSPrivacyAccessedAPITypes") or []
    if tracking and not domains:
        funde.append({"regel": "datenschutz-tracking-ohne-domains", "datei": datei, "schwere": "niedrig",
                      "text": _t("tracking_ohne_domains")})
    if domains and not tracking:
        funde.append({"regel": "datenschutz-domains-ohne-tracking", "datei": datei, "schwere": "niedrig",
                      "text": _t("domains_ohne_tracking")})
    kategorien = []
    for eintrag in api if isinstance(api, list) else []:
        kat = str((eintrag or {}).get("NSPrivacyAccessedAPIType") or "")
        gruende = [str(g) for g in (eintrag or {}).get("NSPrivacyAccessedAPITypeReasons") or []]
        kategorien.append(kat.replace("NSPrivacyAccessedAPICategory", ""))
        if kat not in KATEGORIEN:
            funde.append({"regel": "datenschutz-kategorie-unbekannt", "datei": datei, "schwere": "niedrig",
                          "text": _t("kategorie_unbekannt")})
        if not gruende:
            funde.append({"regel": "datenschutz-grund-fehlt", "datei": datei, "schwere": "mittel",
                          "text": _t("grund_fehlt", kat=kat)})
        for g in gruende:
            if not GRUND.match(g):
                funde.append({"regel": "datenschutz-grund-form", "datei": datei, "schwere": "niedrig",
                              "text": _t("grund_form", kat=kat)})
    zeilen.append((_t("z_ds"), _t("ds_wert", ja_nein=_t("ja") if tracking else _t("nein"), domains=len(domains),
                                  typen=len(erhoben) if isinstance(erhoben, list) else '?')))
    zeilen.append((_t("z_systemfunktionen"), ", ".join(sorted(kategorien)) or _t("keine")))
    return funde, zeilen


# ---------------------------------------------------------------- Bibliotheken

def bibliotheken_lesen(app: Path) -> list:
    """Frameworks und Bibliotheken im Bundle als (Name, Version). Statisch eingebundene stehen nicht darin."""
    out = []
    fw = app / "Frameworks"
    if fw.is_dir():
        for p in sorted(fw.iterdir()):
            if p.suffix == ".framework":
                ver = "?"
                try:
                    d = plistlib.loads((p / "Info.plist").read_bytes())
                    ver = str(d.get("CFBundleShortVersionString") or d.get("CFBundleVersion") or "?")
                except (OSError, ValueError, plistlib.InvalidFileException):
                    pass
                out.append((p.stem, ver))
            elif p.suffix == ".dylib":
                out.append((p.stem, "?"))
    return out


# ---------------------------------------------------------------- Fingerabdruck und Verpacken

def app_fingerabdruck(app: Path) -> str:
    """SHA-256 ueber Pfad und Inhalt aller Dateien der .app (Links zaehlen mit ihrem Ziel-Text)."""
    h = hashlib.sha256()
    for p in sorted(app.rglob("*")):
        rel = p.relative_to(app).as_posix()
        if p.is_symlink():
            h.update(b"L" + rel.encode() + b"\0" + os.readlink(p).encode() + b"\0")
        elif p.is_file():
            h.update(b"F" + rel.encode() + b"\0")
            with open(p, "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""):
                    h.update(b)
    return h.hexdigest()


def ipa_verpacken(app: Path, ziel: Path) -> int:
    """Packt <name>.app als Payload/<name>.app in eine .ipa. Nichts wird signiert. Gibt die Dateizahl zurueck."""
    n = 0
    with zipfile.ZipFile(ziel, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(app.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            arc = "Payload/" + app.name + "/" + p.relative_to(app).as_posix()
            info = zipfile.ZipInfo(arc, date_time=(2000, 1, 1, 0, 0, 0))
            info.external_attr = (stat.S_IMODE(p.stat().st_mode) | stat.S_IFREG) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as f:
                z.writestr(info, f.read())
            n += 1
    return n


# MobSF-Meldungen, die bei einem Archiv vor dem Export normal sind: fehlende Signatur und (erst Apple verschlüsselt) nicht
# verschlüsseltes Programm. Bei unsigniertem Archiv nur als Hinweis "ios-signatur-archiv" (AP-SEC12b Teil A).
ARCHIV_NORMAL = re.compile(r"code.?sign|signature|signatur|macho-encrypted|not encrypted", re.I)
IPA_HOECHSTENS = 4 * 1024 ** 3


def ist_signiert(app: Path) -> bool:
    """Signiert heißt hier: die .app hat _CodeSignature/CodeResources (Xcode-Export, TestFlight, App Store)."""
    return (app / "_CodeSignature" / "CodeResources").is_file()


def ipa_entpacken(ipa: Path, ziel: Path) -> Path:
    """Entpackt nur Payload/<Name>.app aus einer .ipa nach ziel/ und gibt den Pfad der .app zurück.
    Schutz: keine absoluten Pfade, kein "..", keine Links, höchstens 4 GB entpackt. ValueError bei allem anderen."""
    if ziel.exists():
        shutil.rmtree(ziel)
    ziel.mkdir(parents=True)
    os.chmod(ziel, 0o700)
    with zipfile.ZipFile(ipa) as z:
        namen = {n.split("/")[1] for n in z.namelist() if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")}
        if len(namen) != 1:
            raise ValueError(_t("ipa_ohne_app"))
        app_name = namen.pop()
        summe = 0
        for info in z.infolist():
            n = info.filename
            if not n.startswith(f"Payload/{app_name}/") or n.endswith("/"):
                continue
            teile = n.split("/")
            if n.startswith("/") or ".." in teile or "\\" in n:
                raise ValueError(_t("ipa_pfad", pfad=n[:80]))
            if stat.S_ISLNK(info.external_attr >> 16):
                continue
            summe += info.file_size
            if summe > IPA_HOECHSTENS:
                raise ValueError(_t("ipa_zu_gross"))
            ausgabe = ziel.joinpath(*teile[1:])
            ausgabe.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as q, open(ausgabe, "wb") as f:
                shutil.copyfileobj(q, f)
    return ziel / app_name


def kopieren(quelle: Path, ziel: Path) -> None:
    """Kopie ohne Links, die aus dem Ordner herauszeigen."""
    shutil.copytree(quelle, ziel, symlinks=True)


# ---------------------------------------------------------------- MobSF-Bericht (iOS)

def mobsf_uebersetzen_ios(r: dict) -> tuple:
    """Gibt (funde, zeilen). Nur Warn-Meldungen mit Schwere hoch oder Warnung; Werte (secrets, urls ...) nie gelesen."""
    funde, zeilen = [], []

    def aufnehmen(praefix, quelle, datei):
        liste = quelle
        if isinstance(quelle, dict):
            liste = []
            for k, v in quelle.items():
                if isinstance(v, dict):
                    liste.append({**v, "issue": v.get("issue") or v.get("title") or v.get("description") or k, "rule": k})
                elif isinstance(v, list):
                    liste += [x for x in v if isinstance(x, dict)]
        for f in liste or []:
            if not isinstance(f, dict):
                continue
            s = SCHWERE_MOBSF.get(str(f.get("severity") or "").lower())
            if not s:
                continue
            text = pa.schwaerzen(f.get("issue") or f.get("title") or f.get("description") or "")
            if not text:
                continue
            slug = re.sub(r"[^a-z0-9]+", "-", str(f.get("rule") or text).lower())[:40].strip("-") or "meldung"
            funde.append({"regel": f"{praefix}-{slug}", "datei": datei, "schwere": s, "text": text[:240]})

    ats = r.get("ats_analysis") or {}
    aufnehmen("ats", ats.get("ats_findings") if isinstance(ats, dict) else ats, "Info.plist")
    aufnehmen("binaer", r.get("binary_analysis"), "Hauptprogramm")
    aufnehmen("macho", r.get("macho_analysis"), "Hauptprogramm")

    def wert(k):
        v = r.get(k)
        return pa.schwaerzen(v) if v not in (None, "") else "?"

    zeilen.append((pa._t("z_app"), _t("z_app_wert", name=wert('app_name'), id=wert('bundle_id'), version=wert('app_version'),
                                      min=wert('min_os_version'))))
    perm = r.get("permissions") or r.get("app_permissions") or {}
    zeilen.append((_t("z_berechtigungen_mobsf"), str(len(perm)) if isinstance(perm, (dict, list)) else "?"))
    tr = r.get("trackers") or {}
    tr_liste = (tr.get("trackers") if isinstance(tr, dict) else tr) or []
    namen = sorted({pa.schwaerzen(t.get("name")) for t in tr_liste if isinstance(t, dict)})
    zeilen.append((pa._t("z_tracker"), ", ".join(namen) if namen else pa._t("keine_erkannt")))
    bib = r.get("libraries")
    zeilen.append((_t("z_bibliotheken_mobsf"), str(len(bib)) if isinstance(bib, list) else "?"))
    geheim = r.get("secrets")
    zeilen.append((pa._t("z_geheimnisse"), str(len(geheim)) if isinstance(geheim, list) else "?"))
    score = (r.get("appsec") or {}).get("security_score") if isinstance(r.get("appsec"), dict) else None
    if score is not None:
        zeilen.append((pa._t("z_score"), str(score)))
    zeilen.append((_t("z_manifest_binaer"), pa._anz("meldungen_hoch_warnung", len(funde))))
    return funde, zeilen


# ---------------------------------------------------------------- Zusammenfuehren mit dem Android-Ergebnis

def zusammenfuehren(a: dict | None, i: dict) -> dict:
    """Fuegt das iPhone-Ergebnis in das Android-Ergebnis (gleiche Form wie pruefung_app.pruefen)."""
    if a is None:
        return i
    erg = {"uebersprungen": None, "unveraendert_seit": None, "funde": a["funde"] + i["funde"],
           "status": {**a["status"], **i["status"]},
           "zeilen": list(a["zeilen"]) + [("iPhone: " + p, e) for p, e in i["zeilen"]],
           "fehler": a["fehler"] + i["fehler"], "aufraeumen": a["aufraeumen"] + i["aufraeumen"],
           "werkzeuge": a["werkzeuge"] + i["werkzeuge"]}
    if a.get("uebersprungen") and i.get("uebersprungen"):
        erg["uebersprungen"] = "Android: " + a["uebersprungen"] + " iPhone: " + i["uebersprungen"]
        if a.get("unveraendert_seit") and i.get("unveraendert_seit"):
            erg["unveraendert_seit"] = min(a["unveraendert_seit"], i["unveraendert_seit"])
    return erg


# ---------------------------------------------------------------- Ablauf

def _plist(pfad: Path):
    try:
        return plistlib.loads(pfad.read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None


def entitlements_text_lesen(text: str) -> dict | None:
    """Liest die Textform von `codesign -d --entitlements -` (neuere macOS): [Dict] / [Key] / [Value] / [Bool] / [String] / [Array]."""
    ent: dict = {}
    lauf_schluessel = None
    for roh in text.splitlines():
        tiefe = len(roh) - len(roh.lstrip("\t"))
        z = roh.strip()
        if tiefe == 1 and z.startswith("[Key] "):
            lauf_schluessel = z[6:].strip()
            ent[lauf_schluessel] = None
        elif lauf_schluessel is not None and z.startswith("[Value]"):
            ent[lauf_schluessel] = []
        elif lauf_schluessel is not None and z.startswith(("[Bool] ", "[String] ")) and tiefe >= 2:
            wert = z.split("] ", 1)[1].strip()
            if z.startswith("[Bool]"):
                wert = wert.lower() == "true"
            if ent.get(lauf_schluessel) == [] and tiefe >= 3:
                ent[lauf_schluessel].append(wert)
            elif tiefe == 2:
                ent[lauf_schluessel] = wert
    if not ent and "[Dict]" not in text:
        return None
    return ent


def entitlements_lesen(app: Path):
    """Entitlements der Signatur (nur lesen). Erst eine Datei archived-expanded-entitlements.xcent, sonst codesign (XML, dann Text)."""
    x = app / "archived-expanded-entitlements.xcent"
    if x.is_file():
        return _plist(x)
    for arg in (":-", "-"):
        try:
            r = subprocess.run(["codesign", "-d", "--entitlements", arg, str(app)], capture_output=True, timeout=120)
        except (OSError, subprocess.SubprocessError):
            return None
        daten = r.stdout
        i = daten.find(b"<?xml")
        if i >= 0:
            try:
                return plistlib.loads(daten[i:])
            except (ValueError, plistlib.InvalidFileException):
                continue
        if b"[Dict]" in daten:
            return entitlements_text_lesen(daten.decode("utf-8", "replace"))
    return None


# ---------------------------------------------------------------- Ablauf von Profil und Zertifikat (AP-SEC9b Teil C4)

WARNEN_TAGE = 30


def _datum(x) -> str | None:
    return x.date().isoformat() if hasattr(x, "date") else None


def profil_lesen(app: Path) -> dict | None:
    """Liest embedded.mobileprovision (signierte Hülle um eine XML-plist), ohne Werkzeug. None, wenn es keines gibt."""
    p = app / "embedded.mobileprovision"
    if not p.is_file():
        return None
    roh = p.read_bytes()
    a, e = roh.find(b"<?xml"), roh.find(b"</plist>")
    if a < 0 or e < 0:
        return {}
    try:
        return plistlib.loads(roh[a:e + len(b"</plist>")])
    except Exception:
        return {}


def zertifikat_ende(der: bytes, openssl: str | None) -> str | None:
    """Ablaufdatum (JJJJ-MM-TT) eines Zertifikats aus dem Profil, mit openssl. Nur das Datum wird gelesen."""
    if not openssl:
        return None
    try:
        r = subprocess.run([openssl, "x509", "-inform", "DER", "-noout", "-enddate"], input=der, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(rb"notAfter=(\w{3})\s+(\d+)\s+[\d:]+\s+(\d{4})", r.stdout or b"")
    if not m:
        return None
    monat = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].index(m.group(1).decode()) + 1
    return f"{int(m.group(3)):04d}-{monat:02d}-{int(m.group(2)):02d}"


def ablauf_pruefen(app: Path, heute: str, openssl: str | None = None) -> tuple:
    """Prüft, wann Profil und Zertifikate ablaufen. Gibt (funde, zeilen) zurück; Hinweis 30 Tage vorher.
    Läuft unabhängig vom Fingerabdruck, denn die Zeit vergeht auch bei unveränderter App."""
    import datetime as _dt
    funde, zeilen = [], []
    prof = profil_lesen(app)
    if prof is None:
        zeilen.append((_t("z_ablauf"), _t("kein_profil")))
        return funde, zeilen
    if not prof:
        zeilen.append((_t("z_ablauf"), _t("profil_nicht_lesbar")))
        return funde, zeilen
    h = _dt.date.fromisoformat(heute)

    def bewerten(art, regel, ende):
        tage = (_dt.date.fromisoformat(ende) - h).days
        anzeige = sprache.datum(ende)
        if tage < 0:
            funde.append(_fund("ios-ablauf", f"{regel}-abgelaufen", "embedded.mobileprovision", None, "hoch",
                               _t("abgelaufen_fund", art=art, datum=anzeige)))
            return _t("abgelaufen", datum=anzeige)
        if tage <= WARNEN_TAGE:
            funde.append(_fund("ios-ablauf", f"{regel}-laeuft-ab", "embedded.mobileprovision", None, "mittel",
                               _anz("laeuft_ab_fund", tage, art=art, datum=anzeige)))
            return _anz("laeuft_ab", tage, datum=anzeige)
        return _anz("gueltig", tage, datum=anzeige)

    ende = _datum(prof.get("ExpirationDate"))
    zeilen.append((_t("z_ablauf_profil"), bewerten(_t("art_profil"), "profil", ende) if ende else _t("ablaufdatum_nicht_lesbar")))
    zerts = prof.get("DeveloperCertificates") or []
    daten = [zertifikat_ende(bytes(z), openssl) for z in zerts]
    gueltig = sorted(d for d in daten if d)
    if gueltig:
        # Entscheidend ist das Zertifikat, das am längsten gilt (die anderen sind ältere, ersetzte)
        zeilen.append((_t("z_ablauf_zertifikat"), bewerten(_t("art_zertifikat"), "zertifikat", gueltig[-1])))
    else:
        zeilen.append((_t("z_ablauf_zertifikat"), _t("nicht_lesbar") + ("" if openssl else _t("openssl_fehlt")) if zerts else _t("kein_zertifikat")))
    return funde, zeilen


def pruefen(konfig: dict, berichte_ordner: Path, arbeitsordner: Path, pruefsummen: dict, betterleaks: Path,
            betterleaks_konfig: Path | None, heute: str, lauf_name: str, meldung=print, mobsf: bool = True) -> dict:
    """mobsf=False: Grundstufe ohne Docker; Info.plist, Entitlements, Datenschutz-Manifest und Betterleaks laufen, MobSF entfaellt."""
    erg = {"uebersprungen": None, "unveraendert_seit": None, "funde": [], "status": {}, "zeilen": [],
           "fehler": [], "aufraeumen": [], "werkzeuge": []}
    ri = konfig.get("release_ios") or {}
    if not ri.get("archiv"):
        erg["uebersprungen"] = _t("ohne_archiv")
        return erg
    archiv = Path(os.path.expanduser(str(ri["archiv"])))
    entpackt = None
    if archiv.suffix.lower() == ".ipa" and archiv.is_file():
        # AP-SEC12b Teil A: exportierte .ipa; nur die .app aus Payload/ in einen eigenen Ordner unter roh/ entpacken
        entpackt = arbeitsordner / "ios_ipa"
        try:
            apps = [ipa_entpacken(archiv, entpackt)]
        except (ValueError, OSError, zipfile.BadZipFile) as e:
            shutil.rmtree(entpackt, ignore_errors=True)
            erg["uebersprungen"] = _t("ipa_nicht_lesbar", fehler=pa.schwaerzen(str(e))[:120])
            erg["fehler"].append(_t("ipa_nicht_lesbar", fehler=pa.schwaerzen(str(e))[:120]))
            return erg
    else:
        apps = sorted((archiv / "Products" / "Applications").glob("*.app")) if archiv.is_dir() else []
    if not apps:
        erg["uebersprungen"] = _t("archiv_nicht_gefunden")
        erg["fehler"].append(_t("archiv_fehlt"))
        return erg
    quelle = apps[0]
    try:
        return _pruefen_app(quelle, archiv, ri, erg, berichte_ordner, arbeitsordner, pruefsummen, betterleaks,
                            betterleaks_konfig, heute, lauf_name, meldung, mobsf)
    finally:
        if entpackt is not None:
            shutil.rmtree(entpackt, ignore_errors=True)


def _pruefen_app(quelle: Path, archiv: Path, ri: dict, erg: dict, berichte_ordner: Path, arbeitsordner: Path,
                 pruefsummen: dict, betterleaks: Path, betterleaks_konfig: Path | None, heute: str, lauf_name: str,
                 meldung, mobsf: bool) -> dict:
    signiert = ist_signiert(quelle)
    archiv_art = "ipa" if archiv.suffix.lower() == ".ipa" else "archiv"
    neu = app_fingerabdruck(quelle)
    fp_datei = berichte_ordner / "ios_fingerabdruck.json"
    alt = pa.fingerabdruck_lesen(fp_datei)
    erg["erster_lauf"] = not alt
    version = str(ri.get("version") or "?")
    erg["zeilen"].append((_t("z_archiv"), _t("z_archiv_wert", version=version, build=ri.get('build') or '?', fp=neu[:12])))
    fa, za = ablauf_pruefen(quelle, heute, shutil.which("openssl"))
    erg["funde"] += fa
    erg["zeilen"] += za
    erg["status"].setdefault(REPO, {})["ios-ablauf"] = "FAILED" if fa else "PASSED"
    if pa.vergleichen(neu, alt, mobsf):
        erg["unveraendert_seit"] = alt.get("datum")
        d = str(alt.get("datum") or "")
        anzeige = sprache.datum(d) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d) else d
        erg["uebersprungen"] = _t("unveraendert", version=version, datum=anzeige)
        return erg

    meldung("  " + _t("geaendert", version=version))
    ios = arbeitsordner / "ios"
    if ios.exists():
        shutil.rmtree(ios)
    ios.mkdir(parents=True)
    os.chmod(ios, 0o700)
    docker = pa.Docker(meldung)
    status = erg["status"].setdefault(REPO, {})
    try:
        app = ios / quelle.name
        kopieren(quelle, app)

        # Eigene Pruefungen
        info = _plist(app / "Info.plist") or {}
        if not info:
            raise RuntimeError(_t("info_nicht_lesbar"))
        f1, z1 = info_plist_pruefen(info)
        f2, z2 = entitlements_pruefen(entitlements_lesen(app))
        pm = app / "PrivacyInfo.xcprivacy"
        f3, z3 = datenschutz_manifest_pruefen(_plist(pm) if pm.is_file() else None)
        for f in f1 + f2 + f3:
            erg["funde"].append(_fund("ios-pruefung", "ios-" + f["regel"], f["datei"], None, f["schwere"], f["text"]))
        if not signiert:
            # AP-SEC12b Teil A: Archiv vor dem Export oder Entwicklungs-Build ohne Signatur. Kein Befund: Xcode signiert beim
            # Export, Apple prüft die Signatur beim Hochladen.
            erg["funde"].append(_fund("ios-pruefung", "ios-signatur-archiv", "Hauptprogramm", None, "hinweis",
                                      _t("signatur_archiv_" + archiv_art)))
            erg["zeilen"].append((_t("z_signatur"), _t("signatur_fehlt_" + archiv_art)))
        else:
            erg["zeilen"].append((_t("z_signatur"), _t("signatur_da")))
        status["ios-pruefung"] = "FAILED" if any(f["schwere"] != "hinweis" for f in f1 + f2 + f3) else "PASSED"
        erg["zeilen"] += z1 + z2 + z3
        bib = bibliotheken_lesen(app)
        erg["zeilen"].append((_t("z_frameworks"), ", ".join(f"{n} {v}" for n, v in bib) if bib else _t("keine_frameworks")))

        # Betterleaks ueber die .app
        if pruefsummen.get("betterleaks") and pa.sha256(betterleaks) != pruefsummen["betterleaks"]:
            raise RuntimeError(pa._t("pruefsumme_betterleaks"))
        roh = ios / "betterleaks.raw.json"
        cmd = [str(betterleaks), "dir", str(app), "--no-banner", "--no-color", "--log-level", "error",
               "--redact=100", "--report-format", "json", "--report-path", str(roh), "--exit-code", "0"]
        if betterleaks_konfig:
            cmd += ["--config", str(betterleaks_konfig)]
        r = pa.lauf(cmd, 1800)
        if r.returncode != 0 or not roh.exists():
            status["betterleaks-ios"] = "FEHLER"
            erg["fehler"].append(_t("betterleaks_nicht_gelaufen"))
        else:
            os.chmod(roh, 0o600)
            bl = pa.betterleaks_funde(json.loads(roh.read_text(encoding="utf-8") or "[]"), str(app))
            roh.unlink()
            for f in bl:
                erg["funde"].append(_fund("betterleaks-ios", f"betterleaks-{f['regel']}", f["datei"], f["zeile"], "hoch",
                                          _t("fund_betterleaks", regel=f['regel'])))
            status["betterleaks-ios"] = "FAILED" if bl else "PASSED"
            erg["zeilen"].append((_t("z_betterleaks"), _anz("treffer", len(bl))))
            erg["werkzeuge"].append((_t("w_betterleaks"), pa.betterleaks_version(betterleaks)))

        if not mobsf:
            erg["zeilen"].append((pa._t("z_stufe"), _t("stufe_grund")))
            if all(v in ("PASSED", "FAILED") for v in status.values()):
                tmp = fp_datei.with_suffix(".json.neu")
                tmp.write_text(json.dumps({"sha256": neu, "version": version, "build": str(ri.get("build") or ""), "datum": heute,
                                           "quelle": lauf_name, "stufe": "grundstufe",
                                           "werkzeuge": "Grundstufe ohne MobSF, Betterleaks 1.10.1"},
                                          ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
                os.replace(tmp, fp_datei)
            return erg

        # IPA fuer MobSF (unsigniert verpackt)
        ipa = ios / "app.ipa"
        n = ipa_verpacken(app, ipa)
        erg["zeilen"].append((_t("z_verpackung"), _anz("verpackung_wert", n)))

        # MobSF ohne Netz
        docker.bereit()
        ref = docker.abbild(pruefsummen["mobsf"])
        env = ios / "mobsf.env"
        fd = os.open(env, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("MOBSF_API_KEY=" + secrets.token_hex(32) + "\n")
        name = docker.starten(ref, env)
        env.unlink()
        meldung("  " + _t("mobsf_laeuft", name=name))
        for q, z in ((ipa, "/tmp/pruefen_app.ipa"), (HIER / "im_container.py", "/tmp/pruefen_im_container.py")):
            if pa.lauf(["docker", "cp", str(q), f"{name}:{z}"], 600).returncode != 0:
                raise RuntimeError(pa._t("cp_fehler"))
        start = time.time()
        r = pa.lauf(["docker", "exec", name, "python3", "/tmp/pruefen_im_container.py", "/tmp/pruefen_app.ipa",
                     "/tmp/pruefen_bericht.json"], 3900)
        if r.returncode != 0:
            letzte = [pa.container_zeile(z) for z in ((r.stdout or "") + "\n" + (r.stderr or "")).splitlines() if z.strip()][-2:]
            raise RuntimeError(_t("analyse_fehler", zeilen=pa.schwaerzen(" ".join(letzte))[:120]))
        roh_mobsf = ios / "mobsf.raw.json"
        if pa.lauf(["docker", "cp", f"{name}:/tmp/pruefen_bericht.json", str(roh_mobsf)], 600).returncode != 0:
            raise RuntimeError(pa._t("bericht_holen_fehler"))
        os.chmod(roh_mobsf, 0o600)
        bericht = json.loads(roh_mobsf.read_text(encoding="utf-8"))
        roh_mobsf.unlink()
        funde, zeilen = mobsf_uebersetzen_ios(bericht)
        del bericht
        if not signiert:   # steht schon als Hinweis "ios-signatur-archiv" im Ergebnis, nicht doppelt als Befund
            funde = [f for f in funde if not ARCHIV_NORMAL.search(f["regel"] + " " + f["text"])]
        for f in funde:
            erg["funde"].append(_fund("mobsf-ios", f["regel"], f["datei"], None, f["schwere"], f["text"]))
        status["mobsf-ios"] = "FAILED" if funde else "PASSED"
        erg["zeilen"] += zeilen
        erg["zeilen"].append((pa._t("z_mobsf_lauf"), pa._anz("mobsf_lauf_wert", int(time.time() - start))))
        erg["werkzeuge"].append((_t("w_mobsf"), "4.6.9"))

        if all(v in ("PASSED", "FAILED") for v in status.values()) and "mobsf-ios" in status:
            tmp = fp_datei.with_suffix(".json.neu")
            tmp.write_text(json.dumps({"sha256": neu, "version": version, "build": str(ri.get("build") or ""), "datum": heute,
                                       "quelle": lauf_name, "stufe": "mobsf", "werkzeuge": "MobSF 4.6.9 ohne Netz, Betterleaks 1.10.1"},
                                      ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
            os.replace(tmp, fp_datei)
    except Exception as e:  # noqa: BLE001
        status.setdefault("mobsf-ios", "FEHLER")
        erg["fehler"].append(pa.schwaerzen(str(e))[:200])
    finally:
        erg["aufraeumen"] = docker.aufraeumen()
        shutil.rmtree(ios, ignore_errors=True)
    return erg
