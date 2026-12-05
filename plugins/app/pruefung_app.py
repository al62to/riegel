# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""App-Pruefung mit MobSF, nur bei geaendertem Release (Teil von werkzeuge/pruefen).

Ablauf:
 1. SHA-256 des Release-Bundles (release_bundle.pfad in der Einstellungsdatei) bilden und mit dem
    Fingerabdruck des letzten Laufs vergleichen (berichte/<projekt>/app_fingerabdruck.json).
    Gleich: nichts weiter tun, im Bericht "unveraendert seit <Datum>".
 2. Anders: Bundle nach roh/ kopieren, entpacken, Betterleaks darueber (Schwaerzung 100 Prozent).
 3. Aus einem AAB mit bundletool eine universelle APK bauen, signiert mit einem Wegwerf-Schluessel,
    der nur in roh/ liegt und danach geloescht wird. Nie den Upload- oder Signaturschluessel des Projekts.
 4. MobSF im Container OHNE Netz (--network none), per Digest festgenagelt; die APK kommt per
    `docker cp` hinein, der Bericht per `docker cp` heraus. colima nur starten, wenn es nicht laeuft,
    und nur dann am Ende wieder stoppen.
 5. Bericht uebersetzen: Manifest- und Netzwerk-Meldungen als Funde, der Rest als Zahlen. Felder mit
    Schluesseln (secrets, firebase_urls und aehnliche) werden nicht gelesen, nur gezaehlt. Jeder Text
    laeuft durch einen Filter gegen schluesselaehnliche Werte. Rohdateien werden sofort geloescht.

Alle Nutzertexte kommen aus der Sprachdatei (werkzeuge/sprache, Abschnitt texte.app); Kennwerte wie Status
(PASSED, FAILED, FEHLER) und Schwere bleiben deutsch. Meldungen von MobSF bleiben im Original.
Dieser Code enthaelt keine Projektdaten.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import time
import zipfile
from pathlib import Path

HIER = Path(__file__).resolve().parent
import sys as _sys
_sys.path.insert(0, str(HIER))
if str(HIER.parent.parent / "werkzeuge") not in _sys.path:
    _sys.path.append(str(HIER.parent.parent / "werkzeuge"))   # sprache (Deutsch und Englisch, AP-SEC9e)
import pruefung_leicht  # noqa: E402  (Grundstufe ohne MobSF, AP-SEC8a)
import sprache  # noqa: E402
MOBSF_ABBILD = "opensecurity/mobile-security-framework-mobsf"
REPO = "app:bundle"   # Kennung in Funden und Mustern (Code-Repos haben nie einen Doppelpunkt im Namen)
SCHWERE_MOBSF = {"high": "mittel", "warning": "niedrig"}
# Felder des MobSF-Berichts, die Werte von Schluesseln enthalten koennen: nie lesen, nur zaehlen.
GEHEIME_FELDER = {"secrets", "firebase_urls", "strings", "urls", "emails", "file_analysis", "certificate_analysis"}




def _t(schluessel: str, /, **werte) -> str:
    return sprache.t("app." + schluessel, **werte)


def _anz(schluessel: str, n: int, /, **werte) -> str:
    return sprache.anz("app." + schluessel, n, **werte)


# Statuszeilen von im_container.py (laeuft im Container ohne sprache; dort deutsch, hier fuer die Anzeige uebersetzt)
CONTAINER_ZEILEN = {"MobSF startet nicht": "startet_nicht", "MobSF bereit": "bereit", "hochgeladen": "hochgeladen",
                    "analysiert": "analysiert", "bericht geschrieben": "geschrieben"}


def container_zeile(z: str) -> str:
    """Eine Statuszeile aus dem Container in der Sprache des Laufs; unbekannte Zeilen (Werkzeugtext) bleiben."""
    k = CONTAINER_ZEILEN.get(z.strip())
    return _t("container_zeile." + k) if k else z


# ---------------------------------------------------------------- Filter

_MUSTER = [
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),                       # Google-Schluessel
    re.compile(r"\b(sk|pk|rk)_(live|test)_[0-9A-Za-z]{10,}"),      # Stripe-artig
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),                       # sk-...
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),                    # GitHub
    re.compile(r"\bxox[abpr]-[A-Za-z0-9\-]{10,}"),                 # Slack
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),                            # lange Hex-Werte
    re.compile(r"\b[A-Za-z0-9+/_\-]{40,}={0,2}"),                   # lange base64-artige Werte
]


def schwaerzen(text) -> str:
    t = re.sub(r"<[^>]+>", "", str(text or ""))   # HTML-Reste aus MobSF-Titeln
    for m in _MUSTER:
        t = m.sub(_t("geschwaerzt"), t)
    return t.strip()


# ---------------------------------------------------------------- Hilfen

def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def fingerabdruck_lesen(p: Path) -> dict | None:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def vergleichen(neu_sha: str, alt: dict | None, mobsf: bool = True) -> bool:
    """True, wenn das Release unveraendert ist (gleicher SHA-256 wie beim letzten Lauf).
    Ein Lauf der Grundstufe (ohne MobSF) gilt nicht als Lauf mit MobSF: Mit Docker wird dann neu geprueft."""
    if not (alt and alt.get("sha256") == neu_sha):
        return False
    return (not mobsf) or alt.get("stufe", "mobsf") == "mobsf"


def docker_stufe(env: dict | None = None, ohne: bool = False) -> tuple:
    """Gibt (mit_docker, Grund) zurueck. mit_docker=False heisst: Grundstufe, ohne MobSF.
    Docker zaehlt, wenn `docker info` antwortet oder colima zum Starten da ist. Mit ohne=True oder der
    Umgebungsvariable SICHERHEIT_OHNE_DOCKER=1 wird die Grundstufe erzwungen (Tests, Wunsch)."""
    if ohne:
        return False, _t("docker_ohne_option")
    if os.environ.get("SICHERHEIT_OHNE_DOCKER") == "1":
        return False, _t("docker_ohne_env")
    pfad = (env or os.environ).get("PATH")
    docker = shutil.which("docker", path=pfad)
    colima = shutil.which("colima", path=pfad)
    if not docker:
        return False, _t("docker_fehlt")
    try:
        if subprocess.run([docker, "info"], capture_output=True, timeout=30).returncode == 0:
            return True, _t("docker_laeuft")
    except (OSError, subprocess.TimeoutExpired):
        pass
    if colima:
        return True, _t("docker_colima")
    return False, _t("docker_aus")


def sicher_entpacken(zipdatei: Path, ziel: Path, max_bytes: int = 2_000_000_000) -> int:
    """Entpackt ohne Pfade ausserhalb des Ziels (kein ../, keine absoluten Pfade, keine Links)."""
    ziel.mkdir(parents=True, exist_ok=True)
    summe = 0
    basis = ziel.resolve()
    with zipfile.ZipFile(zipdatei) as z:
        for info in z.infolist():
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts or (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            pfad = (ziel / name).resolve()
            if not str(pfad).startswith(str(basis) + os.sep) and pfad != basis:
                continue
            summe += info.file_size
            if summe > max_bytes:
                raise RuntimeError(_t("zu_gross"))
            if info.is_dir():
                pfad.mkdir(parents=True, exist_ok=True)
                continue
            pfad.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as q, open(pfad, "wb") as f:
                shutil.copyfileobj(q, f)
    return summe


def lauf(cmd, timeout=600, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def betterleaks_version(betterleaks) -> str:
    """Version für die Werkzeugliste im Bericht (AP-SEC9d: bei „nur App“ war die Liste sonst leer)."""
    try:
        r = lauf([str(betterleaks), "--version"], 30)
    except (OSError, subprocess.TimeoutExpired):
        return _t("unbekannt")
    m = re.search(r"v?(\d+\.\d+\.\d+)", r.stdout or r.stderr or "")
    return m.group(1) if m else _t("unbekannt")


# ---------------------------------------------------------------- Uebersetzen (rein, testbar)

def betterleaks_funde(bericht: list, basis: str) -> list:
    """Nur Regel, Datei und Zeile. Secret, Match, Line, Fingerprint werden nicht gelesen."""
    out = []
    for f in bericht or []:
        datei = str(f.get("File") or "")
        if basis and datei.startswith(basis):
            datei = datei[len(basis):].lstrip("/")
        out.append({"regel": str(f.get("RuleID") or ""), "datei": datei, "zeile": f.get("StartLine")})
    return out


def mobsf_uebersetzen(r: dict) -> tuple:
    """Gibt (funde, zeilen) zurueck. funde: Liste dict(regel, datei, schwere, text); zeilen: (pruefung, ergebnis)."""
    funde, zeilen = [], []

    def komponenten(f):
        # Das Feld "component" enthaelt in MobSF 4.6 Format-Werte (zum Beispiel "Broadcast Receiver", "8.0"),
        # nicht den Klassennamen. Die Komponente steht im Titel in Klammern.
        m = re.findall(r"\(([A-Za-z0-9_$]*\.[A-Za-z0-9_.$]+)\)", re.sub(r"<[^>]+>", "", str(f.get("title") or "")))
        return [schwaerzen(x) for x in m[:1]] or ["AndroidManifest.xml"]

    ma = r.get("manifest_analysis") or {}
    for f in (ma.get("manifest_findings") if isinstance(ma, dict) else ma) or []:
        s = SCHWERE_MOBSF.get(str(f.get("severity") or "").lower())
        if not s:
            continue
        for komp in komponenten(f):
            funde.append({"regel": "manifest-" + schwaerzen(f.get("rule") or "unbekannt"), "datei": komp,
                          "schwere": s, "text": schwaerzen(f.get("title") or f.get("description") or "")[:240]})
    ns = r.get("network_security") or {}
    for f in (ns.get("network_findings") if isinstance(ns, dict) else ns) or []:
        s = SCHWERE_MOBSF.get(str(f.get("severity") or "").lower())
        if not s:
            continue
        text = schwaerzen(f.get("description") or "")
        slug = re.sub(r"[^a-z0-9]+", "-", text.lower())[:40].strip("-") or "meldung"
        funde.append({"regel": "netz-" + slug, "datei": "network_security_config", "schwere": s, "text": text[:240]})

    def wert(k):
        v = r.get(k)
        return schwaerzen(v) if v not in (None, "") else "?"

    zeilen.append((_t("z_app"), _t("z_app_wert", name=wert('app_name'), paket=wert('package_name'), version=wert('version_name'),
                                   code=wert('version_code'), ziel=wert('target_sdk'), min=wert('min_sdk'))))
    perm = r.get("permissions") or {}
    gefaehrlich = sorted(k for k, v in perm.items() if isinstance(v, dict) and str(v.get("status")) == "dangerous")
    zeilen.append((_t("z_berechtigungen"), _t("z_berechtigungen_wert", n=len(perm),
                                              liste=", ".join(schwaerzen(x) for x in gefaehrlich) or _t("keine"))))
    tr = r.get("trackers") or {}
    namen = sorted({schwaerzen(t.get("name")) for t in (tr.get("trackers") or []) if isinstance(t, dict)})
    zeilen.append((_t("z_tracker"), ", ".join(namen) if namen else _t("keine_erkannt")))
    ca = r.get("code_analysis") or {}
    summ = ca.get("summary") if isinstance(ca, dict) else None
    if isinstance(summ, dict):
        zeilen.append((_t("z_code_warnungen"),
                       ", ".join(f"{k} {v}" for k, v in sorted(summ.items())) or _t("keine")))
    geheim = r.get("secrets")
    zeilen.append((_t("z_geheimnisse"), str(len(geheim)) if isinstance(geheim, list) else "?"))
    score = (r.get("appsec") or {}).get("security_score") if isinstance(r.get("appsec"), dict) else None
    if score is not None:
        zeilen.append((_t("z_score"), str(score)))
    zeilen.append((_t("z_manifest_netz"), _anz("meldungen_hoch_warnung", len(funde))))
    return funde, zeilen


def manifest_holen(kopie: Path, pruefsummen: dict) -> tuple:
    """Gibt (manifest, quelle, notiz) zurück (AP-SEC12b Teil E). Für .aab zuerst `bundletool dump manifest` (XML-Text,
    rein lesend); geht das nicht, und für .apk, der eigene Leser (Protobuf bzw. binäres XML, pruefung_leicht).
    notiz: warum bundletool nicht benutzt wurde, sonst None. Wirft ValueError, OSError oder BadZipFile."""
    notiz = None
    if kopie.suffix == ".aab":
        jar = Path(pruefsummen.get("bundletool_pfad") or "")
        if not shutil.which("java"):
            notiz = _t("manifest_ohne_java")
        elif not jar.is_file() or not pruefsummen.get("bundletool") or sha256(jar) != pruefsummen["bundletool"]:
            notiz = _t("manifest_ohne_bundletool")
        else:
            try:
                r = lauf(["java", "-jar", str(jar), "dump", "manifest", f"--bundle={kopie}"], 300)
                if r.returncode != 0:
                    raise ValueError("Rückgabe " + str(r.returncode))
                return pruefung_leicht.manifest_aus_xml(r.stdout), "bundletool dump manifest", None
            except (ValueError, OSError, subprocess.SubprocessError):
                notiz = _t("manifest_bundletool_fehler")
    return pruefung_leicht.manifest_aus_paket(kopie), _t("eigener_leser"), notiz


# ---------------------------------------------------------------- colima und Docker

class Docker:
    def __init__(self, meldung):
        self.meldung = meldung
        self.colima_gestartet = False
        self.container = None

    def bereit(self) -> None:
        if lauf(["colima", "status"], 60).returncode != 0:
            self.meldung("  " + _t("colima_starten"))
            r = lauf(["colima", "start"], 900)
            if r.returncode != 0:
                raise RuntimeError(_t("colima_start_fehler"))
            self.colima_gestartet = True
        if lauf(["docker", "info"], 60).returncode != 0:
            raise RuntimeError(_t("docker_nicht_erreichbar"))

    def abbild(self, digest: str) -> str:
        ref = f"{MOBSF_ABBILD}@{digest}"
        if lauf(["docker", "image", "inspect", ref], 60).returncode != 0:
            self.meldung("  " + _t("abbild_holen"))
            if lauf(["docker", "pull", ref], 3600).returncode != 0:
                raise RuntimeError(_t("pull_fehler"))
        r = lauf(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", ref], 60)
        if digest not in r.stdout:
            raise RuntimeError(_t("digest_falsch"))
        return ref

    def starten(self, ref: str, env_datei: Path) -> str:
        name = f"mobsf-pruefen-{os.getpid()}"
        r = lauf(["docker", "run", "-d", "--name", name, "--network", "none", "--env-file", str(env_datei), ref], 300)
        if r.returncode != 0:
            raise RuntimeError(_t("container_startet_nicht"))
        self.container = name
        netz = lauf(["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", name], 60).stdout.strip()
        if netz != "none":
            raise RuntimeError(_t("container_netz"))
        return name

    def aufraeumen(self) -> list:
        notiz = []
        if self.container:
            lauf(["docker", "rm", "-f", self.container], 120)
            notiz.append(_t("container_entfernt", name=self.container))
            self.container = None
        if self.colima_gestartet:
            lauf(["colima", "stop"], 600)
            notiz.append(_t("colima_gestoppt"))
            self.colima_gestartet = False
        return notiz


# ---------------------------------------------------------------- Ablauf

def pruefen(konfig: dict, berichte_ordner: Path, arbeitsordner: Path, pruefsummen: dict, betterleaks: Path,
            betterleaks_konfig: Path | None, heute: str, lauf_name: str, meldung=print, mobsf: bool = True) -> dict:
    """Mit mobsf=False (Grundstufe, kein Docker) liest pruefung_leicht das Manifest direkt, ohne MobSF.
    Gibt dict mit uebersprungen, unveraendert_seit, funde, status, zeilen, fehler, aufraeumen zurueck."""
    erg = {"uebersprungen": None, "unveraendert_seit": None, "funde": [], "status": {}, "zeilen": [],
           "fehler": [], "aufraeumen": [], "werkzeuge": []}
    rb = konfig.get("release_bundle") or {}
    if not rb.get("pfad"):
        erg["uebersprungen"] = _t("ohne_bundle")   # nennt immer `release_bundle` (pruefen.py prueft darauf)
        return erg
    bundle = Path(os.path.expanduser(str(rb["pfad"])))
    if not bundle.is_file():
        erg["uebersprungen"] = _t("bundle_nicht_gefunden")
        erg["fehler"].append(_t("bundle_fehlt"))
        return erg
    neu = sha256(bundle)
    fp_datei = berichte_ordner / "app_fingerabdruck.json"
    alt = fingerabdruck_lesen(fp_datei)
    erg["erster_lauf"] = not alt   # "Release geändert" nur, wenn es einen früheren App-Lauf gibt (AP-SEC9c Teil D)
    version = str(rb.get("version") or "?")
    erg["zeilen"].append((_t("z_bundle"), _t("z_bundle_wert", version=version, sha=neu[:12])))
    if rb.get("sha256") and rb["sha256"] != neu:
        erg["zeilen"].append((_t("z_hinweis"), _t("sha_abweichend")))
    if vergleichen(neu, alt, mobsf):
        erg["unveraendert_seit"] = alt.get("datum")
        d = str(alt.get("datum") or "")
        anzeige = sprache.datum(d) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d) else d
        erg["uebersprungen"] = _t("unveraendert", version=version, datum=anzeige)
        return erg

    meldung("  " + _t("geaendert", version=version))
    app = arbeitsordner / "app"
    if app.exists():
        shutil.rmtree(app)
    app.mkdir(parents=True)
    os.chmod(app, 0o700)
    docker = Docker(meldung)
    status = erg["status"].setdefault(REPO, {})
    manifest, eigene = None, []   # eigene Manifest-Funde; mit MobSF erst nach dem Abgleich verbucht
    try:
        kopie = app / ("bundle" + bundle.suffix.lower())
        shutil.copyfile(bundle, kopie)

        # Betterleaks ueber das entpackte Bundle
        if pruefsummen.get("betterleaks") and sha256(betterleaks) != pruefsummen["betterleaks"]:
            raise RuntimeError(_t("pruefsumme_betterleaks"))
        entpackt = app / "entpackt"
        groesse = sicher_entpacken(kopie, entpackt)
        roh = app / "betterleaks.raw.json"
        cmd = [str(betterleaks), "dir", str(entpackt), "--no-banner", "--no-color", "--log-level", "error",
               "--redact=100", "--report-format", "json", "--report-path", str(roh), "--exit-code", "0"]
        if betterleaks_konfig:
            cmd += ["--config", str(betterleaks_konfig)]
        r = lauf(cmd, 1800)
        if r.returncode != 0 or not roh.exists():
            status["betterleaks-bundle"] = "FEHLER"
            erg["fehler"].append(_t("betterleaks_nicht_gelaufen"))
        else:
            os.chmod(roh, 0o600)
            bl = betterleaks_funde(json.loads(roh.read_text(encoding="utf-8") or "[]"), str(entpackt))
            roh.unlink()
            for f in bl:
                erg["funde"].append(_fund("betterleaks-bundle", f"betterleaks-{f['regel']}", f["datei"], f["zeile"], "hoch",
                                          _t("fund_betterleaks", regel=f['regel'])))
            status["betterleaks-bundle"] = "FAILED" if bl else "PASSED"
            erg["zeilen"].append((_t("z_betterleaks"), _anz("treffer_mb", len(bl), mb=groesse // 1_000_000)))
            erg["werkzeuge"].append((_t("w_betterleaks"), betterleaks_version(betterleaks)))
        shutil.rmtree(entpackt, ignore_errors=True)

        # Manifest direkt lesen, ohne MobSF (Grundstufe AP-SEC8a; seit AP-SEC12b Teil E auch neben MobSF)
        try:
            manifest, quelle_m, notiz_m = manifest_holen(kopie, pruefsummen)
            if quelle_m == "bundletool dump manifest":
                erg["werkzeuge"].append((_t("w_bundletool_manifest"), "1.18.3"))
            eigene, mz = pruefung_leicht.manifest_pruefen(manifest)
            status["manifest-pruefung"] = "FAILED" if eigene else "PASSED"
            # mit MobSF stehen App, Berechtigungen und Zahl der Meldungen schon in dessen Zeilen
            erg["zeilen"] += mz if not mobsf else [z for z in mz if z[0] not in (pruefung_leicht._t("z_app"), pruefung_leicht._t("z_berechtigungen"),
                                                                    pruefung_leicht._t("z_manifest_netz"))]
            erg["zeilen"].append((_t("z_manifest_gelesen"), quelle_m))
            if notiz_m:
                erg["zeilen"].append((_t("z_manifest_bundletool"), notiz_m))
        except (ValueError, OSError, zipfile.BadZipFile) as e:
            status["manifest-pruefung"] = "FEHLER"
            erg["fehler"].append(_t("manifest_nicht_lesbar", grund=schwaerzen(str(e))[:120]))
        if not mobsf:
            for f in eigene:
                erg["funde"].append(_fund("manifest-pruefung", f["regel"], f["datei"], None, f["schwere"], f["text"]))
            erg["zeilen"] += pruefung_leicht.bibliotheken_lesen(kopie)
            erg["zeilen"].append((_t("z_stufe"), _t("stufe_grund")))
            if all(v in ("PASSED", "FAILED") for v in status.values()):
                tmp = fp_datei.with_suffix(".json.neu")
                tmp.write_text(json.dumps({"sha256": neu, "version": version, "datum": heute, "quelle": lauf_name, "stufe": "grundstufe",
                                           "werkzeuge": "Grundstufe ohne MobSF, Betterleaks 1.10.1"},
                                          ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
                os.replace(tmp, fp_datei)
            return erg

        # Universelle APK mit Wegwerf-Schluessel
        if kopie.suffix == ".aab":
            jar = Path(pruefsummen.get("bundletool_pfad") or "")
            if not jar.is_file() or sha256(jar) != pruefsummen.get("bundletool"):
                raise RuntimeError(_t("bundletool_fehlt"))
            pw = app / "wegwerf.pw"
            fd = os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_urlsafe(24))
            ks = app / "wegwerf.p12"
            r = lauf(["keytool", "-genkeypair", "-keystore", str(ks), "-storetype", "PKCS12", "-alias", "wegwerf",
                      "-keyalg", "EC", "-groupname", "secp256r1", "-validity", "1", "-dname", "CN=Wegwerf Pruefung",
                      "-storepass:file", str(pw), "-keypass:file", str(pw)], 120)
            if r.returncode != 0:
                raise RuntimeError(_t("wegwerf_fehler"))
            apks = app / "universal.apks"
            r = lauf(["java", "-jar", str(jar), "build-apks", f"--bundle={kopie}", f"--output={apks}", "--mode=universal",
                      f"--ks={ks}", "--ks-key-alias=wegwerf", f"--ks-pass=file:{pw}", f"--key-pass=file:{pw}"], 1800)
            ks.unlink(missing_ok=True)
            pw.unlink(missing_ok=True)
            if r.returncode != 0:
                raise RuntimeError(_t("build_apks_fehler"))
            with zipfile.ZipFile(apks) as z:
                with z.open("universal.apk") as q, open(app / "app.apk", "wb") as f:
                    shutil.copyfileobj(q, f)
            apks.unlink()
            apk = app / "app.apk"
            erg["werkzeuge"].append((_t("w_bundletool_apk"), "1.18.3"))
        else:
            apk = kopie

        # MobSF ohne Netz
        docker.bereit()
        ref = docker.abbild(pruefsummen["mobsf"])
        env = app / "mobsf.env"
        fd = os.open(env, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("MOBSF_API_KEY=" + secrets.token_hex(32) + "\n")
        name = docker.starten(ref, env)
        env.unlink()
        meldung("  " + _t("mobsf_laeuft", name=name))
        for q, z in ((apk, "/tmp/pruefen_app.apk"), (HIER / "im_container.py", "/tmp/pruefen_im_container.py")):
            if lauf(["docker", "cp", str(q), f"{name}:{z}"], 600).returncode != 0:
                raise RuntimeError(_t("cp_fehler"))
        start = time.time()
        r = lauf(["docker", "exec", name, "python3", "/tmp/pruefen_im_container.py", "/tmp/pruefen_app.apk",
                  "/tmp/pruefen_bericht.json"], 3900)
        if r.returncode != 0:
            letzte = [container_zeile(z) for z in ((r.stdout or "") + "\n" + (r.stderr or "")).splitlines() if z.strip()][-2:]
            raise RuntimeError(_t("analyse_fehler", zeilen=schwaerzen(" ".join(letzte))[:120]))
        roh_mobsf = app / "mobsf.raw.json"
        if lauf(["docker", "cp", f"{name}:/tmp/pruefen_bericht.json", str(roh_mobsf)], 600).returncode != 0:
            raise RuntimeError(_t("bericht_holen_fehler"))
        os.chmod(roh_mobsf, 0o600)
        bericht = json.loads(roh_mobsf.read_text(encoding="utf-8"))
        roh_mobsf.unlink()
        funde, zeilen = mobsf_uebersetzen(bericht)
        del bericht
        # Abgleich mit der eigenen Manifest-Prüfung: gleicher Fund nur einmal (der von MobSF bleibt)
        n_eigene = len(eigene)
        eigene_rest, funde = pruefung_leicht.mit_mobsf_abgleichen(eigene, funde, manifest)
        eigene = []   # gleich verbucht; im except-Zweig nicht noch einmal
        for f in funde + [dict(f, werkzeug="manifest-pruefung") for f in eigene_rest]:
            erg["funde"].append(_fund(f.get("werkzeug", "mobsf"), f["regel"], f["datei"], None, f["schwere"], f["text"]))
        if "manifest-pruefung" in status:
            erg["zeilen"].append((_t("z_manifest_abgleich"), _t("manifest_abgleich_wert", eigene=len(eigene_rest),
                                                                doppelt=n_eigene - len(eigene_rest))))
        status["mobsf"] = "FAILED" if funde else "PASSED"
        erg["zeilen"] += zeilen
        erg["zeilen"].append((_t("z_mobsf_lauf"), _anz("mobsf_lauf_wert", int(time.time() - start))))
        erg["werkzeuge"].append((_t("w_mobsf"), "4.6.9"))

        # Neuer Fingerabdruck erst nach vollstaendigem Lauf
        if all(v in ("PASSED", "FAILED") for v in status.values()) and "mobsf" in status:
            tmp = fp_datei.with_suffix(".json.neu")
            tmp.write_text(json.dumps({"sha256": neu, "version": version, "datum": heute, "quelle": lauf_name,
                                       "stufe": "mobsf", "werkzeuge": "MobSF 4.6.9 ohne Netz, Betterleaks 1.10.1"},
                                      ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
            os.replace(tmp, fp_datei)
    except Exception as e:  # noqa: BLE001
        status.setdefault("mobsf", "FEHLER")
        erg["fehler"].append(schwaerzen(str(e))[:200])
        for f in eigene if mobsf else []:   # MobSF ausgefallen: die eigenen Manifest-Funde trotzdem melden
            erg["funde"].append(_fund("manifest-pruefung", f["regel"], f["datei"], None, f["schwere"], f["text"]))
    finally:
        erg["aufraeumen"] = docker.aufraeumen()
        shutil.rmtree(app, ignore_errors=True)
    return erg


def _fund(werkzeug, regel, datei, zeile, schwere, text) -> dict:
    return {"repo": REPO, "werkzeug": werkzeug, "regel": regel, "datei": datei, "zeile": zeile, "schwere": schwere,
            "text": schwaerzen(text), "paket": None, "version": None, "festgelegt": None, "behoben_ab": None}
