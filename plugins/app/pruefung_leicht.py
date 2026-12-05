# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Leichte App-Prüfung ohne MobSF und ohne Docker (Grundstufe, AP-SEC8a). Standardbibliothek und werkzeuge/sprache.

Android: liest das Manifest direkt aus dem Paket (AAB: Protobuf-Form, APK: binäres XML), ohne Java und ohne
fremdes Werkzeug. Gemeldet werden debuggable, testOnly, Klartext erlaubt, allowBackup="true" und exportierte
Komponenten ohne Berechtigung; Vorgaben wie minSdk stehen nur als Zeilen im Überblick.
Regel-Kennungen und Schwere wie bei MobSF (AP-SEC12b Teil E), damit ein Fund aus beiden Wegen nur einmal zählt
(mit_mobsf_abgleichen). allowBackup mit eigenen Regeln (dataExtractionRules, fullBackupContent) ist nur ein Hinweis.
Bibliotheken: soweit aus dem Paket lesbar (META-INF/*.version, native .so-Dateien), nur als Liste.

Dieser Code gibt nie Werte von Schlüsseln aus; er liest keine Strings-Tabellen der App.
Nutzertexte aus der Sprachdatei (Abschnitt texte.app_leicht); Regeln und Schwere bleiben Kennwerte.
"""

from __future__ import annotations

import re
import struct
import sys
import zipfile
from pathlib import Path

if str(Path(__file__).resolve().parent.parent.parent / "werkzeuge") not in sys.path:
    sys.path.append(str(Path(__file__).resolve().parent.parent.parent / "werkzeuge"))   # sprache (AP-SEC9e)
import sprache  # noqa: E402

ANDROID_NS = "http://schemas.android.com/apk/res/android"
REPO = "app:bundle"
WERKZEUG = "manifest-pruefung"
MAX_MANIFEST = 8_000_000
# Regel-Kennungen wie in der Übersetzung des MobSF-Berichts ("manifest-" + Regel von MobSF), Schwere wie SCHWERE_MOBSF
# (high -> mittel, warning -> niedrig). AP-SEC12b Teil E.
R_DEBUG = "manifest-app_is_debuggable"            # MobSF high
R_TEST = "manifest-app_in_test_mode"              # MobSF high
R_KLARTEXT = "manifest-clear_text_traffic"        # MobSF high
R_BACKUP = "manifest-app_allowbackup"             # MobSF warning
R_EXPORT = "manifest-explicitly_exported"         # MobSF warning, android:exported="true"
R_EXPORT_FILTER = "manifest-exported_intent_filter_exists"   # MobSF warning, exportiert durch intent-filter
R_PROVIDER_URI = "manifest-provider-uri-rechte"   # eigene Regel, MobSF meldet den Provider als exportiert
GEFAEHRLICH = {
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS", "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "RECORD_AUDIO",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE", "CALL_PHONE",
    "READ_CALL_LOG", "WRITE_CALL_LOG", "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "POST_NOTIFICATIONS", "BODY_SENSORS", "ACTIVITY_RECOGNITION",
    "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE", "NEARBY_WIFI_DEVICES", "READ_MEDIA_VISUAL_USER_SELECTED",
}


def _t(schluessel: str, /, **werte) -> str:
    return sprache.t("app_leicht." + schluessel, **werte)


def _anz(schluessel: str, n: int, /, **werte) -> str:
    return sprache.anz("app_leicht." + schluessel, n, **werte)


# ---------------------------------------------------------------- Protobuf (AAB-Manifest, aapt2-Form)

def _varint(b: bytes, i: int) -> tuple:
    r = s = 0
    while True:
        if i >= len(b) or s > 63:
            raise ValueError(_t("protobuf_zahl"))
        c = b[i]
        i += 1
        r |= (c & 0x7F) << s
        if not c & 0x80:
            return r, i
        s += 7


def _pb(b: bytes) -> list:
    i, out = 0, []
    while i < len(b):
        k, i = _varint(b, i)
        fn, wt = k >> 3, k & 7
        if wt == 0:
            v, i = _varint(b, i)
        elif wt == 2:
            n, i = _varint(b, i)
            if i + n > len(b):
                raise ValueError(_t("protobuf_laenge"))
            v = b[i:i + n]
            i += n
        elif wt == 5:
            v = int.from_bytes(b[i:i + 4], "little")
            i += 4
        elif wt == 1:
            v = int.from_bytes(b[i:i + 8], "little")
            i += 8
        else:
            raise ValueError(_t("protobuf_typ"))
        out.append((fn, wt, v))
    return out


def _s(v: bytes) -> str:
    return v.decode("utf-8", "replace")


def _attr_name(uri: str, name: str) -> str:
    if uri == ANDROID_NS:
        return "android:" + name
    return name if not uri else "{" + uri + "}" + name


def _pb_wert(felder: list) -> str:
    """Wert eines Attributs: zuerst der Text (Feld 3), sonst das kompilierte Element (Feld 6)."""
    for fn, wt, v in felder:
        if fn == 3 and wt == 2 and v:
            return _s(v)
    for fn, wt, v in felder:
        if fn == 6 and wt == 2:
            for f2, w2, v2 in _pb(v):
                if f2 == 7 and w2 == 2:   # Primitive
                    for f3, w3, v3 in _pb(v2):
                        if f3 == 8:
                            return "true" if v3 else "false"
                        if f3 in (6, 7):
                            return str(v3 if v3 < 2 ** 31 else v3 - 2 ** 32)
                if f2 == 2 and w2 == 2:   # String
                    for f3, w3, v3 in _pb(v2):
                        if f3 == 1:
                            return _s(v3)
                if f2 == 1 and w2 == 2:   # Reference
                    for f3, w3, v3 in _pb(v2):
                        if f3 == 3 and w3 == 2:
                            return "@" + _s(v3)
                        if f3 == 2 and w3 == 0:
                            return "@0x%08x" % v3
    return ""


def _pb_element(b: bytes, tiefe: int = 0) -> dict:
    if tiefe > 40:
        raise ValueError(_t("zu_tief"))
    el = {"tag": "", "attrs": {}, "kinder": []}
    uri = ""
    for fn, wt, v in _pb(b):
        if fn == 2 and wt == 2:
            uri = _s(v)
        elif fn == 3 and wt == 2:
            el["tag"] = _s(v)
        elif fn == 4 and wt == 2:
            f = _pb(v)
            au = next((_s(x) for n, w, x in f if n == 1 and w == 2), "")
            an = next((_s(x) for n, w, x in f if n == 2 and w == 2), "")
            el["attrs"][_attr_name(au, an)] = _pb_wert(f)
        elif fn == 5 and wt == 2:
            for n, w, x in _pb(v):
                if n == 1 and w == 2:
                    el["kinder"].append(_pb_element(x, tiefe + 1))
    return el


def manifest_aus_protobuf(daten: bytes) -> dict:
    for fn, wt, v in _pb(daten):
        if fn == 1 and wt == 2:
            return _pb_element(v)
    raise ValueError(_t("kein_element"))


# ---------------------------------------------------------------- Binäres XML (APK-Manifest)

def _stringpool(d: bytes, pos: int) -> list:
    _t, _h, _sz, anzahl, _stile, flags, start, _stilstart = struct.unpack_from("<HHIIIIII", d, pos)
    if anzahl > 200000:
        raise ValueError(_t("stringtabelle"))
    utf8 = bool(flags & (1 << 8))
    offs = struct.unpack_from("<%dI" % anzahl, d, pos + 28)
    out = []
    for o in offs:
        p = pos + start + o
        if utf8:
            n = d[p]
            p += 2 if n & 0x80 else 1
            n2 = d[p]
            if n2 & 0x80:
                bl = ((n2 & 0x7F) << 8) | d[p + 1]
                p += 2
            else:
                bl = n2
                p += 1
            out.append(d[p:p + bl].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", d, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", d, p)[0]
                p += 2
            out.append(d[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def manifest_aus_axml(d: bytes) -> dict:
    if len(d) < 16 or struct.unpack_from("<H", d, 0)[0] != 0x0003:
        raise ValueError(_t("kein_axml"))
    pos = struct.unpack_from("<H", d, 2)[0]
    gesamt = min(struct.unpack_from("<I", d, 4)[0], len(d))
    strings, stack, wurzel = [], [], None
    ns = {}
    while pos + 8 <= gesamt:
        t, h, sz = struct.unpack_from("<HHI", d, pos)
        if sz < 8:
            break
        if t == 0x0001:
            strings = _stringpool(d, pos)
        elif t == 0x0100:
            prefix, uri = struct.unpack_from("<ii", d, pos + 16)
            if 0 <= uri < len(strings):
                ns[uri] = strings[prefix] if 0 <= prefix < len(strings) else ""
        elif t == 0x0102:
            n_uri, n_name, a_start, a_size, a_count = struct.unpack_from("<iiHHH", d, pos + 16)
            el = {"tag": strings[n_name] if 0 <= n_name < len(strings) else "", "attrs": {}, "kinder": []}
            for k in range(a_count):
                p = pos + 16 + a_start + k * a_size
                a_uri, a_name, a_raw, _sz2, _r0, a_typ, a_dat = struct.unpack_from("<iiiHBBI", d, p)
                name = strings[a_name] if 0 <= a_name < len(strings) else ""
                uri = strings[a_uri] if 0 <= a_uri < len(strings) else ""
                if 0 <= a_raw < len(strings):
                    wert = strings[a_raw]
                elif a_typ == 0x03:
                    wert = strings[a_dat] if a_dat < len(strings) else ""
                elif a_typ == 0x12:
                    wert = "true" if a_dat else "false"
                elif a_typ == 0x10:
                    wert = str(a_dat if a_dat < 2 ** 31 else a_dat - 2 ** 32)
                elif a_typ == 0x01:
                    wert = "@0x%08x" % a_dat
                else:
                    wert = "0x%x" % a_dat
                el["attrs"][_attr_name(uri, name)] = wert
            if stack:
                stack[-1]["kinder"].append(el)
            elif wurzel is None:
                wurzel = el
            stack.append(el)
            if len(stack) > 60:
                raise ValueError(_t("zu_tief"))
        elif t == 0x0103 and stack:
            stack.pop()
        pos += sz
    if wurzel is None:
        raise ValueError(_t("kein_element"))
    return wurzel


# ---------------------------------------------------------------- Auswerten

def manifest_aus_paket(pfad: Path) -> dict:
    """Liest das Manifest aus .aab (base/manifest/AndroidManifest.xml, Protobuf) oder .apk (AndroidManifest.xml, binäres XML)."""
    with zipfile.ZipFile(pfad) as z:
        namen = set(z.namelist())
        if "base/manifest/AndroidManifest.xml" in namen:
            info = z.getinfo("base/manifest/AndroidManifest.xml")
            if info.file_size > MAX_MANIFEST:
                raise ValueError(_t("zu_gross"))
            return manifest_aus_protobuf(z.read(info))
        if "AndroidManifest.xml" in namen:
            info = z.getinfo("AndroidManifest.xml")
            if info.file_size > MAX_MANIFEST:
                raise ValueError(_t("zu_gross"))
            return manifest_aus_axml(z.read(info))
    raise ValueError(_t("kein_manifest"))


def manifest_aus_xml(text: str) -> dict:
    """Manifest als Text (zum Beispiel Ausgabe von `bundletool dump manifest`)."""
    import xml.etree.ElementTree as ET   # nur eigener, vertrauter Text; keine Entities in Android-Manifesten
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError(_t("doctype"))

    try:
        from defusedxml.ElementTree import fromstring   # wenn vorhanden: lehnt DTD und Entities selbst ab
    except ImportError:
        fromstring = ET.fromstring

    def knoten(e) -> dict:
        attrs = {}
        for k, v in e.attrib.items():
            if k.startswith("{" + ANDROID_NS + "}"):
                k = "android:" + k.split("}", 1)[1]
            attrs[k] = v
        return {"tag": e.tag.split("}", 1)[-1], "attrs": attrs, "kinder": [knoten(c) for c in e]}
    try:
        wurzel = fromstring(text)
    except ET.ParseError as e:
        raise ValueError(_t("xml_kaputt", grund=str(e)[:80])) from None
    return knoten(wurzel)


def _gefunden(el: dict, tag: str) -> list:
    return [k for k in el["kinder"] if k["tag"] == tag]


def _wahr(wert) -> bool:
    return str(wert).strip().lower() in ("true", "-1", "1", "0xffffffff")


def _intent_infos(komp: dict) -> tuple:
    """(hat_filter, ist_start, hat_link) einer Komponente."""
    hat = start = link = False
    for f in _gefunden(komp, "intent-filter"):
        hat = True
        aktionen = {a["attrs"].get("android:name") for a in _gefunden(f, "action")}
        kats = {c["attrs"].get("android:name") for c in _gefunden(f, "category")}
        if "android.intent.action.MAIN" in aktionen and "android.intent.category.LAUNCHER" in kats:
            start = True
        if "android.intent.category.BROWSABLE" in kats:
            link = True
    return hat, start, link


def _fund(regel: str, datei: str, schwere: str, text: str) -> dict:
    return {"regel": regel, "datei": datei, "schwere": schwere, "text": text}


def voller_name(name: str, paket: str) -> str:
    """".Empfaenger" oder "Empfaenger" -> "<paket>.Empfaenger" (so nennt MobSF die Komponente)."""
    if paket and paket != "?" and name and name != "?":
        if name.startswith("."):
            return paket + name
        if "." not in name:
            return paket + "." + name
    return name


def sicherung_begrenzt(m: dict | None) -> bool:
    """True, wenn die App eigene Regeln für die Sicherung hat (dataExtractionRules oder fullBackupContent)."""
    if not m:
        return False
    app = (_gefunden(m, "application") or [{"attrs": {}}])[0]["attrs"]
    return any(app.get(k) not in (None, "", "false") for k in ("android:dataExtractionRules", "android:fullBackupContent"))


def _art_der_regel(regel: str) -> str:
    """Gleichartige Meldung von MobSF und eigener Prüfung auf denselben Schlüssel bringen."""
    r = str(regel or "").lower()
    if "export" in r or "provider-uri" in r:
        return "export"
    if "debuggable" in r:
        return "debuggable"
    if "test_mode" in r or "test-only" in r:
        return "testonly"
    if "clear_text" in r or "cleartext" in r:
        return "klartext"
    if "allowbackup" in r and "not_found" not in r:
        return "backup"
    return r


def mit_mobsf_abgleichen(eigene: list, mobsf: list, m: dict | None) -> tuple:
    """Gibt (eigene, mobsf) zurück, ohne Doppelungen (Abgleich über Art der Regel und Komponente; MobSF bleibt).
    allowBackup-Meldungen von MobSF werden zum Hinweis, wenn das Manifest eigene Sicherungs-Regeln hat."""
    neu_mobsf = []
    for f in mobsf:
        if _art_der_regel(f["regel"]) == "backup" and sicherung_begrenzt(m):
            f = dict(f, schwere="hinweis", text=_t("backup_regeln"))
        neu_mobsf.append(f)
    da = {(_art_der_regel(f["regel"]), f["datei"]) for f in neu_mobsf}
    return [f for f in eigene if (_art_der_regel(f["regel"]), f["datei"]) not in da], neu_mobsf


def manifest_pruefen(m: dict) -> tuple:
    """Gibt (funde, zeilen) zurück. funde: dict(regel, datei, schwere, text); zeilen: (Prüfung, Ergebnis)."""
    funde, zeilen = [], []
    a = m["attrs"]
    sdk = (_gefunden(m, "uses-sdk") or [{"attrs": {}}])[0]["attrs"]
    try:
        ziel_sdk = int(sdk.get("android:targetSdkVersion", "0"))
    except ValueError:
        ziel_sdk = 0
    app_liste = _gefunden(m, "application")
    app = app_liste[0] if app_liste else {"tag": "application", "attrs": {}, "kinder": []}
    aa = app["attrs"]
    zeilen.append((_t("z_app"), _t("z_app_wert", paket=a.get('package', '?'), version=a.get('android:versionName', '?'),
                                   code=a.get('android:versionCode', '?'), ziel=sdk.get('android:targetSdkVersion', '?'),
                                   min=sdk.get('android:minSdkVersion', '?'))))
    perms = sorted({p["attrs"].get("android:name", "") for p in _gefunden(m, "uses-permission") + _gefunden(m, "uses-permission-sdk-23")})
    gef = sorted(p.rsplit(".", 1)[-1] for p in perms if p.startswith("android.permission.") and p.rsplit(".", 1)[-1] in GEFAEHRLICH)
    zeilen.append((_t("z_berechtigungen"), _t("z_berechtigungen_wert", n=len(perms), liste=", ".join(gef) if gef else _t("keine"))))

    paket = a.get("package", "")
    if _wahr(aa.get("android:debuggable")):
        funde.append(_fund(R_DEBUG, "AndroidManifest.xml", "mittel", _t("debuggable")))
    if _wahr(aa.get("android:testOnly")) or _wahr(a.get("android:testOnly")):
        funde.append(_fund(R_TEST, "AndroidManifest.xml", "mittel", _t("test_only")))
    if _wahr(aa.get("android:usesCleartextTraffic")):
        funde.append(_fund(R_KLARTEXT, "AndroidManifest.xml", "mittel", _t("klartext")))
    elif "android:usesCleartextTraffic" not in aa and "android:networkSecurityConfig" not in aa and 0 < ziel_sdk < 28:
        zeilen.append((_t("z_netzwerk"), _t("netzwerk_alt", sdk=ziel_sdk)))
    zeilen.append((_t("z_netzwerk_konfig"), _t("vorhanden") if "android:networkSecurityConfig" in aa else _t("keine_eigene")))
    backup = aa.get("android:allowBackup")
    regeln = _t("eigene_regeln") if "android:dataExtractionRules" in aa or "android:fullBackupContent" in aa else ""
    zeilen.append((_t("z_sicherung"), ((_t("an") if _wahr(backup) else _t("aus")) if backup is not None else _t("nicht_gesetzt")) + regeln))
    if backup is not None and _wahr(backup):
        if sicherung_begrenzt(m):
            funde.append(_fund(R_BACKUP, "AndroidManifest.xml", "hinweis", _t("backup_regeln")))
        else:
            funde.append(_fund(R_BACKUP, "AndroidManifest.xml", "niedrig", _t("backup")))

    export, links = 0, 0
    je_art = {"activity": 0, "service": 0, "receiver": 0, "provider": 0}
    for art in ("activity", "activity-alias", "service", "receiver", "provider"):
        for k in _gefunden(app, art):
            ka = k["attrs"]
            name = voller_name(ka.get("android:name", "?"), paket)
            hat_filter, ist_start, hat_link = _intent_infos(k)
            roh = ka.get("android:exported")
            exportiert = _wahr(roh) if roh is not None else (hat_filter and ziel_sdk < 31 and art != "provider")
            if not exportiert:
                continue
            export += 1
            je_art["activity" if art == "activity-alias" else art] += 1
            if ist_start:
                continue
            if hat_link:
                links += 1
                continue
            if art == "provider" and _wahr(ka.get("android:grantUriPermissions")) and not ka.get("android:permission"):
                funde.append(_fund(R_PROVIDER_URI, name, "hoch",
                                   _t("provider_uri", name=name)))
                continue
            if ka.get("android:permission") or ka.get("android:readPermission") or ka.get("android:writePermission"):
                continue
            art_name = _t("art." + ("activity" if art == "activity-alias" else art))
            funde.append(_fund(R_EXPORT if roh is not None else R_EXPORT_FILTER, name, "niedrig",
                               _t("exportiert", art=art_name, name=name)))
    zeilen.append((_t("z_exportiert"), _t("exportiert_wert", export=export, aktivitaeten=je_art["activity"], dienste=je_art["service"],
                                          empfaenger=je_art["receiver"], provider=je_art["provider"],
                                          n=sum(1 for f in funde if _art_der_regel(f["regel"]) == "export"))))
    zeilen.append((_t("z_manifest_netz"), _anz("meldungen", len(funde))))
    return funde, zeilen


def bibliotheken_lesen(pfad: Path) -> list:
    """Zeilen über Bibliotheken, soweit aus dem Paket lesbar: META-INF/*.version (Name, Version) und native .so-Dateien."""
    zeilen = []
    versionen, so = {}, set()
    try:
        with zipfile.ZipFile(pfad) as z:
            for info in z.infolist():
                n = info.filename
                if n.endswith(".version") and "/META-INF/" in "/" + n and info.file_size < 200:
                    wert = z.read(info).decode("utf-8", "replace").strip().splitlines()
                    wert = wert[0].strip() if wert else ""
                    if re.fullmatch(r"[0-9][0-9A-Za-z.+_-]{0,40}", wert):
                        versionen[Path(n).name[:-len(".version")].replace("_", ":", 1)] = wert
                elif n.endswith(".so"):
                    so.add(Path(n).name)
    except (zipfile.BadZipFile, OSError):
        return [(_t("z_bibliotheken"), _t("paket_nicht_lesbar"))]
    if versionen:
        beispiele = ", ".join(f"{k} {v}" for k, v in sorted(versionen.items())[:6])
        zeilen.append((_t("z_bib_version"), _t("bib_version_wert", n=len(versionen), beispiele=beispiele)))
    else:
        zeilen.append((_t("z_bib_version"), _t("keine_lesbar")))
    zeilen.append((_t("z_native"), f"{len(so)}" + (": " + ", ".join(sorted(so)[:6]) if so else "")))
    return zeilen
