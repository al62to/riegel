# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer pruefung_leicht.py (Grundstufe ohne MobSF) und die Stufenwahl, ohne Docker und ohne Netz.

Aufruf:  python3 -I test_leicht.py
Die Manifeste werden hier selbst gebaut (Protobuf und binaeres XML), mit erfundenen Werten.
"""
import io
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pruefung_app as pa  # noqa: E402
import pruefung_leicht as pl  # noqa: E402
import sprache  # noqa: E402

sprache.setzen("de")   # die Tests prüfen deutsche Sätze (AP-SEC9e)

ANDROID = pl.ANDROID_NS


# ---------------------------------------------------------------- Bauhilfen
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def feld(nr, daten):
    if isinstance(daten, int):
        return varint(nr << 3) + varint(daten)
    if isinstance(daten, str):
        daten = daten.encode()
    return varint(nr << 3 | 2) + varint(len(daten)) + daten


def pb_attr(name, wert, android=True):
    return feld(4, (feld(1, ANDROID) if android else b"") + feld(2, name) + feld(3, wert))


def pb_element(tag, attrs=(), kinder=(), android=True):
    return feld(1, feld(3, tag) + b"".join(pb_attr(n, v, android) for n, v in attrs) + b"".join(feld(5, k) for k in kinder))


def pb_kompiliert_bool(name, wert):
    # Attribut ohne Text, nur kompilierter Wert (Item.prim.boolean_value)
    return feld(4, feld(1, ANDROID) + feld(2, name) + feld(6, feld(7, feld(8, 1 if wert else 0))))


def manifest_pb(app_attrs=(), komponenten=(), sdk=("33", "26"), rechte=("android.permission.CAMERA",)):
    app = pb_element("application", app_attrs, komponenten)
    uses = pb_element("uses-sdk", [("targetSdkVersion", sdk[0]), ("minSdkVersion", sdk[1])])
    kinder = [uses] + [pb_element("uses-permission", [("name", r)]) for r in rechte] + [app]
    el = pb_element("manifest", [("versionName", "1.2.3"), ("versionCode", "12")], kinder)
    # package ohne Namensraum
    return el


def komp(tag, name, exported=None, permission=None, filter_start=False, filter_link=False, extra=()):
    attrs = [("name", name)]
    if exported is not None:
        attrs.append(("exported", exported))
    if permission:
        attrs.append(("permission", permission))
    attrs += list(extra)
    kinder = []
    if filter_start:
        kinder.append(pb_element("intent-filter", (), [pb_element("action", [("name", "android.intent.action.MAIN")]),
                                                         pb_element("category", [("name", "android.intent.category.LAUNCHER")])]))
    if filter_link:
        kinder.append(pb_element("intent-filter", (), [pb_element("action", [("name", "android.intent.action.VIEW")]),
                                                         pb_element("category", [("name", "android.intent.category.BROWSABLE")])]))
    return pb_element(tag, attrs, kinder)


def aab(pfad, manifest_bytes, extra=None):
    with zipfile.ZipFile(pfad, "w") as z:
        z.writestr("base/manifest/AndroidManifest.xml", manifest_bytes)
        for n, d in (extra or {}).items():
            z.writestr(n, d)


def lesen(manifest_bytes):
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "x.aab"
        aab(p, manifest_bytes)
        return pl.manifest_aus_paket(p)


class Protobuf(unittest.TestCase):
    def test_lesen_und_ziele(self):
        m = lesen(manifest_pb(app_attrs=[("debuggable", "true")]))
        self.assertEqual(m["tag"], "manifest")
        self.assertEqual(m["attrs"]["android:versionName"], "1.2.3")
        app = [k for k in m["kinder"] if k["tag"] == "application"][0]
        self.assertEqual(app["attrs"]["android:debuggable"], "true")

    def test_kompilierter_wert_ohne_text(self):
        app = feld(1, feld(3, "application") + pb_kompiliert_bool("debuggable", True))
        m = lesen(feld(1, feld(3, "manifest") + feld(5, app)))
        self.assertEqual(m["kinder"][0]["attrs"]["android:debuggable"], "true")

    def test_kaputt_wird_abgelehnt(self):
        with self.assertRaises(ValueError):
            pl.manifest_aus_protobuf(b"\x0a\xff\xff\xff\xff\x0f")
        with self.assertRaises(ValueError):
            pl.manifest_aus_protobuf(b"")


class Pruefungen(unittest.TestCase):
    def pruefen(self, **kw):
        return pl.manifest_pruefen(lesen(manifest_pb(**kw)))

    def regeln(self, funde):
        return {(f["regel"], f["datei"], f["schwere"]) for f in funde}

    def test_sauber(self):
        funde, zeilen = self.pruefen(
            app_attrs=[("allowBackup", "false"), ("networkSecurityConfig", "@xml/n")],
            komponenten=[komp("activity", "a.Main", "true", filter_start=True), komp("service", "a.S", "false"),
                         komp("receiver", "a.R", "true", permission="android.permission.DUMP"),
                         komp("activity", "a.Link", "true", filter_link=True)])
        self.assertEqual(funde, [])
        z = dict(zeilen)
        self.assertIn("CAMERA", z["Berechtigungen"])
        self.assertIn("3", z["Exportierte Komponenten"])
        self.assertEqual(z["Sicherung (allowBackup)"], "aus")

    def test_funde(self):
        funde, _ = self.pruefen(
            app_attrs=[("debuggable", "true"), ("testOnly", "true"), ("usesCleartextTraffic", "true")],
            komponenten=[komp("service", "a.Offen", "true"), komp("provider", "a.P", "true", extra=[("grantUriPermissions", "true")]),
                         komp("activity", "a.Intern", "true"), komp("receiver", "a.Gut", "false")])
        r = self.regeln(funde)
        # Kennungen und Schwere wie bei MobSF (AP-SEC12b Teil E)
        self.assertIn(("manifest-app_is_debuggable", "AndroidManifest.xml", "mittel"), r)
        self.assertIn(("manifest-app_in_test_mode", "AndroidManifest.xml", "mittel"), r)
        self.assertIn(("manifest-clear_text_traffic", "AndroidManifest.xml", "mittel"), r)
        self.assertIn(("manifest-explicitly_exported", "a.Offen", "niedrig"), r)
        self.assertIn(("manifest-provider-uri-rechte", "a.P", "hoch"), r)
        self.assertIn(("manifest-explicitly_exported", "a.Intern", "niedrig"), r)
        self.assertEqual(len(funde), 6)

    def test_alte_ziel_sdk_ohne_exported_mit_filter(self):
        a = komp("receiver", "a.Alt", None, extra=[])
        # Filter ohne exported: bei Ziel-SDK < 31 gilt die Komponente als exportiert
        mit_filter = pb_element("receiver", [("name", "a.Alt")], [pb_element("intent-filter", (), [pb_element("action", [("name", "x")])])])
        funde, _ = pl.manifest_pruefen(lesen(manifest_pb(komponenten=[mit_filter], sdk=("29", "21"))))
        self.assertEqual([f["regel"] for f in funde], ["manifest-exported_intent_filter_exists"])
        funde, _ = pl.manifest_pruefen(lesen(manifest_pb(komponenten=[mit_filter], sdk=("34", "21"))))
        self.assertEqual(funde, [])
        self.assertIsNotNone(a)

    def test_backup_mit_regeln_nur_hinweis(self):
        funde, zeilen = self.pruefen(app_attrs=[("allowBackup", "true"), ("dataExtractionRules", "@xml/x")], sdk=("35", "21"))
        self.assertEqual(self.regeln(funde), {("manifest-app_allowbackup", "AndroidManifest.xml", "hinweis")})
        self.assertIn("eigene Regeln", dict(zeilen)["Sicherung (allowBackup)"])


class Xml(unittest.TestCase):
    def test_text_aus_bundletool(self):
        text = ('<manifest xmlns:android="%s" package="p.q" android:versionName="1"><uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>'
                '<application android:debuggable="true"><service android:name="s.S" android:exported="true"/></application></manifest>' % ANDROID)
        funde, _ = pl.manifest_pruefen(pl.manifest_aus_xml(text))
        self.assertEqual({f["regel"] for f in funde}, {"manifest-app_is_debuggable", "manifest-explicitly_exported"})

    def test_doctype_abgelehnt(self):
        with self.assertRaises(ValueError):
            pl.manifest_aus_xml('<!DOCTYPE x [<!ENTITY a "b">]><manifest/>')


# ---------------------------------------------------------------- Manifest als XML-Text (AP-SEC12b Teil E)
def manifest_xml(app_attrs="", komponenten="", ziel="34"):
    """Erfundenes Manifest, wie `bundletool dump manifest` es als Text liefert."""
    return ('<manifest xmlns:android="%s" package="com.beispiel.app" android:versionCode="3" android:versionName="1.0">'
            '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="%s"/>'
            '<application %s>%s</application></manifest>' % (ANDROID, ziel, app_attrs, komponenten))


START = ('<activity android:name=".Start" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/>'
         '<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>')


class ManifestText(unittest.TestCase):
    def funde(self, *a, **kw):
        f, z = pl.manifest_pruefen(pl.manifest_aus_xml(manifest_xml(*a, **kw)))
        return {(x["regel"], x["datei"], x["schwere"]) for x in f}, dict(z)

    def test_exportiert_mit_und_ohne_berechtigung_start_nicht(self):
        r, z = self.funde(komponenten=START
                          + '<service android:name=".Offen" android:exported="true"/>'
                          + '<receiver android:name="com.beispiel.app.Geschuetzt" android:exported="true" android:permission="com.beispiel.app.EIGEN"/>'
                          + '<provider android:name="Daten" android:exported="true" android:authorities="com.beispiel.app.daten"/>'
                          + '<activity android:name=".Intern" android:exported="false"/>')
        self.assertEqual(r, {("manifest-explicitly_exported", "com.beispiel.app.Offen", "niedrig"),
                             ("manifest-explicitly_exported", "com.beispiel.app.Daten", "niedrig")})
        self.assertIn("4 (Aktivitäten 1, Dienste 1, Empfänger 1, Provider 1;", z["Exportierte Komponenten"])
        self.assertIn("ohne Schutz gemeldet: 2", z["Exportierte Komponenten"])

    def test_implizit_exportiert_nur_unter_31(self):
        filt = '<receiver android:name=".Alt"><intent-filter><action android:name="com.beispiel.app.TUN"/></intent-filter></receiver>'
        r, _ = self.funde(komponenten=START.replace(' android:exported="true"', "") + filt, ziel="30")
        self.assertEqual(r, {("manifest-exported_intent_filter_exists", "com.beispiel.app.Alt", "niedrig")})   # Start-Aktivität nicht
        r, _ = self.funde(komponenten=filt, ziel="31")
        self.assertEqual(r, set())

    def test_debuggable_klartext_backup(self):
        r, z = self.funde('android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true"')
        self.assertEqual(r, {("manifest-app_is_debuggable", "AndroidManifest.xml", "mittel"),
                             ("manifest-clear_text_traffic", "AndroidManifest.xml", "mittel"),
                             ("manifest-app_allowbackup", "AndroidManifest.xml", "niedrig")})
        self.assertEqual(z["Sicherung (allowBackup)"], "an")

    def test_backup_mit_regeln_ist_hinweis(self):
        for attr in ('android:dataExtractionRules="@xml/regeln"', 'android:fullBackupContent="@xml/sicherung"'):
            f, z = pl.manifest_pruefen(pl.manifest_aus_xml(manifest_xml('android:allowBackup="true" ' + attr)))
            self.assertEqual([(x["regel"], x["schwere"]) for x in f], [("manifest-app_allowbackup", "hinweis")])
            self.assertIn("begrenzen", f[0]["text"])
            self.assertIn("eigene Regeln", dict(z)["Sicherung (allowBackup)"])
        r, _ = self.funde('android:allowBackup="false"')
        self.assertEqual(r, set())

    def test_kaputtes_xml_und_entities(self):
        with self.assertRaises(ValueError):
            pl.manifest_aus_xml("<manifest><application></manifest>")
        with self.assertRaises(ValueError):
            pl.manifest_aus_xml('<?xml version="1.0"?><!DOCTYPE m [<!ENTITY e "x">]><manifest a="&e;"/>')


class MitMobsf(unittest.TestCase):
    """Läuft MobSF und die eigene Prüfung, zählt ein gleichartiger Fund nur einmal (Regel-Art und Komponente)."""

    def bericht(self):
        return {"manifest_analysis": {"manifest_findings": [
            {"rule": "explicitly_exported", "severity": "warning", "title": "<strong>Service</strong> (com.beispiel.app.Offen) is not Protected."},
            {"rule": "app_is_debuggable", "severity": "high", "title": "Debug Enabled For App"},
            {"rule": "app_allowbackup", "severity": "warning", "title": "Application Data can be Backed up"},
            {"rule": "vulnerable_os_version", "severity": "warning", "title": "App can be installed on an old Android version"}]}}

    def test_keine_doppelung(self):
        m = pl.manifest_aus_xml(manifest_xml('android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true"',
                                             START + '<service android:name=".Offen" android:exported="true"/>'
                                             + '<receiver android:name=".Nur" android:exported="true"/>'))
        eigene, _ = pl.manifest_pruefen(m)
        mobsf, _ = pa.mobsf_uebersetzen(self.bericht())
        rest, mobsf2 = pl.mit_mobsf_abgleichen(eigene, mobsf, m)
        # nur, was MobSF nicht gemeldet hat: Klartext und der Empfänger
        self.assertEqual({(f["regel"], f["datei"]) for f in rest}, {("manifest-clear_text_traffic", "AndroidManifest.xml"),
                                                                    ("manifest-explicitly_exported", "com.beispiel.app.Nur")})
        alle = [(f["regel"], f["datei"]) for f in rest + mobsf2]
        self.assertEqual(len(alle), len(set(alle)))
        self.assertIn(("manifest-app_allowbackup", "AndroidManifest.xml", "niedrig"), {(f["regel"], f["datei"], f["schwere"]) for f in mobsf2})

    def test_mobsf_backup_wird_hinweis_bei_regeln(self):
        m = pl.manifest_aus_xml(manifest_xml('android:allowBackup="true" android:dataExtractionRules="@xml/regeln"'))
        eigene, _ = pl.manifest_pruefen(m)
        mobsf, _ = pa.mobsf_uebersetzen(self.bericht())
        rest, mobsf2 = pl.mit_mobsf_abgleichen(eigene, mobsf, m)
        b = [f for f in mobsf2 if f["regel"] == "manifest-app_allowbackup"]
        self.assertEqual([f["schwere"] for f in b], ["hinweis"])
        self.assertIn("begrenzen", b[0]["text"])
        self.assertEqual([f for f in rest if "backup" in f["regel"]], [])   # eigener Hinweis fällt weg, MobSF bleibt
        # ohne lesbares Manifest bleibt die Schwere von MobSF
        _, mobsf3 = pl.mit_mobsf_abgleichen([], pa.mobsf_uebersetzen(self.bericht())[0], None)
        self.assertEqual([f["schwere"] for f in mobsf3 if f["regel"] == "manifest-app_allowbackup"], ["niedrig"])

    def test_karten_baustein(self):
        import erklaerungen
        d = erklaerungen.laden("de")
        hinweis = {"werkzeug": "mobsf", "regel": "manifest-app_allowbackup", "schwere": "hinweis"}
        self.assertEqual(erklaerungen.art_fuer(hinweis, d), "app_sicherung_begrenzt")
        self.assertEqual(erklaerungen.art_fuer(dict(hinweis, schwere="niedrig"), d), "app_sicherung")
        self.assertEqual(erklaerungen.art_fuer({"werkzeug": "manifest-pruefung", "regel": "manifest-explicitly_exported", "schwere": "niedrig"}, d),
                         "app_exportiert")
        self.assertEqual(erklaerungen.art_fuer({"werkzeug": "mobsf", "regel": "manifest-clear_text_traffic", "schwere": "mittel"}, d),
                         "app_klartext")


class ManifestHolen(unittest.TestCase):
    """bundletool als Attrappe: es wird kein Java gestartet."""

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.ordner = Path(self.t.name)
        self.kopie = self.ordner / "bundle.aab"
        aab(self.kopie, manifest_pb(app_attrs=[("debuggable", "true")]))
        self.jar = self.ordner / "bundletool.jar"
        self.jar.write_bytes(b"attrappe")
        self.summen = {"bundletool_pfad": str(self.jar), "bundletool": pa.sha256(self.jar)}
        self.alt = (pa.lauf, pa.shutil.which)

    def tearDown(self):
        pa.lauf, pa.shutil.which = self.alt
        self.t.cleanup()

    def test_mit_bundletool(self):
        aufrufe = []

        def lauf(cmd, timeout=600, **kw):
            aufrufe.append(cmd)
            return pa.subprocess.CompletedProcess(cmd, 0, manifest_xml('android:allowBackup="true"'), "")
        pa.lauf, pa.shutil.which = lauf, lambda n: "/usr/bin/" + n
        m, quelle, notiz = pa.manifest_holen(self.kopie, self.summen)
        self.assertEqual((quelle, notiz), ("bundletool dump manifest", None))
        self.assertEqual(aufrufe[0][3:5], ["dump", "manifest"])
        self.assertEqual(m["attrs"]["package"], "com.beispiel.app")

    def test_ohne_java_oder_mit_fehler(self):
        pa.shutil.which = lambda n: None
        m, quelle, notiz = pa.manifest_holen(self.kopie, self.summen)
        self.assertEqual(quelle, "eigener Leser")
        self.assertIn("Java fehlt", notiz)
        self.assertEqual([f["regel"] for f in pl.manifest_pruefen(m)[0]], ["manifest-app_is_debuggable"])
        pa.shutil.which = lambda n: "/usr/bin/" + n
        _, _, notiz = pa.manifest_holen(self.kopie, dict(self.summen, bundletool="0" * 64))
        self.assertIn("Prüfsumme", notiz)
        pa.lauf = lambda cmd, timeout=600, **kw: pa.subprocess.CompletedProcess(cmd, 1, "", "kaputt")
        _, quelle, notiz = pa.manifest_holen(self.kopie, self.summen)
        self.assertEqual(quelle, "eigener Leser")
        self.assertIn("dump manifest", notiz)


def axml(baum):
    """Baut binaeres Android-XML (UTF-16-Stringtabelle) fuer einen kleinen Baum (tag, attrs, kinder)."""
    strings = []

    def idx(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)
    idx(ANDROID)
    idx("android")
    chunks = []

    def el(tag, attrs, kinder):
        a = b""
        for (name, wert, typ) in attrs:
            ns = idx(ANDROID) if name != "package" else -1
            if typ == "bool":
                a += struct.pack("<iiiHBBI", ns, idx(name), -1, 8, 0, 0x12, 0xFFFFFFFF if wert else 0)
            else:
                a += struct.pack("<iiiHBBI", ns, idx(name), idx(wert), 8, 0, 0x03, idx(wert))
        chunks.append(struct.pack("<HHIiiiiHHHHHH", 0x0102, 16, 36 + len(a), 1, -1, -1, idx(tag), 20, 20, len(attrs), 0, 0, 0) + a)
        for k in kinder:
            el(*k)
        chunks.append(struct.pack("<HHIiiii", 0x0103, 16, 24, 1, -1, -1, idx(tag)))
    chunks.append(struct.pack("<HHIiiii", 0x0100, 16, 24, 1, -1, 1, 0))   # Namensraum android
    el(*baum)
    koerper = b"".join(chunks)
    blobs = [struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00" for s in strings]
    offs, pos = [], 0
    for b in blobs:
        offs.append(pos)
        pos += len(b)
    pool_body = b"".join(blobs)
    kopf = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, kopf + len(pool_body), len(strings), 0, 0, kopf, 0) + struct.pack("<%dI" % len(strings), *offs) + pool_body
    gesamt = 8 + len(pool) + len(koerper)
    return struct.pack("<HHI", 0x0003, 8, gesamt) + pool + koerper


class BinaeresXml(unittest.TestCase):
    def test_apk_manifest(self):
        daten = axml(("manifest", [("package", "p.q", "s"), ("versionName", "2.0", "s")], [
            ("uses-sdk", [("minSdkVersion", "26", "s"), ("targetSdkVersion", "35", "s")], []),
            ("application", [("debuggable", True, "bool")], [("receiver", [("name", "r.R", "s"), ("exported", True, "bool")], [])])]))
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "x.apk"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("AndroidManifest.xml", daten)
            m = pl.manifest_aus_paket(p)
        self.assertEqual(m["attrs"]["package"], "p.q")
        funde, zeilen = pl.manifest_pruefen(m)
        self.assertEqual({f["regel"] for f in funde}, {"manifest-app_is_debuggable", "manifest-explicitly_exported"})
        self.assertIn("2.0", dict(zeilen)["App"])

    def test_kein_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "x.apk"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("a.txt", "x")
            with self.assertRaises(ValueError):
                pl.manifest_aus_paket(p)
            with self.assertRaises(ValueError):
                pl.manifest_aus_axml(b"\x00" * 20)


class Bibliotheken(unittest.TestCase):
    def test_version_und_so(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "x.aab"
            aab(p, b"", {"base/root/META-INF/androidx.core_core.version": "1.13.1\n", "base/root/META-INF/x_y.version": "<script>",
                         "base/lib/arm64-v8a/libfoo.so": b"x"})
            z = dict(pl.bibliotheken_lesen(p))
        self.assertIn("1 (z. B. androidx.core:core 1.13.1)", z["Bibliotheken mit Versionsdatei"])
        self.assertIn("libfoo.so", z["Native Bibliotheken (.so)"])


class Stufe(unittest.TestCase):
    def test_ohne_docker_erzwungen(self):
        self.assertEqual(pa.docker_stufe(ohne=True)[0], False)
        os.environ["SICHERHEIT_OHNE_DOCKER"] = "1"
        try:
            self.assertEqual(pa.docker_stufe()[0], False)
        finally:
            del os.environ["SICHERHEIT_OHNE_DOCKER"]

    def test_docker_fehlt(self):
        with tempfile.TemporaryDirectory() as t:
            ok, grund = pa.docker_stufe({"PATH": t})
        self.assertFalse(ok)
        self.assertIn("nicht gefunden", grund)

    def test_docker_da_aber_aus_ohne_colima(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "docker"
            d.write_text("#!/bin/sh\nexit 1\n")
            d.chmod(0o755)
            ok, grund = pa.docker_stufe({"PATH": t})
        self.assertFalse(ok)
        self.assertIn("läuft aber nicht", grund)

    def test_docker_laeuft(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "docker"
            d.write_text("#!/bin/sh\nexit 0\n")
            d.chmod(0o755)
            self.assertEqual(pa.docker_stufe({"PATH": t})[0], True)

    def test_fingerabdruck_stufen(self):
        alt_mobsf = {"sha256": "a"}
        alt_grund = {"sha256": "a", "stufe": "grundstufe"}
        self.assertTrue(pa.vergleichen("a", alt_mobsf, True))
        self.assertTrue(pa.vergleichen("a", alt_mobsf, False))
        self.assertFalse(pa.vergleichen("a", alt_grund, True))   # mit Docker neu pruefen
        self.assertTrue(pa.vergleichen("a", alt_grund, False))
        self.assertFalse(pa.vergleichen("b", alt_mobsf, False))


if __name__ == "__main__":
    unittest.main()
