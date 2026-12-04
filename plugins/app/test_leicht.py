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
            app_attrs=[("allowBackup", "true"), ("networkSecurityConfig", "@xml/n")],
            komponenten=[komp("activity", "a.Main", "true", filter_start=True), komp("service", "a.S", "false"),
                         komp("receiver", "a.R", "true", permission="android.permission.DUMP"),
                         komp("activity", "a.Link", "true", filter_link=True)])
        self.assertEqual(funde, [])
        z = dict(zeilen)
        self.assertIn("CAMERA", z["Berechtigungen"])
        self.assertIn("3", z["Exportierte Komponenten"])
        self.assertEqual(z["Sicherung (allowBackup)"], "an")

    def test_funde(self):
        funde, _ = self.pruefen(
            app_attrs=[("debuggable", "true"), ("testOnly", "true"), ("usesCleartextTraffic", "true")],
            komponenten=[komp("service", "a.Offen", "true"), komp("provider", "a.P", "true", extra=[("grantUriPermissions", "true")]),
                         komp("activity", "a.Intern", "true"), komp("receiver", "a.Gut", "false")])
        r = self.regeln(funde)
        self.assertIn(("manifest-debuggable", "AndroidManifest.xml", "hoch"), r)
        self.assertIn(("manifest-test-only", "AndroidManifest.xml", "mittel"), r)
        self.assertIn(("manifest-klartext", "AndroidManifest.xml", "mittel"), r)
        self.assertIn(("manifest-exportiert-service", "a.Offen", "mittel"), r)
        self.assertIn(("manifest-provider-uri-rechte", "a.P", "hoch"), r)
        self.assertIn(("manifest-exportiert-activity", "a.Intern", "niedrig"), r)
        self.assertEqual(len(funde), 6)

    def test_alte_ziel_sdk_ohne_exported_mit_filter(self):
        a = komp("receiver", "a.Alt", None, extra=[])
        # Filter ohne exported: bei Ziel-SDK < 31 gilt die Komponente als exportiert
        mit_filter = pb_element("receiver", [("name", "a.Alt")], [pb_element("intent-filter", (), [pb_element("action", [("name", "x")])])])
        funde, _ = pl.manifest_pruefen(lesen(manifest_pb(komponenten=[mit_filter], sdk=("29", "21"))))
        self.assertEqual([f["regel"] for f in funde], ["manifest-exportiert-receiver"])
        funde, _ = pl.manifest_pruefen(lesen(manifest_pb(komponenten=[mit_filter], sdk=("34", "21"))))
        self.assertEqual(funde, [])
        self.assertIsNotNone(a)

    def test_backup_und_minsdk_nur_zeilen(self):
        funde, zeilen = self.pruefen(app_attrs=[("allowBackup", "true"), ("dataExtractionRules", "@xml/x")], sdk=("35", "21"))
        self.assertEqual(funde, [])
        self.assertIn("eigene Regeln", dict(zeilen)["Sicherung (allowBackup)"])


class Xml(unittest.TestCase):
    def test_text_aus_bundletool(self):
        text = ('<manifest xmlns:android="%s" package="p.q" android:versionName="1"><uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>'
                '<application android:debuggable="true"><service android:name="s.S" android:exported="true"/></application></manifest>' % ANDROID)
        funde, _ = pl.manifest_pruefen(pl.manifest_aus_xml(text))
        self.assertEqual({f["regel"] for f in funde}, {"manifest-debuggable", "manifest-exportiert-service"})

    def test_doctype_abgelehnt(self):
        with self.assertRaises(ValueError):
            pl.manifest_aus_xml('<!DOCTYPE x [<!ENTITY a "b">]><manifest/>')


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
        self.assertEqual({f["regel"] for f in funde}, {"manifest-debuggable", "manifest-exportiert-receiver"})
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
