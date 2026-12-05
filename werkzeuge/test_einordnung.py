# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer die automatische Einordnung von Laerm (AP-SEC7a), nur erfundene Daten.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_einordnung.py
"""

import datetime as dt
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["SICHERHEIT_SALZ_DATEI"] = str(Path(tempfile.mkdtemp()) / "salz")   # eigenes Salz fuer die Tests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import einordnung  # noqa: E402
import erklaerungen  # noqa: E402
import pakete  # noqa: E402
import pruefen  # noqa: E402
import sprache  # noqa: E402
import yaml  # noqa: E402

REGELN = pruefen.standard_regeln_laden()
BASIS_PRIVAT = Path(__file__).resolve().parent.parent
# Englische Ausgabe: keine Umlaute, kein ß, keine häufigen deutschen Wörter (AP-SEC9e)
DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(und|nicht|geprüft|Befund|Hinweis|oder|der|die|das|ist|mit|für|kein|keine|Zeile|Regel|Treffer)\b", re.I)


def setUpModule():
    sprache.setzen("de")   # LANG ist hier leer (= Englisch); die Tests prüfen deutsche Sätze


def fund(**kw):
    f = {"repo": "app", "werkzeug": "opengrep", "regel": "python.lang.security.use-defused-xml.use-defused-xml",
         "datei": "tools/bild.py", "zeile": 3, "schwere": "mittel", "text": "x", "paket": None, "version": None,
         "festgelegt": None, "behoben_ab": None}
    f.update(kw)
    return f


def ein(f, einstellung=None, repos=None):
    uebrig, e = einordnung.einordnen([f], REGELN, einstellung, repos or {})
    return e[0]["regel_id"] if e else None


class Gruppen(unittest.TestCase):
    def test_bau_werkzeuge_positiv_und_negativ(self):
        self.assertEqual(ein(fund()), "B01")
        self.assertEqual(ein(fund(datei="a/scripts/x.py", regel="x.formatted-sql-query")), "B02")
        self.assertEqual(ein(fund(datei="tools/pruefe.mjs", regel="javascript.detect-non-literal-regexp")), "B03")
        self.assertEqual(ein(fund(datei="werkzeuge/a.py", regel="x.dangerous-subprocess-use-tainted-env-args")), "B04")
        # derselbe Treffer im ausgelieferten Code bleibt Befund
        self.assertIsNone(ein(fund(datei="server/app.py")))
        self.assertIsNone(ein(fund(datei="src/tools_extra/x.py")))

    def test_fehlalarme_12b(self):
        """AP-SEC12b Teil D: Logging in Rechner-Werkzeugen (B05), TLS-Testserver und Logging nur in Tests (T03); erfunden."""
        self.assertEqual(ein(fund(datei="tools/Hochladen.java", regel="android_logging", schwere="niedrig")), "B05")
        self.assertEqual(ein(fund(datei="tools/probe/Kamera.java", regel="android_logging", schwere="niedrig")), "B05")
        self.assertIsNone(ein(fund(datei="app/src/main/java/com/beispiel/Haupt.java", regel="android_logging", schwere="niedrig")))
        for datei in ("app/src/androidTest/kotlin/com/beispiel/GeraetTest.kt", "kern/src/commonTest/kotlin/AbrufTest.kt",
                      "ios/BeispielTests/UebertragenTests.swift"):
            for regel in ("android_ssl_pinning", "android_kotlin_logging", "ios_log"):
                self.assertEqual(ein(fund(datei=datei, regel=regel, schwere="niedrig")), "T03", (datei, regel))
        # dieselben Regeln im App-Code bleiben Befund
        self.assertIsNone(ein(fund(datei="app/src/main/kotlin/com/beispiel/Abruf.kt", regel="android_ssl_pinning", schwere="niedrig")))
        self.assertIsNone(ein(fund(datei="ios/Beispiel/KarteView.swift", regel="ios_log", schwere="niedrig")))
        # Geheimnisse bleiben in Testordnern Befund (auch ein Testschlüssel; nur mit Akzeptieren)
        self.assertIsNone(ein(fund(werkzeug="betterleaks", datei="app/src/androidTest/assets/test.p12", regel="pkcs12-file",
                                   zeile=None, schwere="hoch")))

    def test_informationsregeln_positiv_und_negativ(self):
        self.assertEqual(ein(fund(regel="kotlin.gcm-detection", datei="a/Kryp.kt", schwere="hinweis")), "I01")
        self.assertEqual(ein(fund(werkzeug="zizmor", regel="zizmor/anonymous-definition", datei=".github/workflows/a.yml")), "I02")
        self.assertEqual(ein(fund(werkzeug="mobsf", regel="manifest-vulnerable_os_version", datei="AndroidManifest.xml")), "I03")
        self.assertEqual(ein(fund(werkzeug="mobsf-ios", regel="macho-rpath", datei="Hauptprogramm")), "I04")
        self.assertEqual(ein(fund(regel="x.contains-bidirectional-characters", datei="src/daten/zeichen.json", schwere="mittel")), "F06")
        self.assertIsNone(ein(fund(regel="x.contains-bidirectional-characters", datei="src/main.js", schwere="mittel")))
        # echte Schwachstelle im selben Werkzeug bleibt Befund
        self.assertIsNone(ein(fund(werkzeug="zizmor", regel="zizmor/template-injection", datei=".github/workflows/a.yml")))
        self.assertIsNone(ein(fund(werkzeug="zizmor", regel="zizmor/unpinned-uses", datei=".github/workflows/a.yml")))

    def test_testdaten_positiv_und_negativ(self):
        self.assertEqual(ein(fund(datei="tests/test_a.py", regel="x.insecure-hash-algorithm-sha1")), "T01")
        self.assertEqual(ein(fund(datei="app/src/test/Beispiel.kt", regel="x.plaintext-http-link")), "T01")
        self.assertEqual(ein(fund(datei="app/src/debug/AndroidManifest.xml", regel="exported_activity")), "T02")
        self.assertIsNone(ein(fund(datei="src/main.py", regel="x.insecure-hash-algorithm-sha1")))
        # Geheimnisartige Opengrep-Regel in einer Testdatei bleibt Befund
        self.assertIsNone(ein(fund(datei="tests/test_a.py", regel="x.hardcoded-password-default-argument")))

    def test_geheimnis_in_testdatei_bleibt_befund(self):
        for w in ("betterleaks", "betterleaks-bundle"):
            f = fund(werkzeug=w, regel="generic-api-key", datei="tests/test_schluessel.py", schwere="hoch")
            self.assertIsNone(ein(f), w)
        self.assertIsNone(ein(fund(werkzeug="betterleaks", regel="generic-api-key", datei="tools/a.py", schwere="hoch")))

    def test_belegter_fehlalarm_genau(self):
        f = fund(werkzeug="betterleaks-bundle", regel="betterleaks-generic-api-key", schwere="hoch",
                 datei="base/root/META-INF/org/jetbrains/kotlinx/kotlinx-serialization-core-jvm/verification.properties")
        self.assertEqual(ein(f), "F04")
        self.assertIsNone(ein({**f, "datei": "base/root/META-INF/org/jetbrains/kotlinx/x/andere.properties"}))
        self.assertIsNone(ein({**f, "regel": "betterleaks-aws-access-key"}))
        self.assertIsNone(ein({**f, "schwere": "kritisch"}))

    def test_kritisch_nie(self):
        self.assertIsNone(ein(fund(schwere="kritisch", datei="server/x.py")))
        self.assertIsNone(ein(fund(regel="gcm-detection", schwere="kritisch")))
        self.assertIsNone(ein(fund(werkzeug="zizmor", regel="zizmor/anonymous-definition", schwere="kritisch")))
        self.assertIsNone(ein(fund(werkzeug="mobsf", regel="manifest-vulnerable_os_version", schwere="kritisch")))

    def test_opengrep_error_stufe_nur_bei_bau_werkzeugen_und_testdaten(self):
        # Opengrep-Stufe ERROR ergibt "hoch" (AP-SEC9g2): im Bau-Werkzeug und in Testdaten kein echter Befund ...
        self.assertEqual(ein(fund(schwere="hoch")), "B01")
        self.assertEqual(ein(fund(schwere="hoch", datei="tests/test_a.py", regel="x.sqlalchemy-execute-raw-query")), "T01")
        # ... "kritisch" kommt nur aus der Kritisch-Liste (echte Gefahr) und wird nie eingeordnet, auch nicht im Bau-Werkzeug
        self.assertIsNone(ein(fund(schwere="kritisch")))
        self.assertIsNone(ein(fund(schwere="kritisch", datei="tests/test_a.py", regel="x.sqlalchemy-execute-raw-query")))
        # ... im ausgelieferten Code bleibt es ein Befund, ebenso jede andere kritische Meldung
        self.assertIsNone(ein(fund(schwere="kritisch", datei="server/app.py")))
        self.assertIsNone(ein(fund(schwere="kritisch", werkzeug="zizmor", regel="zizmor/use-defused-xml", datei="tools/a.py")))
        self.assertIsNone(ein(fund(schwere="kritisch", regel="x.subprocess-shell-true", datei="tools/a.py")))

    def test_sql_fester_text(self):
        """AP-SEC9g2 Teil C1: nur fester Text ohne Einsetzung und Verkettung ist kein Befund."""
        ok = ['db.execSQL("CREATE TABLE a (id INTEGER)")', 'db.rawQuery("SELECT * FROM a WHERE id = ?", arrayOf(id))',
              'db.execSQL("""\n  CREATE TABLE b (x TEXT)\n""".trimIndent())']
        nein = ['db.rawQuery("SELECT * FROM a WHERE id = $id", null)', 'db.execSQL("SELECT ${x.y}")', 'db.execSQL("DELETE FROM " + t)',
                'db.execSQL(sql)', 'db.execSQL("A %s".format(x))', 'db.execSQL("SELECT 1"', 'gar kein Aufruf']
        ok.append('db.execSQL(\n  "INSERT INTO a (x, y) " +\n  "VALUES (1, 2)",\n)')   # Text + Text setzt nichts ein
        nein.append('db.execSQL("INSERT INTO a VALUES " + werte)')
        for c in ok:
            self.assertTrue(einordnung.sql_fester_text(c), c)
        for c in nein:
            self.assertFalse(einordnung.sql_fester_text(c), c)

    def test_regex_dos_nur_in_bau_werkzeugen(self):
        self.assertEqual(ein(fund(regel="regex_dos", datei="web/tools/pruefe.mjs", schwere="mittel")), "B03")
        self.assertIsNone(ein(fund(regel="regex_dos", datei="web/src/server.js", schwere="mittel")))

    def test_kotlin_testordner_sind_testdaten(self):
        for d in ("app/src/test/java/a/DbTest.kt", "app/src/androidTest/a/B.kt", "core/src/jvmTest/a/C.kt", "x/MigrationTest.kt"):
            self.assertEqual(ein(fund(regel="android_kotlin_sql_raw_query", datei=d, schwere="mittel")), "T01", d)
        self.assertIsNone(ein(fund(regel="android_kotlin_sql_raw_query", datei="app/src/main/a/Db.kt", schwere="mittel")))

    def test_sql_regel_liest_die_datei(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "D.kt").write_text('val a = 1\ndb.execSQL("CREATE TABLE t (x TEXT)")\ndb.execSQL("DROP TABLE " + name)\n', encoding="utf-8")
        repos = {"app": {"name": "app", "ok": True, "pfad": tmp}}
        f = lambda z: fund(repo="app", regel="android_kotlin_sql_raw_query", datei="D.kt", zeile=z, schwere="mittel")  # noqa: E731
        self.assertEqual(ein(f(2), repos=repos), "F07")
        self.assertIsNone(ein(f(3), repos=repos))
        self.assertIsNone(ein(f(9), repos=repos))   # Zeile gibt es nicht: im Zweifel Befund

    def test_register_erste_einordnung_mehrere_stellen_einer_datei(self):
        """AP-SEC9g2: Erste Einordnung mit zwei Stellen in derselben Datei: beide eingeordnet (früher: zweite "neu prüfen")."""
        tmp = Path(tempfile.mkdtemp())
        (tmp / "tools").mkdir()
        (tmp / "tools" / "a.py").write_text("import x\nET.parse(a)\nET.parse(b)\n", encoding="utf-8")
        repos = {"app": {"name": "app", "ok": True, "pfad": tmp}}
        funde = [fund(repo="app", datei="tools/a.py", zeile=z) for z in (2, 3)]
        register = {}
        uebrig, e = einordnung.einordnen(funde, REGELN, {}, repos, register)
        self.assertEqual((len(uebrig), len(e)), (0, 2))
        self.assertEqual(len(next(iter(register.values()))), 2)
        # Nächster Lauf, eine Stelle geändert: nur diese wird "neu prüfen"
        (tmp / "tools" / "a.py").write_text("import x\nET.parse(a)\nET.parse(c)\n", encoding="utf-8")
        funde = [fund(repo="app", datei="tools/a.py", zeile=z) for z in (2, 3)]
        uebrig, e = einordnung.einordnen(funde, REGELN, {}, repos, register)
        self.assertEqual((len(uebrig), len(e)), (1, 1))
        self.assertIn("neu_pruefen", uebrig[0])

    def test_ueber_schwerestufe_bleibt_befund(self):
        self.assertIsNone(ein(fund(schwere="hoch", regel="x.detect-non-literal-regexp")))   # B03 gilt bis mittel (ohne opengrep_error_ok)

    def test_osv_nie(self):
        f = fund(werkzeug="osv-scanner", regel="GHSA-x", datei="tools/package-lock.json", paket="a", schwere="niedrig")
        self.assertIsNone(ein(f))

    def test_statische_seiten_nur_wenn_eingetragen(self):
        f = fund(repo="aussen:beispiel.example", werkzeug="testssl", regel="tls-BREACH", datei="beispiel.example", schwere="niedrig")
        self.assertIsNone(ein(f))
        self.assertEqual(ein(f, {"statische_seiten": ["beispiel.example"]}), "F05")
        self.assertIsNone(ein({**f, "repo": "aussen:api.example"}, {"statische_seiten": ["beispiel.example"]}))
        self.assertIsNone(ein({**f, "regel": "tls-ROBOT"}, {"statische_seiten": ["beispiel.example"]}))


class Pruefungen(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repos = {"app": {"name": "app", "ok": True, "pfad": self.tmp}}

    def manifest(self, inhalt: str, name="AndroidManifest.xml"):
        (self.tmp / name).write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>'
                                     + inhalt + "</application></manifest>", encoding="utf-8")

    START = ('<activity android:name=".A" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/>'
             '</intent-filter></activity>')

    def f(self):
        return fund(regel="java.android.exported_activity", datei="AndroidManifest.xml", zeile=1)

    def test_nur_start_aktivitaet(self):
        self.manifest(self.START)
        self.assertEqual(ein(self.f(), repos=self.repos), "F01")

    def test_exportierte_nicht_start_aktivitaet_bleibt_befund(self):
        self.manifest(self.START + '<activity android:name=".B" android:exported="true"/>')
        self.assertIsNone(ein(self.f(), repos=self.repos))

    def test_exportierter_dienst_bleibt_befund(self):
        self.manifest(self.START + '<service android:name=".S" android:exported="true"/>')
        self.assertIsNone(ein(self.f(), repos=self.repos))

    def test_manifest_mit_entitaeten_bleibt_befund(self):
        self.manifest(self.START)
        text = (self.tmp / "AndroidManifest.xml").read_text(encoding="utf-8")
        (self.tmp / "AndroidManifest.xml").write_text('<!DOCTYPE x [<!ENTITY a "aaaa">]>' + text, encoding="utf-8")
        self.assertIsNone(ein(self.f(), repos=self.repos))   # fremdes Repo mit Entitaeten: nie automatisch eingeordnet

    def test_datei_fehlt_oder_kaputt_bleibt_befund(self):
        self.assertIsNone(ein(self.f(), repos=self.repos))
        (self.tmp / "AndroidManifest.xml").write_text("<kaputt", encoding="utf-8")
        self.assertIsNone(ein(self.f(), repos=self.repos))

    def test_canonical_nur_wenn_zeile_passt(self):
        (self.tmp / "index.html").write_text('<head>\n<link rel="canonical" href="https://beispiel.example/">\n'
                                             '<script src="https://cdn.example/x.js"></script>\n', encoding="utf-8")
        g = fund(regel="html.security.missing-integrity", datei="index.html", zeile=2)
        self.assertEqual(ein(g, repos=self.repos), "F02")
        self.assertIsNone(ein({**g, "zeile": 3}, repos=self.repos))
        self.assertIsNone(ein({**g, "zeile": 99}, repos=self.repos))
        self.assertIsNone(ein({**g, "zeile": None}, repos=self.repos))


class Abschalten(unittest.TestCase):
    def test_regel_gruppe_alles_aus(self):
        f = fund()
        self.assertEqual(ein(f), "B01")
        self.assertIsNone(ein(f, {"aus": ["B01"]}))
        self.assertIsNone(ein(f, {"gruppen_aus": ["bau-werkzeuge"]}))
        self.assertIsNone(ein(f, {"alle_aus": True}))
        self.assertEqual(ein(f, {"aus": ["I01"], "gruppen_aus": ["testdaten"]}), "B01")


class Regeldatei(unittest.TestCase):
    def test_geheimnis_ohne_beleg_wird_abgelehnt(self):
        for r in ({"werkzeug": "betterleaks", "regel": "x", "datei": "a.txt"},
                  {"werkzeug": "betterleaks", "regel": "x", "datei": "a.txt", "belegter_fehlalarm": True},
                  {"werkzeug": "betterleaks", "regel": "x", "datei": "*", "belegter_fehlalarm": True, "beleg": "b"},
                  {"werkzeug": "betterleaks", "datei": "a.txt", "belegter_fehlalarm": True, "beleg": "b"}):
            with self.assertRaises(einordnung.RegelFehler):
                einordnung.regeln_pruefen({"regeln": [{"id": "X", "gruppe": "g", "begruendung": "b", **r}]})

    def test_opengrep_error_ok_nur_eng(self):
        basis = {"id": "X", "gruppe": "bau-werkzeuge", "begruendung": "b", "opengrep_error_ok": True}
        for r in ({"werkzeug": "zizmor", "regel": "x", "datei": "tools/*"}, {"werkzeug": "opengrep", "datei": "tools/*"},
                  {"werkzeug": "opengrep", "regel": "x"}, {"werkzeug": "opengrep", "regel": "x", "datei": "a/*", "gruppe": "informationsregeln"}):
            with self.assertRaises(einordnung.RegelFehler):
                einordnung.regeln_pruefen({"regeln": [{**basis, **r}]})
        einordnung.regeln_pruefen({"regeln": [{**basis, "werkzeug": "opengrep", "regel": "x", "datei": "tools/*"}]})

    def test_osv_und_kritisch_und_zu_breit_und_doppelt_abgelehnt(self):
        basis = {"id": "X", "gruppe": "g", "begruendung": "b"}
        for r in ({"werkzeug": "osv-scanner", "regel": "x"}, {"werkzeug": "opengrep", "regel": "x", "schwere_max": "kritisch"},
                  {"werkzeug": "opengrep"}, {"werkzeug": "opengrep", "regel": "x", "begruendung": ""}):
            with self.assertRaises(einordnung.RegelFehler):
                einordnung.regeln_pruefen({"regeln": [{**basis, **r}]})
        gut = {**basis, "werkzeug": "opengrep", "regel": "x"}
        with self.assertRaises(einordnung.RegelFehler):
            einordnung.regeln_pruefen({"regeln": [gut, gut]})

    def test_mitgelieferte_datei_ist_gueltig_und_ohne_projektnamen(self):
        self.assertGreaterEqual(len(REGELN), 10)
        text = pruefen.STANDARD_EINORDNUNG.read_text(encoding="utf-8").lower()
        sperr = BASIS_PRIVAT / "konfig" / "sperrliste.txt"          # nur im privaten Repo vorhanden; dort zusaetzlich streng pruefen
        if sperr.is_file():
            for z in sperr.read_text(encoding="utf-8").splitlines():
                z = z.strip().lower()
                if z and not z.startswith("#") and not z.startswith("re:") and len(z) > 3:
                    self.assertNotIn(z, text, z)
        for name in ("projekt:", "kurzname:", "release_bundle", "api_key"):
            self.assertNotIn(name, text)


class MitAbgleich(unittest.TestCase):
    """Zusammenspiel mit der Befundliste: Rohlauf zeigt gleich die echte Note."""

    def setUp(self):
        self.repos = {"app": {"name": "app", "ok": True, "pfad": Path(tempfile.mkdtemp())}}
        self.laeufe = {"app": {"status": {w: "PASSED" for w in pruefen.SCANNER}}}
        for rel in ("tools/bild.py", "a/Kryp.kt", ".github/workflows/a.yml"):
            q = self.repos["app"]["pfad"] / rel
            q.parent.mkdir(parents=True, exist_ok=True)
            q.write_text("\n".join(f"zeile {i} von {rel}" for i in range(1, 12)) + "\n")

    def lauf(self, funde, liste=None, **kw):
        liste = liste if liste is not None else {"befunde": [], "kein_befund": []}
        a = pruefen.abgleichen(liste, funde, self.repos, self.laeufe, "2000-01-02", "Lauf",
                               einordnung_regeln=REGELN, einordnung_einstellung=kw.get("einstellung"))
        return liste, a

    def test_laerm_zaehlt_nicht_echter_fund_schon(self):
        laerm = [fund(), fund(regel="kotlin.gcm-detection", datei="a/Kryp.kt", schwere="hinweis"),
                 fund(werkzeug="zizmor", regel="zizmor/anonymous-definition", datei=".github/workflows/a.yml", schwere="niedrig")]
        echt = fund(werkzeug="zizmor", regel="zizmor/template-injection", datei=".github/workflows/a.yml", schwere="hoch")
        liste, a = self.lauf(laerm + [echt])
        self.assertEqual(len(a["auto_eingeordnet"]), 3)
        self.assertEqual([b["id"] for b in liste["befunde"]], ["X1"])
        self.assertEqual(pruefen.note_kurz(liste["befunde"])[0], "C")

    def test_nur_laerm_gibt_note_a(self):
        liste, a = self.lauf([fund()] * 1)
        self.assertEqual(liste["befunde"], [])
        self.assertEqual(pruefen.note_kurz(liste["befunde"])[0], "A")

    def test_bekannter_befund_hat_vorrang(self):
        liste = {"befunde": [{"id": "M1", "art": "befund", "schwere": "mittel", "status": "offen", "titel": "t",
                              "muster": [{"repo": "app", "werkzeug": "opengrep", "regel": "use-defused-xml"}]}], "kein_befund": []}
        _, a = self.lauf([fund()], liste)
        self.assertEqual(a["auto_eingeordnet"], [])
        self.assertEqual(a["weiter_offen"], ["M1"])

    def test_abgeschaltet_wird_zum_neuen_fund(self):
        liste, a = self.lauf([fund()], einstellung={"gruppen_aus": ["bau-werkzeuge"]})
        self.assertEqual(a["auto_eingeordnet"], [])
        self.assertEqual(len(liste["befunde"]), 1)

    def test_bericht_zeigt_eingeordnetes(self):
        liste, a = self.lauf([fund()])
        daten = pruefen.bericht_daten(liste, {"projekt": "Beispiel"}, [], self.laeufe, a, [], {}, "2000-01-02", "Lauf",
                                      {"teile": {"code"}})
        self.assertEqual(len(daten["kein_befund_auto"]), 1)
        self.assertIn("B01", daten["kein_befund_auto"][0]["werkzeug"])
        md = pruefen.markdown(daten, a, liste, [])
        self.assertIn("Kein Befund (automatisch eingeordnet)", md)
        self.assertIn("tools/bild.py", md)


class Englisch(unittest.TestCase):
    """AP-SEC9e: Tabelle „Kein Befund (automatisch eingeordnet)“, GuardDog-Texte und Karten-Werte in der gewählten Sprache."""

    def tearDown(self):
        sprache.setzen("de")

    @staticmethod
    def eingeordnet(n=2):
        return [{"regel_id": r["id"], "gruppe": r["gruppe"], "begruendung": r["begruendung"], "repo": "app", "werkzeug": "opengrep",
                 "kennung": f"k{i}", "datei": f"{r['id']}.py", "zeile": 1, "schwere": "mittel", "fingerabdruck": None}
                for r in REGELN for i in range(n if r["id"] == "B01" else 1)]

    def test_deutsche_begruendung_gleich_der_regeldatei(self):
        """Die deutsche Sprachdatei spiegelt die Regeldatei (eine Quelle für Deutsch); jede Regel hat eine englische Begründung."""
        de, en = sprache.roh("einordnung.begruendung", "de"), sprache.roh("einordnung.begruendung", "en")
        for r in REGELN:
            self.assertEqual(de.get(r["id"]), r["begruendung"], r["id"])
            self.assertTrue(en.get(r["id"]), r["id"])
            self.assertIsNone(DEUTSCH.search(en[r["id"]]), en[r["id"]])
        self.assertEqual(set(de), {r["id"] for r in REGELN})
        gruppen = {r["gruppe"] for r in REGELN}
        self.assertEqual(set(sprache.roh("einordnung.gruppen", "en")), gruppen)

    def test_bericht_eintraege_deutsch_und_englisch(self):
        de = einordnung.bericht_eintraege(self.eingeordnet())
        b01 = next(x for x in de if "B01" in x["werkzeug"])
        self.assertEqual(b01, {"ort": "app: B01.py (2 Treffer)", "werkzeug": "opengrep, Regel B01 (bau-werkzeuge)",
                               "begruendung": REGELN[0]["begruendung"]})
        sprache.setzen("en")
        en = einordnung.bericht_eintraege(self.eingeordnet())
        self.assertEqual(len(en), len(de))
        b01 = next(x for x in en if "B01" in x["werkzeug"])
        self.assertEqual(b01["ort"], "app: B01.py (2 hits)")
        self.assertEqual(b01["werkzeug"], "opengrep, rule B01 (build tools)")
        for x in en:
            for t in x.values():
                self.assertIsNone(DEUTSCH.search(t), t)
        # eigene Regel ohne englischen Eintrag: Begründung wie in der Regeldatei
        eigen = [{**self.eingeordnet(1)[0], "regel_id": "X9", "gruppe": "eigene", "begruendung": "own reason"}]
        self.assertEqual(einordnung.bericht_eintraege(eigen)[0]["begruendung"], "own reason")

    def test_regelfehler_englisch(self):
        sprache.setzen("en")
        for regel in ({"id": "X", "gruppe": "g", "werkzeug": "opengrep"},
                      {"id": "X", "gruppe": "g", "werkzeug": "osv-scanner", "begruendung": "b", "regel": "r"},
                      {"id": "X", "gruppe": "g", "werkzeug": "betterleaks", "begruendung": "b", "regel": "r"}):
            with self.assertRaises(einordnung.RegelFehler) as e:
                einordnung.regeln_pruefen({"regeln": [regel]})
            self.assertIsNone(DEUTSCH.search(str(e.exception)), str(e.exception))

    def test_guarddog_texte_englisch(self):
        sprache.setzen("en")
        jetzt = dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc)
        g = pakete.BEKANNT_STANDARD
        jung = {"gefunden": True, "erste": "2026-11-01", "versionen": 3, "version_zeit": "2026-12-02", "repo_urls": [], "nachweis": False}
        alt = {"gefunden": True, "erste": "2015-01-01", "versionen": 120, "version_zeit": "2026-01-01",
               "repo_urls": ["https://github.com/o/r"], "nachweis": True}
        texte = [pakete.bekannt_bewerten("p", "pypi", "1.0", pd, set(), g, jetzt)["text"] for pd in (None, jung, alt)]
        self.assertTrue(texte[1].startswith("not a known package: "))
        self.assertIn("only 1 day old", texte[1])
        self.assertEqual(texte[2], "known package: maintained since 2015, 120 versions, source repo github.com/o/r, "
                                   "version 1.0 has a provenance attestation")
        zwei = pakete.bekannt_bewerten("p", "npm", "1.0", {**jung, "version_zeit": "2026-12-01"}, set(), g, jetzt)["text"]
        self.assertIn("only 2 days old", zwei)
        daten = [{"dependency": "a", "version": "1", "result": {"issues": 1, "results": {
                     "threat-process-memory": [{"location": "x.py:2", "code": "open('/proc/12/mem')"}]}}},
                 {"dependency": "c", "version": "3", "result": {"issues": 1, "results": {"provenance_regression": "x"}}},
                 {"dependency": "d", "version": "4", "result": {"issues": 1, "results": {"threat-runtime-system-info": "y"}}}]
        funde, _, _ = pakete.ergebnis_lesen(daten, "requirements.txt", "app", "pypi")
        for f in funde:
            self.assertIsNone(DEUTSCH.search(f["text"]), f["text"])
        self.assertEqual(funde[0]["ausnahme"], "the memory of another process (/proc/<pid>/mem or /proc/<pid>/maps), location x.py:2")
        self.assertEqual(funde[1]["text"], "GuardDog rule provenance_regression in c 3 (pypi, evidence)")
        self.assertEqual(funde[0]["bekannt"]["text"], "not checked whether it is a known package")
        self.assertEqual(pakete.laufen(Path("/gibt/es/nicht"), [{"name": "app", "ok": True}], {})["grund"]["app"],
                         "GuardDog is not installed (werkzeuge/installieren)")

    def test_guarddog_deutsch_unveraendert(self):
        daten = [{"dependency": "c", "version": "3", "result": {"issues": 1, "results": {"provenance_regression": "x"}}},
                 {"dependency": "a", "version": "1", "result": {"issues": 1, "results": {
                     "threat-process-memory": [{"location": "x.py:2", "code": "ReadProcessMemory(h)"}]}}}]
        funde, _, _ = pakete.ergebnis_lesen(daten, "requirements.txt", "app", "pypi")
        self.assertEqual(funde[0]["text"], "GuardDog-Regel provenance_regression bei c 3 (pypi, Beleg)")
        self.assertEqual(funde[1]["text"], "GuardDog-Regel threat-process-memory bei a 1 (pypi, eindeutiges Signal); sonst doppeldeutig, "
                                           "hier eindeutig: liest den Speicher eines anderen Prozesses (ReadProcessMemory), Stelle x.py:2")

    def test_karten_werte_beide_sprachen(self):
        stellen = [{"datei": "a.py", "zeile": 3}, {"datei": "a.py", "zeile": 6}]
        self.assertEqual(erklaerungen.orte_kurz(stellen), "`a.py` Zeile 3, 6")
        w = erklaerungen.werte_fuer({"stellen": stellen, "bekannt_text": "kein bekanntes Paket: zu jung"}, "p")
        self.assertEqual((w["bekannt"], w["behoben_ab"]), ("zu jung", "unbekannt"))
        sprache.setzen("en")
        self.assertEqual(erklaerungen.orte_kurz(stellen), "`a.py` line 3, 6")
        for text, gruende in (("not a known package: too new", "too new"), ("known package: x, y", "x, y"),
                              ("bekanntes Paket: x", "x"), ("", None)):
            w = erklaerungen.werte_fuer({"stellen": stellen, "bekannt_text": text}, "p")
            self.assertEqual(w["bekannt"], gruende, text)
        self.assertEqual(w["behoben_ab"], "unknown")

    def test_karten_aus_der_gewaehlten_sprache_mit_varianten(self):
        """laden() ohne Angabe nimmt die gewählte Sprache; die Varianten je Plattform kommen aus der Fremdsprache."""
        roh_en = yaml.safe_load((erklaerungen.ORDNER / "en.yaml").read_text(encoding="utf-8")) or {}
        sprache.setzen("en")
        d = erklaerungen.laden()
        self.assertIs(d, erklaerungen.laden("en"))
        for k, a in (roh_en.get("arten") or {}).items():
            for feld, v in a.items():
                if erklaerungen._textfeld(feld) and v:
                    self.assertEqual(d["arten"][k][feld], v, f"{k}.{feld}")
        sprache.setzen("de")
        self.assertIs(erklaerungen.laden(), erklaerungen.laden("de"))


if __name__ == "__main__":
    unittest.main()
