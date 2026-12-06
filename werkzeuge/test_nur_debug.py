# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer nur_debug.py (AP-SEC13b Teil B): Log-Zeilen, die im Release entfernt werden. Nur erfundene Dateien.

Aufruf: werkzeuge/venv-ash/bin/python -I werkzeuge/test_nur_debug.py
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nur_debug  # noqa: E402

KOTLIN = """package org.example.beispiel

import android.util.Log

class Anmeldung {
    fun pruefen(name: String) {
        if (BuildConfig.DEBUG) {
            Log.d("Beispiel", "Name: $name")
        } else {
            Log.w("Beispiel", "kein Debug")
        }
        if (BuildConfig.DEBUG) Log.v("Beispiel", "kurz")
        Log.d("Beispiel", "immer: $name")
        Log.i("Beispiel", "Info")
    }
}
"""

SWIFT = """import Foundation

func anmelden(name: String) {
    #if DEBUG
    print("Name: \\(name)")
    #else
    print("Release")
    #endif
    print("immer")
}
"""

REGELN = """# R8-Regeln (erfunden)
-assumenosideeffects class android.util.Log {
    public static int d(...);
    public static int v(...);
}
"""

GRADLE_AN = """android {
    buildTypes {
        release {
            minifyEnabled true
            proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
        }
    }
}
"""

GRADLE_AUS_KTS = """android {
    signingConfigs {
        create("release") { }
    }
    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
        }
    }
}
"""


class NurDebug(unittest.TestCase):
    def setUp(self):
        self.w = Path(tempfile.mkdtemp(prefix="riegel_test_nurdebug_"))
        self.datei("app/src/main/java/org/example/beispiel/Anmeldung.kt", KOTLIN)
        self.datei("ios/Anmeldung.swift", SWIFT)

    def tearDown(self):
        shutil.rmtree(self.w, ignore_errors=True)

    def datei(self, rel, text):
        p = self.w / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    KT = "app/src/main/java/org/example/beispiel/Anmeldung.kt"

    def test_android_debug_zweig(self):
        h = nur_debug.hinweis(self.w, self.KT, 8)
        self.assertEqual((h["entfernt"], h["grund"], h["bedingung_zeile"]), (True, "debug_zweig", 7))
        self.assertIsNone(nur_debug.hinweis(self.w, self.KT, 10))   # else-Zweig zaehlt nicht
        h = nur_debug.hinweis(self.w, self.KT, 12)                 # ohne Klammern in derselben Zeile
        self.assertEqual((h["grund"], h["bedingung_zeile"]), ("debug_zweig", 12))

    def test_gegentest_ohne_zweig_ohne_regel(self):
        self.assertIsNone(nur_debug.hinweis(self.w, self.KT, 13))
        self.assertIsNone(nur_debug.hinweis(self.w, self.KT, 14))
        self.assertIsNone(nur_debug.hinweis(self.w, "ios/Anmeldung.swift", 9))

    def test_android_r8_regel_im_release_an(self):
        self.datei("app/proguard-rules.pro", REGELN)
        self.datei("app/build.gradle", GRADLE_AN)
        h = nur_debug.hinweis(self.w, self.KT, 13)
        self.assertEqual((h["entfernt"], h["grund"], h["methode"]), (True, "r8", "d"))
        self.assertEqual((h["regel_datei"], h["regel_zeile"]), ("app/proguard-rules.pro", 3))
        self.assertEqual((h["build_datei"], h["build_zeile"]), ("app/build.gradle", 4))
        self.assertIsNone(nur_debug.hinweis(self.w, self.KT, 14))   # Log.i steht nicht in der Regel

    def test_android_r8_regel_im_release_aus(self):
        self.datei("app/proguard-rules.pro", REGELN)
        self.datei("app/build.gradle.kts", GRADLE_AUS_KTS)
        h = nur_debug.hinweis(self.w, self.KT, 13)
        self.assertEqual((h["entfernt"], h["grund"]), (False, "r8_aus"))
        self.assertEqual((h["build_datei"], h["build_zeile"]), ("app/build.gradle.kts", 7))

    def test_android_r8_regel_ohne_angabe_gilt_nicht(self):
        self.datei("app/proguard-rules.pro", REGELN)
        self.datei("app/build.gradle", "android { }\n")
        h = nur_debug.hinweis(self.w, self.KT, 13)
        self.assertEqual((h["entfernt"], h["grund"], h["build_zeile"]), (False, "r8_aus", None))

    def test_platzhalter_ist_nicht_genau_diese_methode(self):
        self.datei("app/proguard-rules.pro", "-assumenosideeffects class android.util.Log { *; }\n")
        self.datei("app/build.gradle", GRADLE_AN)
        self.assertIsNone(nur_debug.hinweis(self.w, self.KT, 13))

    def test_ios_if_debug(self):
        h = nur_debug.hinweis(self.w, "ios/Anmeldung.swift", 5)
        self.assertEqual((h["entfernt"], h["grund"], h["bedingung_zeile"]), (True, "ios_debug", 4))
        self.assertIsNone(nur_debug.hinweis(self.w, "ios/Anmeldung.swift", 7))   # #else-Teil

    def test_ausserhalb_und_unlesbar(self):
        self.assertIsNone(nur_debug.hinweis(self.w, "../ausserhalb.kt", 1))
        self.assertIsNone(nur_debug.hinweis(self.w, "fehlt.kt", 1))
        self.assertIsNone(nur_debug.hinweis(self.w, self.KT, 999))
        self.assertIsNone(nur_debug.hinweis(self.w, self.KT, None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
