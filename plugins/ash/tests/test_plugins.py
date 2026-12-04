# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests der ASH-Plugins mit erfundenen, oeffentlich dokumentierten Beispielwerten.

Aufruf (aus dem Ordner plugins/ash, mit der Python-Umgebung von ASH):
    PATH=<werkzeuge/bin>:$PATH PYTHONPATH=. <venv-ash>/bin/python -m unittest -v tests.test_plugins

Die Tests ``LaufMitAsh`` starten ASH, Betterleaks und OSV-Scanner wirklich (OSV fragt
osv.dev und deps.dev nach Paketnamen und Versionen, also Netz noetig). Ohne die
Werkzeuge im PATH werden sie uebersprungen.

Testdaten:
- Stripe-Testschluessel aus der oeffentlichen Stripe-Dokumentation (nur Testmodus).
- AWS-Beispielschluessel aus der AWS-Dokumentation (endet auf EXAMPLE; Betterleaks
  ignoriert ihn absichtlich, das ist mitgeprueft).
- requests 2.19.0 (alt, oeffentlich bekannte Meldungen) in einer requirements.txt
  und lodash 4.17.4 in einer package-lock.json.
Die Werte werden erst zur Laufzeit zusammengesetzt, damit im Repo kein
schluesselaehnlicher Text steht.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from sicherheit_ash_plugins.betterleaks_scanner import betterleaks_zu_sarif
from sicherheit_ash_plugins.osv_scanner import (
    VERMERK_ANGENOMMEN,
    _behoben_ab,
    osv_zu_sarif,
    requirements_zeilen,
    schwere_aus_cvss,
)

# Oeffentliche Doku-Beispielwerte, in Teilen.
STRIPE_DOKU_TESTWERT = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
AWS_DOKU_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
AWS_DOKU_GEHEIM = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
MERKWERT = "NIE-IM-BERICHT-" + "7f3a"

LODASH_LOCK = {
    "name": "beispiel",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {"name": "beispiel", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}},
        "node_modules/lodash": {
            "version": "4.17.4",
            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",
        },
    },
}


def testprojekt(ordner: Path) -> Path:
    (ordner / "app").mkdir(parents=True)
    (ordner / "web").mkdir()
    (ordner / "app" / "einstellungen.py").write_text(
        "# Erfundene Testdatei mit oeffentlichen Doku-Beispielwerten\n"
        f'AWS_ID = "{AWS_DOKU_ID}"\n'
        f'AWS_GEHEIM = "{AWS_DOKU_GEHEIM}"\n'
        f'ZAHLUNG = "{STRIPE_DOKU_TESTWERT}"\n',
        encoding="utf-8",
    )
    (ordner / "app" / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (ordner / "web" / "package-lock.json").write_text(json.dumps(LODASH_LOCK), encoding="utf-8")
    return ordner


def abbild(ordner: Path) -> dict:
    """Alle Dateien mit Groesse und Aenderungszeit (fuer "schreibt ASH hinein?")."""
    return {
        p.relative_to(ordner).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in ordner.rglob("*")
    }


class Umsetzung(unittest.TestCase):
    def test_betterleaks_ohne_wert(self):
        roh = [
            {
                "RuleID": "stripe-access-token",
                "Description": "Stripe",
                "StartLine": 4,
                "File": "app/einstellungen.py",
                "Secret": MERKWERT,
                "Match": MERKWERT,
                "Line": MERKWERT,
                "Fingerprint": "app/einstellungen.py:stripe-access-token:4",
                "Entropy": 4.5,
                "Author": MERKWERT,
                "Attributes": {"confidence": "high"},
            }
        ]
        s = betterleaks_zu_sarif(roh, Path("/wurzel"))
        text = json.dumps(s)
        self.assertNotIn(MERKWERT, text)
        r = s["runs"][0]["results"][0]
        self.assertEqual(r["ruleId"], "stripe-access-token")
        self.assertEqual(r["properties"]["issue_severity"], "HIGH")
        loc = r["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "/wurzel/app/einstellungen.py")
        self.assertEqual(loc["region"]["startLine"], 4)

    def test_betterleaks_leer(self):
        s = betterleaks_zu_sarif([], Path("/w"))
        self.assertEqual(s["runs"][0]["results"], [])

    def test_cvss(self):
        self.assertEqual(schwere_aus_cvss("9.1"), "CRITICAL")
        self.assertEqual(schwere_aus_cvss("7.5"), "HIGH")
        self.assertEqual(schwere_aus_cvss("5.3"), "MEDIUM")
        self.assertEqual(schwere_aus_cvss("2.3"), "LOW")
        self.assertEqual(schwere_aus_cvss(""), "MEDIUM")

    def test_requirements_zeilen(self):
        z = requirements_zeilen("# x\nRequests==2.19.0 \\\n    --hash=sha256:abc\nfoo>=1\nbar_baz[x]==1.0 # k\n")
        self.assertEqual(z["requests"], (2, "2.19.0"))
        self.assertEqual(z["bar-baz"], (5, "1.0"))
        self.assertNotIn("foo", z)

    def test_osv_festgelegt_und_angenommen(self):
        daten = {
            "results": [
                {
                    "source": {"path": "/w/app/requirements.txt", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-x",
                                    "summary": "Beispiel",
                                    "affected": [
                                        {
                                            "package": {"name": "requests"},
                                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}],
                                        }
                                    ],
                                }
                            ],
                            "groups": [{"ids": ["GHSA-x", "CVE-1"], "max_severity": "7.5"}],
                        }
                    ],
                },
                {
                    "source": {"path": "/w/app/requirements.txt", "type": "unknown"},
                    "packages": [
                        {
                            "package": {"name": "urllib3", "version": "1.23.0", "ecosystem": "PyPI"},
                            "vulnerabilities": [{"id": "GHSA-y"}],
                            "groups": [{"ids": ["GHSA-y"], "max_severity": "9.8"}],
                        }
                    ],
                },
            ]
        }
        s = osv_zu_sarif(daten, lambda p: "requests==2.19.0\n")
        res = s["runs"][0]["results"]
        self.assertEqual(len(res), 2)
        fest, angen = res
        self.assertEqual(fest["properties"]["issue_severity"], "HIGH")
        self.assertTrue(fest["properties"]["festgelegt"])
        self.assertEqual(fest["properties"]["behoben_ab"], ["2.20.0"])
        self.assertEqual(fest["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertEqual(angen["properties"]["issue_severity"], "INFO")
        self.assertFalse(angen["properties"]["festgelegt"])
        self.assertIn(VERMERK_ANGENOMMEN, angen["message"]["text"])

    def test_osv_nicht_gepinnt_in_lockfile_typ(self):
        # requirements.txt ohne == : auch bei Typ lockfile nur Hinweis.
        daten = {
            "results": [
                {
                    "source": {"path": "/w/requirements.txt", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "pygments", "version": "2.9.0", "ecosystem": "PyPI"},
                            "groups": [{"ids": ["GHSA-z"], "max_severity": "6.8"}],
                        }
                    ],
                }
            ]
        }
        s = osv_zu_sarif(daten, lambda p: "pygments>=2.0\n")
        r = s["runs"][0]["results"][0]
        self.assertEqual(r["properties"]["issue_severity"], "INFO")

    def test_behoben_ab_ohne_commit_kennungen(self):
        # AP-SEC9b: Bereiche vom Typ GIT nennen Commits, keine Versionen; sie gehören nicht in "behoben ab".
        vuln = {"affected": [{"package": {"name": "requests"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]},
            {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "a" * 40}]}]}]}
        self.assertEqual(_behoben_ab(vuln, "requests"), ["2.20.0"])


WERKZEUGE_DA = all(shutil.which(w) for w in ("ash", "betterleaks", "osv-scanner"))


@unittest.skipUnless(WERKZEUGE_DA, "ash, betterleaks oder osv-scanner nicht im PATH")
class LaufMitAsh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="ash_plugin_test_"))
        os.chmod(cls.tmp, 0o700)
        cls.projekt = testprojekt(cls.tmp / "projekt")
        cls.vorher = abbild(cls.projekt)
        cls.aus = cls.tmp / "ausgabe"
        cmd = [
            "ash", "scan", "--mode", "local",
            "--source-dir", str(cls.projekt),
            "--output-dir", str(cls.aus),
            "--ash-plugin-modules", "sicherheit_ash_plugins",
            "--scanners", "betterleaks,osv-scanner",
            "--no-progress", "--simple",
        ]
        cls.lauf = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        cls.nachher = abbild(cls.projekt)
        agg = cls.aus / "ash_aggregated_results.json"
        cls.sarif_pfad = cls.aus / "reports" / "ash.sarif"
        cls.sarif = json.loads(cls.sarif_pfad.read_text()) if cls.sarif_pfad.exists() else None
        cls.agg_text = agg.read_text() if agg.exists() else ""

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def ergebnisse(self, werkzeug):
        self.assertIsNotNone(self.sarif, "ash.sarif fehlt; Ausgabe: " + self.lauf.stdout[-2000:] + self.lauf.stderr[-2000:])
        out = []
        for run in self.sarif["runs"]:
            for r in run.get("results") or []:
                tags = (r.get("properties") or {}).get("scanner_details", {}) or {}
                name = tags.get("tool_name") or run["tool"]["driver"]["name"]
                if werkzeug in json.dumps(r) or werkzeug in str(name):
                    out.append(r)
        return out

    def test_betterleaks_findet_stripe_testwert(self):
        res = [r for r in self.ergebnisse("betterleaks") if r.get("ruleId") == "stripe-access-token"]
        self.assertEqual(len(res), 1, self.lauf.stdout[-1500:])

    def test_aws_beispiel_wird_ignoriert(self):
        res = [r for r in self.ergebnisse("betterleaks") if r.get("ruleId", "").startswith("aws")]
        self.assertEqual(res, [])

    def test_osv_findet_requests_und_lodash(self):
        res = self.ergebnisse("osv-scanner")
        pakete = {(r.get("properties") or {}).get("paket") for r in res}
        self.assertIn("requests", pakete)
        self.assertIn("lodash", pakete)
        fest = [r for r in res if (r.get("properties") or {}).get("paket") == "requests"]
        self.assertTrue(all(r["properties"]["festgelegt"] for r in fest))
        angen = [r for r in res if (r.get("properties") or {}).get("paket") == "urllib3"]
        self.assertTrue(angen, "urllib3 sollte als angenommene Version auftauchen")
        self.assertTrue(all(not r["properties"]["festgelegt"] for r in angen))

    def test_kein_wert_in_ausgaben(self):
        for p in self.aus.rglob("*"):
            if p.is_file():
                inhalt = p.read_bytes()
                for wert in (STRIPE_DOKU_TESTWERT, AWS_DOKU_GEHEIM):
                    self.assertNotIn(wert.encode(), inhalt, f"Wert in {p.relative_to(self.aus)}")

    def test_rohdateien_geloescht(self):
        rohe = [p.name for p in self.aus.rglob("*.roh.json")]
        self.assertEqual(rohe, [])

    def test_ergebnisordner_privat(self):
        for p in self.aus.rglob("scanners/*/source"):
            self.assertEqual(p.stat().st_mode & 0o777, 0o700, p)

    def test_ash_schreibt_nicht_in_den_geprueften_ordner(self):
        self.assertEqual(self.vorher, self.nachher)


if __name__ == "__main__":
    unittest.main()
