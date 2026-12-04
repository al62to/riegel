# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer die Vorlage der lokalen Kopie (AP-SEC5c Teil C). Startet keinen Server, liest keinen Schluesselbund.
Aufruf: werkzeuge/venv-ash/bin/python -I plugins/ki/test_lokal.py"""
import json
import re
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
BASIS = HIER.parent.parent
sys.path.insert(0, str(HIER / "lokal"))
sys.path.insert(0, str(HIER))
import start_lokal as sl  # noqa: E402
import steckbrief  # noqa: E402
import yaml  # noqa: E402

LK = {"repo": "beispiel", "arbeitsordner": "server", "app_fabrik": "beispiel_server.app:erstellen", "host": "127.0.0.1", "port": 8030,
      "schluesselbund": {"dienst": "test-dienst", "konto": "test"},
      "geheimnisse": {"funktion": "x:y.z", "schluessel_name": "claude", "pfeffer_name": "pfeffer"},
      "einstellungen": {"variable": "BEISPIEL_EINST", "vorlage": "server/mandant.json", "datenbank": "pfade.datenbank",
                        "pfade_relativ": {"inhalte": "daten"}, "ueberschreiben": {"pruefmodus": False, "kostenbremse_usd.tag": 2.5}},
      "erlaubte_ziele": ["api.anthropic.com"]}


class VorlageTest(unittest.TestCase):
    def test_vorlage_ohne_schluessel(self):
        for p in list((HIER / "lokal").iterdir()):
            if p.is_file():
                text = re.sub(r"-{10,}", "", p.read_text(encoding="utf-8"))      # Trennlinien in Kommentaren
                self.assertIsNone(steckbrief.GEHEIM.search(re.sub(r"r\"[^\"]*\"", "", text) if p.suffix == ".py" else text), p.name)
        lk = LK
        self.assertIsNone(steckbrief.GEHEIM.search(json.dumps(lk, ensure_ascii=False)))
        sl.regeln_pruefen(lk)                                   # die erfundenen Beispielwerte erfuellen die Regeln
        self.assertEqual(lk["host"], "127.0.0.1")

    def test_nur_127_0_0_1(self):
        for host in ("0.0.0.0", "localhost", "::1", "192.168.1.5", "api.beispiel.example", "127.0.0.2"):
            with self.assertRaises(sl.Verweigert):
                sl.regeln_pruefen({**LK, "host": host})
        self.assertTrue(sl.attrappe_erlaubt("127.0.0.1"))
        self.assertFalse(sl.attrappe_erlaubt("0.0.0.0"))
        quelle = (HIER / "lokal" / "start_lokal.py").read_text(encoding="utf-8")
        self.assertNotIn("0.0.0.0", quelle)
        self.assertEqual(set(re.findall(r"host=([A-Za-z_\"'.0-9]+)", quelle)), {"HOST"})

    def test_weitere_regeln(self):
        with self.assertRaises(sl.Verweigert):
            sl.regeln_pruefen({**LK, "erlaubte_ziele": ["ntfy.sh"]})
        with self.assertRaises(sl.Verweigert):
            sl.regeln_pruefen({**LK, "port": 80})
        with self.assertRaises(sl.Verweigert):
            sl.regeln_pruefen({**LK, "schluesselbund": {"dienst": "sk-" + "ant-" + "x" * 20}})

    def test_vorbereiten(self):
        tmp = Path(tempfile.mkdtemp(prefix="test_lokal_"))
        try:
            kopie = tmp / "kopie"
            (kopie / "server").mkdir(parents=True)
            (kopie / "server" / "mandant.json").write_text(json.dumps(
                {"pfade": {"datenbank": "/srv/x.db", "inhalte": "/srv/daten"}, "pruefmodus": True, "kostenbremse_usd": {"tag": 2}}),
                encoding="utf-8")
            pfad = sl.vorbereiten("beispiel", LK, kopie, tmp / "lokal")
            start = json.loads(pfad.read_text(encoding="utf-8"))
            eins = json.loads(Path(start["einstellungen"]).read_text(encoding="utf-8"))
            self.assertEqual(start["host"], "127.0.0.1")
            self.assertEqual(eins["pfade"]["datenbank"], str(tmp / "lokal" / "daten" / "test.db"))
            self.assertFalse((tmp / "lokal" / "daten" / "test.db").exists())     # leer, der Server legt sie an
            self.assertEqual(eins["pfade"]["inhalte"], str(kopie.resolve() / "daten"))
            self.assertFalse(eins["pruefmodus"])
            self.assertEqual(eins["kostenbremse_usd"]["tag"], 2.5)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_schluessel_nur_im_speicher(self):
        aufrufe = []

        class R:
            returncode, stdout = 0, "ATTRAPPE-WERT\n"

        def ausfuehren(cmd, **kw):
            aufrufe.append(cmd)
            return R()
        self.assertEqual(sl.schluessel_holen("test-dienst", "test", ausfuehren), "ATTRAPPE-WERT")
        self.assertEqual(aufrufe[0][:3], ["/usr/bin/security", "find-generic-password", "-s"])

    def test_ausgangssperre(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        aufheben = sl.ausgangssperre(["api.anthropic.com"])
        try:
            with self.assertRaises(PermissionError):
                socket.create_connection(("192.0.2.1", 443), timeout=1)     # TEST-NET, nie erreichbar
            with self.assertRaises(PermissionError):
                socket.getaddrinfo("ntfy.sh", 443)
            c = socket.create_connection(server.getsockname(), timeout=2)   # 127.0.0.1 erlaubt
            c.close()
        finally:
            aufheben()
            server.close()


if __name__ == "__main__":
    unittest.main(verbosity=1)
