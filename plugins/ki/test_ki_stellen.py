# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Tests fuer den KI-Stellen-Erkenner (nur erfundene Beispiele, keine Schluessel, kein Netz).

Aufruf: werkzeuge/venv-ash/bin/python -I plugins/ki/test_ki_stellen.py
"""

import re
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
sys.path.insert(0, str(HIER))
import ki_stellen as k  # noqa: E402
import kosten  # noqa: E402
import sprache  # noqa: E402  (ueber ki_stellen auf dem Pfad)

sprache.setzen("de")      # LANG ist hier leer (= Englisch); die Tests pruefen deutsche Saetze, englische Tests setzen en selbst
DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(?:und|nicht|geprüft|Befund|Hinweis|oder|der|die|das|ist|mit|für|kein|keine)\b")

DATEN = HIER / "tests" / "daten"


def lauf(dateien: dict, name="beispiel") -> dict:
    """Legt Dateien in einem Wegwerf-Ordner an und laesst den Erkenner laufen."""
    tmp = Path(tempfile.mkdtemp(prefix="ki_test_"))
    for rel, inhalt in dateien.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(inhalt), encoding="utf-8")
    return k.pruefen({}, [{"name": name, "ok": True, "pfad": tmp, "commit_kurz": "abc1234"}])["karte"]


def zustaende(stelle: dict) -> dict:
    return {key: stelle["riegel"][key]["zustand"] for key in k.RIEGEL}


class Aufbereitung(unittest.TestCase):
    def test_kommentare_und_texte_werden_geleert_zeilen_bleiben(self):
        q = 'x = f(")")  # kommentar ( \ny = """a\n(b"""\n'
        ok, st = k.bereinigen(q, "Python")
        self.assertEqual(len(ok), len(q))
        self.assertEqual(len(st), len(q))
        self.assertEqual(q.count("\n"), ok.count("\n"))
        self.assertNotIn("kommentar", ok)
        self.assertIn('")"', ok)            # Zeichenkette bleibt in der ersten Fassung
        self.assertNotIn(")\"", st.split("\n")[0][:12])  # in der zweiten ist der Inhalt weg
        self.assertEqual(st.split("\n")[0].count(")"), 1)  # nur die schliessende Klammer des Aufrufs

    def test_js_kommentare_und_vorlage(self):
        q = "a(`x(${y})`); // b(\n/* c( */ d()"
        ok, st = k.bereinigen(q, "TypeScript")
        self.assertNotIn("b(", ok)
        self.assertNotIn("c(", ok)
        self.assertEqual(st.count("("), 2)

    def test_klammer_ende(self):
        text = "f(a, g(b), [1, 2])"
        self.assertEqual(k.klammer_ende(text, 1), len(text) - 1)

    def test_parameter(self):
        self.assertEqual(k._parameter("self, text: str, *, n=3"), ["self", "text", "n"])
        self.assertEqual(k._parameter("_ text: String, mit lang: Int"), ["text", "lang"])


class Sprachen(unittest.TestCase):
    def test_python_anthropic(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f(t):
                return c.messages.create(model="claude-sonnet-5-5", max_tokens=50, messages=[])
            """})
        self.assertEqual(len(karte["stellen"]), 1)
        s = karte["stellen"][0]
        self.assertEqual((s["anbieter"], s["modell"], s["funktion"], s["sprache"]), ("Anthropic", "claude-sonnet-5-5", "f", "Python"))

    def test_kotlin_gemini_sdk(self):
        karte = lauf({"A.kt": """
            import com.google.ai.client.generativeai.GenerativeModel
            class A {
                val modell = GenerativeModel(modelName = "gemini-2.5-pro", apiKey = "x")
                suspend fun frage(prompt: String): String? = modell.generateContent(prompt).text
            }
            """})
        self.assertEqual([s["anbieter"] for s in karte["stellen"]], ["Google Gemini"])
        self.assertEqual(karte["stellen"][0]["modell"], "gemini-2.5-pro")
        self.assertEqual(karte["stellen"][0]["funktion"], "frage")

    def test_swift_apple_lokal(self):
        karte = lauf({"A.swift": """
            import FoundationModels
            func frage(_ t: String) async throws -> String {
                let sitzung = LanguageModelSession()
                return try await sitzung.respond(to: t).content
            }
            """})
        self.assertEqual([s["anbieter"] for s in karte["stellen"]], ["Apple (lokal)"])

    def test_typescript_openai_kompat_und_modell_aus_datei(self):
        karte = lauf({"a.ts": """
            import OpenAI from "openai";
            const MODELL = "gpt-5.1";
            const client = new OpenAI({ apiKey: process.env.X });
            export async function f(t: string) {
              return client.chat.completions.create({ model: MODELL, messages: [], max_tokens: 100 });
            }
            """})
        s = karte["stellen"][0]
        self.assertEqual(s["anbieter"], "OpenAI")
        self.assertEqual(s["riegel"]["ausgabegrenze"]["zustand"], k.VORHANDEN)

    def test_ollama_ueber_http(self):
        karte = lauf({"x.py": """
            import requests
            def f(t):
                return requests.post("http://localhost:11434/api/generate", json={"model": "llama3.2", "prompt": t, "stream": False})
            """})
        s = karte["stellen"][0]
        self.assertEqual((s["anbieter"], s["art"], s["modell"]), ("Ollama (lokal)", "adresse", "llama3.2"))

    def test_lokaler_server_openai_kompatibel(self):
        karte = lauf({"x.js": """
            export async function f(t) {
              return fetch("http://127.0.0.1:8080/v1/chat/completions", { method: "POST", body: JSON.stringify({ model: "qwen3", messages: [] }) });
            }
            """})
        self.assertEqual(karte["stellen"][0]["anbieter"], "Lokales Modell (OpenAI-kompatibel, HTTP)")


class KeineFalschmeldungen(unittest.TestCase):
    def test_auskommentierter_aufruf_zaehlt_nicht(self):
        karte = lauf({"a.py": """
            import anthropic
            # client.messages.create(model="x", max_tokens=1, messages=[])
            def f():
                pass
            """})
        self.assertEqual(karte["stellen"], [])
        self.assertEqual(len(karte["nebenfunde"]), 1)   # nur Einbindung, ehrlich als Nebenfund

    def test_messages_create_ohne_anbieter_zaehlt_nicht(self):
        karte = lauf({"sms.py": """
            from twilio.rest import Client
            def f(c):
                return c.messages.create(to="+10000000000", body="hallo")
            """})
        self.assertEqual(karte["stellen"], [])

    def test_tests_werden_ausgeschlossen_aber_gezaehlt(self):
        karte = lauf({"tests/test_a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def test_x():
                c.messages.create(model="m", max_tokens=1, messages=[])
            """})
        self.assertEqual(karte["stellen"], [])
        self.assertEqual(karte["tests_ausgeschlossen"], 1)

    def test_leere_werkzeugliste_ist_nein(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f():
                return c.messages.create(model="m", max_tokens=5, tools=[], messages=[])
            """})
        self.assertEqual(karte["stellen"][0]["riegel"]["werkzeuge"]["zustand"], k.NEIN)


class ClientVonAussen(unittest.TestCase):
    """Lehre aus der Probe an einem echten Projekt: der Client wird oft von aussen uebergeben (kein import in der aufrufenden Datei)."""

    DATEIEN = {
        "server/dienst.py": """
            class Dienst:
                def __init__(self, client):
                    self.client = client

                def rufe(self, text):
                    kw = dict(model="claude-sonnet-5-5", max_tokens=300, messages=[{"role": "user", "content": text}])
                    return self.client.beta.messages.create(**kw)
            """,
        "server/start.py": """
            import anthropic
            client = anthropic.Anthropic()
            """,
        "server/sms.py": """
            def senden(c):
                return c.messages.create(to="+10000000000", body="hallo")
            """,
    }

    def test_aufruf_ohne_import_wird_gefunden_und_ist_gekennzeichnet(self):
        karte = lauf(self.DATEIEN)
        orte = [(s["datei"], s["aus_projekt"]) for s in karte["stellen"]]
        self.assertEqual(orte, [("server/dienst.py", True)])      # SMS-Aufruf nicht, Client-Erzeugung nicht doppelt
        z = zustaende(karte["stellen"][0])
        self.assertEqual(z["ausgabegrenze"], k.VORHANDEN)
        self.assertEqual(z["werkzeuge"], k.NEIN)                  # **kw ist in der Funktion aufgeloest
        self.assertEqual(karte["stellen"][0]["modell"], "claude-sonnet-5-5")
        self.assertTrue(any(n["art"].startswith("Client erzeugt") for n in karte["nebenfunde"]))

    def test_kw_als_parameter_bleibt_unlesbar(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f(kw):
                return c.messages.create(**kw)
            """})
        self.assertEqual(karte["stellen"][0]["riegel"]["werkzeuge"]["zustand"], k.NUR_CLAUDE)

    def test_ohne_anbieter_im_repo_wird_nichts_abgeleitet(self):
        karte = lauf({"d.py": self.DATEIEN["server/dienst.py"]})
        self.assertEqual(karte["stellen"], [])

    def test_erwaehnung_in_docstring_zaehlt_nicht(self):
        karte = lauf({"a.py": '''
            """Adapter: Aufruf mit client.models.generate_content(model, contents)."""
            import google.genai
            def f():
                return 1
            '''})
        self.assertEqual(karte["stellen"], [])

    def test_fehlerbehandlung_ist_keine_kostenbremse(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f():
                try:
                    return c.messages.create(model="m", max_tokens=5, messages=[])
                except anthropic.RateLimitError:
                    return None
            """})
        self.assertNotEqual(karte["stellen"][0]["riegel"]["kostenbremse"]["zustand"], k.VORHANDEN)

    def test_grenzen_in_einstellungsdatei(self):
        """AP-SEC12b Teil D2 (Fehlalarm "Kosten ohne Obergrenze"): Grenzen in JSON und YAML zählen, mit Ort im Bericht."""
        code = {"server/deutung.py": """
            import anthropic
            c = anthropic.Anthropic()
            def deuten(frage, einstellung):
                return c.messages.create(model="claude-beispiel", messages=[{"role": "user", "content": frage}], **einstellung)
            """}
        karte = lauf({**code, "server/mandanten/beispiel.json": '{"name": "Beispiel", "max_tokens": 800, "tageslimit_usd": 5}\n',
                      "server/einstellung.yaml": "modell: claude-beispiel\nmonthly_limit_requests: 3000\n"})
        r = karte["stellen"][0]["riegel"]
        self.assertEqual(r["ausgabegrenze"]["zustand"], k.VORHANDEN)
        self.assertEqual(r["ausgabegrenze"]["bereich"], "in einer Einstellungsdatei")
        self.assertIn("server/mandanten/beispiel.json:1 (Einstellungsdatei): `max_tokens` = 800", r["ausgabegrenze"]["beleg"])
        self.assertEqual(r["kostenbremse"]["zustand"], k.VORHANDEN)
        self.assertIn("(Einstellungsdatei)", r["kostenbremse"]["beleg"])
        erg = kosten.berechnen(karte, {}, {"modelle": {}})
        self.assertNotEqual(erg["art"], kosten.ART_OFFEN)
        self.assertTrue(any("Grenze in einer Einstellungsdatei gefunden" in x and "beispiel.json:1" in x for x in erg["text"]))
        # ohne Einstellungsdatei: wie bisher keine Grenze
        karte = lauf(code)
        self.assertEqual(kosten.berechnen(karte, {}, {"modelle": {}})["art"], kosten.ART_OFFEN)
        # Wörter im Fließtext (zum Beispiel ein Übersetzungstext mit "budget") zählen nicht, nur Schlüssel mit Zahl
        karte = lauf({**code, "app/texte.json": '{"hinweis": "Dein budget ist knapp", "max_tokens_text": "viele"}\n'})
        self.assertNotEqual(karte["stellen"][0]["riegel"]["ausgabegrenze"]["zustand"], k.VORHANDEN)
        self.assertNotEqual(karte["stellen"][0]["riegel"]["kostenbremse"]["zustand"], k.VORHANDEN)

    def test_laengenpruefung_in_anderer_funktion_derselben_datei_ist_kandidat(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def pruefe(a):
                if len(a["text"]) > 1500:
                    raise ValueError("text")

            """ + "\n" * 60 + """
            def frage(text):
                return c.messages.create(model="m", max_tokens=5, messages=[{"role": "user", "content": text}])
            """})
        e = karte["stellen"][0]["riegel"]["laenge"]
        self.assertEqual(e["zustand"], k.NUR_CLAUDE)
        self.assertEqual(e["bereich"], "in der Datei")

    def test_dateiname_ist_kein_modell(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            SCHLUESSEL_DATEI = "claude_api_beispiel.key"
            def f():
                return c.messages.create(model=MODELL, max_tokens=5, messages=[])
            """})
        self.assertNotEqual(karte["stellen"][0]["modell"], "claude_api_beispiel.key")
        self.assertIsNone(karte["stellen"][0]["modell"])

    def test_hilfsordner_wird_gekennzeichnet_und_steht_hinten(self):
        karte = lauf({"arbeit/x.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f():
                return c.messages.create(model="m", max_tokens=5, messages=[])
            """, "server/y.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f():
                return c.messages.create(model="m", max_tokens=5, messages=[])
            """})
        self.assertEqual([(s["datei"], s["hilfsskript"]) for s in karte["stellen"]], [("server/y.py", False), ("arbeit/x.py", True)])
        self.assertTrue(any("Hilfsordnern" in h for h in k.karte_hinweise(karte)))


class Ehrlichkeit(unittest.TestCase):
    def test_treffer_in_anderer_funktion_ist_nicht_vorhanden(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def a():
                return c.messages.create(model="m", max_tokens=5, messages=[])
            def b():
                # weit weg: eine Grenze fuer etwas anderes
                MAX_EINGABE_ZEICHEN = 10
                return 1
            """})
        e = karte["stellen"][0]["riegel"]["laenge"]
        self.assertNotEqual(e["zustand"], k.VORHANDEN)

    def test_spreizung_ist_nur_claude(self):
        karte = lauf({"a.py": """
            import openai
            c = openai.OpenAI()
            def f(**einstellungen):
                return c.chat.completions.create(**einstellungen)
            """})
        z = zustaende(karte["stellen"][0])
        self.assertEqual(z["werkzeuge"], k.NUR_CLAUDE)
        self.assertEqual(z["ausgabegrenze"], k.NUR_CLAUDE)

    def test_werkzeuge_aus_nachbarfunktion_zaehlen_nicht(self):
        karte = lauf({"a.py": """
            import openai
            c = openai.OpenAI()
            TOOLS = [1]
            def mit():
                return c.chat.completions.create(model="m", messages=[], tools=TOOLS)
            def ohne():
                return c.chat.completions.create(model="m", messages=[], max_tokens=5)
            """})
        z = [zustaende(s)["werkzeuge"] for s in karte["stellen"]]
        self.assertEqual(z, [k.JA, k.NEIN])

    def test_import_zeile_zaehlt_nicht_als_bremse(self):
        karte = lauf({"a.py": """
            import anthropic
            from limiter import budget_pruefen
            c = anthropic.Anthropic()
            def f():
                return c.messages.create(model="m", max_tokens=5, messages=[])
            """})
        self.assertNotEqual(karte["stellen"][0]["riegel"]["kostenbremse"]["zustand"], k.VORHANDEN)

    def test_klassenname_ist_kein_melde_knopf(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f():
                return c.messages.create(model="m", max_tokens=5, messages=[])
            """, "Melden.kt": "class Melden { fun a() = 1 }\n"})
        self.assertEqual(karte["melde_knopf"]["zustand"], k.NICHT_GEFUNDEN)

    def test_knopftext_ohne_adresse_ist_nur_claude(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic()
            def f():
                return c.messages.create(model="m", max_tokens=5, messages=[])
            """, "ui.kt": 'fun t() = "Antwort melden"\n'})
        self.assertEqual(karte["melde_knopf"]["zustand"], k.NUR_CLAUDE)

    def test_kein_wert_aus_dem_code_im_beleg_ausser_dem_muster(self):
        karte = lauf({"a.py": """
            import anthropic
            c = anthropic.Anthropic(api_key="BEISPIEL-WERT-NICHT-AUSGEBEN")
            def f():
                return c.messages.create(model="m", max_tokens=5, messages=[])
            """})
        text = k.karte_markdown(karte)
        self.assertNotIn("BEISPIEL-WERT-NICHT-AUSGEBEN", text)


class Beispielprojekte(unittest.TestCase):
    def karte(self, name):
        return k.pruefen({}, [{"name": name, "ok": True, "pfad": DATEN / name, "commit_kurz": "x"}])["karte"]

    def test_unsicheres_projekt(self):
        karte = self.karte("unsicher")
        orte = {(s["datei"], s["anbieter"]) for s in karte["stellen"]}
        self.assertEqual(orte, {("android/Helfer.kt", "Mistral"), ("ios/Frag.swift", "OpenAI"), ("server/chat.py", "OpenAI"),
                                ("web/assistent.ts", "Google Gemini")})
        self.assertEqual(len(karte["stellen"]), 5)   # chat.py hat zwei Aufrufe
        for s in karte["stellen"]:
            z = zustaende(s)
            for key in ("ausgabegrenze", "laenge", "kanarienvogel", "kostenbremse", "melde_knopf"):
                self.assertNotEqual(z[key], k.VORHANDEN, (s["id"], key))
            self.assertNotEqual(z["vorpruefung"], k.VORHANDEN)
        von = {(s["datei"], s["zeile"]): s for s in karte["stellen"]}
        self.assertEqual(zustaende(von[("server/chat.py", 11)])["werkzeuge"], k.JA)
        self.assertEqual(zustaende(von[("server/chat.py", 20)])["werkzeuge"], k.NUR_CLAUDE)    # **einstellungen
        self.assertEqual(karte["melde_knopf"]["zustand"], k.NICHT_GEFUNDEN)

    def test_sicheres_projekt(self):
        karte = self.karte("sicher")
        self.assertEqual(len(karte["stellen"]), 2)
        self.assertEqual(karte["tests_ausgeschlossen"], 1)
        haupt = [s for s in karte["stellen"] if s["modell"] == "claude-sonnet-5-5"][0]
        z = zustaende(haupt)
        self.assertEqual(z, {"werkzeuge": k.NEIN, "ausgabegrenze": k.VORHANDEN, "laenge": k.VORHANDEN, "antwortform": k.VORHANDEN,
                             "kanarienvogel": k.VORHANDEN, "vorpruefung": k.VORHANDEN, "kostenbremse": k.VORHANDEN,
                             "melde_knopf": k.VORHANDEN})
        vor = [s for s in karte["stellen"] if s["modell"] == "claude-haiku-5-5"][0]
        self.assertTrue(vor["kleines_modell"])
        self.assertEqual(vor["riegel"]["ausgabegrenze"]["zustand"], k.VORHANDEN)


class Ausgabe(unittest.TestCase):
    def test_markdown_und_anhang(self):
        karte = k.pruefen({}, [{"name": "sicher", "ok": True, "pfad": DATEN / "sicher", "commit_kurz": "x"}])["karte"]
        md = k.karte_markdown(karte)
        self.assertIn("| K2 |", md)
        self.assertIn("von einem Menschen oder einer KI zu beurteilen", md)
        anhang = k.karte_anhang(karte)
        self.assertEqual([a["titel"] for a in anhang],
                         ["KI-Karte: Stellen", "KI-Karte: Prüfliste Prompt-Riegel", "KI-Karte: Hinweise und Lesehilfe"])
        self.assertEqual(len(anhang[1]["tabelle"]["kopf"]), 1 + len(k.RIEGEL))

    def test_keine_stellen(self):
        karte = lauf({"a.py": "x = 1\n"})
        self.assertEqual(karte["stellen"], [])
        self.assertIn("Keine KI-Stellen gefunden", k.karte_markdown(karte))
        self.assertEqual(k.karte_anhang(karte)[0]["text"], ["Keine KI-Stellen gefunden."])



class Englisch(unittest.TestCase):
    """AP-SEC9e: KI-Karte und Kosten auf Englisch ohne deutsche Woerter; Kennwerte bleiben deutsch; Ein- und Mehrzahl."""

    def setUp(self):
        sprache.setzen("en")
        self.addCleanup(sprache.setzen, "de")

    def repos(self, name):
        return [{"name": p.name, "ok": True, "pfad": p, "commit_kurz": "abc"} for p in sorted((DATEN / name).iterdir()) if p.is_dir()]

    def ohne_deutsch(self, text):
        treffer = [z for z in text.splitlines() if DEUTSCH.search(z)]
        self.assertEqual(treffer, [], "\n".join(treffer[:5]))

    def test_karte_englisch(self):
        for name in ("sicher", "unsicher"):
            meldungen = []
            karte = k.pruefen({}, self.repos(name), meldungen.append)["karte"]
            md = k.karte_markdown(karte)
            self.assertIn("## AI map", md)
            self.assertIn("### Prompt guard checklist", md)
            anhang = k.karte_anhang(karte)
            texte = [x["titel"] for x in anhang] + [z for x in anhang for z in x.get("text", []) + x.get("punkte", [])]
            texte += [" ".join(c) for x in anhang if x.get("tabelle") for c in [x["tabelle"]["kopf"]] + x["tabelle"]["zeilen"]]
            self.ohne_deutsch(md + "\n" + "\n".join(texte + meldungen))
            # Kennwerte bleiben deutsch und unveraendert
            for s in karte["stellen"]:
                for e in s["riegel"].values():
                    self.assertIn(e["zustand"], (k.JA, k.NEIN, k.VORHANDEN, k.NICHT_GEFUNDEN, k.NUR_CLAUDE))
                    self.assertIn(e["bereich"], [""] + list(k.BEREICH_KENNUNG))

    def test_zustaende_und_riegel_als_anzeige(self):
        self.assertEqual(k.ZUSTAND_TEXT[k.NUR_CLAUDE], "for a person or an AI to judge")
        self.assertEqual(k.RIEGEL_NAME["kostenbremse"], "Cost limit")
        self.assertEqual(k.zustand_text(k.NICHT_GEFUNDEN), "not found")
        self.assertEqual(k.anbieter_text("Ollama (lokal)"), "Ollama (local)")
        self.assertEqual(k.anbieter_text("OpenAI"), "OpenAI")
        sprache.setzen("de")
        self.assertEqual(k.ZUSTAND_TEXT[k.NUR_CLAUDE], "von einem Menschen oder einer KI zu beurteilen")
        self.assertEqual(list(k.RIEGEL_NAME), k.RIEGEL)
        self.assertEqual(k.RIEGEL_NAME.get("melde_knopf"), "Melde-Knopf")

    def test_ein_und_mehrzahl(self):
        self.assertEqual([sprache.anz("ki.stellen", n) for n in (0, 1, 2)], ["0 AI call sites", "1 AI call site", "2 AI call sites"])
        self.assertEqual([sprache.anz("ki.quelldateien", n) for n in (0, 1, 2)], ["0 source files", "1 source file", "2 source files"])
        karte = {"stellen": [], "nebenfunde": [], "tests_ausgeschlossen": 1, "dateien": 1, "repos": []}
        self.assertIn("1 AI call site in test files is left out.", k.karte_hinweise(karte))
        self.assertIn("0 AI call sites, read 1 source file.", k.karte_markdown(karte))
        karte["tests_ausgeschlossen"] = 2
        self.assertIn("2 AI call sites in test files are left out.", k.karte_hinweise(karte))
        sprache.setzen("de")
        self.assertEqual([sprache.anz("ki.stellen", n) for n in (0, 1, 2)], ["0 Stellen", "1 Stelle", "2 Stellen"])

    def karte_kosten(self, ausgabe=None, n=1, anbieter="Anthropic", modell="modell-a"):
        stellen = []
        for i in range(n):
            r = {x: {"zustand": "nicht_gefunden", "beleg": ""} for x in k.RIEGEL}
            if ausgabe:
                r["ausgabegrenze"] = {"zustand": "vorhanden", "beleg": f"a.py:3 `max_tokens = {ausgabe}`"}
            stellen.append({"id": f"K{i + 1}", "anbieter": anbieter, "modell": modell, "riegel": r, "hilfsskript": False})
        return {"stellen": stellen}

    def test_kosten_englisch(self):
        preise = {"quelle": "invented", "modelle": {"modell-a": {"eingabe": 1, "ausgabe": 5}}, "kostenlos_anbieter": ["Ollama (lokal)"]}
        faelle = [(self.karte_kosten(), {}), (self.karte_kosten(ausgabe=1000), {}), (None, {}),
                  (self.karte_kosten(anbieter="Ollama (lokal)"), {}),
                  (self.karte_kosten(ausgabe=1000, n=2), {"kosten": {"eingabe_tokens_hoechstens": 2000, "aufrufe_je_tag_hoechstens": 1000}}),
                  (self.karte_kosten(ausgabe=1000), {"kosten": {"eingabe_tokens_hoechstens": 2000, "aufrufe_je_tag_hoechstens": 1,
                                                                "monatsbremse_usd": 30}}),
                  (self.karte_kosten(modell="unbekannt"), {"kosten": {"tagesbremse_usd": 5}})]
        erg = [kosten.berechnen(kk, ko, preise) for kk, ko in faelle]
        for e in erg:
            self.ohne_deutsch("\n".join([str(e["kennzahl"] or ""), e["kennzahl_satz"]] + e["text"] + e["fehlt"]))
        self.assertIn("**Costs have no upper limit.**", erg[0]["text"][0])
        self.assertEqual([e["art"] for e in erg[:4]], [kosten.ART_OFFEN, kosten.ART_NICHT_BERECHENBAR, kosten.ART_NICHT_GEPRUEFT, kosten.ART_KEINE])
        self.assertEqual(erg[1]["kennzahl"], "cannot be calculated")
        self.assertEqual(erg[4]["kennzahl"], "14.00 USD")
        self.assertIn("**Worst day: 14.00 USD** = 1000 calls per day", erg[4]["text"][0])
        self.assertIn("**Worst day: 0.01 USD** = 1 call per day", erg[5]["text"][0])
        self.assertEqual(kosten.usd(1234567.891), "1,234,567.89 USD")
        self.assertEqual((erg[2]["zustand"], erg[3]["zustand"]), (kosten.NICHT_GEPRUEFT, kosten.NICHT_VORHANDEN))   # Kennwerte deutsch
        sprache.setzen("de")
        self.assertEqual(kosten.usd(1234567.891), "1.234.567,89 USD")
        self.assertIn("**Schlimmster Tag: 0,01 USD** = 1 Aufruf am Tag", kosten.berechnen(*faelle[5], preise)["text"][0])


if __name__ == "__main__":
    unittest.main(verbosity=1)
