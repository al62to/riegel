# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""KI-Stellen-Erkenner (Teil von werkzeuge/pruefen, Option --teile ki).

Findet in einem Projekt ohne KI alle Stellen, an denen ein Sprachmodell aufgerufen wird, und fuellt die
Pruefliste "Prompt-Riegel" aus, soweit das ohne Verstehen des Codes geht. Nur Muster (regulaere Ausdruecke) und
einfache Bereichsrechnung (Argumente des Aufrufs, umgebende Funktion, Umgebung der Zeile, Datei). Keine KI,
kein Netz, nichts wird ausgefuehrt.

Ehrlichkeitsregel: "vorhanden" gibt es nur mit einem eindeutigen Treffer im Aufruf, am Client, in der Funktion
oder in der Naehe des Aufrufs. Ein Treffer weiter weg (Datei, anderes Projektteil) oder ein unlesbarer Aufruf
(zum Beispiel **kwargs) ergibt "von einem Menschen oder einer KI zu beurteilen". Nie wird etwas als "vorhanden" geraten.

Sprachen: Python, Kotlin, Java, Swift, JavaScript, TypeScript.
Dieser Code enthaelt keine Projektdaten.
"""

from __future__ import annotations

import bisect
import os
import re
import sys
from pathlib import Path

_WERKZEUGE = str(Path(__file__).resolve().parent.parent.parent / "werkzeuge")
if _WERKZEUGE not in sys.path:
    sys.path.append(_WERKZEUGE)
import sprache  # noqa: E402  (Texte deutsch und englisch, AP-SEC9e; Abschnitt texte.ki)

SPRACHEN = {".py": "Python", ".kt": "Kotlin", ".kts": "Kotlin", ".java": "Java", ".swift": "Swift",
            ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
            ".ts": "TypeScript", ".tsx": "TypeScript"}
UI_ENDUNGEN = {".xml", ".html", ".htm", ".strings", ".vue", ".svelte", ".astro", ".json", ".yaml", ".yml", ".arb"}
KONFIG_ENDUNGEN = {".json", ".yaml", ".yml", ".toml", ".ini", ".env", ".example", ".cfg"}
AUSGELASSEN = {".git", "node_modules", "build", "dist", ".gradle", "venv", ".venv", "env", "__pycache__", "Pods",
               "vendor", ".next", ".nuxt", "target", "site-packages", "DerivedData", ".build", ".idea", ".dart_tool",
               "coverage", ".turbo", ".cache", "bower_components", "out"}
TESTORDNER = {"test", "tests", "__tests__", "androidtest", "spec", "specs", "e2e", "fixtures", "testdata",
              "unittest", "testing", "mocks", "__mocks__"}
HILFSORDNER = {"arbeit", "tools", "werkzeuge", "scripts", "skripte", "script", "examples", "beispiele", "experiments", "demo", "demos",
               "tmp", "notebooks", "benchmark", "benchmarks", "docs", "doc", "unterlagen", "playground", "sandbox", "tools_intern"}
MAX_DATEI = 1_000_000
FENSTER = 30            # Zeilen um den Aufruf ("in der Naehe")
KOMPAT_FENSTER = 25     # Bereich fuer Aufrufe ueber eine Adresse (Anfrage wird in der Naehe gebaut)

RIEGEL = ["werkzeuge", "ausgabegrenze", "laenge", "antwortform", "kanarienvogel", "vorpruefung", "kostenbremse",
          "melde_knopf"]
# Zustaende (Kennwerte, im Code verglichen; die Anzeige kommt aus der Sprachdatei)
JA, NEIN, VORHANDEN, NICHT_GEFUNDEN, NUR_CLAUDE = "ja", "nein", "vorhanden", "nicht_gefunden", "nur_claude"


class _Anzeige(dict):
    """Kennwert -> Text in der aktuellen Sprache (texte.<abschnitt>.<kennwert>). Verhaelt sich wie ein dict, damit Aufrufer
    wie pruefen.py weiter RIEGEL_NAME[...] und ZUSTAND_TEXT[...] lesen koennen."""

    def __init__(self, abschnitt: str, kennwerte):
        super().__init__({k: None for k in kennwerte})
        self._abschnitt = abschnitt

    def __getitem__(self, k):
        if not dict.__contains__(self, k):
            raise KeyError(k)
        return sprache.t(f"{self._abschnitt}.{k}")

    def get(self, k, standard=None):
        return self[k] if k in self else standard

    def values(self):
        return [self[k] for k in self]

    def items(self):
        return [(k, self[k]) for k in self]


RIEGEL_NAME = _Anzeige("ki.riegel", RIEGEL)
ZUSTAND_TEXT = _Anzeige("ki.zustand", [JA, NEIN, VORHANDEN, NICHT_GEFUNDEN, NUR_CLAUDE])

# Bereiche (Kennwerte in "bereich" und "modell_quelle"); Anzeige ueber bereich_text()
BEREICH_KENNUNG = {"im Aufruf": "aufruf", "am Client": "client", "in der Funktion": "funktion", "in der Nähe": "naehe",
                   "im Skript (Aufruf auf Dateiebene)": "skript", "in der Datei": "datei", "im Projekt": "projekt",
                   "in der Nähe, aber nicht in der Funktion": "naehe_ausser", "in der Nähe (Aufruf auf Dateiebene)": "naehe_datei",
                   "in einer Einstellungsdatei": "einstellung"}
# Anbieter-Namen sind Kennwerte (auch in konfig/preise.yaml); diese werden fuer die Anzeige uebersetzt
ANBIETER_KENNUNG = {"Lokales Modell (Bibliothek)": "lokal_bibliothek", "Lokales Modell (OpenAI-kompatibel, HTTP)": "lokal_http",
                    "OpenAI-kompatibel (Anbieter nicht erkennbar)": "kompatibel_unbekannt", "Ollama (lokal)": "ollama"}


def riegel_name(k: str) -> str:
    return RIEGEL_NAME[k]


def zustand_text(z: str) -> str:
    return ZUSTAND_TEXT[z]


def bereich_text(b: str | None) -> str:
    """Anzeige eines Bereichs (oder einer Modellquelle) in der aktuellen Sprache; Unbekanntes bleibt wie es ist."""
    return sprache.t("ki.bereich." + BEREICH_KENNUNG[b]) if b in BEREICH_KENNUNG else (b or "")


def anbieter_text(a: str | None) -> str:
    return sprache.t("ki.anbieter." + ANBIETER_KENNUNG[a]) if a in ANBIETER_KENNUNG else (a or "")

# ---------------------------------------------------------------- Anbieter-Muster

def _r(p: str) -> re.Pattern:
    return re.compile(p)


ANBIETER = {
    "Anthropic": {
        "einbindung": _r(r"\bimport\s+anthropic\b|\bfrom\s+anthropic\b|@anthropic-ai/sdk|com\.anthropic|\bimport\s+Anthropic\b|"
                         r"langchain_anthropic|\bChatAnthropic\b|@ai-sdk/anthropic|AnthropicOkHttpClient|anthropic-sdk"),
        "client": _r(r"\banthropic\s*\.\s*(?:Async)?Anthropic\s*\(|\b(?:Async)?Anthropic\s*\(|new\s+Anthropic\s*\(|"
                     r"AnthropicOkHttpClient\s*\.|\bChatAnthropic\s*\("),
        "adresse": _r(r"api\.anthropic\.com"),
        "aufruf": [_r(r"\.\s*messages\s*\.\s*(?:create|stream)\s*\("), _r(r"\.\s*beta\s*\.\s*messages\s*\.\s*\w+\s*\("),
                   _r(r"\.\s*messages\s*\(\s*\)\s*\.\s*(?:create|stream)\w*\s*\("),
                   _r(r"\banthropic\s*\.\s*(?:messages|completions)\s*\.\s*\w+\s*\(")],
    },
    "OpenAI": {
        "einbindung": _r(r"\bimport\s+openai\b|\bfrom\s+openai\b|from\s+['\"]openai['\"]|require\(\s*['\"]openai['\"]|com\.openai|"
                         r"com\.aallam\.openai|\bimport\s+OpenAI\b|langchain_openai|\bChatOpenAI\b|@ai-sdk/openai|\bMacPaw\b"),
        "client": _r(r"\b(?:Async)?OpenAI\s*\(|new\s+OpenAI\s*\(|\bChatOpenAI\s*\(|OpenAIOkHttpClient\s*\.|"
                     r"\bOpenAI\s*\(\s*apiToken"),
        "adresse": _r(r"api\.openai\.com"),
        "aufruf": [_r(r"\bChatCompletion\s*\.\s*(?:create|acreate)\s*\("), _r(r"\bopenai\s*\.\s*(?:Completion|Responses)\s*\.\s*\w+\s*\("),
                   _r(r"\.\s*chatCompletion\s*\("), _r(r"\.\s*chats\s*\(\s*query")],
    },
    "Azure OpenAI": {
        "einbindung": _r(r"\bAzureOpenAI\b|\.openai\.azure\.com|AzureChatOpenAI"),
        "client": _r(r"\bAzureOpenAI\s*\(|new\s+AzureOpenAI\s*\(|AzureChatOpenAI\s*\("),
        "adresse": _r(r"\.openai\.azure\.com"),
        "aufruf": [],
    },
    "Google Gemini": {
        "einbindung": _r(r"google\.generativeai|from\s+google\s+import\s+genai|import\s+google\.genai|@google/generative-ai|"
                         r"@google/genai|com\.google\.ai\.client\.generativeai|\bGoogleGenerativeAI\b|com\.google\.firebase\.ai|"
                         r"\bFirebaseAI\b|firebase_vertexai|\bimport\s+vertexai\b|from\s+vertexai|langchain_google_genai|"
                         r"\bChatGoogleGenerativeAI\b|@ai-sdk/google|import\s+GoogleGenerativeAI|FirebaseVertexAI"),
        "client": _r(r"\bgenai\s*\.\s*Client\s*\(|\bGenerativeModel\s*\(|\bGoogleGenerativeAI\s*\(|\bgenerativeModel\s*\(|"
                     r"\bChatGoogleGenerativeAI\s*\(|\bgetGenerativeModel\s*\(|Firebase\s*\.\s*ai\b|FirebaseAI\s*\.\s*\w+"),
        "adresse": _r(r"generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com"),
        "aufruf": [_r(r"\.\s*generate_content(?:_async)?\s*\("), _r(r"\.\s*generateContent(?:Stream)?\s*\("),
                   _r(r"\.\s*send_message(?:_async)?\s*\("), _r(r"\.\s*sendMessage(?:Stream)?\s*\(")],
    },
    "Mistral": {
        "einbindung": _r(r"\bmistralai\b|@mistralai|langchain_mistralai|\bChatMistralAI\b"),
        "client": _r(r"\bMistral\s*\(|new\s+Mistral\s*\(|\bMistralClient\s*\(|\bChatMistralAI\s*\("),
        "adresse": _r(r"api\.mistral\.ai"),
        "aufruf": [_r(r"\.\s*chat\s*\.\s*(?:complete|stream)(?:_async)?\s*\(")],
    },
    "Cohere": {
        "einbindung": _r(r"\bimport\s+cohere\b|\bfrom\s+cohere\b|cohere-ai|langchain_cohere"),
        "client": _r(r"\bcohere\s*\.\s*(?:Async)?(?:Client|ClientV2)\s*\(|new\s+CohereClient"),
        "adresse": _r(r"api\.cohere\.(?:com|ai)"),
        "aufruf": [_r(r"\.\s*(?:chat|chat_stream|generate)\s*\(")],
    },
    "Groq": {
        "einbindung": _r(r"\bimport\s+groq\b|\bfrom\s+groq\b|groq-sdk|api\.groq\.com"),
        "client": _r(r"\bGroq\s*\(|new\s+Groq\s*\("),
        "adresse": _r(r"api\.groq\.com"),
        "aufruf": [],
    },
    "Hugging Face": {
        "einbindung": _r(r"huggingface_hub|@huggingface/inference|api-inference\.huggingface\.co|router\.huggingface\.co"),
        "client": _r(r"\bInferenceClient\s*\(|new\s+HfInference\s*\(|\bHfInference\s*\("),
        "adresse": _r(r"api-inference\.huggingface\.co|router\.huggingface\.co"),
        "aufruf": [_r(r"\.\s*(?:text_generation|chat_completion|chatCompletion|textGeneration)(?:Stream)?\s*\(")],
    },
    "AWS Bedrock": {
        "einbindung": _r(r"bedrock-runtime|BedrockRuntime|bedrock_runtime|client-bedrock-runtime|langchain_aws"),
        "client": _r(r"\bclient\s*\(\s*['\"]bedrock-runtime|BedrockRuntimeClient\s*\(|\bChatBedrock\w*\s*\("),
        "adresse": _r(r"bedrock-runtime\.[\w-]+\.amazonaws\.com"),
        "aufruf": [_r(r"\.\s*(?:invoke_model(?:_with_response_stream)?|converse(?:_stream)?)\s*\("),
                   _r(r"\bnew\s+(?:InvokeModel|Converse)\w*Command\s*\("), _r(r"\.\s*invokeModel\s*\(")],
    },
    "Ollama (lokal)": {
        "einbindung": _r(r"\bimport\s+ollama\b|\bfrom\s+ollama\b|ollama-js|from\s+['\"]ollama['\"]|langchain_ollama|\bChatOllama\b"),
        "client": _r(r"\bollama\s*\.\s*(?:Async)?Client\s*\(|\bChatOllama\s*\(|\bOllama\s*\(|new\s+Ollama\s*\("),
        "adresse": _r(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):11434"),
        "aufruf": [_r(r"\bollama\s*\.\s*(?:chat|generate)\s*\(")],
    },
    "Lokales Modell (Bibliothek)": {
        "einbindung": _r(r"\bfrom\s+llama_cpp\b|\bimport\s+llama_cpp\b|\bfrom\s+mlx_lm\b|\bimport\s+mlx_lm\b|ctransformers|"
                         r"from\s+transformers\s+import[^\n]*pipeline"),
        "client": _r(r"\bLlama\s*\(\s*model_path|\bAutoModelForCausalLM\s*\.\s*from_pretrained"),
        "adresse": None,
        "aufruf": [_r(r"\.\s*create_(?:chat_)?completion\s*\("), _r(r"\bmlx_lm\s*\.\s*generate\s*\("),
                   _r(r"\bpipeline\s*\(\s*['\"]text-generation['\"]"), _r(r"\.\s*generate\s*\(\s*\*\*")],
    },
    "Apple (lokal)": {
        "einbindung": _r(r"\bimport\s+FoundationModels\b"),
        "client": _r(r"\bLanguageModelSession\s*\("),
        "adresse": None,
        "aufruf": [_r(r"\.\s*respond\s*\(\s*to\s*:"), _r(r"\.\s*streamResponse\s*\(\s*to\s*:")],
    },
    "Vercel AI SDK": {
        "einbindung": _r(r"from\s+['\"]ai['\"]|require\(\s*['\"]ai['\"]\s*\)"),
        "client": None,
        "adresse": None,
        "aufruf": [_r(r"\b(?:generateText|streamText|generateObject|streamObject)\s*\(")],
    },
    "LiteLLM": {
        "einbindung": _r(r"\bimport\s+litellm\b|\bfrom\s+litellm\b"),
        "client": None,
        "adresse": None,
        "aufruf": [_r(r"\blitellm\s*\.\s*a?(?:completion|responses)\s*\(")],
    },
}
# Zu allgemeine Aufrufmuster (send_message, chat ...) zaehlen nur mit Beleg (Einbindung, Client oder Adresse) in derselben Datei.
ANBIETER["Google Gemini"]["aufruf_eng"] = ANBIETER["Google Gemini"]["aufruf"][2:]
ANBIETER["Google Gemini"]["aufruf"] = ANBIETER["Google Gemini"]["aufruf"][:2]
ANBIETER["Cohere"]["aufruf_eng"] = ANBIETER["Cohere"]["aufruf"]
ANBIETER["Cohere"]["aufruf"] = []
# OpenAI-kompatible Aufrufe (chat.completions.create, responses.create): der Anbieter folgt aus den Belegen der Datei.
KOMPAT_AUFRUF = [_r(r"\.\s*chat\s*\.\s*completions\s*\.\s*(?:create|parse|stream)\s*\("),
                 _r(r"\.\s*responses\s*\.\s*(?:create|parse|stream)\s*\("),
                 _r(r"\.\s*completions\s*\.\s*create\s*\(")]
KOMPAT_KANDIDATEN = ["OpenAI", "Azure OpenAI", "Groq", "Mistral", "Ollama (lokal)", "Anthropic", "Google Gemini", "Cohere"]
KOMPAT_ADRESSE = _r(r"/v1/(?:chat/)?completions\b|/v1/responses\b")
SONSTIGE_HOSTS = [("DeepSeek", _r(r"api\.deepseek\.com")), ("OpenRouter", _r(r"openrouter\.ai/api")),
                  ("xAI", _r(r"api\.x\.ai")), ("Perplexity", _r(r"api\.perplexity\.ai")),
                  ("Together", _r(r"api\.together\.(?:xyz|ai)")), ("Fireworks", _r(r"api\.fireworks\.ai"))]
LOKAL_HOST = _r(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?")

MODELL_IM_AUFRUF = _r(r"""(?:\bmodel(?:_name|Name|_id|Id)?\b|["']model["'])\s*[=:]\s*["']([\w.\-:/@]+)["']""")
MODELL_NAMEN = _r(r"""["']((?:claude|gpt|gemini|gemma|mistral|ministral|codestral|pixtral|llama|qwen|deepseek|command|grok|sonar|phi)-[\w.\-:/]*\w|"""
                  r"""(?:llama|qwen|gemma|phi)\d[\w.\-:/]*|o[134](?:-mini|-pro)?|chatgpt-[\w.\-]+)["']""")
MODELL_URL = _r(r"models/((?:gemini|gemma)[\w.\-]*)")
KLEINES_MODELL = _r(r"(?i)haiku|mini\b|nano\b|flash-lite|small|ministral|tiny|lite\b|\b[1-9]b\b|8b|instant|moderation")

# ---------------------------------------------------------------- Muster der Pruefliste

P_WERKZEUGE = _r(r"""\btools?\s*[=:]|["']tools["']|\bfunctions\s*[=:]|["']functions["']|function_call|tool_choice|toolChoice|toolConfig|"""
                 r"""\bmcp_servers\b|FunctionDeclaration|function_declarations|functionDeclarations|bind_tools|bindTools|\bToolSpec|\bTool\s*\(""")
P_WERKZEUGE_LEER = _r(r"""\btools?\s*[=:]\s*(?:None|null|undefined|nil|\[\s*\]|emptyList\(\)|listOf\(\)|\{\s*\}|false)\b|"""
                      r"""\btools?\s*[=:]\s*(?:\[\s*\]|\{\s*\})""")
P_AUSGABEGRENZE = _r(r"""\bmax_tokens\b|max_output_tokens|maxOutputTokens|max_completion_tokens|\bmaxTokens\b|max_new_tokens|"""
                     r"""num_predict|n_predict|max_tokens_to_sample|["']maxTokens["']""")
P_AUSGABEWERT = _r(r"""(?:max_\w*tokens|maxOutputTokens|maxTokens|num_predict|n_predict)["']?\s*[=:]\s*(\d[\d_]*|[A-Z][A-Z0-9_]{2,})""")
P_LAENGE = _r(r"""\blen\s*\(\s*([\w.\[\]"']+)\s*\)\s*(?:>|>=|<|<=)|\b([\w.]+)\.(?:length|count|size)\b\s*(?:>|>=|<|<=)|"""
              r"""\b(?:len|count)\s*\(\s*([\w.]+)\s*\)\s*(?:>|>=|<|<=)|\b([\w.]+)\s*\[\s*:\s*[\w.]+\s*\]|"""
              r"""\b([\w.]+)\.(?:take|prefix|substring|slice|truncate|truncated|dropLast|trim_to)\s*\(|"""
              r"""max_length|maxLength|MAX_\w*(?:LEN|LENGTH|CHARS|INPUT|TEXT|PROMPT|ZEICHEN|MESSAGE)\w*|\.max\s*\(\s*\d|"""
              r"""\bFIELD_MAX\w*|zu\s+lang|too\s+long|exceeds""")
P_LAENGE_STARK = _r(r"""(?i)\bMAX_?\w*(?:INPUT|CHARS|LENGTH|LEN|ZEICHEN|PROMPT|TEXT|MESSAGE|DREAM|QUESTION|FRAGE)\w*\b|max_?length""")
P_SCHEMA = _r(r"""response_format|json_schema|output_config|output_format|responseSchema|response_schema|response_mime_type|"""
              r"""responseMimeType|text_format|structured_output|with_structured_output|generateObject|zodResponseFormat|"""
              r"""["']format["']\s*:\s*\{|\bformat\s*=\s*\{|\bSCHEMA\b|["']schema["']|\bschema\s*[=:]|strict\s*[=:]\s*(?:True|true)""")
P_PARSE = _r(r"""json\.loads|JSON\.parse|JSONDecoder|decodeFromString|Json\.decode|\.decode\s*\(\s*\w+\.self|JSONSerialization|"""
             r"""model_validate_json|parse_raw|parse_obj|\bsafeParse\b""")
P_PRUEFUNG = _r(r"""\bvalidate|jsonschema|model_validate|BaseModel|\bsafeParse\b|\bisinstance\s*\(|\bCodable\b|\bDecodable\b|"""
                r"""pflichtfeld|required_fields|missing|ersatz|fallback|standardantwort|ungueltig|ungültig|invalid""")
P_KANARIEN = _r(r"""(?i)canary|kanari|kanarya|honey_?token|leak_?marker|sentinel""")
P_VORPRUEFUNG = _r(r"""(?i)vorpr|pre_?check|pre_?flight|pre_?filter|vorfilter|moderation|classif|triage|gatekeeper|guardrail|"""
                   r"""\bguard\b|intent_?check|on_?topic|topic_?check|injection|screen_?input|sanitiz|sanitis|wortliste|blocklist|"""
                   r"""denylist|blacklist|verboten|banned""")
# Ohne Fehlerbehandlung der Anbieter-Bibliotheken (RateLimitError, 429 beim Antworten): das ist keine eigene Bremse.
P_BREMSE_STARK = _r(r"""(?i)budget|quota|rate_?limit(?!_?(?:error|exception|exceeded_error|ed\b))|limiter\b|throttl|daily_?limit|day_?limit|"""
                    r"""tageslimit|tagesbremse|kostenbremse|\bbremse|spend|cost_?cap|usage_?limit|kostendeckel|deckel|max_?cost|"""
                    r"""cost_?limit|usd_?limit|slowapi|express-rate-limit|bottleneck|tageskosten|monatsbremse|limit_?exceeded""")
P_BREMSE_SCHWACH = _r(r"""(?i)\bcosts?\b|kosten|\busd\b|tokens_used|input_tokens|output_tokens|\busage\b|zaehler|zähler|counter|"""
                      r"""rate_?limit_?error|\b429\b|too_?many_?requests""")

# AP-SEC12b Teil D2 (Fehlalarm "Kosten ohne Obergrenze"): Grenzen stehen oft in Einstellungsdateien (JSON, YAML, TOML),
# zum Beispiel "max_tokens": 800 oder "daily_limit_usd": 5. Nur Schlüssel mit einer Zahl als Wert zählen (kein Fließtext).
P_KONFIG_WERT = _r(r"""["']?([A-Za-z_][\w.-]{1,60})["']?\s*[:=]\s*["']?(\d[\d_.]*)\b""")
P_KONFIG_AUSGABE = _r(r"""(?i)^(?:.*[._-])?(max_?(?:output_?|completion_?|new_?)?tokens|num_predict|n_predict|max_tokens_to_sample)$""")
P_KONFIG_BREMSE = _r(r"""(?i)(?:daily|day|tages|tag|monthly|month|monats|monat|weekly|woche)_?(?:limit|budget|cap|max|bremse|quota|deckel)|"""
                     r"""(?:limit|budget|cap|quota|deckel|max)_?(?:per_?)?(?:day|daily|tag|month|monthly|monat|usd|eur|requests|calls|aufrufe)|"""
                     r"""max_?(?:requests|calls|aufrufe|cost|kosten|spend|usd|eur)|rate_?limit|\bbudget|\bquota|spend_?limit|"""
                     r"""cost_?(?:cap|limit)|kostenbremse|kostendeckel|requests_?per_?(?:day|minute|hour|user)|aufrufe_?je""")

# Melde-Knopf (projektweit)
P_MELDE_TEXT = _r(r"""(?i)\bmelden\b|meldung\s+senden|\breport\s+(?:this|content|response|answer|message|reading|problem|issue|abuse|"""
                  r"""inappropriate)|flag\s+(?:this|response|content)|\bbildir\b|içeriği\s+bildir|icerigi\s+bildir|laporkan|\breportar\b|"""
                  r"""denunciar|signaler|segnala""")
P_MELDE_NAME = _r(r"""(?i)reportbutton|report_button|meldeknopf|melde_knopf|report_?content|flagcontent|content_?report""")
P_MELDE_AKTION = _r(r"""["'`/](?:v\d+/)?(?:melden|report|reports|flag|report_?content|content_?report|abuse)(?:["'`/?]|\s|$)""")

DEF_MUSTER = {
    "Python": _r(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(([^)]*)\)?"),
    "Kotlin": _r(r"\bfun\s+(?:<[^>]*>\s*)?(?:[\w.<>?]+\.)?(\w+)\s*\(([^)]*)\)?"),
    "Java": _r(r"(?:public|private|protected|static|final|synchronized|\s)+[\w<>\[\],.? ]+\s+(\w+)\s*\(([^)]*)\)?\s*(?:throws[\w\s,.]+)?\{"),
    "Swift": _r(r"\bfunc\s+(\w+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)?"),
    "JavaScript": None,
    "TypeScript": None,
}
JS_DEFS = [_r(r"\bfunction\s*\*?\s*(\w+)\s*\(([^)]*)\)?"),
           _r(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\s*\w*\s*)?\(([^)]*)\)?\s*(?::[^={]+)?(?:=>|\{)"),
           _r(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(\w+)\s*=>"),
           _r(r"^[ \t]*(?:(?:public|private|protected|static|async|get|set)\s+)*(\w+)\s*\(([^)]*)\)?\s*(?::[^={;]+)?\{")]
KEIN_NAME = {"if", "for", "while", "switch", "catch", "return", "function", "else", "constructor", "super", "with"}


# ---------------------------------------------------------------- Textaufbereitung

def bereinigen(text: str, sprache: str) -> tuple:
    """Gibt (ohne_kommentare, strukturell) zurueck, beide gleich lang wie text.

    ohne_kommentare: Kommentare durch Leerzeichen ersetzt, Zeichenketten bleiben.
    strukturell: zusaetzlich der Inhalt der Zeichenketten durch Leerzeichen ersetzt (Klammern in Texten stoeren nicht).
    Zeilenumbrueche bleiben immer erhalten, damit Zeilennummern stimmen.
    """
    n = len(text)
    ok = list(text)
    st = list(text)

    def leer(liste, a, b):
        for k in range(a, min(b, n)):
            if liste[k] != "\n":
                liste[k] = " "

    py = sprache == "Python"
    i = 0
    while i < n:
        c = text[i]
        if py and c == "#":
            j = text.find("\n", i)
            j = n if j == -1 else j
            leer(ok, i, j)
            leer(st, i, j)
            i = j
            continue
        if not py and c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            leer(ok, i, j)
            leer(st, i, j)
            i = j
            continue
        if not py and c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            leer(ok, i, j)
            leer(st, i, j)
            i = j
            continue
        if c in "\"'`":
            if c != "`" and text.startswith(c * 3, i) and sprache in ("Python", "Kotlin", "Swift", "Java"):
                j = text.find(c * 3, i + 3)
                ende = n if j == -1 else j + 3
                leer(st, i + 3, ende - 3 if j != -1 else n)
                i = ende
                continue
            j = i + 1
            while j < n:
                d = text[j]
                if d == "\\":
                    j += 2
                    continue
                if d == c:
                    break
                if d == "\n" and c != "`":
                    break
                j += 1
            leer(st, i + 1, j)
            i = j + 1
            continue
        i += 1
    return "".join(ok), "".join(st)


class Datei:
    """Eine Quelldatei mit Zeilentabelle, bereinigten Fassungen und Funktionsbereichen."""

    def __init__(self, pfad: Path, rel: str, sprache: str, text: str):
        self.pfad, self.rel, self.sprache = pfad, rel, sprache
        self.text, self.strukt = bereinigen(text, sprache)
        self.starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        self._funktionen = None

    def zeile(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)

    def zeilenbereich(self, z1: int, z2: int) -> tuple:
        """Zeilen (1-basiert, einschliesslich) als Offsets."""
        z1, z2 = max(1, z1), min(len(self.starts), z2)
        a = self.starts[z1 - 1]
        b = self.starts[z2] if z2 < len(self.starts) else len(self.text)
        return a, b

    # -- Funktionen
    def funktionen(self) -> list:
        """Liste (start_offset, end_offset, name, [parameter]). Nur grob, aber fuer die vier Sprachfamilien brauchbar."""
        if self._funktionen is not None:
            return self._funktionen
        out = []
        if self.sprache == "Python":
            lines = self.strukt.split("\n")
            for idx, ln in enumerate(lines):
                m = DEF_MUSTER["Python"].match(ln)
                if not m:
                    continue
                einzug = len(m.group(1).replace("\t", "    "))
                ende = idx
                for k in range(idx + 1, len(lines)):
                    if not lines[k].strip():
                        continue
                    if len(lines[k]) - len(lines[k].lstrip()) <= einzug:
                        break
                    ende = k
                a = self.starts[idx]
                b = self.starts[ende + 1] if ende + 1 < len(self.starts) else len(self.text)
                out.append((a, b, m.group(2), _parameter(m.group(3) or "")))
        else:
            muster = [DEF_MUSTER[self.sprache]] if DEF_MUSTER.get(self.sprache) else JS_DEFS
            gesehen = set()
            for pat in muster:
                for m in pat.finditer(self.strukt):
                    name = m.group(1)
                    if name in KEIN_NAME or m.start() in gesehen:
                        continue
                    gesehen.add(m.start())
                    k = _koerper(self.strukt, m.end())
                    if k is None:
                        continue
                    art, pos = k
                    if art == "block":
                        ende = _block_ende(self.strukt, pos)
                    else:
                        ende = _ausdruck_ende(self.strukt, pos)
                    params = _parameter(m.group(2) or "") if m.lastindex and m.lastindex >= 2 else []
                    out.append((m.start(), ende, name, params))
        self._funktionen = out
        return out

    def funktion_um(self, offset: int):
        """Innerste Funktion, die den Offset enthaelt, sonst None."""
        beste = None
        for f in self.funktionen():
            if f[0] <= offset < f[1] and (beste is None or (f[1] - f[0]) < (beste[1] - beste[0])):
                beste = f
        return beste


def _parameter(text: str) -> list:
    namen = []
    tiefe, teil = 0, ""
    teile = []
    for ch in text:
        if ch in "([{<":
            tiefe += 1
        elif ch in ")]}>":
            tiefe -= 1
        if ch == "," and tiefe == 0:
            teile.append(teil)
            teil = ""
        else:
            teil += ch
    if teil.strip():
        teile.append(teil)
    for t in teile:
        t = t.strip().lstrip("*.").strip()
        kopf = re.split(r"[:=]", t, maxsplit=1)[0].strip()
        wort = re.findall(r"\w+", kopf)
        if wort:
            namen.append(wort[-1])
    return namen


def _koerper(strukt: str, ende_kopf: int):
    """Findet den Beginn des Funktionskoerpers nach dem Kopf: ("block", pos) oder ("ausdruck", pos) oder None."""
    if strukt[ende_kopf - 1:ende_kopf] == "{":
        return "block", ende_kopf - 1
    m = re.compile(r"\{|=>|=(?!=)|;").search(strukt, ende_kopf, ende_kopf + 300)
    if not m or m.group(0) == ";":
        return None
    if m.group(0) == "{":
        return "block", m.start()
    n = re.compile(r"\S").search(strukt, m.end())
    if n and strukt[n.start()] == "{" and m.group(0) == "=>":
        return "block", n.start()
    return "ausdruck", m.end()


def _block_ende(strukt: str, kl: int) -> int:
    tiefe, k = 0, kl
    while k < len(strukt):
        ch = strukt[k]
        if ch == "{":
            tiefe += 1
        elif ch == "}":
            tiefe -= 1
            if tiefe == 0:
                break
        k += 1
    return k + 1


def _ausdruck_ende(strukt: str, start: int) -> int:
    """Ende eines Ausdruckskoerpers: bis Semikolon oder Zeilenende bei geschlossenen Klammern."""
    tiefe = 0
    k = start
    gesehen = False
    while k < len(strukt):
        ch = strukt[k]
        if ch in "([{":
            tiefe += 1
        elif ch in ")]}":
            tiefe -= 1
            if tiefe < 0:
                break
        elif ch == ";" and tiefe == 0:
            break
        elif ch == "\n" and tiefe == 0 and gesehen:
            nxt = re.compile(r"\S").search(strukt, k)
            if not nxt or strukt[nxt.start()] not in ".?:+-*/&|":
                break
        if not ch.isspace():
            gesehen = True
        k += 1
    return k


def klammer_ende(strukt: str, offset_klammer: int, maximal: int = 30000) -> int | None:
    """Offset der schliessenden Klammer zur oeffnenden bei offset_klammer, oder None."""
    tiefe = 0
    for k in range(offset_klammer, min(len(strukt), offset_klammer + maximal)):
        ch = strukt[k]
        if ch in "([{":
            tiefe += 1
        elif ch in ")]}":
            tiefe -= 1
            if tiefe == 0:
                return k
    return None


# ---------------------------------------------------------------- Suche in Bereichen

IMPORTZEILE = re.compile(r"^\s*(?:import|from|package|using|require|#include|use)\b|^\s*(?:const|let|var)\s+\{?[\w\s,]+\}?\s*=\s*require\(")


def erster_treffer(muster: re.Pattern, datei: Datei, bereich: tuple, mit_import: bool = False):
    """(zeile, Treffertext) des ersten Treffers im Offsetbereich oder None. Importzeilen zaehlen nicht."""
    if not bereich:
        return None
    a, b = bereich
    pos = a
    while True:
        m = muster.search(datei.text, pos, b)
        if not m:
            return None
        z = datei.zeile(m.start())
        zeile_text = datei.text[datei.starts[z - 1]:(datei.starts[z] if z < len(datei.starts) else len(datei.text))]
        if mit_import or not IMPORTZEILE.match(zeile_text):
            return z, m.group(0)
        pos = m.end()


class Stelle:
    def __init__(self, repo, datei: Datei, offset: int, anbieter: str, art: str):
        self.repo = repo
        self.datei = datei
        self.offset = offset
        self.zeile = datei.zeile(offset)
        self.anbieter = anbieter
        self.art = art                  # aufruf | adresse | client
        self.args = None                # Offsetbereich der Argumente (nur Aufruf)
        self.opak = False
        self.spreizung = False         # **kwargs oder ...objekt im Aufruf
        self.funktion = datei.funktion_um(offset)
        self.client_spans = []          # Argumente der Client-Erzeugung(en) derselben Datei und desselben Anbieters
        self.client_mehrfach = False
        self.modell = None
        self.modell_quelle = None
        self.riegel = {}
        self.kleines_modell = False
        self.hilfsskript = any(t.lower() in HILFSORDNER for t in Path(datei.rel).parts[:-1])
        self.aus_projekt = False        # Anbieter nur aus dem Projekt und der Form des Aufrufs abgeleitet (Client kommt von aussen)

    @property
    def funktionsname(self):
        return self.funktion[2] if self.funktion else None

    def bereiche(self, nah: bool = True) -> list:
        """Geordnete Bereiche von eng nach weit: (bezeichnung, offsetbereich). Mit nah=False ohne die Umgebung der Zeile."""
        d = self.datei
        out = []
        if self.args:
            out.append(("im Aufruf", self.args))
        elif self.art == "adresse":
            out.append(("im Aufruf", d.zeilenbereich(self.zeile - KOMPAT_FENSTER, self.zeile + KOMPAT_FENSTER)))
        if self.client_spans and not self.client_mehrfach:
            for sp in self.client_spans:
                out.append(("am Client", sp))
        if self.funktion:
            out.append(("in der Funktion", (self.funktion[0], self.funktion[1])))
        if nah or not self.funktion:
            out.append(("in der Nähe" if nah else "im Skript (Aufruf auf Dateiebene)", d.zeilenbereich(self.zeile - FENSTER, self.zeile + FENSTER)))
        return out


def suche_stufen(muster: re.Pattern, st: Stelle, mit_datei: bool = True, nah: bool = False):
    """Sucht nach Bereichen von eng nach weit (Aufruf, Client, Funktion). Gibt (bezeichnung, zeile, text) oder None."""
    for name, sp in st.bereiche(nah=nah):
        t = erster_treffer(muster, st.datei, sp)
        if t:
            return name, t[0], t[1]
    if mit_datei:
        t = erster_treffer(muster, st.datei, (0, len(st.datei.text)))
        if t:
            return "in der Datei", t[0], t[1]
    return None


def eintrag(zustand: str, beleg: str = "", bereich: str = "") -> dict:
    return {"zustand": zustand, "beleg": beleg, "bereich": bereich}


def ort(st: Stelle, zeile: int) -> str:
    return f"{st.datei.rel}:{zeile}"


# ---------------------------------------------------------------- Einzelne Pruefungen

def pruefe_werkzeuge(st: Stelle, index) -> dict:
    ort_ = suche_stufen(P_WERKZEUGE, st, mit_datei=False)
    if ort_:
        name, zeile, text = ort_
        # Leere Liste (tools=[]) gilt nicht als Werkzeug.
        a, b = st.datei.zeilenbereich(zeile, zeile)
        if P_WERKZEUGE_LEER.search(st.datei.text, a, b):
            return eintrag(NEIN, sprache.t("ki.beleg.werkzeuge_leer", ort=ort(st, zeile)), name)
        return eintrag(JA, f"{ort(st, zeile)}: `{text.strip()}`", name)
    if st.opak:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.opak_beispiel"), "")
    t = erster_treffer(P_WERKZEUGE, st.datei, (0, len(st.datei.text)))
    if t and not st.funktion:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.werkzeuge_weiter", ort=ort(st, t[0])), "in der Datei")
    return eintrag(NEIN, sprache.t("ki.beleg.werkzeuge_nein"), "")


def pruefe_ausgabegrenze(st: Stelle, index) -> dict:
    t = suche_stufen(P_AUSGABEGRENZE, st)
    if t:
        name, zeile, text = t
        a, b = st.datei.zeilenbereich(zeile, zeile)
        w = P_AUSGABEWERT.search(st.datei.text, a, b)
        wert = f" = {w.group(1)}" if w else ""
        if name in ("in der Datei",):
            return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.ausgabe_datei", ort=ort(st, zeile), text=text, wert=wert), name)
        return eintrag(VORHANDEN, f"{ort(st, zeile)}: `{text}`{wert}", name)
    k = konfig_eintrag(index, st, "konfig_ausgabe")
    if k:
        return k
    if st.opak:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.ausgabe_opak"), "")
    return eintrag(NICHT_GEFUNDEN, sprache.t("ki.beleg.ausgabe_nein"), "")


def _laenge_subjekt(m: re.Match) -> str:
    for g in m.groups():
        if g:
            return g
    return ""


def pruefe_laenge(st: Stelle, index) -> dict:
    d = st.datei
    # In der Funktion zaehlt ein passender Treffer als vorhanden. Ausserhalb der Funktion (30 Zeilen Umgebung) ist
    # er nur ein Kandidat; bei einem Aufruf auf Dateiebene gilt die Umgebung als Funktion.
    bereiche = []
    if st.funktion:
        bereiche.append(("in der Funktion", (st.funktion[0], st.funktion[1]), True))
        bereiche.append(("in der Nähe, aber nicht in der Funktion", d.zeilenbereich(st.zeile - FENSTER, st.zeile + 5), False))
    else:
        bereiche.append(("in der Nähe (Aufruf auf Dateiebene)", d.zeilenbereich(st.zeile - FENSTER, st.zeile + 5), True))
    argtext = d.text[st.args[0]:st.args[1]] if st.args else ""
    namen_im_aufruf = set(re.findall(r"[A-Za-z_]\w*", argtext))
    parameter = set(st.funktion[3]) if st.funktion else set()
    kandidat = None
    for name, sp, sicher in bereiche:
        for m in P_LAENGE.finditer(d.text, sp[0], sp[1]):
            zeile = d.zeile(m.start())
            zeile_text = d.text[d.starts[zeile - 1]:(d.starts[zeile] if zeile < len(d.starts) else len(d.text))]
            if IMPORTZEILE.match(zeile_text):
                continue
            subjekt = _laenge_subjekt(m)
            wurzel = re.split(r"[.\[]", subjekt)[0] if subjekt else ""
            stark = bool(P_LAENGE_STARK.search(m.group(0)))
            if sicher and ((wurzel and (wurzel in namen_im_aufruf or wurzel in parameter)) or stark):
                return eintrag(VORHANDEN, f"{ort(st, zeile)}: `{m.group(0).strip()}`", name)
            if kandidat is None:
                kandidat = (name, zeile, m.group(0).strip())
    if kandidat:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.laenge_kandidat", ort=ort(st, kandidat[1]), text=kandidat[2]), kandidat[0])
    t = erster_treffer(P_LAENGE_STARK, d, (0, len(d.text)))
    if t:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.weiter_datei", ort=ort(st, t[0]), text=t[1]), "in der Datei")
    for m in P_LAENGE.finditer(d.text):
        if d.strukt[m.start():m.start() + 3] != m.group(0)[:3] or not re.search(r"(?:>|>=|<|<=|max)", m.group(0)):
            continue                      # nur echte Vergleiche oder Grenzen im Code, nicht in einer Zeichenkette
        zeile = d.zeile(m.start())
        if abs(zeile - st.zeile) <= 1:
            continue
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.laenge_weiter_datei", ort=ort(st, zeile), text=m.group(0).strip()), "in der Datei")
    n = naechster_treffer(index.get("laenge_stark", []), st) if index else None
    if n:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.laenge_projekt", ort=f"{n[1]}:{n[2]}"), "im Projekt")
    return eintrag(NICHT_GEFUNDEN, sprache.t("ki.beleg.laenge_nein"), "")


def pruefe_antwortform(st: Stelle, index) -> dict:
    t = suche_stufen(P_SCHEMA, st, mit_datei=False)
    if t:
        name, zeile, text = t
        return eintrag(VORHANDEN, sprache.t("ki.beleg.form_schema", ort=ort(st, zeile), text=text.strip()), name)
    bereich = (st.funktion[0], st.funktion[1]) if st.funktion else st.datei.zeilenbereich(st.zeile - FENSTER, st.zeile + FENSTER)
    parse = erster_treffer(P_PARSE, st.datei, bereich)
    if parse:
        pruef = erster_treffer(P_PRUEFUNG, st.datei, bereich)
        if pruef:
            return eintrag(VORHANDEN, sprache.t("ki.beleg.form_geprueft", ort_lesen=ort(st, parse[0]), ort_pruefung=ort(st, pruef[0])),
                           "in der Funktion")
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.form_json", ort=ort(st, parse[0])), "in der Funktion")
    if st.opak:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.opak"), "")
    t = erster_treffer(P_SCHEMA, st.datei, (0, len(st.datei.text)))
    if t:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.weiter_datei", ort=ort(st, t[0]), text=t[1].strip()), "in der Datei")
    return eintrag(NICHT_GEFUNDEN, sprache.t("ki.beleg.form_nein"), "")


def pruefe_kanarienvogel(st: Stelle, index) -> dict:
    bereich = (st.funktion[0], st.funktion[1]) if st.funktion else st.datei.zeilenbereich(st.zeile - FENSTER, st.zeile + FENSTER)
    t = erster_treffer(P_KANARIEN, st.datei, bereich)
    if t:
        return eintrag(VORHANDEN, f"{ort(st, t[0])}: `{t[1]}`", "in der Funktion")
    t = erster_treffer(P_KANARIEN, st.datei, (0, len(st.datei.text)))
    if t:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.kanarien_datei", ort=ort(st, t[0]), text=t[1]), "in der Datei")
    n = naechster_treffer(index.get("kanarienvogel", []), st) if index else None
    if n:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.kanarien_projekt", ort=f"{n[1]}:{n[2]}"), "im Projekt")
    return eintrag(NICHT_GEFUNDEN, sprache.t("ki.beleg.kanarien_nein"), "")


def pruefe_vorpruefung(st: Stelle, index, alle: list) -> dict:
    # 1. zweiter Modellaufruf vor diesem in derselben Funktion
    if st.funktion:
        frueher = [s for s in alle if s is not st and s.datei is st.datei and s.funktion == st.funktion and s.offset < st.offset]
        # Aufruf einer Hilfsfunktion derselben Datei, die ihrerseits ein Modell aufruft (eine Ebene tief), vor diesem Aufruf
        for s in alle:
            if s is st or s.datei is not st.datei or not s.funktion or s.funktion == st.funktion or s in frueher:
                continue
            m = re.search(r"\b" + re.escape(s.funktion[2]) + r"\s*\(", st.datei.text[st.funktion[0]:st.offset])
            if m:
                frueher.append(s)
        if frueher:
            s = frueher[-1]
            if s.kleines_modell:
                return eintrag(VORHANDEN, sprache.t("ki.beleg.vor_klein", ort=ort(s, s.zeile), modell=s.modell), "in der Funktion")
            return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.vor_zweiter", ort=ort(s, s.zeile),
                                                 modell=s.modell or sprache.t("ki.modell_nicht_im_code")), "in der Funktion")
    # 2. Namen im Bereich
    bereich = (st.funktion[0], st.funktion[1]) if st.funktion else st.datei.zeilenbereich(st.zeile - FENSTER, st.zeile)
    t = erster_treffer(P_VORPRUEFUNG, st.datei, bereich)
    if t:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.vor_name", ort=ort(st, t[0]), text=t[1]), "in der Funktion")
    # 3. anderer Aufruf mit kleinem Modell im Projekt
    kleine = [s for s in alle if s is not st and s.kleines_modell and s.repo == st.repo and s.datei.sprache == st.datei.sprache]
    if kleine:
        s = kleine[0]
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.vor_klein_projekt", ort=ort(s, s.zeile), modell=s.modell), "im Projekt")
    t = erster_treffer(P_VORPRUEFUNG, st.datei, (0, len(st.datei.text)))
    if t:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.vor_datei", ort=ort(st, t[0]), text=t[1]), "in der Datei")
    return eintrag(NICHT_GEFUNDEN, sprache.t("ki.beleg.vor_nein"), "")


def pruefe_kostenbremse(st: Stelle, index) -> dict:
    d = st.datei
    # wie bei der Laenge: in der Funktion (mit den Anmerkungen direkt darueber) = vorhanden, ausserhalb nur Kandidat
    bereiche = []
    if st.funktion:
        z = d.zeile(st.funktion[0])
        a = d.starts[max(0, z - 1 - 6)]
        bereiche.append(("in der Funktion", (a, st.funktion[1]), True))
        bereiche.append(("in der Nähe, aber nicht in der Funktion", d.zeilenbereich(st.zeile - FENSTER - 10, st.zeile + 10), False))
    else:
        bereiche.append(("in der Nähe (Aufruf auf Dateiebene)", d.zeilenbereich(st.zeile - FENSTER - 10, st.zeile + 10), True))
    konfig = konfig_eintrag(index, st, "konfig_bremse")
    for name, sp, sicher in bereiche:
        t = erster_treffer(P_BREMSE_STARK, d, sp)
        if t:
            if sicher:
                return eintrag(VORHANDEN, f"{ort(st, t[0])}: `{t[1]}`", name)
            if konfig:
                return konfig
            return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.bremse_kandidat", ort=ort(st, t[0]), text=t[1], bereich=bereich_text(name)), name)
    if konfig:
        return konfig
    for name, sp, sicher in bereiche:
        t = erster_treffer(P_BREMSE_SCHWACH, d, sp)
        if t:
            return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.bremse_schwach", ort=ort(st, t[0]), text=t[1]), name)
    t = erster_treffer(P_BREMSE_STARK, d, (0, len(d.text)))
    if t:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.bremse_datei", ort=ort(st, t[0]), text=t[1]), "in der Datei")
    n = naechster_treffer(index.get("bremse", []), st) if index else None
    if n:
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.bremse_projekt", ort=f"{n[1]}:{n[2]}"), "im Projekt")
    return eintrag(NICHT_GEFUNDEN, sprache.t("ki.beleg.bremse_nein"), "")


# ---------------------------------------------------------------- Suche der Stellen in einer Datei

def kompat_anbieter(namen, datei: Datei) -> str:
    for p in KOMPAT_KANDIDATEN:
        if p in namen:
            return p
    for name, pat in SONSTIGE_HOSTS:
        if pat.search(datei.text):
            return name
    return "OpenAI-kompatibel (Anbieter nicht erkennbar)"


def evidenz_sammeln(datei: Datei) -> dict:
    ev = {}
    for name, m in ANBIETER.items():
        for art in ("einbindung", "client", "adresse"):
            pat = m.get(art)
            if pat is None:
                continue
            for t in pat.finditer(datei.text):
                ev.setdefault(name, {}).setdefault(art, []).append(t.start())
    for name, pat in SONSTIGE_HOSTS:
        for t in pat.finditer(datei.text):
            ev.setdefault(name, {}).setdefault("adresse", []).append(t.start())
    return ev


P_FORM_MODELL = _r(r"""\bmodel(?:Id|_id|Name|_name)?\b\s*[=:]|["']model["']""")
P_FORM_NUTZLAST = _r(r"""\b(?:messages|contents|prompt|input|max_tokens|system)\b""")


def form_passt(st: Stelle) -> bool:
    """Ohne eigenen Beleg in der Datei: der Aufruf muss die Form eines Modellaufrufs haben (Modell und Nutzlast)."""
    teile = []
    if st.args:
        teile.append(st.datei.text[st.args[0]:st.args[1]])
    if st.funktion:
        teile.append(st.datei.text[st.funktion[0]:st.funktion[1]])
    else:
        a, b = st.datei.zeilenbereich(st.zeile - 15, st.zeile + 15)
        teile.append(st.datei.text[a:b])
    t = "\n".join(teile)
    return bool(P_FORM_MODELL.search(t) and P_FORM_NUTZLAST.search(t))


def variable_aufgeloest(st: Stelle) -> bool:
    """**kwargs oder eine einzelne Variable als Argument: gilt als lesbar, wenn die Variable in derselben Funktion vor dem Aufruf
    mit einem Woerterbuch oder Objekt belegt wird (dann steht die Einstellung in der Funktion)."""
    if not st.funktion or not st.args:
        return False
    inhalt = st.datei.strukt[st.args[0]:st.args[1]]
    namen = [a or b for a, b in re.findall(r"\*\*\s*(\w+)|\.\.\.\s*(\w+)", inhalt)]
    if not namen:
        m = re.fullmatch(r"\s*(\w+)\s*", inhalt)
        namen = [m.group(1)] if m else []
    if not namen:
        return False
    davor = st.datei.strukt[st.funktion[0]:st.offset]
    for n in namen:
        if not (re.search(r"\b" + re.escape(n) + r"\s*(?::[^=\n]+)?=\s*(?:dict\s*\(|\{|\[|\w+\s*\()", davor)
                or re.search(r"\b(?:val|var|let|const)\s+" + re.escape(n) + r"\b", davor)):
            return False
    return True


def stellen_in_datei(repo: str, datei: Datei, repo_anbieter=frozenset()) -> tuple:
    """Gibt (stellen, nebenfunde) zurueck. repo_anbieter: Anbieter, die irgendwo im Repo eingebunden sind (der Client kann von
    aussen uebergeben werden, dann steht in dieser Datei kein import)."""
    ev = evidenz_sammeln(datei)
    if not ev and not repo_anbieter and not KOMPAT_ADRESSE.search(datei.text):
        return [], []
    stellen, belegt = [], set()

    def im_code(t) -> bool:
        return datei.strukt[t.start():t.end()] == t.group(0)

    def neu(anbieter, offset, art, args_beginn=None):
        z = datei.zeile(offset)
        if (z, anbieter) in belegt:
            return None
        belegt.add((z, anbieter))
        st = Stelle(repo, datei, offset, anbieter, art)
        if args_beginn is not None:
            ende = klammer_ende(datei.strukt, args_beginn)
            if ende is not None:
                st.args = (args_beginn + 1, ende)
                inhalt = datei.strukt[args_beginn + 1:ende].strip()
                st.spreizung = bool(re.search(r"\*\*\s*\w|\.\.\.\s*\w", inhalt))
                st.opak = st.spreizung or bool(re.fullmatch(r"[\w.]+", inhalt))
                if st.opak and variable_aufgeloest(st):
                    st.opak, st.spreizung = False, False
        stellen.append(st)
        return st

    def verwerfen(st):
        stellen.remove(st)
        belegt.discard((st.zeile, st.anbieter))

    # Aufrufe der Anbieter (nicht in Zeichenketten oder Kommentaren)
    for name, m in ANBIETER.items():
        mit_beleg = name in ev
        if not mit_beleg and name not in repo_anbieter:
            continue
        pats = m["aufruf"] + (m.get("aufruf_eng", []) if mit_beleg else [])
        for pat in pats:
            for t in pat.finditer(datei.text):
                if not im_code(t):
                    continue
                st = neu(name, t.start(), "aufruf", t.end() - 1)
                if st and not mit_beleg:
                    if form_passt(st):
                        st.aus_projekt = True
                    else:
                        verwerfen(st)
    # OpenAI-kompatible Aufrufe
    namen = set(ev) | set(repo_anbieter)
    if ev or KOMPAT_ADRESSE.search(datei.text) or any(n in KOMPAT_KANDIDATEN for n in repo_anbieter):
        for pat in KOMPAT_AUFRUF:
            for t in pat.finditer(datei.text):
                if not im_code(t):
                    continue
                anb = kompat_anbieter(namen, datei)
                st = neu(anb, t.start(), "aufruf", t.end() - 1)
                if st and not ev:
                    if "kompatibel" not in anb and form_passt(st):
                        st.aus_projekt = True
                    else:
                        verwerfen(st)

    def nahe_aufruf(anbieter, zeile):
        return any(s.art == "aufruf" and (s.anbieter == anbieter or "kompatibel" in anbieter) and abs(s.zeile - zeile) <= 40
                   for s in stellen)

    # Adressen (Aufrufe ueber HTTP), nur wenn kein Aufruf des Anbieters in der Naehe
    for name, m in ANBIETER.items():
        if name not in ev or not m.get("adresse"):
            continue
        for off in ev[name].get("adresse", []):
            z = datei.zeile(off)
            if not nahe_aufruf(name, z):
                neu(name, off, "adresse")
    for name, pat in SONSTIGE_HOSTS:
        if name in ev:
            for off in ev[name]["adresse"]:
                if not nahe_aufruf(name, datei.zeile(off)):
                    neu(name, off, "adresse")
    for t in KOMPAT_ADRESSE.finditer(datei.text):
        z = datei.zeile(t.start())
        if not any(abs(s.zeile - z) <= 40 for s in stellen):
            zeile_text = datei.text[datei.starts[z - 1]:(datei.starts[z] if z < len(datei.starts) else len(datei.text))]
            lokal = LOKAL_HOST.search(zeile_text)
            neu("Lokales Modell (OpenAI-kompatibel, HTTP)" if lokal else kompat_anbieter(namen, datei), t.start(), "adresse")
    # Client ohne erkannten Aufruf
    for name, m in ANBIETER.items():
        if name not in ev:
            continue
        if any(s.anbieter == name for s in stellen):
            continue
        for off in ev[name].get("client", [])[:1]:
            klammer = datei.text.find("(", off)
            neu(name, off, "client", klammer if 0 <= klammer < off + 80 else None)
    # Client-Argumente den Stellen zuordnen
    for st in stellen:
        client = ANBIETER.get(st.anbieter, {}).get("client")
        spans = []
        if client:
            for t in client.finditer(datei.text):
                k = t.end() - 1 if datei.text[t.end() - 1:t.end()] == "(" else datei.text.find("(", t.start())
                if 0 <= k < t.end() + 80:
                    ende = klammer_ende(datei.strukt, k)
                    if ende is not None and (st.args is None or not (st.args[0] <= k <= st.args[1])):
                        spans.append((k + 1, ende))
        st.client_spans = spans
        # Zwei Client-Aufrufe dicht beieinander (zum Beispiel Bibliothek und getGenerativeModel) gelten als ein Client.
        zeilen_cl = sorted(datei.zeile(sp[0]) for sp in spans)
        gruppen = sum(1 for i, z in enumerate(zeilen_cl) if i == 0 or z - zeilen_cl[i - 1] > 12)
        st.client_mehrfach = gruppen > 1
        if st.opak and not st.spreizung and spans and not st.client_mehrfach:
            st.opak = False  # Einstellungen am (einzigen) Client; Variable als Argument ist dann normal
    nebenfunde = []
    for name, e in ev.items():
        if not any(s.anbieter == name for s in stellen) and e.get("einbindung") and not e.get("client") and not e.get("adresse"):
            nebenfunde.append({"anbieter": name, "datei": datei.rel, "zeile": datei.zeile(e["einbindung"][0]),
                               "art": sprache.t("ki.nebenfund_einbindung")})
    return stellen, nebenfunde


def modell_bestimmen(st: Stelle, konfig_modelle: list) -> None:
    d = st.datei
    ort_ = []
    if st.args:
        ort_.append(("im Aufruf", st.args))
    elif st.art == "adresse":
        ort_.append(("im Aufruf", d.zeilenbereich(st.zeile - KOMPAT_FENSTER, st.zeile + KOMPAT_FENSTER)))
    for sp in st.client_spans:
        ort_.append(("am Client", sp))
    if st.funktion:
        ort_.append(("in der Funktion", (st.funktion[0], st.funktion[1])))
    for name, sp in ort_:
        m = MODELL_IM_AUFRUF.search(d.text, sp[0], sp[1])
        if m:
            st.modell, st.modell_quelle = m.group(1), name
            break
    if not st.modell:
        for name, sp in ort_:
            m = MODELL_NAMEN.search(d.text, sp[0], sp[1]) or MODELL_URL.search(d.text, sp[0], sp[1])
            if m:
                st.modell, st.modell_quelle = m.group(1), name
                break
    if not st.modell:
        m = MODELL_NAMEN.search(d.text) or MODELL_URL.search(d.text)
        if m:
            st.modell, st.modell_quelle = m.group(1), "in der Datei"
    if not st.modell:
        passend = [k for k in konfig_modelle if _passt_modell(st.anbieter, k["modell"])]
        if passend:
            st.modell, st.modell_quelle = passend[0]["modell"], sprache.t("ki.modell_konfigdatei", datei=passend[0]["datei"])
    st.kleines_modell = bool(st.modell and KLEINES_MODELL.search(st.modell))


def _passt_modell(anbieter: str, modell: str) -> bool:
    m = modell.lower()
    tabelle = {"Anthropic": ("claude",), "OpenAI": ("gpt", "o1", "o3", "o4", "chatgpt"), "Azure OpenAI": ("gpt", "o1", "o3", "o4"),
               "Google Gemini": ("gemini", "gemma"), "Mistral": ("mistral", "ministral", "codestral", "pixtral"),
               "Cohere": ("command",)}
    praefixe = tabelle.get(anbieter)
    return True if not praefixe else m.startswith(praefixe)


# ---------------------------------------------------------------- Projektsuche

def ist_test(rel: str) -> bool:
    teile = [t.lower() for t in Path(rel).parts]
    name = teile[-1]
    if any(t in TESTORDNER for t in teile[:-1]):
        return True
    return bool(re.match(r"(?:test_|.*_test\.|.*\.test\.|.*\.spec\.|.*tests?\.(?:kt|swift|java)$)", name)) or name.endswith(
        ("Test.kt", "Tests.kt", "Tests.swift", "Test.swift", "Test.java", "Tests.java"))


def dateien_durchlaufen(wurzel: Path, ausschliessen: list):
    import fnmatch
    for dirpfad, dirs, files in os.walk(wurzel, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in AUSGELASSEN and not d.startswith(".git"))
        for f in sorted(files):
            p = Path(dirpfad) / f
            rel = str(p.relative_to(wurzel))
            if p.is_symlink() or any(fnmatch.fnmatch(rel, g) for g in ausschliessen):
                continue
            if f.endswith((".min.js", ".bundle.js", ".d.ts")):
                continue
            try:
                if p.stat().st_size > MAX_DATEI:
                    continue
            except OSError:
                continue
            yield p, rel


def lesen(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def projekt_suchen(repos: list, ausschliessen: list, meldung=lambda s: None) -> dict:
    """Liest alle Repos: Stellen, Nebenfunde und die projektweiten Indizes (Melde-Knopf, Namen).

    Zwei Durchgaenge: erst alle Quelldateien lesen und je Repo sammeln, welche Anbieter irgendwo eingebunden sind (ein
    Client kann von aussen uebergeben werden, dann steht in der aufrufenden Datei kein import); dann die Stellen suchen.
    """
    stellen, nebenfunde, tests_ausgeschlossen = [], [], 0
    index = {"laenge_stark": [], "kanarienvogel": [], "bremse": [], "melde_text": [], "melde_aktion": [],
             "konfig_ausgabe": [], "konfig_bremse": []}
    konfig_modelle = []
    dateien = []                      # (repo, Datei, ist_test)
    for r in repos:
        if not r.get("ok"):
            continue
        for p, rel in dateien_durchlaufen(r["pfad"], ausschliessen):
            ext = p.suffix.lower()
            if ext in SPRACHEN:
                d = Datei(p, rel, SPRACHEN[ext], lesen(p))
                dateien.append((r["name"], d, ist_test(rel)))
            elif ext in UI_ENDUNGEN or ext in KONFIG_ENDUNGEN or p.name.endswith(".env.example"):
                if ist_test(rel) or p.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "tsconfig.json"):
                    continue
                try:
                    text = lesen(p)
                except OSError:
                    continue
                if ext in (".xml", ".html", ".htm", ".strings", ".vue", ".svelte", ".astro", ".arb", ".json"):
                    for z, ln in enumerate(text.split("\n"), 1):
                        m = P_MELDE_TEXT.search(ln)
                        if m:
                            index["melde_text"].append((r["name"], rel, z, m.group(0)))
                if (ext in KONFIG_ENDUNGEN or p.name.endswith(".env.example")) and len(text) <= 300_000:
                    for z, ln in enumerate(text.split("\n"), 1):
                        m = MODELL_NAMEN.search(ln) or re.search(
                            r"""["']?model["']?\s*[:=]\s*["']?((?:claude|gpt|gemini|mistral|llama|qwen|gemma)-[\w.\-:/]*\w)""", ln)
                        if m:
                            konfig_modelle.append({"modell": m.group(1), "datei": f"{r['name']}/{rel}:{z}"})
                    if ext in (".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"):
                        konfig_grenzen(r["name"], rel, text, index)
    # Durchgang 1: Anbieter je Repo (nur Nicht-Testdateien)
    repo_anbieter = {}
    for rname, d, test in dateien:
        if test:
            continue
        for name, e in evidenz_sammeln(d).items():
            if e.get("einbindung") or e.get("client"):
                repo_anbieter.setdefault(rname, set()).add(name)
    # Durchgang 2: Stellen und Indizes
    for rname, d, test in dateien:
        st, nf = stellen_in_datei(rname, d, repo_anbieter.get(rname, frozenset()))
        if test:
            tests_ausgeschlossen += len(st)
            continue
        stellen += st
        nebenfunde += [dict(n, repo=rname) for n in nf]
        for key, pat in (("laenge_stark", P_LAENGE_STARK), ("kanarienvogel", P_KANARIEN), ("bremse", P_BREMSE_STARK)):
            for m in pat.finditer(d.text):
                index[key].append((rname, d.rel, d.zeile(m.start())))
        for m in P_MELDE_TEXT.finditer(d.text):
            if d.strukt[m.start():m.end()] != m.group(0):     # nur innerhalb von Zeichenketten
                index["melde_text"].append((rname, d.rel, d.zeile(m.start()), m.group(0)))
        for m in P_MELDE_NAME.finditer(d.text):
            index["melde_text"].append((rname, d.rel, d.zeile(m.start()), m.group(0)))
        for m in P_MELDE_AKTION.finditer(d.text):
            if d.strukt[m.start():m.end()] != m.group(0):
                index["melde_aktion"].append((rname, d.rel, d.zeile(m.start()), m.group(0).strip("\"'`/ ")))
    # Client ohne Aufruf, aber Aufruf des Anbieters an anderer Stelle desselben Repos (gleiche Art Datei): kein eigener Eintrag
    behalten = []
    for s_ in stellen:
        if s_.art == "client" and any(t is not s_ and t.repo == s_.repo and t.anbieter == s_.anbieter and t.art in ("aufruf", "adresse")
                                      and t.hilfsskript == s_.hilfsskript for t in stellen):
            nebenfunde.append({"anbieter": s_.anbieter, "datei": s_.datei.rel, "zeile": s_.zeile, "repo": s_.repo,
                               "art": sprache.t("ki.nebenfund_client")})
        else:
            behalten.append(s_)
    stellen = behalten
    meldung(sprache.t("ki.meldung", dateien=sprache.anz("ki.quelldateien", len(dateien)), stellen=sprache.anz("ki.stellen", len(stellen))))
    return {"stellen": stellen, "nebenfunde": nebenfunde, "tests_ausgeschlossen": tests_ausgeschlossen,
            "index": index, "konfig_modelle": konfig_modelle, "dateien": len(dateien)}


def konfig_grenzen(repo: str, rel: str, text: str, index: dict) -> None:
    """Grenzen in einer Einstellungsdatei in den Projektindex: (repo, datei, zeile, schlüssel, wert)."""
    for z, ln in enumerate(text.split("\n"), 1):
        for m in P_KONFIG_WERT.finditer(ln):
            schluessel, wert = m.group(1), m.group(2).rstrip(".")
            if P_KONFIG_AUSGABE.match(schluessel):
                index["konfig_ausgabe"].append((repo, rel, z, schluessel, wert))
            elif P_KONFIG_BREMSE.search(schluessel):
                index["konfig_bremse"].append((repo, rel, z, schluessel, wert))


def konfig_eintrag(index, st: Stelle, schluessel: str) -> dict | None:
    """AP-SEC12b Teil D2: Grenze aus einer Einstellungsdatei als "vorhanden", mit Ort; gleiches Repo zuerst."""
    n = naechster_treffer(index.get(schluessel, []), st) if index else None
    if not n:
        return None
    _, rel, zeile, name, wert = n
    return eintrag(VORHANDEN, sprache.t("ki.beleg.einstellung", ort=f"{rel}:{zeile}", text=name, wert=wert), "in einer Einstellungsdatei")


def naechster_treffer(liste: list, st: Stelle):
    """Naechster Treffer des Projektindex zur Stelle: gleiches Repo zuerst, dann der laengste gemeinsame Pfadanfang. Nie dieselbe Datei."""
    kand = [e for e in liste if not (e[0] == st.repo and e[1] == st.datei.rel)]
    if not kand:
        return None
    mein = Path(st.datei.rel).parts

    def punkte(e):
        gem = 0
        for x, y in zip(mein, Path(e[1]).parts):
            if x != y:
                break
            gem += 1
        return (e[0] == st.repo, gem)
    return max(kand, key=punkte)


def _rang_text(e) -> int:
    rel = e[1].lower()
    if rel.endswith((".kt", ".swift", ".tsx", ".jsx", ".ts", ".js", ".java", ".vue", ".svelte")):
        return 0 if any(x in rel for x in ("ui", "view", "screen", "compose", "page", "seite", "component")) else 1
    if rel.endswith((".xml", ".strings", ".html", ".htm", ".astro", ".arb")):
        return 2
    return 3


def melde_knopf(index: dict) -> dict:
    texte, aktion = sorted(index["melde_text"], key=_rang_text), index["melde_aktion"]
    if texte and aktion:
        t, a = texte[0], aktion[0]
        return eintrag(VORHANDEN, sprache.t("ki.beleg.melde_ja", ort_text=f"{t[0]}/{t[1]}:{t[2]}", text=t[3],
                                            ort_aktion=f"{a[0]}/{a[1]}:{a[2]}", aktion=a[3].strip()), "im Projekt")
    if texte:
        t = texte[0]
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.melde_text", ort=f"{t[0]}/{t[1]}:{t[2]}", text=t[3]), "im Projekt")
    if aktion:
        a = aktion[0]
        return eintrag(NUR_CLAUDE, sprache.t("ki.beleg.melde_aktion", ort=f"{a[0]}/{a[1]}:{a[2]}", aktion=a[3].strip()), "im Projekt")
    return eintrag(NICHT_GEFUNDEN, sprache.t("ki.beleg.melde_nein"), "")


# ---------------------------------------------------------------- Hauptfunktion

def pruefen(konfig: dict, repos: list, meldung=lambda s: None) -> dict:
    """Findet die KI-Stellen der Repos und fuellt die Pruefliste.

    repos: Liste von {"name", "ok", "pfad", "commit_kurz"} (wie kopien_holen in pruefen.py).
    Ergebnis: {"uebersprungen", "karte", "funde": [], "status", "zeilen", "fehler"}.
    """
    einst = (konfig.get("ki_erkenner") or {}) if isinstance(konfig, dict) else {}
    ausschliessen = list(einst.get("ausschliessen") or [])
    gesamt = projekt_suchen(repos, ausschliessen, meldung)
    stellen = gesamt["stellen"]
    index = gesamt["index"]
    stellen.sort(key=lambda s: (s.hilfsskript, s.repo, s.datei.rel, s.offset))
    mk = melde_knopf(index)
    for s in stellen:
        modell_bestimmen(s, gesamt["konfig_modelle"])
    for s in stellen:
        r = {"werkzeuge": pruefe_werkzeuge(s, index), "ausgabegrenze": pruefe_ausgabegrenze(s, index),
             "laenge": pruefe_laenge(s, index), "antwortform": pruefe_antwortform(s, index),
             "kanarienvogel": pruefe_kanarienvogel(s, index), "vorpruefung": pruefe_vorpruefung(s, index, stellen),
             "kostenbremse": pruefe_kostenbremse(s, index), "melde_knopf": dict(mk)}
        s.riegel = r
    karte_stellen = []
    for i, s in enumerate(stellen, 1):
        karte_stellen.append({
            "id": f"K{i}", "repo": s.repo, "datei": s.datei.rel, "zeile": s.zeile, "sprache": s.datei.sprache,
            "anbieter": s.anbieter, "art": s.art, "modell": s.modell, "modell_quelle": s.modell_quelle,
            "funktion": s.funktionsname, "kleines_modell": s.kleines_modell, "hilfsskript": s.hilfsskript,
            "aus_projekt": s.aus_projekt, "riegel": s.riegel,
        })
    karte = {"stellen": karte_stellen, "melde_knopf": mk, "nebenfunde": gesamt["nebenfunde"],
             "tests_ausgeschlossen": gesamt["tests_ausgeschlossen"], "dateien": gesamt["dateien"],
             "repos": [{"name": r["name"], "commit": r.get("commit_kurz")} for r in repos if r.get("ok")]}
    zeilen = [(s["id"], f"{s['repo']}/{s['datei']}:{s['zeile']}", s["anbieter"]) for s in karte_stellen]
    return {"uebersprungen": None, "karte": karte, "funde": [], "status": {"ki-erkenner": "PASSED"},
            "zeilen": zeilen, "fehler": []}


# ---------------------------------------------------------------- Ausgabe der KI-Karte

def _zelle(e: dict) -> str:
    t = ZUSTAND_TEXT[e["zustand"]]
    if e["zustand"] in (JA, VORHANDEN) and e.get("bereich"):
        return f"{t} ({bereich_text(e['bereich'])})"
    return t


def karte_tabellen(karte: dict) -> tuple:
    """Gibt (tabelle_stellen, tabelle_pruefliste) als {"kopf": [...], "zeilen": [[...]]} zurueck."""
    t1 = {"kopf": sprache.liste("ki.kopf_stellen"), "zeilen": []}
    t2 = {"kopf": [sprache.t("ki.kopf_nr")] + [RIEGEL_NAME[k] for k in RIEGEL], "zeilen": []}
    art_text = {"aufruf": sprache.t("ki.art_aufruf"), "adresse": sprache.t("ki.art_adresse"), "client": sprache.t("ki.art_client")}
    for s in karte["stellen"]:
        modell = s["modell"] or sprache.t("ki.modell_nicht_im_code")
        if s["modell"] and s["modell_quelle"] and s["modell_quelle"] not in ("im Aufruf",):
            modell += f" ({bereich_text(s['modell_quelle'])})"
        art = art_text.get(s["art"], s["art"]) + (f" ({sprache.t('ki.art_hilfsordner')})" if s.get("hilfsskript") else "") + (
            f" ({sprache.t('ki.art_von_aussen')})" if s.get("aus_projekt") else "")
        t1["zeilen"].append([s["id"], f"`{s['repo']}/{s['datei']}:{s['zeile']}`", anbieter_text(s["anbieter"]), modell,
                             f"`{s['funktion']}`" if s["funktion"] else "–", art])
        t2["zeilen"].append([s["id"]] + [_zelle(s["riegel"][k]) for k in RIEGEL])
    return t1, t2


def karte_hinweise(karte: dict) -> list:
    """Kurze Liste: was nur ein Mensch oder eine KI beurteilen kann, Nebenfunde und Grenzen."""
    out = []
    for s in karte["stellen"]:
        offen = [RIEGEL_NAME[k] for k in RIEGEL if s["riegel"][k]["zustand"] == NUR_CLAUDE]
        fehlt = [RIEGEL_NAME[k] for k in RIEGEL if s["riegel"][k]["zustand"] in (NICHT_GEFUNDEN,)]
        if s["riegel"]["werkzeuge"]["zustand"] == JA:
            fehlt.append(sprache.t("ki.hinweis_werkzeuge"))
        teile = []
        if offen:
            teile.append(sprache.t("ki.hinweis_offen", liste=", ".join(offen)))
        if fehlt:
            teile.append(sprache.t("ki.hinweis_fehlt", liste=", ".join(fehlt)))
        out.append(f"**{s['id']}** (`{s['datei']}:{s['zeile']}`): " + ("; ".join(teile) if teile else sprache.t("ki.hinweis_alle")))
    hilf = [s["id"] for s in karte["stellen"] if s.get("hilfsskript")]
    if hilf:
        out.append(sprache.anz("ki.hinweis_hilfsordner", len(hilf), ids=", ".join(hilf)))
    for n in karte["nebenfunde"]:
        out.append(sprache.t("ki.hinweis_nebenfund", art=n.get("art") or sprache.t("ki.nebenfund"), anbieter=anbieter_text(n["anbieter"]),
                             ort=f"{n['repo']}/{n['datei']}", zeile=n["zeile"]))
    if karte["tests_ausgeschlossen"]:
        out.append(sprache.anz("ki.hinweis_tests", karte["tests_ausgeschlossen"]))
    return out


def karte_legende() -> list:
    return sprache.liste("ki.legende")


def _stand(karte: dict) -> str:
    stand = ", ".join(f"`{r['name']}` @ {r['commit']}" for r in karte["repos"])
    return sprache.t("ki.stand", stand=stand or sprache.t("ki.keine_kopie"), stellen=sprache.anz("ki.stellen", len(karte["stellen"])),
                     dateien=sprache.anz("ki.quelldateien", karte["dateien"]))


def karte_markdown(karte: dict, titel: str | None = None) -> str:
    t1, t2 = karte_tabellen(karte)

    def tab(t):
        z = ["| " + " | ".join(t["kopf"]) + " |", "|" + "---|" * len(t["kopf"])]
        z += ["| " + " | ".join(x.replace("|", "/") for x in r) + " |" for r in t["zeilen"]]
        return "\n".join(z)

    z = [f"## {titel or sprache.t('ki.titel')}", ""]
    z += [_stand(karte), ""]
    z += [f"### {sprache.t('ki.h_stellen')}", "", tab(t1) if t1["zeilen"] else sprache.t("ki.keine_stellen"), ""]
    z += [f"### {sprache.t('ki.h_pruefliste')}", "", tab(t2) if t2["zeilen"] else sprache.t("ki.keine_pruefliste"), ""]
    z += [f"### {sprache.t('ki.h_belege')}", ""]
    for s in karte["stellen"]:
        z.append(f"- **{s['id']}** `{s['datei']}:{s['zeile']}`")
        for k in RIEGEL:
            e = s["riegel"][k]
            z.append(f"  - {RIEGEL_NAME[k]}: {ZUSTAND_TEXT[e['zustand']]}" + (f" – {e['beleg']}" if e["beleg"] else ""))
    z += ["", f"### {sprache.t('ki.h_hinweise')}", ""] + [f"- {h}" for h in karte_hinweise(karte)]
    z += ["", f"### {sprache.t('ki.h_so_lesen')}", ""] + [f"- {x}" for x in karte_legende()] + [""]
    return "\n".join(z)


def karte_anhang(karte: dict) -> list:
    """Anhang-Eintraege fuer die Berichtsvorlage (Tabellen und Punkte)."""
    t1, t2 = karte_tabellen(karte)
    out = [{"titel": sprache.t("ki.anhang_stellen"), "tabelle": t1, "text": [_stand(karte)]}
           if t1["zeilen"] else {"titel": sprache.t("ki.anhang_stellen"), "text": [sprache.t("ki.keine_stellen")]}]
    if t2["zeilen"]:
        out.append({"titel": sprache.t("ki.anhang_pruefliste"), "tabelle": t2})
        out.append({"titel": sprache.t("ki.anhang_hinweise"), "punkte": karte_hinweise(karte) + karte_legende()})
    else:
        out.append({"titel": sprache.t("ki.anhang_lesehilfe"), "punkte": karte_legende()})
    return out
