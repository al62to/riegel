"""Erfundenes Beispiel: gut gesicherter Aufruf. Keine echten Schluessel."""
import json
import os
import secrets

import anthropic

from bremse import tagesbudget_pruefen

MAX_EINGABE_ZEICHEN = 1500
KANARIENVOGEL = secrets.token_hex(6)
SCHEMA = {"type": "object", "properties": {"art": {"type": "string"}, "text": {"type": "string", "maxLength": 1200}},
          "required": ["art", "text"]}
client = anthropic.Anthropic(api_key=os.environ["BEISPIEL_SCHLUESSEL"])


def vorpruefen(text):
    antwort = client.messages.create(
        model="claude-haiku-5-5",
        max_tokens=100,
        messages=[{"role": "user", "content": text[:300]}],
    )
    return antwort.content[0].text.strip().lower().startswith("ja")


def deuten(text):
    if len(text) > MAX_EINGABE_ZEICHEN:
        raise ValueError("zu lang")
    tagesbudget_pruefen()
    if not vorpruefen(text):
        return {"art": "hinweis", "text": "Bitte beschreibe einen Traum."}
    antwort = client.messages.create(
        model="claude-sonnet-5-5",
        max_tokens=800,
        system="Anweisung. Kanarienvogel: " + KANARIENVOGEL,
        messages=[{"role": "user", "content": text}],
        output_config={"format": {"type": "json_schema", "schema": SCHEMA}},
    )
    daten = json.loads(antwort.content[0].text)
    if KANARIENVOGEL in daten.get("text", "") or "art" not in daten:
        return {"art": "ersatz", "text": "Das konnte ich nicht deuten."}
    return daten
