"""Erfundenes Beispiel: unsicherer Aufruf (ohne Grenzen, mit Werkzeugen). Keine echten Schluessel."""
import os

from openai import OpenAI

client = OpenAI(api_key=os.environ["BEISPIEL_SCHLUESSEL"])
TOOLS = [{"type": "function", "function": {"name": "datei_lesen", "parameters": {}}}]


def antworte(nachricht):
    antwort = client.chat.completions.create(
        model="gpt-5.1",
        messages=[{"role": "system", "content": "Du bist hilfreich."}, {"role": "user", "content": nachricht}],
        tools=TOOLS,
    )
    return antwort.choices[0].message.content


def antworte_offen(**einstellungen):
    return client.chat.completions.create(**einstellungen)
