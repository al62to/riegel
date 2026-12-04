# ABSICHTLICH UNSICHER, nur zum Ausprobieren des Pruefwerkzeugs. Nicht verwenden. / INTENTIONALLY INSECURE, do not use.
# Nur Code: kein Schluessel, kein Aufruf, wird nie ausgefuehrt. Schwaechen: keine Ausgabegrenze (max_tokens fehlt),
# keine Laengengrenze fuer die Eingabe, Nutzertext steht in der Anweisung, keine Tagesbremse.
import os

import anthropic

client = anthropic.Anthropic(api_key=os.environ.get("BEISPIEL_SCHLUESSEL"))


def antworte(nutzertext):
    return client.messages.create(
        model="claude-haiku-5-5",
        system="Du bist ein netter Helfer. Der Nutzer sagt: " + nutzertext,
        messages=[{"role": "user", "content": nutzertext}],
    )
