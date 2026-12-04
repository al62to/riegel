"""Testdatei: Aufrufe hier werden nicht als Stellen gezaehlt (erfundenes Beispiel)."""
import anthropic

client = anthropic.Anthropic()


def test_aufruf():
    client.messages.create(model="claude-sonnet-5-5", max_tokens=10, messages=[])
