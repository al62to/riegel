"""Erfundenes Beispiel: einfache Tagesbremse."""
TAGESLIMIT_USD = 2.0
_summe = {"usd": 0.0}


def tagesbudget_pruefen():
    if _summe["usd"] >= TAGESLIMIT_USD:
        raise RuntimeError("limit_exceeded")
