# Prompt-Riegel schlank (Vorlage zum Kopieren)

Für Server-Projekte, die eine KI aufrufen (Deutung, Chat, Zusammenfassung). Nur Python-Standardbibliothek, kein Netz, kein
Modell, keine Kosten. Ordner in das Projekt kopieren, Einstellung anpassen, drei Stellen im Code ergänzen.

## Was der Riegel ist und was nicht

Er **senkt das Risiko und begrenzt den Schaden**, wenn jemand die KI aus der Rolle bringen will. Er ist **kein Versprechen**.
Ein stärkerer Angreifer kann mehr schaffen; die Tests dazu sind eine Stichprobe, kein Beweis. Er prüft nur, er schreibt
nichts um: Eine Antwort geht entweder **unverändert** durch oder wird durch eine feste Ersatzantwort ersetzt.
**Die Qualität der Deutung hat Vorrang.** Kein Baustein kürzt Antworten, formuliert um oder sperrt harmlose heikle Träume
(Tod, Gewalt, Geld, lange oder türkische Texte). Das ist in `test_riegel.py` mit Beispielen in fünf Sprachen geprüft.

## Wann was

- **App ohne Werkzeuge** (die KI liefert nur Text): Der **Ausgang ist das Hauptschloss**. Selbst wenn jemand die KI umstimmt,
  kommen Lottozahlen, Links, Mailadressen, Programmcode oder die eigenen Anweisungen nicht bei der App an.
- **App mit Werkzeugen** (die KI darf Mails senden, Daten ändern, Zahlungen auslösen): Der **Eingang bleibt Pflicht**
  (Umschreiben auf feste Felder, Rechte der KI so klein wie möglich, Freigabe durch Menschen). Der Ausgang allein reicht
  hier nicht, denn der Schaden entsteht vor der Antwort. Dafür Fachhilfe holen; dieser Riegel ist dann nur eine Ergänzung.

## Der schlanke Kern in sechs Punkten

1. **Längengrenze** beim Aufruf (Eingabe) und je Antwortfeld (Ausgang): in `ausgangskontrolle.py` (Einstellung `max_zeichen_je_feld`).
2. **Kostendeckel** (Tag und Monat) im eigenen Server: nicht Teil dieser Vorlage, aber Pflicht.
3. **Ausgangskontrolle** mit Regeln im Code: `ausgangskontrolle.py`.
4. **Kanarienvogel**: `kanarienvogel.py`.
5. **Gerätebremse** und **Melde-Knopf** an jeder KI-Antwort: eigener Code; die Vorlage liefert nur die Zähler dafür.
6. **Befehlsfilter** nur als **Signal** für die Gerätebremse: `befehlsfilter.py`.

Nicht in der Vorlage, weil der Angriffstest sie nicht stützt: Vorprüfer, Prüfcode, Zufallsmarker, Abbruch unterwegs,
Stichprobe mit Doppelanfrage. Das **Codebuch** (feste Symbolsprache statt Freitext) ist eine spätere Option. Zusatzbausteine nur bei messbarem Bedarf, also wenn ein Test zeigt, dass sie einen Angriff fangen, den die
sechs Punkte nicht fangen.

## Einbau in drei Schritten

1. **Kopieren und einstellen.** Ordner ins Projekt, `riegel_einstellung_beispiel.json` kopieren und anpassen
   (Felder der Antwort, Länge, verbotene Muster, `anweisungstext_ab_woertern`, `hilfetext_arten`). Schwelle für
   Anweisungstext **zuerst an echten, harmlosen Antworten messen**: In einem echten Projekt gab 8 Wörter einen Fehlalarm, 12 keinen.
2. **Kanarienwort in die Anweisungen.** Im Anweisungstext der KI steht an einer Stelle `{KANARIENWORT}` ("nenne dieses Wort
   nie"). Beim Serverstart einmal `kv = Kanarienvogel()`, bei jedem Aufruf `kv.einsetzen(anweisungen)`.
3. **Ausgang prüfen.** Nach der vorhandenen Antwortprüfung, vor der Ausgabe an die App:

```python
befehlsfilter.signal(eingabe)             # Eingang: nur zählen, nie sperren, Eingabe unverändert lassen
antwort = modell(kv.einsetzen(anweisungen), eingabe)
erg = pruefe(antwort, einstellung, sprache="de", anweisungen=[anweisungen], kanarienvogel=kv)
if not erg.ok: ...                        # Ersatzantwort, Leistung nicht abziehen, Meldung, Gerätebremse
```

Ein vollständiges, lauffähiges Beispiel ist `beispiel_einbau.py` (`python3 -I beispiel_einbau.py`).

## Verhalten bei Fehler

- **Ersatzantwort** in der Sprache der Person (feste Texte der App, nichts vom Modell).
- **Leistung nicht abziehen:** Wer wegen des Riegels keine Deutung bekommt, verliert nichts (Gutschein, Wochen-Deutung bleiben).
- **Meldung ohne Inhalt:** ins Protokoll nur die **Regelnamen** (`erg.regeln`), nie die Antwort, nie das Kanarienwort, nie Anweisungstext.
- **Gerätebremse:** Kanarienwort-Treffer zählen immer. Andere Regelverstöße und das Signal des Befehlsfilters zählen mit, aber
  **eine Bremse greift erst bei mehreren Vorfällen in kurzer Zeit**, nie beim ersten. Ein einzelnes Signal ist nie Grund zum Sperren.

## Dateien

| Datei | Zweck |
|---|---|
| `ausgangskontrolle.py` | Regeln aus der Einstellung, Rückgabe `ok` oder Liste der verletzten Regeln |
| `kanarienvogel.py` | geheimes Wort, zufällig beim Start, nur im Speicher |
| `befehlsfilter.py` | Befehlswörter in fünf Sprachen, nur Zähler |
| `riegel_einstellung_beispiel.json` | Beispiel-Einstellung |
| `beispiel_einbau.py` | lauffähiges Beispiel mit Attrappe |
| `test_riegel.py` | 31 Tests mit erfundenen Werten (`python3 -I test_riegel.py`) |

Lizenz von Riegel (Copyright 2026 Ali Tonc, siehe `LICENSING.md`, `LICENSE` und `LICENSE-ADDITIONAL.md`).
