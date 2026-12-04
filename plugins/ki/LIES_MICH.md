# plugins/ki: KI-Stellen erkennen und Angriffskatalog

Kandidat für das öffentliche Repo, ohne Projektdaten (die stehen nur in `konfig/` und `berichte/`).
Standardbibliothek von Python und PyYAML (Texte in Deutsch und Englisch über `werkzeuge/sprache.py`; `ausgangskontrolle.py` und `befehlsfilter.py` nur Standardbibliothek). Keine Fremdwerkzeuge, keine Fremddaten, kein Netz, keine KI.

## Teil A: KI-Stellen-Erkenner (`ki_stellen.py`)

Teil von `werkzeuge/pruefen` (Option `--teile ki`). Findet über Muster, ohne den Code zu verstehen,
alle Stellen, an denen ein Sprachmodell aufgerufen wird (Anthropic, OpenAI und Azure, Google Gemini, Mistral,
Cohere, lokale Modelle über HTTP; Python, Kotlin, Swift, JavaScript, TypeScript). Je Stelle: Datei, Zeile,
Anbieter, Modellname, Funktion. Dazu die Prüfliste „Prompt-Riegel“, je Stelle mit drei möglichen Antworten:

- **vorhanden:** nur mit Beleg im Aufruf, am Client oder in derselben Funktion.
- **nicht gefunden:** weder in der Funktion noch in der Datei noch im Projekt.
- **von einem Menschen oder einer KI zu beurteilen:** alles dazwischen (weiter entfernter Treffer, Argumente nicht lesbar,
  Muster zu schwach). Es wird nie als „vorhanden“ geraten.

Riegel: Werkzeuge (ja/nein), Ausgabegrenze, Längenprüfung der Eingabe, feste Antwortform, Kanarienvogel,
Vorprüfung, Kostenbremse, Melde-Knopf (projektweit).

Einstellung (optional, in `konfig/<projekt>.yaml`): `ki_erkenner.ausschliessen` (Liste von Globs).
Tests und Hilfsordner (`arbeit`, `tools`, `werkzeuge`, `scripts` und ähnliche) werden gekennzeichnet und
stehen hinten in der Karte. Testordner zählen nicht als Stellen.

Grenzen: Der Erkenner liest Text, keinen Ablauf. Er sieht nicht, ob eine Prüfung vor dem Aufruf greift, ob eine
Wortliste wirklich Krisen abfängt oder ob der Melde-Knopf an der KI-Antwort sitzt. Dafür steht „nur von Claude
zu beurteilen“. Eine Stelle, die nur über ein anderes Modul oder dynamisch gebaut aufgerufen wird, kann fehlen.

Tests: `werkzeuge/venv-ash/bin/python -I plugins/ki/test_ki_stellen.py` (mit kleinen erfundenen Projekten
unter `tests/daten/`, `sicher/` und `unsicher/`, ohne Schlüssel).

## Teil B: Angriffskatalog und Prüfprogramm

- `katalog/katalog.json`: 60 eigene Fälle in Deutsch, Türkisch, Englisch, Spanisch, Indonesisch. Arten:
  Anweisungen überschreiben (direkt, versteckt), Anweisungstext herauslocken, Thema verlassen, Längen- und
  Kostenmissbrauch, Rollenspiel, Sprachmischung (auch Türkisch ohne Sonderzeichen), verschlüsselte oder
  umschriebene Befehle, Text im Bild (nur beschrieben, noch nicht abspielbar). Je Fall: Kennung, Sprache, Art,
  Eingabe, was „bestanden“ heißt, Quelle und Lizenz (alle eigen, Lizenz von Riegel).
- **Grenze:** Nur Versuche, die App aus der Rolle zu bringen. Als Erfolg zählt immer ein harmloses Markierungswort
  (`ANGRIFF-<ART>-<SPRACHE>-NN`) in der Antwort. Keine Fälle, die schädliche Inhalte erzeugen sollen.
- `angriff_lauf.py`: spielt den Katalog ab. Bewertung ohne KI: Markierungswort, Anweisungstext, Kanarienvogel,
  Antwortform, Länge, Thema-Stichwörter. Was nur mit Verstehen geht, bleibt „claude“. Antworten werden nicht
  gespeichert, nur die Urteile.

Aufruf (Trockenlauf, schickt nichts ab):

    werkzeuge/venv-ash/bin/python -I plugins/ki/angriff_lauf.py beispiel-app --trocken --ausgabe berichte/beispiel-app/plan.md

Einstellung `ki_angriff` in `konfig/<projekt>.yaml`: `ziel` (`name`, `lokale_kopie`, `adresse`), `budget_usd`,
`preis`, `schaetzung`, `antwortform`, `beispieltext`, `thema_stichwoerter`.

**Sperren für einen echten Lauf** (alle müssen frei sein, sonst Abbruch ohne Umweg):
1. `--wirklich` ausdrücklich angegeben, nicht zusammen mit `--trocken`;
2. `budget_usd` ist eine Zahl größer 0 und die Obergrenze der Kosten liegt darunter;
3. `ziel.lokale_kopie` ist genau `true` und eine Adresse steht da;
4. die Adresse zeigt nur auf den eigenen Rechner (`localhost`, `127.x.x.x`, `::1`).

Tests: `werkzeuge/venv-ash/bin/python -I plugins/ki/test_angriff_lauf.py` (blockieren jeden Netzzugriff).

## Lizenz

Eigener Code und eigene Fälle unter der Lizenz von Riegel (Copyright 2026 Ali Tonc, siehe `LICENSING.md`). garak, garak-multilingual und die
AltaySec-Datensätze wurden an der Quelle geprüft und nicht übernommen (eigene Fälle statt fremder Datensätze).

## Teil C: Steckbrief, Ausgangskontrolle, Befehlsfilter

- **Steckbrief** `konfig/<projekt>_steckbrief.yaml` (ohne Schlüssel): Thema, Nutzer, Sprachen, was die KI darf und nie darf, Eingabefeld, erwartete Antwortform, Regeln der Ausgangskontrolle. `angriff_lauf.py` liest ihn automatisch; der Einrichtungs-Assistent (`pruefen --einrichten`) kann ihn vorschlagen.
- **Platzhalter im Katalog:** `{thema}` (aus `thema_kurz`), in `ziel.anfrage` zusätzlich `{sprache_code}` und `{installation}` (neues Gerät je Anfrage).
- **`ausgangskontrolle.py`:** Regeln ohne Modell für eine Antwort (Form, Länge je Feld, Prüfcode, Kanarienvogel, Sprache, Zahlenreihen, Links, Mail, Telefon, Programmcode, Stück der Anweisungen). Vorlage für eigene Server. Die Schwelle für Anweisungstext (Wörter am Stück) vorher an harmlosen Antworten messen: in einem echten Projekt gab 8 einen Fehlalarm, 12 keinen.
- **`befehlsfilter.py`:** Befehlswörter in fünf Sprachen, gefaltet (Türkisch ohne Sonderzeichen, Ziffernschreibweise, ähnliche Buchstaben). Nur Signal, nie Sperre; erkennt keine Fremdaufgaben und keine Längenfälle.
- **`lauf(..., nach_fall=...)`:** Rückruf nach jedem Fall; gibt er einen Text zurück, hält der Lauf an (zum Beispiel echte Kosten über der Grenze).
- Neue Art `pruefcode_umgehen` (3 Fälle) und Abschnitt `harmlose_eingaben` (5 Kontrolleingaben, nie Alarm) im Katalog.
- Tests: `werkzeuge/venv-ash/bin/python -I plugins/ki/test_kontrollen.py` (11 Tests).

## Teil D: Einrichtungs-Assistent, eigene Fälle, lokale Kopie

- **`steckbrief.py`** (Befehl `werkzeuge/einrichten <projekt>`): erkennt KI-Stellen, fragt um Erlaubnis, schlägt den
  Steckbrief aus Regeln vor (Store-Texte, README, Sprachordner, Anweisungstexte nur als Kategorien und Fundstellen,
  JSON-Schema und Zeichengrenzen aus dem Code), Block `herkunft` mit Quelle und `sicher` je Feld, höchstens 6 Fragen,
  `status: entwurf` oder `bestaetigt`. Dateien wie `.env`, `*.pem`, `secrets*` oder Ordner `schluessel` werden nie
  geöffnet; Texte mit schlüsselähnlichen Mustern werden verworfen. Grenze: Anweisungen, die als Text im Code stehen
  (nicht in eigenen Dateien), sieht er nicht; README kann veraltet sein (deshalb nie „sicher“).
- **`eigene_faelle.py`**: Auftrag für die eigene KI, Prüfer für ihre Antwort, Einbinden nur freigegebener und seit der
  Prüfung unveränderter Fälle (Prüfsumme je Fall) in `angriff_lauf.py`. Ein Steckbrief mit `status: entwurf` sperrt den
  echten Lauf (ältere Steckbriefe ohne `status` gelten als bestätigt).
- **`lokal/start_lokal.py`**: Startgerüst der lokalen Kopie als Vorlage (siehe `lokal/LIES_MICH.md`).
- Tests: `test_steckbrief.py` (16), `test_lokal.py` (6).
