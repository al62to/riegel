# Berichtsvorlage (PDF und HTML aus einer Vorlage)

Status: Gestaltung umgebaut am 02.12.2026 nach Alis Vorgabe (Mischung aus drei Skizzen).
Gestaltung, bestätigt mit zwei Korrekturen:
Satz unter dem Ring entfällt; Kopfleiste nur mit Projektname, „Geprüft am <Datum>“ und Plaketten.

## Dateien

- `vorlage.html.tpl`: gemeinsame Vorlage für HTML und PDF (eine Datei, kein CDN, keine fremden Schriften oder Skripte, heller und dunkler Modus, druckfähig).
- `bauen.py`: baut aus einer Datendatei die HTML-Datei und das PDF (Chrome im Hintergrund-Modus mit Wegwerf-Profil, kein Zusatzpaket). Enthält die Notenregel `note(befunde) -> (buchstabe, satz)`.
- `test_bauen.py`: Tests für die Notenregel (nur `unittest`).
- `beispiel_daten.json`: erfundene Beispieldaten mit allen Feldern, keine Projektdaten.

Aufruf (nur Standardbibliothek, `-I` ist Pflicht):

    python3 -I bauen.py DATEN.json --html bericht.html --pdf bericht.pdf
    python3 -I bauen.py DATEN.json --html b.html --bild-html-hell h.png --bild-html-dunkel d.png --bild-pdf-seite1 p.png
    python3 -I -m unittest        # Tests, im Ordner aufrufen (oder: python3 -I test_bauen.py)

Die Projektdaten liegen nie in diesem Ordner.

## Aufbau des Berichts

1. Kopfleiste (dunkles Violett): Projektname, „Geprüft am <Datum>“ und eine Plakette mit der höchsten offenen Schwere
   („Keine kritischen Befunde“, „Höchste offene Schwere: mittel“ oder „Keine offenen Befunde“).
2. Ring mit der Gesamtnote A bis E (ohne Satz darunter; der Grund steht nur als Bildbeschreibung für Vorleseprogramme). Rechts der Ergebnis-Satz
   (`ergebnis`) und Plaketten je Schwere mit der Zahl offener Befunde (0 grau, niedrig blau, mittel gelb, hoch und kritisch rot).
3. Vier Kennzahl-Karten: Schlimmster Tag, Offen, Behoben, Geprüfte Bereiche; darunter ein Verteilungsbalken mit Legende.
4. Kurzfassung. Im PDF ist das alles Seite 1, danach Seitenumbruch.
5. Befunde nach Schwere (Karten zum Aufklappen, farbiger Rand links, Knopf „Fix-Auftrag kopieren“), danach akzeptierte Befunde,
   Hinweise, Kein Befund, Kosten, Behoben, Anhang „Wie geprüft“ (Prüfstand, Werkzeug-Versionen, Anhang-Abschnitte,
   „Wie die Note entsteht“).
6. Im HTML links eine feste Seitenleiste zum Springen (auf schmalen Bildschirmen oben). Im PDF keine Seitenleiste,
   alle Karten aufgeklappt, keine Knöpfe.

## Datendatei

Oberste Ebene: `titel`, `projekt`, `datum`, `pl` (wird nicht mehr in der Kopfleiste gezeigt), `ergebnis`, `kurzfassung` (Liste von Absätzen), `befunde`, `hinweise`
(`id`, `titel`, `text`), `kein_befund` (`ort`, `werkzeug`, `begruendung`), `pruefstand`, `werkzeuge` (Paare Name, Version),
`anhang` (`titel` und `punkte` oder `text`), `fuss`, `kennzahlen` (Paare Titel, Wert). In Texten gehen nur `` `code` `` und `**fett**`.

Neu und optional:

- `bereiche`: Liste geprüfter Bereiche, z. B. `["Code", "Abhängigkeiten", "Geheimnisse", "Abläufe"]`. Kennzahl „Geprüfte Bereiche“ = Anzahl.
- `schlimmster_tag`: Text, z. B. `"1,23 USD"`. Fehlt er, gilt ein Eintrag in `kennzahlen`, dessen Titel mit „Schlimmster Tag“ beginnt; sonst „nicht geprüft“.
  Die übrigen `kennzahlen` stehen als Tabelle im Bereich „Kosten“.
- `kosten`: Liste von Absätzen für den Bereich „Kosten“. Fehlt sie: Wert des schlimmsten Tags oder „In diesem Bericht nicht geprüft.“

Je Befund: `id`, `titel`, `schwere` (kritisch, hoch, mittel, niedrig), dazu nach Bedarf `ort`, `beleg`, `risiko`, `vorschlag`,
`aufwand`, `fix_auftrag`, `behoben_am`, `behoben_von`, `wie_behoben`. Neu und optional:

- `status`: `neu`, `offen`, `behoben` oder `akzeptiert`. Fehlt er: `behoben`, wenn `schwere` gleich `behoben` ist, sonst `offen`.
  Das alte `"schwere": "behoben"` geht weiter und heißt: Status behoben, Schwere unbekannt.
- `in_diesem_lauf`: `false` zeigt die graue Plakette „nicht in diesem Lauf geprüft“.
- `erstmals`, `zuletzt` (Datum), `quelle` (Text), `begruendung_akzeptiert` (Text): werden angezeigt, wenn vorhanden.

Der Fix-Auftrag und sein Knopf erscheinen nur bei offenen Befunden (Status neu oder offen).

Optional `analyse`: eigener Abschnitt vor „Kosten“, zum Beispiel eine Bedrohungsanalyse. Felder: `titel`, `hinweis` (ein Satz, zum Beispiel „zählt nicht zur Note“) und `abschnitte`, jeder wie ein Eintrag von `anhang` (`titel` und `text`, `punkte` oder `tabelle` mit `kopf` und `zeilen`). Der Abschnitt hat keine Befund-Karten und ändert die Note nie.

## Wie die Note entsteht

| Note | Regel (offene Befunde) |
|---|---|
| A | keine kritischen, keine hohen, höchstens 2 mittlere |
| B | keine kritischen, keine hohen, 3 oder mehr mittlere |
| C | keine kritischen, 1 bis 2 hohe |
| D | 1 kritischer oder 3 und mehr hohe |
| E | 2 oder mehr kritische |

Niedrige Befunde und Hinweise ändern die Note nicht. „Offen“ heißt Status neu oder offen; behobene und vom Betreiber
akzeptierte Befunde zählen nicht. Der Ring ist umso voller, je besser die Note (A 100 %, B 80 %, C 60 %, D 35 %, E 10 %).
Farben: A und B grün, C gelb, D und E rot.
