# plugins/ki/lokal: Startgerüst für eine lokale Kopie (Vorlage)

Ohne Schlüssel, ohne Projektdaten; die Werte je Projekt
stehen in `konfig/<projekt>.yaml` unter `lokal_kopie` (Beispiel: `konfig/beispiel-app.yaml`).

- **Nur 127.0.0.1.** Jeder andere Host (auch `localhost`, `0.0.0.0`, `::1`) wird verweigert.
- **Schlüssel zur Laufzeit aus dem Schlüsselbund**, nur im Speicher; nie in Datei, Umgebung oder Ausgabe.
- **Kein ntfy, nichts nach außen:** Ausgangssperre im Prozess; erlaubt sind nur 127.0.0.1 und `erlaubte_ziele`
  (zum Beispiel nur die Modell-Schnittstelle). Alle übrigen Geheimnisse des Servers bleiben leer.
- **Attrappe für Play Integrity** nur bei 127.0.0.1; **Pfeffer** zufällig je Start.
- **Eigene leere Datenbank** unter `roh/<projekt>/lokal/daten/`.

Ablauf (nur nach deinem Ja zu Budget und Testschlüssel):

    werkzeuge/venv-ash/bin/python -I plugins/ki/lokal/start_lokal.py vorbereiten beispiel-app
    <kopie>/.venv/bin/python -I plugins/ki/lokal/start_lokal.py starten roh/beispiel-app/lokal/start.json

Danach aufräumen: Server beenden, Schlüssel in Console und Schlüsselbund löschen, `roh/` leeren.

Test (startet nichts): `werkzeuge/venv-ash/bin/python -I plugins/ki/test_lokal.py`
