# Sicherheitsaufgaben: Beispiel-App (Variante 1: lokaler Ordner, mit Docker)

Aus der Prüfung vom 12.12.2026. Note D. Offen: 0 kritische und 4 hohe Befunde.

Etwas behoben? Dann die Prüfung mit denselben Optionen wie vorher erneut laufen lassen (`werkzeuge/pruefen beispiel-app`). Als behoben gilt eine Aufgabe erst, wenn Riegel es im nächsten Lauf bestätigt; bis dahin das Kästchen offen lassen.

Hier stehen nur die offenen Befunde, die schwersten zuerst. Fix-Aufträge für eine KI und Meldungen der Werkzeuge stehen nicht hier, sondern im Bericht. Bewusst akzeptierte Befunde und Stellen, die Riegel als kein Befund eingeordnet hat, fehlen hier.

## Hoch (4)

- [ ] **X1: Schlüssel oder Passwort im Code**
  - Ort: `app`: `server/config.py` Zeile 3
  - Aufwand: mittel
  - Was tun:
    1. Den Schlüssel beim Anbieter ungültig machen und einen neuen anlegen (nur der Besitzer).
    2. Den neuen nie in den Code schreiben, sondern aus einer Umgebungsvariable oder einem Geheimnis-Speicher lesen.
    3. Ist es nur eine Attrappe oder ein Testwert: bewusst akzeptieren und begründen.
- [ ] **X3: GitHub-Ablauf benutzt fremde Bausteine ohne feste Fassung**
  - Ort: `app`: `.github/workflows/ci.yml` Zeile 9
  - Aufwand: klein
  - Was tun:
    1. Jede Action auf den vollen Commit-Fingerabdruck festnageln (40 Zeichen) und die Version als Kommentar dahinter schreiben.
    2. Updates danach über Dependabot vorschlagen lassen.
- [ ] **X5: Bibliothek jinja2 2.10 hat bekannte Lücken**
  - Ort: `app`: `requirements.txt` Zeile 4
  - Aufwand: klein
  - Was tun:
    1. Auf eine Version ohne bekannte Lücke anheben (behoben ab: 2.10.1, 2.11.3, 3.1.3, 3.1.4, 3.1.5, 3.1.6) und danach die Tests laufen lassen.
- [ ] **X6: Bibliothek requests 2.19.1 hat bekannte Lücken**
  - Ort: `app`: `requirements.txt` Zeile 3
  - Aufwand: klein
  - Was tun:
    1. Auf eine Version ohne bekannte Lücke anheben (behoben ab: 2.20.0, 2.31.0, 2.32.0, 2.32.4, 2.33.0) und danach die Tests laufen lassen.

## Mittel (2)

- [ ] **X2: GitHub-Ablauf hat mehr Rechte als nötig**
  - Ort: `app`: `.github/workflows/ci.yml` Zeile 3, 6
  - Aufwand: klein
  - Was tun:
    1. Oben im Ablauf `permissions: contents: read` setzen und nur dort mehr erlauben, wo ein Schritt es wirklich braucht.
- [ ] **X8: Container läuft als root**
  - Ort: `app`: `Dockerfile` Zeile 8
  - Aufwand: klein
  - Was tun:
    1. Am Ende einen eigenen Benutzer ohne Sonderrechte anlegen und mit `USER` auf ihn wechseln.

## Niedrig (1)

- [ ] **X4: GitHub-Ablauf kann mehrfach gleichzeitig laufen**
  - Ort: `app`: `.github/workflows/ci.yml` Zeile 4
  - Aufwand: klein
  - Was tun:
    1. Einen `concurrency:`-Block setzen, damit ein neuer Lauf den alten ablöst.
