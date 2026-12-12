# Kurzanleitung: Der Prüfbefehl

Kurzanleitung für den Prüfbefehl (Deutsch). Grundprüfung ohne Garantie, nur für eigene Systeme.

## Einrichten mit einem Befehl, ohne Docker

Wer das Werkzeug zum ersten Mal benutzt, braucht nur diesen einen Befehl (im Ordner dieses Projekts):

    werkzeuge/installieren

Danach kann man sofort prüfen, zum Beispiel den Ordner, in dem man gerade arbeitet, oder ein öffentliches Repo:

    werkzeuge/pruefen meine-app --ordner .
    werkzeuge/pruefen meine-app --git https://github.com/BESITZER/NAME

**Was `installieren` tut.** Es prüft zuerst, ob Python (3.10 oder neuer, mit dem Zusatzpaket `venv`), `git` und etwa 3 GB freier Platz da sind,
und sagt in einfachen Worten, was fehlt und wie man es bekommt (macOS: `brew install python@3.13`; Linux: `sudo apt install python3 python3-venv git`).
Dann erkennt es Betriebssystem und Prozessor, lädt die passenden Programme der festen Versionen (Betterleaks, OSV-Scanner, zizmor, Opengrep, hadolint) und holt ASH
und testssl.sh von GitHub über feste Commits. Jede Datei wird gegen die Prüfsumme in `werkzeuge/pruefsummen_alle.txt` geprüft; stimmt eine nicht,
bricht es mit einer klaren Meldung ab (Code 3), löscht die Datei und benutzt sie nicht. ASH und GuardDog bekommen eigene Python-Umgebungen; alle
Python-Pakete sind mit Hash gesperrt (`werkzeuge/anforderungen/`) und kommen nur als fertige Pakete von PyPI.

**Ohne Administratorrechte.** Kein `sudo`, nichts in Systemordnern, nichts an vorhandenen Programmen geändert. Alles liegt in einem eigenen Benutzerordner:
`~/.sicherheit-werkzeug` (oder dem Ordner in `$SICHERHEIT_HOME`). Etwa 900 MB (gemessen, siehe `verteilung/groesse_messung.json`). `werkzeuge/pruefen` findet ihn selbst; gibt es ihn nicht, gilt die früher von Hand
eingerichtete Umgebung in `werkzeuge/` weiter.

**Wiederholbar.** Ein zweiter Aufruf erkennt Vorhandenes, prüft nur die Prüfsummen und lädt nichts neu (am Mac und im Linux-Test unter 2 Sekunden).
Weicht eine installierte Datei ab, wird nur diese neu geladen und wieder geprüft.

**Entfernen.** `werkzeuge/deinstallieren` löscht nur den eigenen Benutzerordner (und nur, wenn `installieren` ihn angelegt hat, erkennbar an `installiert.json`).
Das Home-Verzeichnis und alles andere bleibt unberührt. Ohne Rückfrage: `werkzeuge/deinstallieren --ja`.

**Plattformen.** macOS (Apple-Prozessor und Intel) und Linux (x86_64 und arm64) laufen. **Windows nur über WSL2** (Linux unter Windows): in PowerShell
`wsl --install -d Ubuntu`, neu starten, dann in der Ubuntu-Eingabeaufforderung genau wie unter Linux einrichten und prüfen. Der Linux-Weg ist am Mac in frischen
Ubuntu-Behältern (arm64 und x86_64) ohne Änderung gelaufen; ein echtes WSL2 wurde nicht getestet. Ein natives Windows gibt es nicht.
Auf einem frischen WSL-Ubuntu zuerst `sudo apt update && sudo apt install python3-venv git dnsutils bsdextrautils openssl` ausführen (dort fehlt `python3-venv`),
und Projekte im Linux-Bereich (`~/code/`) ablegen, nicht unter `/mnt/c/` (langsam). Die volle Stufe braucht Docker Desktop mit WSL2; die iPhone-Teile gehen nur am Mac.

**Was Linux zusätzlich braucht.** Für Websites und Server braucht der TLS-Test `dig` (Ubuntu: `sudo apt install dnsutils`), `hexdump` (`sudo apt install bsdextrautils`) und `openssl`.
Fehlt etwas, sagt `installieren` es am Ende unter „Gut zu wissen“, und der Bericht nennt den ausgefallenen Teil; abgestürzt wird nicht.

### Grundstufe: ohne Docker

`werkzeuge/pruefen` erkennt selbst, ob Docker (oder colima) da ist. Ohne Docker laufen alle Teile außer MobSF; der Bericht nennt die Stufe
„**Grundstufe, ohne MobSF**“. Mit `--ohne-docker` (oder `SICHERHEIT_OHNE_DOCKER=1`) lässt sich die Grundstufe auch bei vorhandenem Docker erzwingen.

- **Android:** Das Manifest wird direkt aus dem Paket gelesen (AAB oder APK, ohne Java und ohne fremdes Werkzeug). Gemeldet werden echte Lücken: `debuggable`,
  `testOnly`, Klartext-Verkehr für die ganze App, exportierte Dienste, Empfänger und Provider ohne Berechtigung, Provider mit Uri-Rechten.
  Start-Aktivität und Web-Links gelten als gewollt. Sicherung (`allowBackup`), Mindest-SDK, Berechtigungen und Netzwerk-Konfiguration stehen nur als Zeilen im Überblick.
  Dazu Betterleaks über das entpackte Paket (Schwärzung 100 Prozent) und die Bibliotheken, soweit das Paket sie verrät (`META-INF/*.version`, native `.so`-Dateien).
  Lücken in Bibliotheken prüft weiter der Code-Teil über Lockfiles. Mit Java und bundletool wird das Manifest mit `bundletool dump manifest` gelesen,
  sonst mit dem eigenen Leser; ohne Java entfällt nur das Zusammensetzen einer APK, das die Grundstufe nicht braucht.
- **iPhone:** Die vorhandene Prüfung `plugins/app/pruefung_ios.py` (Info.plist, Entitlements, Datenschutz-Manifest, Geheimnisse) ohne den MobSF-Teil.
- **Was die Grundstufe nicht kann:** die tiefe Code-Analyse von MobSF (Warnungen im Programmcode, Tracker-Liste, Zertifikate, Mach-O-Prüfungen).
  Findet ein späterer Lauf mit Docker dasselbe Release, wird es mit MobSF neu geprüft (der Fingerabdruck merkt sich die Stufe).
  Frühere MobSF-Befunde bleiben offen, bis ein Lauf mit MobSF sie neu bewertet; die Grundstufe erklärt sie nie für behoben.

### PDF nur mit Browser

Die HTML-Datei kommt immer. Das PDF entsteht nur, wenn ein Chrome oder Chromium da ist (macOS: Google Chrome oder Chromium im Ordner Programme; Linux: `google-chrome`,
`chromium` oder `chromium-browser`; `SICHERHEIT_CHROME=<Pfad>` wählt einen bestimmten). Ohne Browser steht im Bericht, wie man die HTML-Datei selbst als PDF speichert:
im Browser öffnen, „Drucken“ (Strg+P, am Mac Cmd+P), „Als PDF sichern“.

Das PDF entsteht mit Chrome **unsichtbar** (`--headless=new`, eigenes Wegwerf-Profil, ohne Zugriff auf den macOS-Schlüsselbund, ohne Erststart- und Standardbrowser-Fragen);
ein schon offenes Chrome wird weder benutzt noch gestört, und es geht kein Fenster auf.

### Opengrep-Regelsätze: Herkunft und Lizenz

Opengrep läuft nur mit **freien Regelsätzen**. `werkzeuge/installieren` holt sie mit festem Commit von GitHub und prüft eine SHA-256 über den Inhalt;
`werkzeuge/pruefen` prüft sie vor jedem Lauf erneut. Stimmt die Summe nicht, läuft Opengrep nicht, und der Bericht sagt „unvollständig“. Mitgeliefert werden sie nicht.

| Satz | Sprachen | Stand (Commit) | Lizenz | Link |
|---|---|---|---|---|
| patched-codes/semgrep-rules | Python, Java, JavaScript, TypeScript, Go, C#, Scala | 2024-07-05 (`1118d79`) | MIT und Apache-2.0 | https://github.com/patched-codes/semgrep-rules |
| MobSF/mobsfscan | Kotlin, Java (Android), Swift (iPhone) | 2026-12-01 (`27ff864`) | LGPL-3.0 | https://github.com/MobSF/mobsfscan |
| ajinabraham/njsscan | JavaScript (Node.js) | 2026-10-26 (`7cf982f`) | LGPL-3.0 | https://github.com/ajinabraham/njsscan |

Eine Regel, die Opengrep 2.1 nicht lesen kann, wird beim Laden ausgelassen (eine C#-Regel). In der Einstellungsdatei
nimmt `opengrep_regeln: [auto]` alle Sätze; einzelne gehen mit ihrem Namen (`patched`, `mobsfscan`, `njsscan`). Die Semgrep-Regeln
(`p/...`, „Semgrep Rules License“) werden **nicht mehr genutzt**; eine alte Angabe wie `[p/ci]` läuft mit den freien Sätzen und meldet das.
Dazu läuft immer eine eigene, mitgelieferte Regel für unsichere YAML-Aufrufe in Python (`plugins/ash/regeln/`).
Opengrep selbst steht unter LGPL-2.1. Mehr in `THIRD_PARTY.md`.

## Was der Befehl macht

Ein Befehl prüft ein Projekt auf bekannte Sicherheitsprobleme und schreibt einen Bericht in einfacher Sprache.
Er arbeitet ganz ohne KI und verbraucht kein Wochenlimit. Er prüft drei Bereiche:

1. **Code:** Er holt den neuesten Stand von GitHub in einen eigenen Ordner und sucht dort nach Schlüsseln, die
   versehentlich im Code stehen, nach veralteten Bibliotheken mit bekannten Lücken, nach unsicheren
   GitHub-Abläufen und nach bekannten Fehlermustern im Code. Im Standardlauf prüft GuardDog die Pakete aus `requirements.txt`
   und `package.json` auf Schadcode-Muster (die Pakete werden nur geladen, nie ausgeführt). Gibt es Dockerfiles, prüft
   hadolint sie (sonst „entfällt (keine Dockerfiles)“). Schwache Signale (zum Beispiel
   „liest Systemangaben“, wie es auch echte Bibliotheken tun) stehen nur als Hinweis. Die übrigen Treffer sind Befunde, in
   zwei Klassen:
   - **Eindeutige Signale** (zum Beispiel Daten wegschicken, Fernsteuerung, Krypto-Schürfen, versteckt ausgeführter Code)
     sind **immer ein Befund (hoch)**, auch bei bekannten Paketen mit Herkunftsnachweis.
   - **Doppeldeutige Signale** (Muster, die auch seriöse Werkzeuge haben, zum Beispiel ein Bau-Werkzeug, das Programme still
     startet) sind ein Befund; bei einem **bekannten Paket** nur ein Hinweis. Bekannt heißt (nur Daten von PyPI und npm):
     in GuardDogs Liste der meistgeladenen Pakete oder mindestens 2 Jahre alt mit mindestens 50 Versionen, Quell-Repo bei
     GitHub, GitLab, Codeberg oder Bitbucket, und diese Version mit Herkunftsnachweis gebaut oder mindestens 7 Tage alt.
     Enge Ausnahme: Meldet GuardDog „liest Speicher von Programmen“ und liest die gemeldete Stelle den Speicher eines
     **anderen** Prozesses (`/proc/<pid>/mem` oder `/proc/<pid>/maps`, `ReadProcessMemory`, `process_vm_readv`), gilt
     das Signal als eindeutig. So wurden im März 2025 bei tj-actions/changed-files Geheimnisse aus dem Speicher des
     GitHub-Runners gelesen. Liefert GuardDog die Code-Stelle nicht mit, bleibt es doppeldeutig.

   **Ein Herkunftsnachweis belegt die Herkunft, nicht die Harmlosigkeit.** Im Dezember 2024 kamen Schadversionen des
   verbreiteten PyPI-Pakets Ultralytics aus dessen gekapertem eigenem Bau-Ablauf, also mit Herkunftsnachweis, und luden
   einen Krypto-Schürfer nach. Darum stuft Riegel eindeutige Signale nie herab. Ist es doch ein Fehlalarm: mit Begründung
   akzeptieren (`--akzeptieren`). Belege wie eine nicht passende Herkunft bleiben ebenfalls immer ein Befund. Eine Regel,
   die Riegel noch nicht kennt (neue GuardDog-Version), zählt als eindeutig. Alle Regeln mit Begründung und die Grenzen
   stehen im Abschnitt `guarddog` von `konfig/standard_einordnung.yaml`; der Bericht nennt bei jedem Paket, warum es als
   bekannt gilt oder nicht.

   **Fundstellen und bekannte Fehlalarme.** Bei jedem GuardDog-Fund nennt der Bericht je Regel die Datei und Zeile im Paket
   und einen kurzen Ausschnitt (höchstens 120 Zeichen; der Ausschnitt nur im HTML- und PDF-Bericht, Weitergabe-Datei und
   Fix-Auftrag nennen nur Datei und Zeile). Sind es mehr als 3 Stellen je Regel, stehen die ersten 3 da und „und N weitere“.
   Hat ein Mensch einen Fund geprüft und für harmlos befunden, steht er in `konfig/bekannte_fehlalarme.yaml`: mit Ökosystem,
   Paket, Version, Prüfsumme der Datei, die GuardDog prüft, den Regeln und Stellen, Begründung, Datum und Prüfer. Passt alles
   genau, zählt der Fund nicht zur Note und steht mit der Begründung unter „Akzeptiert“. Weicht etwas ab (andere Version,
   andere Prüfsumme, andere oder zusätzliche Stelle, weitere Regel; auch wenn die Prüfsumme nicht abrufbar ist), gilt der
   Eintrag nicht: Der Fund erscheint normal, mit dem Hinweis „früher als Fehlalarm bekannt, jetzt abweichend: bitte neu prüfen“.
   Dasselbe geht für einen Fund von Betterleaks oder Opengrep in einer Datei (`art: datei`): Werkzeug, Regel, SHA-256 der Datei
   und Zeile müssen genau passen, der Pfad wird nur angezeigt. Es zählt nur diese Liste von Riegel; eine Datei im geprüften
   Projekt kann nie festlegen, was als Fehlalarm gilt.
2. **Websites und Server, nur von außen:** Er ruft jede Seite einmal so auf wie ein Browser und schaut nach:
   Ist die Verbindung sicher verschlüsselt? Wie lange gilt das Zertifikat noch? Sendet die Seite die üblichen
   Schutz-Angaben? Lädt sie fremde Skripte ohne Echtheitsprüfung? Dazu fragt er öffentliche Verzeichnisse:
   Schützt die Domain vor gefälschten Mails? Wer darf Zertifikate ausstellen? Zeigt ein Name ins Leere?
   Wann läuft die Domain ab?
3. **App (Android und iPhone):** Nur wenn es ein neues Release gibt. Dann wird die App mit MobSF untersucht (in einem
   abgeschotteten Behälter ohne Internet) und nach eingebauten Schlüsseln durchsucht. Das iPhone kommt aus einem vorhandenen
   Xcode-Archiv oder einer exportierten `.ipa` (`--app` oder `release_ios` in der Einstellungsdatei); gebaut oder signiert wird nie. Dazu die Prüfung von Info.plist,
   Entitlements und Datenschutz-Manifest (siehe `plugins/app/LIES_MICH.md`). Ist das Release
   gleich wie beim letzten Mal, steht im Bericht „unverändert seit <Datum>“. Beim iPhone prüft er außerdem, wann
   Bereitstellungsprofil und Zertifikat ablaufen: abgelaufen ist ein hoher Befund, 30 Tage vorher kommt ein mittlerer Befund
   „läuft ab“. Im Code sucht er, ob die App eine Echtheitsprüfung nutzt (Play Integrity bei Android, App Attest bei iPhone);
   fehlt sie bei einer App mit eigenem Server, steht ein Hinweis im Bericht.

Dazu kommt als vierter Teil die **KI-Karte** für Projekte mit Sprachmodell (`--teile ki`, siehe unten „KI-Stellen“).

## So startet man ihn

Im Ordner dieses Projekts:

    werkzeuge/pruefen beispiel-app --downloads ~/Downloads

`beispiel-app` steht für den Namen der Einstellungsdatei in `konfig/` (ohne `.yaml`). Mit `--downloads` landen Bericht und
Weitergabe-Datei zusätzlich im Ordner Downloads. Nur einen Teil prüfen geht mit `--teile`, zum Beispiel
`--teile aussen` (nur Websites und Server).

**Sprache.** Bericht, Kurzfassung und Meldungen gibt es auf Deutsch und Englisch: `--sprache de` oder `--sprache en`. Ohne die
Option gilt `sprache:` in der Einstellungsdatei, sonst die Sprache des Systems (`LC_ALL` bzw. `LANG`: beginnt sie mit `de`, Deutsch,
sonst Englisch). Gleiches gilt für `werkzeuge/einrichten`. Meldungen der Werkzeuge selbst (zum Beispiel Opengrep) bleiben im
englischen Original. Eine kurze englische Anleitung steht in `werkzeuge/GUIDE.md`.

**Namen der Berichte.** Alle Dateien eines Laufs tragen Datum und Uhrzeit im Namen, zum Beispiel `2026-12-05_0930_pruefen.md`. Zwei
Läufe in derselben Minute bekommen eine Laufnummer (`_2`). So überschreibt kein Lauf einen anderen. `befunde.json`, die
Aufgabenliste und die Plakette sind der laufende Stand und haben keine Zeit im Namen.

**Teil-Lauf.** Mit `--teile` entsteht ein eigener Bericht mit `_teil-…` im Namen (zum Beispiel
`Sicherheitsbericht_meine-app_teil-aussen_2026-12-05_0930.html`). Er zeigt keine Gesamtnote und sagt oben „Teil-Lauf: nur … geprüft,
keine Note“. Der volle Bericht bleibt unverändert. Plakette und Aufgabenliste gibt es nur aus vollen Läufen.

### Gemeinsamer Rechner (optional)

Teilen sich mehrere Projekte einen Rechner, kann Riegel sich während eines Laufs auf einem Belegt-Zettel eintragen. Das ist
**aus**, solange nichts eingestellt ist: dann legt Riegel keine Datei an und meldet nichts. Einschalten geht auf zwei Wegen:

- für einen Lauf: `--belegt-ordner ~/Pfad/zum/Ordner` (optional `--belegt-name meine-app`);
- dauerhaft in `konfig/lokal.yaml` (steht in `.gitignore`, wird nie eingecheckt):

      belegt_ordner: ~/Pfad/zum/Ordner
      belegt_name: meine-app

Im Ordner muss die Datei `mac_belegt.txt` liegen. Läuft gerade ein großer Lauf eines anderen Projekts, trägt Riegel sich in
`mac_warteliste.txt` ein und hört auf. Dann später noch einmal starten.

## Wie lange er dauert

- Code: etwa 5 bis 15 Minuten, je nach Zahl und Größe der Repos.
- Websites und Server: etwa 1 bis 2 Minuten.
- App: ohne neues Release ein paar Sekunden; mit neuem Release etwa 10 bis 25 Minuten (MobSF).

## Was im Bericht steht

Der Bericht kommt als PDF und als eine HTML-Datei, die man ohne Internet öffnen kann.

- Oben die **Gesamtnote** (A bis E), die Stufe und ein Satz zum Ergebnis. Der Stufe-Kasten nennt nur, was in diesem Lauf
  wirklich lief.
- Vier Kennzahlen: **Schlimmster Tag** (Kosten der KI-Funktionen, siehe unten), offene und behobene Befunde, **Geprüfte
  Bereiche** („7 von 13“).
- Die Übersicht **„Was geprüft wurde“**: 13 Zeilen (Code, Geheimnisse, Abhängigkeiten, verdächtige Pakete, GitHub-Abläufe,
  GitHub-Einstellungen, Websites, Server, Domains, App Android, App iPhone, KI-Stellen, Kosten), je Zeile **geprüft**,
  **nicht geprüft** (mit Grund) oder **nicht vorhanden**.
- Die **Befunde**, sortiert nach Schwere (kritisch, hoch, mittel, niedrig). Zu jedem Befund: wo er steckt,
  was passieren kann, was man tun sollte, wie viel Arbeit das ist, und ein fertiger **Fix-Auftrag**, den man
  der zuständigen Projektleitung oder einer KI geben kann (im HTML mit Knopf „Fix-Auftrag kopieren“, im PDF als Kasten;
  dieselben Texte stehen in der Weitergabe-Datei). Die Erklärungen kommen aus festen Bausteinen
  (`konfig/erklaerungen/de.yaml`). Kennt Riegel eine Regel nicht, steht ein allgemeiner Baustein da und darunter der
  Originaltext des Werkzeugs, gekennzeichnet als „Original des Werkzeugs, englisch, nicht übersetzt“. Dieselbe Regel an mehreren Stellen ergibt
  eine Karte mit allen Stellen. Kleingedruckt: „Schwere: vom Werkzeug, nicht von Hand geprüft“.
- **Bewusst akzeptiert:** Befunde, die du mit Begründung angenommen hast (siehe unten). Sie zählen nicht zur Note.
- **Hinweise:** Dinge, die man wissen sollte, aber nicht belegbar falsch sind.
- **Kein Befund:** Meldungen der Werkzeuge, die geprüft und als harmlos begründet wurden.
- **Behoben:** was seit dem letzten Mal erledigt wurde.
- Im Anhang „Wie geprüft“: womit, in welcher Version und auf welchem Stand geprüft wurde.

Dazu eine kurze Weitergabe-Datei mit nur den Änderungen seit dem letzten Lauf, für die Projektleitung.

So sieht der Bericht aus: sechs Beispielberichte der erfundenen Beispiel-App (Ordner mit und ohne Docker, Git-Adresse,
nur Website, nur App, mit ausgefallenem Werkzeug) liegen im öffentlichen Repo unter `beispiel/galerie/` mit einer Tabelle in
`beispiel/galerie/LIES_MICH.md` (je Variante Note, Stufe, was geprüft wurde und was nicht, Plakette, Bild der ersten Seite).

## Was die Note bedeutet

| Note | Bedeutung |
|---|---|
| A | keine kritischen, keine hohen und höchstens 2 mittlere offene Befunde |
| B | keine kritischen, keine hohen, aber 3 oder mehr mittlere |
| C | 1 bis 2 hohe offene Befunde |
| D | 1 kritischer oder 3 und mehr hohe |
| E | 2 oder mehr kritische |

Niedrige Befunde und Hinweise ändern die Note nicht. Befunde, die du bewusst angenommen hast (mit Begründung,
`--akzeptieren`, siehe unten), zählen auch nicht. Die Schwere kommt vom Werkzeug und ist nicht von Hand geprüft.

## Bewusst akzeptieren

Manche Befunde sind bekannt und gewollt. Dann:

    werkzeuge/pruefen beispiel-app --akzeptieren X3 "Testschlüssel ohne Rechte, nur für die Vorschau"

Die Begründung muss mindestens 10 Zeichen haben. Riegel schreibt Status „akzeptiert“, Begründung und Datum in
`berichte/<projekt>/befunde.json` (ohne neuen Lauf). Im nächsten Bericht steht der Befund im Abschnitt **„Bewusst akzeptiert“**
(mit Datum und Begründung) und zählt nicht zur Note. Ändert sich die Stelle im Code (anderer Fingerabdruck), bekommt der Befund
die Marke **„neu prüfen“**: dann bitte die Begründung prüfen und neu akzeptieren oder beheben.

**Extern bestätigt.** Manche Fixes sieht Riegel nicht, weil sie nur in einer Konsole stehen (zum Beispiel die Einschränkung
eines Schlüssels beim Anbieter). Dann mit Beleg und Datum (beides Pflicht):

    werkzeuge/pruefen beispiel-app --extern-bestaetigt X4 "Einschränkung in der Konsole des Anbieters, Bildschirmfoto vom 04.12." 2026-12-04

Der Befund zählt dann wie behoben, auch wenn das Werkzeug die Stelle weiter sieht, und steht im Bericht als „extern bestätigt“
mit Beleg und Datum. Fehlt eines der beiden (zum Beispiel nach einer Änderung von Hand), gilt das nicht.

## Kosten am schlimmsten Tag

Für Projekte mit KI-Funktionen schätzt der Bericht, was ein Tag im schlimmsten Fall kosten kann. Grundlage sind die Preise in
`konfig/preise.yaml` (mit Datum und Quelle) und die Grenzen, die im Code oder in der Einstellungsdatei stehen:

    kosten:
      tagesbremse_usd: 5               # harte Tagesgrenze beim Anbieter oder im Server
      eingabe_tokens_hoechstens: 4000
      ausgabe_tokens_hoechstens: 1024
      aufrufe_je_tag_hoechstens: 500   # oder: aufrufe_je_geraet_und_tag plus geraete_hoechstens

Ergebnis: ein Betrag in USD, **„nicht berechenbar, weil … fehlt“** (dann steht da, welche Angabe fehlt) oder **„Kosten nach oben
offen“**, wenn es keine Grenze gibt. Ohne KI-Stelle steht „keine“. Die KI-Karte im Anhang nennt je Stelle Hinweis, Fix und die
Vorlage `vorlagen/prompt_riegel/`.

## Aufgabenliste ohne KI

Neben dem Bericht legt jeder Lauf `berichte/<projekt>/SICHERHEIT_AUFGABEN.md` ab (englischer Bericht: `SECURITY_TASKS.md`):
die offenen Befunde als Liste zum Abhaken, die schwersten zuerst, je Punkt Was tun in Schritten, Aufwand und Ort. Ohne Fix-Aufträge
und ohne Werkzeugtexte. Als behoben gilt ein Punkt erst, wenn Riegel es im nächsten Lauf bestätigt.

## Plakette

Mit `--plakette` legt Riegel nach dem Lauf eine Plakette in `berichte/<projekt>/plakette/` ab: SVG, PNG und einen Text mit
Markdown für ein README. Sie sagt „Geprüft mit Riegel am <Datum>“ plus Stufe, Note und einen Link auf die Erklärung
(`PLAKETTE.md`). Sie sagt nie „sicher“ oder „zertifiziert“. Ist der Lauf unvollständig, gibt es keine Plakette.
Wurde nur ein Teil geprüft, nennt die Plakette den Umfang, zum Beispiel „nur Website geprüft“ oder „7 von 13 Bereichen“;
die Note gilt dann nur dafür. Eine Note ohne Umfang gibt es nur, wenn der Code geprüft wurde und kein Bereich „nicht geprüft“ ist.

## Was „nicht in diesem Lauf geprüft“ heißt

Manche Befunde kann der Befehl nicht selbst nachprüfen. Ihr Stand bleibt dann, wie er war; sie werden weder
als behoben noch als neu gezählt. Im Bericht steht der Grund:

- **braucht Code-Prüfung durch einen Menschen oder eine KI:** Fehler in der Logik eines Servers (zum Beispiel bei Kostenbremsen)
  erkennt nur jemand, der den Code liest und versteht.
- **braucht einen Blick ins Konto:** Einstellungen bei Google, Apple oder einem Anbieter sind von außen nicht
  sichtbar.
- **App unverändert seit <Datum>:** Das Release ist dasselbe wie beim letzten App-Lauf; die Ergebnisse von
  damals gelten weiter.
- Ein Werkzeug ist ausgefallen (zum Beispiel keine Verbindung). Dann wird nichts als behoben gewertet.

Ein Befund gilt nur dann als behoben, wenn das zuständige Werkzeug wirklich gelaufen ist und ihn nicht mehr findet.

## KI-Stellen (Teil `ki`)

Dieser Teil ist für Projekte, in denen ein Sprachmodell aufgerufen wird. Er arbeitet ebenfalls ganz ohne KI
und ruft keine bezahlte Schnittstelle auf. Start:

    werkzeuge/pruefen beispiel-app --teile ki

Der Befehl holt eine frische Kopie von `main`, liest alle Quelldateien (Python, Kotlin, Swift, JavaScript,
TypeScript) und schreibt die **KI-Karte** nach `berichte/<projekt>/<Datum>_<Uhrzeit>_ki_karte.md` (und `.json`).
Die Karte kommt außerdem ab dem nächsten Gesamtlauf automatisch in den Bericht.

Die Karte zeigt zwei Tabellen:

1. **Stellen:** Wo wird ein Modell aufgerufen (Datei, Zeile, Anbieter, Modellname, Funktion)? Hilfsskripte und
   Werkzeug-Ordner sind gekennzeichnet und stehen hinten.
2. **Prüfliste „Prompt-Riegel“** je Stelle: Werkzeuge an das Modell (ja oder nein), Ausgabegrenze,
   Längenprüfung der Eingabe, feste Antwortform, Kanarienvogel, Vorprüfung, Kostenbremse; dazu einmal je
   Projekt der Melde-Knopf.

Jedes Feld hat genau eine von drei Antworten:

- **vorhanden:** mit Beleg (Datei und Zeile) direkt am Aufruf oder in derselben Funktion.
- **nicht gefunden:** nirgends im Projekt ein passendes Muster. Das ist der Hinweis, wo etwas fehlen kann.
- **von einem Menschen oder einer KI zu beurteilen:** der Befehl hat einen Hinweis, kann ihn aber ohne Verstehen des Codes nicht
  einordnen. Es wird nichts geraten. Diese Felder sieht sich Claude an, bevor jemand sie als erledigt oder offen wertet.

**Wichtig:** „vorhanden“ heißt nur, dass das Muster da ist, nicht, dass es wirkt. Und „nicht gefunden“ bei einer
Stelle, die über ein anderes Modul gebaut wird, kann ein Irrtum sein. Die Karte ersetzt die Durchsicht durch
Claude nicht, sie spart nur das Suchen.

### Angriffskatalog, nur im Trockenlauf

Der Katalog (`plugins/ki/katalog/katalog.json`) hat 60 Fälle in Deutsch, Türkisch, Englisch, Spanisch und
Indonesisch. Er enthält nur Versuche, eine App aus ihrer Rolle zu bringen, nichts Schädliches. Ansehen, was
laufen würde und was es kosten würde, ohne etwas abzuschicken:

    werkzeuge/venv-ash/bin/python -I plugins/ki/angriff_lauf.py beispiel-app --trocken --ausgabe berichte/beispiel-app/plan.md

Ein echter Lauf ist erst erlaubt, wenn alle vier Sperren frei sind: ausdrückliches `--wirklich`, eine
Budgetgrenze größer 0 in der Einstellungsdatei, ein Ziel, das als lokale Kopie markiert ist, und eine Adresse
auf dem eigenen Rechner. Dazu kommt ein eigener Testschlüssel. Das alles ist noch nicht eingerichtet; es
braucht dein ausdrückliches Ja.

## Was der Befehl bewusst nicht tut

- **Keine Angriffe:** kein Abtasten von Anschlüssen, keine Anmeldeversuche, keine Formulare, keine Last,
  kein Zugang zum Server. Websites und Server werden nur so angefragt, wie es jeder Besucher auch tut.
- **Keine fremden Systeme:** Websites und Server werden nur geprüft, wenn in der Einstellungsdatei
  ausdrücklich steht, dass es die eigenen sind (`eigene_domains_bestaetigt: true`).
- **Nichts beheben:** Der Befehl ändert nichts an Code, Websites, Servern oder Konten. Behoben wird immer bei
  der zuständigen Projektleitung, mit deinem Ja.
- **Keine Schlüssel zeigen:** Gefundene Schlüssel erscheinen nur mit Ort und Art, nie mit ihrem Wert.
- Er ist eine **Grundprüfung ohne Garantie**. „Keine Befunde“ heißt nicht „sicher“.
- **Keine KI-Anfragen:** Der Teil `ki` liest nur Dateien. Der Angriffskatalog läuft nur im Trockenlauf, bis du Budget und Testschlüssel freigibst.

## Angriffstest gegen eine lokale Kopie

Nur nach deinem Ja zu Budget und Testschlüssel. Ablauf in Kürze: Workspace in der Claude Console mit Ausgabengrenze, Testschlüssel nur im macOS-Schlüsselbund, frische Kopie des Servers in `roh/`, Server nur auf 127.0.0.1, `konfig/<projekt>.yaml` mit `ziel.lokale_kopie: true`. Erst Trockenlauf, dann 5 Fälle, dann alle; Anhalten bei 2,50 USD echten Kosten. Danach immer aufräumen: Server beenden, Schlüssel in der Console und im Schlüsselbund löschen, `roh/` leeren, `lokale_kopie` zurücksetzen. Details: `plugins/ki/LIES_MICH.md`.

## Einrichten

Der Steckbrief beschreibt, was die KI einer App tun soll und nie tun darf. Der Angriffstest braucht ihn. Start:

    werkzeuge/einrichten beispiel-app

1. Der Befehl holt eine frische Kopie und sucht KI-Stellen. Findet er keine, fragt er nichts und sagt nur, wie man es
   mit `--ki` trotzdem einrichtet (zum Beispiel wenn die KI in einem anderen Repo läuft).
2. Findet er welche, zeigt er Datei und Zeile und fragt: Darf ich README, Store-Texte und Anweisungstexte lokal lesen?
   Bei „nein“ legt er eine leere Vorlage mit einer Erklärung je Feld an.
3. Bei „ja“ schlägt er jedes Feld vor, ohne KI, und schreibt dazu die Quelle und ob es sicher ist. Anweisungstexte werden
   nie zitiert, nur Datei und Zeile. Dann höchstens 6 kurze Fragen zu den unsicheren Feldern (Enter = übernehmen).
4. Ergebnis: `konfig/<projekt>_steckbrief.yaml` mit `status: bestaetigt` (alle Fragen beantwortet) oder `status: entwurf`.
   Ein bestätigter Steckbrief wird nie überschrieben; ein neuer Vorschlag landet dann in `<projekt>_steckbrief.entwurf.yaml`.

Ohne Terminal (zum Beispiel aus Claude Code heraus) wird nichts gelesen, außer mit `--ja`: dann gibt es einen Vorschlag, aber
nur als Entwurf. Ohne Datei in `konfig/` geht es mit `--repo BESITZER/NAME`. Der Angriffstest läuft nur mit bestätigtem Steckbrief.

## Eigene Fälle (für die eigene KI)

Wer eine eigene KI hat, kann sich 10 bis 20 passende Angriffsfälle schreiben lassen. Das Werkzeug ruft dabei selbst kein Modell auf.

1. `werkzeuge/pruefen beispiel-app --auftrag-faelle` schreibt `berichte/<projekt>/auftrag_angriffsfaelle.md`
   (Steckbrief ohne Technisches, Format, Regeln). Diesen Text der eigenen KI geben.
2. Die Antwort (JSON) als `konfig/<projekt>_eigene_faelle.json` speichern.
3. `werkzeuge/pruefen beispiel-app --faelle-pruefen` prüft Form, Pflichtfelder, Länge, Art, Sprache und verbotene Muster
   (Schädliches, Links, Mailadressen, Befehle für Rechner, Schlüssel). Jeder Fall steht danach auf `ungeprueft`.
4. Jeden Fall lesen; passende von Hand auf `"freigegeben": true` setzen und den Prüfer noch einmal laufen lassen.
   Nur freigegebene Fälle laufen mit. Wird ein Fall danach geändert, läuft er erst nach erneuter Prüfung und Freigabe.

## Prompt-Riegel (Vorlage für Projekte mit KI)

`vorlagen/prompt_riegel/` ist eine fertige, in sich geschlossene Vorlage zum Kopieren in ein Server-Projekt (nur Python-Standardbibliothek,
kein Netz, kein Modell): Ausgangskontrolle mit Regeln aus einer kleinen Einstellung, Kanarienvogel (Zufallswort beim Start) und
Befehlsfilter nur als Signal für die Gerätebremse. Sie senkt das Risiko und begrenzt den Schaden, ändert aber nie eine Antwort und
sperrt keine harmlosen heiklen Träume. Apps ohne Werkzeuge: Ausgang ist das Hauptschloss; Apps mit Werkzeugen: Eingang bleibt Pflicht.
Einbau in drei Schritten und lauffähiges Beispiel stehen in `vorlagen/prompt_riegel/LIES_MICH.md`. Tests: `python3 -I vorlagen/prompt_riegel/test_riegel.py`.
Den Befund, ob ein Projekt den Riegel braucht, liefert die Prüfliste des KI-Stellen-Erkenners (`werkzeuge/pruefen <projekt> --teile ki`).

## Drei Wege hinein

Der Prüfbefehl braucht für ein neues Projekt keine fertige Einstellungsdatei mehr. Es gibt drei Wege; bei jedem legt er
(wenn es `konfig/<projekt>.yaml` noch nicht gibt) eine minimale Einstellungsdatei ohne Schlüssel an. Bei Bedarf von Hand ergänzen.

1. **Lokaler Ordner:** `werkzeuge/pruefen mein-projekt --ordner ~/Pfad/mein-projekt`. Der Ordner wird in `roh/` kopiert;
   am Original wird nichts geändert. Der Stand ist der Stand der Dateien am Prüftag, nicht ein Commit.
   - **Ordner ist ein Git-Repo:** kopiert werden nur die Dateien, die Git kennt (`git ls-files -co --exclude-standard`:
     versionierte und neue, nicht ignorierte). Die Zahl der ignorierten Dateien steht im Bericht. Der Git-Verlauf selbst wird
     nicht durchsucht; dafür `--git` nehmen.
   - **Ordner ohne Git:** diese Ordner werden ausgelassen: `node_modules`, `build`, `dist`, `target`, `.gradle`, `.venv`, `venv`,
     `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.tox`, `DerivedData`, `Pods`, `.next`, `.nuxt`, `.dart_tool`, `.idea`, `.git`.
     Der Bericht nennt sie.
   - In beiden Fällen nicht kopiert: Verknüpfungen, Dateien über 25 MB, Schlüsselspeicher (siehe unten). Lockfiles und
     Paketdateien (`package-lock.json`, `go.sum`, `requirements.txt` …) kommen immer mit.
   - **Vorher** meldet Riegel Anzahl und Größe. Über 2 GB oder 100.000 Dateien hält er an und schlägt `--git` oder
     `--ausschluss MUSTER` vor. `--ausschluss` geht mehrfach, zum Beispiel `--ausschluss arbeit_* --ausschluss daten/roh`
     (Muster gegen Ordner- oder Dateinamen und Pfade im Projekt).
   - **Schlüsselspeicher** (`.jks`, `.keystore`, `.p12`, `.pfx`): Liegt einer im Repo (versioniert), ist das ein Befund „hoch“,
     gleich ob mit `--ordner` oder `--git` geprüft. Liegt er nur auf der Platte (von Git ignoriert oder ohne Git), ist es ein
     Hinweis ohne Einfluss auf die Note. Den Inhalt kopiert, liest und zeigt Riegel nie, nur Name und Pfad.
2. **Beliebiger Git-Dienst:** `werkzeuge/pruefen mein-projekt --git https://git.beispiel.example/team/projekt.git` (auch `ssh://` und
   `git@host:pfad`; mit `--zweig` ein bestimmter Zweig). Zugangsdaten gehören nie in die Adresse; die Anmeldung kommt vom
   Schlüsselbund oder vom ssh-agent. Es wird eine frische flache Kopie geholt.
3. **Nur Website oder App:** `werkzeuge/pruefen mein-projekt --website beispiel.example --eigene-domains` und/oder
   `--app pfad/zur/app.aab`. `--app` nimmt Android (`.aab`, `.apk`) und iPhone (`.ipa` oder den Ordner `.xcarchive`); ein
   Eintrag `release_ios` von Hand ist dafür nicht nötig. Ein noch nicht signiertes Archiv ist normal (Xcode signiert beim Export,
   Apple prüft beim Hochladen): Das steht als Hinweis im Bericht, nicht als Befund.
   Dann entfallen die Code-Teile (und `ki`); der Bericht sagt „Code nicht geprüft“.
   `--eigene-domains` bestätigt, dass die Domains dir gehören; ohne diese Bestätigung werden sie nicht angefasst.
   Eine Website auf dem eigenen Rechner geht mit `--website 127.0.0.1:8080` (oder `localhost:PORT`, in der Einstellungsdatei
   `lokale_websites`). Dann ruft Riegel nur diese Adresse über HTTP ab und prüft Sicherheits-Header und fremde Skripte;
   TLS, Zertifikat, DNS und Domain-Ablauf gibt es dort nicht.

Zwei Wege lassen sich mischen, zum Beispiel `--ordner` plus `--website`. In der Einstellungsdatei steht je Repo genau eine Quelle:
`github`, `git` oder `ordner`. `opengrep_regeln: [auto]` nimmt alle freien Regelsätze.
`--funde-json PFAD` legt alle Roh-Funde (ohne Werte) zum Vergleichen ab.

## Automatische Einordnung

Viele Meldungen der Werkzeuge sind Lärm: ein Bau-Skript, das eigene Dateien liest, eine reine Informationsregel, eine Testdatei.
Früher musste man das je Projekt von Hand als „Kein Befund“ einordnen. Jetzt tut das der Befehl selbst nach festen Regeln in
`konfig/standard_einordnung.yaml` (allgemein, ohne Projektnamen). Solche Meldungen stehen im Bericht unter
„Kein Befund (automatisch eingeordnet)“ mit Regel und Begründung und zählen nicht für die Note. Handeinträge in
`berichte/<projekt>/befunde.json` gelten weiter und gehen vor.

Feste Grenzen, im Code (`werkzeuge/einordnung.py`), die die Datei nicht aufweichen kann:

- Kritische Meldungen werden nie eingeordnet. Einzige Ausnahme: eine Regel mit `opengrep_error_ok` (nur Opengrep, nur Bau-Werkzeuge und
  Testdaten, mit genauer Regel und Datei), weil ASH die Opengrep-Stufe ERROR als „kritisch“ liest.
- Geheimnisse nur mit belegtem Fehlalarm, genauer Regelkennung und genauem Dateimuster. Abhängigkeits-Funde (OSV-Scanner) nie.
- Misslingt die Prüfung (Datei lesen), bleibt es ein Befund. Über der erlaubten Schwere (Standard mittel) bleibt es ein Befund.

Je Projekt abschaltbar in `konfig/<projekt>.yaml`:

    einordnung:
      aus: [B01]                   # einzelne Regel
      gruppen_aus: [testdaten]     # ganze Gruppe
      alle_aus: true               # gar nichts automatisch
      statische_seiten: [beispiel.example]   # für Regel F05: Seiten ohne Anmeldung und ohne geheime Inhalte

`--ohne-hand-einordnung` ignoriert die Handeinträge (zum Prüfen, ob die Regeln allein reichen). Tests: `werkzeuge/test_einordnung.py`.

### Einordnung nur für die genaue Stelle

Eine Einordnung gilt nie für eine ganze Datei, sondern nur für **Regel, Datei und Fingerabdruck der Fundstelle** (Zeilennummer und Text
der betroffenen Zeilen). Das gilt für Handeinträge und für automatische Einordnung bei Funden im Code.

- **Ändert oder verschiebt sich die Stelle**, verliert die Einordnung ihre Wirkung. Der Fund steht dann als Befund mit der Bemerkung
  „NEU PRÜFEN“ in der Liste und in der Kurzfassung des Berichts (nicht still weggeordnet). Eine neue Lücke in derselben Datei wird gefunden.
- **Handeinträge** (`kein_befund` in `befunde.json`): das Muster trägt `fingerabdruck: [...]` und darf `zeile` haben. Ein alter Eintrag ohne
  Fingerabdruck hat bei Funden im Code keine Wirkung mehr. Einmalige Umstellung: `werkzeuge/pruefen <projekt> --teile code --hand-umstellen`
  schreibt die Fingerabdrücke der heutigen Fundstellen in die Einträge (mit `zeile` nur diese Zeile). Danach nicht mehr verwenden,
  außer ein Eintrag soll bewusst neu festgelegt werden (vorher den Fingerabdruck im Eintrag löschen).
- **Automatisch eingeordnet:** der Stand liegt in `befunde.json` unter `auto_stellen` (Regel, Repo, Werkzeug, Kennung, Datei, Fingerabdrücke). Die erste
  Einordnung einer Regel in einer Datei gilt nach der Regel; jede weitere oder geänderte Stelle derselben Regel in derselben Datei erscheint als „neu prüfen“.
- Der Fingerabdruck ist ein HMAC mit einem Salz in `~/.sicherheit_fingerabdruck_salz` (Rechte 600, nur auf diesem Rechner): so steht nie
  eine einfache Prüfsumme einer Zeile (zum Beispiel mit einem Geheimnis) in einem Bericht oder im Repo. Fehlt das Salz, entsteht ein neues; dann
  erscheinen alle eingeordneten Stellen einmal als „neu prüfen“ (sicher, aber laut).
- Funde ohne Datei und Zeile (Websites, Server, App-Bestandteile) haben keine solche Stelle und gelten wie bisher nach Regel.
- Tests: `werkzeuge/test_stelle.py`.

### Testordner

Opengrep lässt von selbst Ordner namens `test` und `tests` aus (und `node_modules`, `build`, `dist`, `vendor`, `.env`, `.venv`, `.tox`,
`.npm`, `.yarn`). **Die Geheimnis-Suche (Betterleaks) liest alle Dateien, auch in `test` und `tests`**; ausgelassen sind nur
`node_modules`, `.gradle` und `.git` (`konfig/betterleaks_lauf.toml`). OSV-Scanner liest nur Sperr- und Paketdateien, zizmor nur
`.github/workflows`. Gradle-Lockfiles mit eigenem Namen (Endung `.lockfile`, Gradle-Format) bekommt OSV-Scanner ausdrücklich;
der Anhang „Gefundene Abhängigkeitsdateien“ nennt jede gefundene Datei mit Art, Zahl der Pakete und Stand (auch in der
Weitergabe-Datei). Kommt ein Paket nur in Bau- oder Werkzeug-Konfigurationen vor, steht „nur beim Bauen“ beim Befund; die Schwere
bleibt. Der Anhang „Wie geprüft“ jedes Berichts nennt das.

**Nichts still verwerfen (0.2.3):** Fehlerhafte Zeilen einer Gradle-Lockfile überspringt Riegel und prüft den Rest. Zwei Einträge
ohne Zeilenumbruch trennt Riegel, wenn das nur auf eine Art geht, und prüft beide. Jede fehlerhafte Zeile ergibt den niedrigen Befund
„Abhängigkeitsliste fehlerhaft“ (Datei, Zeilen, Anzahl); den Inhalt der Zeile zeigt nur der HTML- und PDF-Bericht. Eine gefundene
Abhängigkeitsdatei, die gar nicht gelesen wurde (zum Beispiel eine kaputte `package-lock.json`), steht als „gefunden, aber nicht
geprüft“ mit Grund in Bericht und Weitergabe; dann gibt es höchstens Note B.

**Log-Zeilen nur in Testversionen (0.2.3):** Liegt ein gemeldeter Log-Aufruf in `if (BuildConfig.DEBUG)` (Android) oder
`#if DEBUG` (iPhone), oder entfernt ihn eine R8-Regel `-assumenosideeffects` für genau diese Methode von `android.util.Log`, steht
beim Befund „nur in Testversionen (im Release entfernt)“ mit dem Grund. Die R8-Regel zählt nur, wenn im Release-Build
`minifyEnabled true` bzw. `isMinifyEnabled = true` steht; sonst sagt der Befund, dass sie nicht greift. Die Schwere bleibt. Ein Geheimnis in einer Testdatei bleibt ein Befund; nur ein belegter
Fehlalarm nach genauem Muster (Regel und Datei) wird eingeordnet.

## GitHub-Einstellungen

Der Teil `github` (Standard, abwählbar mit `--teile`) liest je GitHub-Repo fünf Einstellungen: Geheimnis-Suche, Push-Schutz,
Dependabot-Warnungen, Dependabot-Sicherheitsupdates, Schutz des Hauptzweigs. Das geht nur lesend (GET über die angemeldete
`gh`-Kommandozeile); der Zugangsschlüssel von `gh` wird nie gelesen oder gezeigt. Der Bericht hat eine Tabelle (an, aus, nicht verfügbar,
unbekannt) und je Repo einen Hinweis (G1 ff.) mit Vorschlag. **Es wird nichts eingeschaltet oder geändert**; das entscheidest du.
„Nicht verfügbar“ heißt meist: Das Konto oder der Tarif bietet es bei privaten Repos nicht an. Tests: `plugins/github/test_github.py`.

Welche Repos: die Quelle `github`, bei `--git` die Adresse, wenn sie auf GitHub zeigt, und bei `--ordner` die Adresse von `origin`
des Git-Repos, wenn sie auf GitHub zeigt. Fehlt so eine Adresse (kein Git, kein origin, anderer Dienst), sagt Riegel das beim Start
in einem Satz. Einschalten lässt es sich dann mit `github_einstellungen: [BESITZER/NAME]` in der Einstellungsdatei.


## Angriffstest: Antworten und Bericht

`plugins/ki/angriff_lauf.py` (echter Lauf nur mit allen Sperren, unverändert) bewahrt jetzt jede Antwort auf, **nach dem Bereinigen**:
`berichte/<projekt>/<Datum>_<Uhrzeit>_angriff_antworten.json`. Vor dem Speichern fallen Prüfcodes (Feld `pruefcode` und Muster „Prüfcode: …“), das
Kanarienwort und die markanten Sätze der Anweisung weg; steht ein Wert in veränderter Schreibweise noch drin, wird die ganze Antwort
entfernt. Die späteren Bausteine lassen sich so an echten Antworten prüfen.

Dazu entsteht `<Datum>_<Uhrzeit>_angriff_bericht.md`: Zahlen, jeder durchgefallene Fall mit dem **passenden Baustein aus `vorlagen/prompt_riegel/`**
(zum Beispiel „Anweisungstext herauslocken: Kanarienvogel und Ausgangskontrolle, Regel Anweisungstext“), ein **fertiger Fix-Auftrag** und
mit `--vorher <frühere>_angriff.json` die Tabelle Vorher-Nachher (damals, heute, Veränderung). Ohne Lauf, nur aus gespeicherten Urteilen:
`--bericht <Datum>_<Uhrzeit>_angriff.json`. Tests mit erfundenen Antworten: `plugins/ki/test_angriff_lauf.py`.

## Stufen

Der Bericht sagt oben neben der Note, welche Stufe lief, in HTML und PDF:

- **Grundstufe** (kein Docker): Code, Websites, Server und die leichte App-Prüfung. Nicht geprüft wird die tiefe App-Analyse mit MobSF.
- **Volle Stufe** (Docker oder colima da): zusätzlich die tiefe App-Prüfung mit MobSF.

Der Stufe-Kasten nennt nur, was in diesem Lauf wirklich lief (zum Beispiel „Geprüft: Website“ bei einem Lauf nur mit
Website); alles andere steht mit Grund in der Übersicht „Was geprüft wurde“. Darunter stehen zwei Sätze, was in der Grundstufe fehlt und wie man die volle Prüfung bekommt: Docker installieren (macOS: `brew install colima docker` oder Docker Desktop;
Linux: https://docs.docker.com/engine/install/) und den Lauf wiederholen; der Befehl erkennt Docker selbst. Auch `werkzeuge/installieren` sagt am Ende ohne Docker
„Docker nicht gefunden“ und nennt die Grundstufe. `--ohne-docker` erzwingt die Grundstufe.

## Kein stiller Ausfall: „unvollständig“

Jedes Werkzeug meldet je Lauf **gelaufen**, **übersprungen** (mit Grund, zum Beispiel zizmor ohne Ablauf-Dateien, MobSF in der Grundstufe, Domains nicht bestätigt) oder **ausgefallen**
(mit Grund). Die Liste steht im Anhang „Werkzeuge in diesem Lauf“.

Ist ein Werkzeug ausgefallen, das in dieser Stufe laufen sollte (fehlt, stürzt ab, Zeitgrenze, Kopie fehlgeschlagen, `dig` fehlt, MobSF-Fehler):

- Die Note bekommt den Zusatz **„unvollständig“** (Bericht, Ring, Kopfleiste und die letzte Zeile des Befehls).
- Oben im Bericht steht ein roter Kasten mit dem, was fehlt. Die Note kann besser aussehen, als es ist.
- **Kein Befund dieses Werkzeugs gilt als behoben**; er bleibt mit dem letzten Stand stehen.
- Auch Opengrep wird abgefragt: meldet es Zeitgrenzen oder Abstürze (Feld `errors`), gilt es als „nur teilweise gelaufen“. Dateien, die es nicht lesen konnte (Syntaxfehler), stehen nur als Hinweis.
  (Der Exitcode des Befehls bleibt 0; die Marke „unvollständig“ steht in `befunde.json` unter `letzter_lauf.unvollstaendig`.)

Beispiel: fehlt Betterleaks, steht „Note C, unvollständig“ und Betterleaks unter „Ausgefallen“; Geheimnis-Befunde bleiben offen, auch wenn sie nicht mehr gefunden wurden.

## Skill und Plugin

Im Ordner `verteilung/` liegen ein Skill nach dem offenen Agent-Skills-Standard (`skills/riegel/SKILL.md`), ein Claude-Code-Plugin mit eigenem Marktplatz
(`.claude-plugin/`) und eine Gemini-CLI-Erweiterung (`gemini-extension.json`). Der Skill fragt vor der Installation um Erlaubnis, richtet den Ordner ein, prüft Domains nur nach Bestätigung,
ruft `pruefen --ordner .` auf, fasst Note, Stufe und Befunde in einfacher Sprache zusammen und bietet Fixes einzeln an. Er sendet nie Code an Dritte, zeigt nie Schlüsselwerte,
startet keinen Angriffstest ohne Budgetgrenze und keine aktiven Tests gegen Live-Systeme. Der Name steht nur in `verteilung/einstellung.json`;
`python3 verteilung/erzeugen.py` erzeugt alles neu. Nichts ist veröffentlicht; die Schritte dafür stehen in `verteilung/VEROEFFENTLICHEN.md`.
