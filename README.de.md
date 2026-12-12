<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dunkel.svg">
    <img src="assets/logo.svg" alt="" width="64" height="64" align="absmiddle">
  </picture>
  Riegel
</h1>

**Eine Sicherheitsprüfung für deine eigene App oder dein Repo, mit einem Befehl.** Gebaut für meine eigenen Apps und geteilt für alle, die mit KI-Programmierhelfern bauen. Nur für eigene Systeme verwenden. Version 0.2.6, siehe [CHANGELOG.md](CHANGELOG.md). English version: [README.md](README.md).

<a href="beispiel/bericht/Beispielbericht.pdf"><img src="beispiel/bericht/Beispielbericht_Seite1.png" width="760" alt="Erste Seite des Beispielberichts"></a>

*Der Beispielbericht (erfundene App, siehe `beispiel/`; [PDF](beispiel/bericht/Beispielbericht.pdf), [HTML](beispiel/bericht/Beispielbericht.html)).
Den Bericht gibt es auf Deutsch und Englisch (`--sprache de` oder `--sprache en`).*

## Was es tut

Du zeigst auf einen Ordner, eine Git-Adresse, eine Website oder eine App-Datei. Das Werkzeug startet freie Programme in festen,
mit Prüfsumme geprüften Versionen, führt die Ergebnisse zusammen und schreibt einen Bericht mit Note (A bis E), Erklärung in einfacher
Sprache und einem Auftrag zum Beheben je Befund. Die Prüfung selbst braucht **keine KI und keine bezahlte Schnittstelle**.

- **Code:** Geheimnisse in Dateien und Verlauf (Betterleaks), bekannte Lücken in Bibliotheken (OSV-Scanner), Probleme in GitHub-Actions
  (zizmor), Code-Muster (Opengrep), verdächtige Pakete (GuardDog), über ASH; Dockerfiles (hadolint), wenn es welche gibt.
- **Websites und Server:** nur passiv (Header, Zertifikat, DNS, TLS), erst nach deiner Bestätigung, dass die Domain dir gehört.
- **Apps:** Android-Bundle und iOS-App, leichte Prüfung ohne Docker; tiefe Analyse mit MobSF, wenn Docker da ist.
- **KI-Funktionen:** findet Stellen, an denen dein Code ein Sprachmodell aufruft, prüft Grenzen und liefert Vorlagen
  (`vorlagen/prompt_riegel/`) und einen Angriffskatalog (`plugins/ki/katalog/`) für Tests gegen den eigenen KI-Server, lokal.
- **Ehrlicher Bericht:** Er nennt die Stufe (Grund- oder volle Stufe), welches Werkzeug ausgefallen oder übersprungen wurde, und nennt
  nie einen Befund behoben, wenn das zuständige Werkzeug nicht gelaufen ist.

Es führt keine Angriffe aus, prüft keine fremden Systeme und gibt nie den Wert eines Geheimnisses aus.

## Wie alles zusammenhängt

```mermaid
flowchart TD
    Q["Dein Code, deine Website, deine App"] --> R["Riegel"]
    R --> W["Die Werkzeuge: Betterleaks, OSV-Scanner, zizmor,<br>Opengrep, GuardDog, hadolint, testssl.sh, MobSF"]
    W --> E["Einordnung und Note"]
    E --> B["Bericht mit Fix-Auftrag je Befund"]
    B --> F["Du oder deine KI behebst"]
    F -- "Riegel erneut" --> R
    E -- "das zuständige Werkzeug lief und findet es nicht mehr" --> OK["„behoben“ bestätigt"]
```

## Zwei Stufen

Die **Grundstufe** braucht kein Docker: Code, Website, Server und eine leichte App-Prüfung. Die **volle Stufe** läuft mit Docker und
nimmt die tiefe App-Analyse mit MobSF dazu. Der Bericht und die Plakette sagen immer, welche Stufe lief.

## Die Werkzeuge auf einen Blick

| Werkzeug | Was es prüft | Lizenz | Link |
|---|---|---|---|
| Betterleaks | Geheimnisse in Dateien und im Git-Verlauf | MIT | [github.com/betterleaks/betterleaks](https://github.com/betterleaks/betterleaks) |
| OSV-Scanner | bekannte Lücken in Abhängigkeiten | Apache-2.0 | [github.com/google/osv-scanner](https://github.com/google/osv-scanner) |
| zizmor | Probleme in GitHub-Actions-Abläufen | MIT | [github.com/zizmorcore/zizmor](https://github.com/zizmorcore/zizmor) |
| Opengrep | riskante Code-Muster | LGPL-2.1 | [github.com/opengrep/opengrep](https://github.com/opengrep/opengrep) |
| Regelsätze für Opengrep | patched-codes (MIT, Apache-2.0), mobsfscan (LGPL-3.0), njsscan (LGPL-3.0); feste Commits | siehe links | [THIRD_PARTY.md](THIRD_PARTY.md#rule-sets-for-opengrep-not-shipped) |
| GuardDog | Schadpakete unter deinen Abhängigkeiten | Apache-2.0 | [github.com/DataDog/guarddog](https://github.com/DataDog/guarddog) |
| hadolint | Dockerfiles (nur wenn es welche gibt) | GPL-3.0 | [github.com/hadolint/hadolint](https://github.com/hadolint/hadolint) |
| testssl.sh | TLS der eigenen Website oder des eigenen Servers, passiv | GPL-2.0 | [github.com/testssl/testssl.sh](https://github.com/testssl/testssl.sh) |
| MobSF | tiefe App-Analyse für Android und iOS (volle Stufe) | GPL-3.0 | [github.com/MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) |

Versionen, Prüfsummen und Einzelheiten: [THIRD_PARTY.md](THIRD_PARTY.md).

## Was Riegel nicht kann

- Es findet nur, wofür seine Werkzeuge Regeln haben. Logikfehler und fehlende Rechteprüfungen auf deinem Server sieht es nicht.
- Es ist kein echter Angriffstest: keine Exploits, kein Portscan, keine Anmeldeversuche.
- Es ist eine Grundprüfung ohne Garantie. Es gibt kein Zertifikat, und eine gute Note heißt nicht, dass deine App sicher ist.
- Es prüft keine fremden Systeme. Nutze es nur für das, was dir gehört.
- Der KI-Teil sucht nur Muster. Ob ein Prompt hält, muss ein Mensch oder eine KI im Code nachlesen.
- Für Dart und Flutter gibt es keinen freien Regelsatz; der Dart-Code wird nur auf Geheimnisse und Abhängigkeiten geprüft (`pubspec.lock`).

## So sieht der Bericht aus

Sechs Beispielberichte der erfundenen App, je einer für eine Art, das Werkzeug zu starten, jeweils als HTML, PDF und Bild der
ersten Seite, auf Deutsch und Englisch: [`beispiel/galerie/`](beispiel/galerie/LIES_MICH.md).

| Beispiel | Was es zeigt |
|---|---|
| [1 Ordner, mit Docker](beispiel/galerie/1-ordner-mit-docker/bericht.pdf) | die volle Stufe |
| [2 Ordner, ohne Docker](beispiel/galerie/2-ordner-ohne-docker/bericht.pdf) | die Grundstufe |
| [3 Git-Adresse](beispiel/galerie/3-git-adresse/bericht.pdf) | eine Git-Adresse auf dem eigenen Rechner; der GitHub-Teil nutzt eine deutlich gekennzeichnete erfundene Antwort |
| [4 nur Website](beispiel/galerie/4-nur-website/bericht.pdf) | eine kleine Seite auf 127.0.0.1, ohne Code |
| [5 nur App](beispiel/galerie/5-nur-app/bericht.pdf) | ein erfundenes iPhone-Archiv (nichts gebaut), ohne Code |
| [6 mit Ausfall](beispiel/galerie/6-mit-ausfall/bericht.pdf) | Note mit „unvollständig“, keine Plakette |

Jeder Bericht beginnt mit Note, Stufe, der Übersicht „Was geprüft wurde“ (13 Bereiche, je Bereich geprüft, nicht geprüft mit Grund
oder nicht vorhanden) und den Kosten am schlimmsten Tag bei KI-Funktionen. Jeder Befund hat Erklärung, Lösung und einen
Fix-Auftrag zum Kopieren. Neben dem Bericht liegt eine Liste zum Abhaken für die Arbeit ohne KI: die offenen Befunde, die schwersten
zuerst, je Punkt Was tun, Aufwand und Ort ([Beispiel: `SICHERHEIT_AUFGABEN.md`](beispiel/galerie/1-ordner-mit-docker/SICHERHEIT_AUFGABEN.md)).
Bewusst akzeptierte Befunde (`--akzeptieren`) stehen getrennt und zählen nicht zur Note. Mit `--plakette`
gibt es eine freiwillige Plakette; was sie sagt und was nicht: [PLAKETTE.md](PLAKETTE.md).

## Einrichten und starten

Braucht Python 3.10 oder neuer (mit venv) und Git. macOS und Linux (arm64, x86_64); unter Windows über WSL2.
Getestet mit Python 3.13, 3.14 und 3.15. Ist kein Python 3.10 bis 3.13 da, lädt der Installer ein festes Python 3.13
(python-build-standalone, mit SHA-256 geprüft, etwa 25 MB Download) in seinen eigenen Ordner, nur für die Prüfprogramme,
weil es GuardDog für 3.14 und neuer noch nicht als fertiges Paket gibt. Systemweit wird nichts installiert.

    git clone https://github.com/al62to/riegel
    cd riegel
    werkzeuge/installieren                       # ein Befehl, ohne sudo, alles in ~/.sicherheit-werkzeug
    werkzeuge/pruefen mein-projekt --ordner ~/code/meine-app

**Windows (WSL2).** Riegel läuft unter Windows nur in WSL2 (Linux unter Windows):

1. In PowerShell: `wsl --install -d Ubuntu`, dann den PC neu starten.
2. Im Ubuntu-Fenster: `sudo apt update && sudo apt install python3-venv git dnsutils bsdextrautils openssl`
   (ein frisches WSL-Ubuntu hat kein `python3-venv`).
3. Projekte im Linux-Bereich (`~/code/`) ablegen, nicht unter `/mnt/c/` (viel langsamer).
4. Danach genau wie oben einrichten und prüfen.
5. Die volle Stufe (MobSF) braucht Docker Desktop mit WSL2. Die iPhone-Teile brauchen Xcode und gehen nur am Mac.

Ehrlich dazu: Ein echtes WSL2 ist noch nicht getestet. Der Linux-Weg ist am Mac in frischen Ubuntu-Behältern (arm64 und x86_64)
ohne Änderung gelaufen, mehr nicht.

Zum Ausprobieren zuerst die absichtlich unsichere Beispiel-App: `werkzeuge/pruefen beispiel-app --ordner beispiel/app`.
Der Bericht liegt in `berichte/<name>/` (HTML immer, PDF mit Chrome oder Chromium). Ohne `--sprache` folgt er der Sprache des
Systems (beginnt sie mit `de`, Deutsch, sonst Englisch). Eine längere Anleitung steht in [`werkzeuge/ANLEITUNG.md`](werkzeuge/ANLEITUNG.md),
eine kurze englische in [`werkzeuge/GUIDE.md`](werkzeuge/GUIDE.md). Entfernen: `werkzeuge/deinstallieren`.

## In KI-Werkzeugen benutzen

Das Repo ist auch ein Claude-Code-Plugin mit eigenem Marktplatz, ein Agent Skill (offener Standard, `skills/riegel/SKILL.md`) und
eine Gemini-CLI-Erweiterung. Der Skill ruft nur den Befehl auf, liest den Bericht und hilft beim Beheben.

    /plugin marketplace add al62to/riegel
    /plugin install riegel@riegel-tools

Danach einfach in eigenen Worten fragen, zum Beispiel „Ist meine App sicher? Bitte prüf sie.“ Beim ersten Mal fragt der Skill,
bevor er die Prüfprogramme installiert (etwa 900 MB, gemessen; ohne sudo). Aus einem lokalen Klon den Marktplatz mit dem Ordnerpfad
hinzufügen: `claude plugin marketplace add ~/code/riegel`.

Gemini CLI, noch nicht getestet: die Erweiterung lässt sich so installieren

    gemini extensions install https://github.com/al62to/riegel

und Gemini zeigt den Skill an. Eine Prüfung über Gemini ging nicht: Google hat die Gemini CLI im Dezember 2026 mit einem
privaten Google-Konto abgelehnt („no longer supported“).

Getestet mit Claude Code an der Beispiel-App und an einem meiner eigenen Projekte (Dezember 2026). Getestet auf Deutsch; englische Antworten der KI wurden noch nicht beobachtet.

## Lizenz

Frei für die private Nutzung, für Einzelne und kleine Teams (weniger als 10 Personen und unter 500.000 US-Dollar Umsatz,
verbundene Firmen mitgezählt). Firmen und Gewerbetreibende mit Sitz in Österreich und alle größeren
Firmen: bitte meldet euch (siehe
[LICENSING.md](LICENSING.md)). Verbindlich sind `LICENSE` (PolyForm Noncommercial 1.0.0) und `LICENSE-ADDITIONAL.md` auf
Englisch; eine Lesefassung auf Deutsch steht in [LIZENZ_LESEFASSUNG.md](LIZENZ_LESEFASSUNG.md). Copyright 2026 Ali Tonc.

## Andere Werkzeuge und Lizenzen

Die Prüfprogramme liegen **nicht** in diesem Repo; sie werden bei der Einrichtung von ihren eigenen Projekten geholt und als
eigene Programme unverändert aufgerufen. Opengrep (LGPL-2.1), testssl.sh (GPL-2.0), hadolint (GPL-3.0) und MobSF (GPL-3.0) werden nur so benutzt.
Opengrep läuft nur mit freien Regelsätzen (MIT, Apache-2.0, LGPL-3.0); die Semgrep-Regeln werden nicht mehr genutzt. Die ganze Tabelle mit Versionen, Links und Regelsätzen
steht in [THIRD_PARTY.md](THIRD_PARTY.md).
Das Logo (`assets/`) ist mein eigenes Zeichen; die Lizenz gibt daran keine Markenrechte. Die unveränderte Plakette, die Riegel erzeugt, darfst du in deinem Projekt zeigen; die Regeln stehen in `NOTICE`.

## Danke

Riegel setzt nur die Arbeit anderer zusammen. Danke an
[ASH (Automated Security Helper)](https://github.com/awslabs/automated-security-helper),
[Betterleaks](https://github.com/betterleaks/betterleaks), [OSV-Scanner](https://github.com/google/osv-scanner),
[zizmor](https://github.com/zizmorcore/zizmor), [Opengrep](https://github.com/opengrep/opengrep),
[GuardDog](https://github.com/DataDog/guarddog), [hadolint](https://github.com/hadolint/hadolint), [testssl.sh](https://github.com/testssl/testssl.sh) und
[MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF).

## Aufbau

`werkzeuge/` Befehl und Einrichtung · `plugins/` Prüfungen (Code, Außen, App, KI, GitHub, Berichtsvorlage) · `vorlagen/` Vorlagen für den
eigenen KI-Server · `konfig/` Regeln und eine Beispiel-Einstellung · `verteilung/` Erzeuger für Skill, Plugin und Erweiterung ·
`beispiel/` die absichtlich unsichere Beispiel-App und ihr Bericht. Tests: `werkzeuge/alle_tests.sh`.

## Autor

Ali Tonc. Beiträge sind als Issues und Pull-Requests willkommen; es gibt kein Supportversprechen. Wie du beiträgst (mit
`git commit -s`): [CONTRIBUTING.md](CONTRIBUTING.md). Eine Lücke in Riegel selbst bitte privat melden, siehe [SECURITY.md](SECURITY.md).
