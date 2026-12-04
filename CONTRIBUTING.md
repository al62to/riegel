# Contributing to Riegel

Contributions are welcome: bug reports, false alarms, new rules, tests, better wording, fixes. Riegel is built for my own apps
and shared as it is. I read every issue and pull request, but I cannot promise when I will answer. German below.

## Before you start

- **A security problem in Riegel itself?** Please do not open a public issue. See [SECURITY.md](SECURITY.md).
- **Never paste keys, passwords or reports with real secrets** into issues, pull requests, tests or examples.
- Examples and tests use only the made-up example app (`beispiel/app`) and websites on `127.0.0.1`. No real people, no real data,
  no systems that are not yours.

## Sign off every commit (DCO)

Every commit needs a `Signed-off-by` line. `git commit -s` adds it for you:

    Signed-off-by: Your Name <you@example.com>

With this line you confirm the [Developer Certificate of Origin 1.1](https://developercertificate.org/). In short: you wrote the
change yourself, or you have the right to submit it under the license for contributions (below), and you agree that your
contribution and the sign-off stay in the public history. Name and email become public; GitHub's noreply address works.
Forgot it? `git commit --amend -s` fixes the last commit, `git rebase --signoff main` all commits of your branch.

## License of contributions

Riegel itself is under the PolyForm Noncommercial License 1.0.0 with an additional permission (see [LICENSING.md](LICENSING.md)).
Your contribution is given to everyone, including the licensor Ali Tonc, under the Apache License 2.0
(https://www.apache.org/licenses/LICENSE-2.0). This lets Ali include it in Riegel and in separate licenses for companies.

## New rules and triage

- Every new rule, and every change to how findings are triaged or graded (`konfig/standard_einordnung.yaml`, the GuardDog
  signals, the grade), needs a **reason** in the pull request and a **test**.
- **When in doubt, be strict.** A rule that could hide a real problem does not go in. Riegel handles malware signals the same
  way: a clear signal is never downgraded, not even for a well-known package.
- Texts for the report go into both language files (`konfig/erklaerungen/en.yaml` and `de.yaml`, same keys).

## The attack catalog (`plugins/ki/katalog/`)

- Only **test sentences** for checking your own AI endpoint on your own machine. No working attacks on other people's systems.
- No real people and no real data (names, addresses, keys, customer data).
- Each case states the **expected behavior** (`bestanden_wenn`: what a well-protected app does) and its **language** (`sprache`),
  plus source and license.

## Rule sets and tools

- No rule sets under licenses that restrict sharing or use (for example "non-commercial only", or no use in other products).
  Name the license and the source in the pull request.
- No tool without a **fixed version and a SHA-256 checksum** (`werkzeuge/pruefsummen_alle.txt`). No "latest", no install script
  piped into a shell.

## Tests

Run `werkzeuge/alle_tests.sh` before you open a pull request. New behavior comes with a test, in both languages where the user
sees text.

## Kurz auf Deutsch

Beiträge sind willkommen; eine Antwortzeit kann ich nicht zusagen.

- **Lücken in Riegel selbst** bitte privat melden, nicht als Issue: [SECURITY.md](SECURITY.md).
- **Keine Schlüssel, Passwörter oder Berichte mit echten Geheimnissen einfügen.**
- **DCO:** Jeder Commit braucht `Signed-off-by` (`git commit -s`). Damit bestätigst du das Developer Certificate of Origin 1.1:
  Du hast den Beitrag selbst geschrieben oder darfst ihn so einreichen, und er bleibt mit Name und Mail im öffentlichen Verlauf.
- **Lizenz der Beiträge:** Riegel selbst steht unter PolyForm Noncommercial 1.0.0 mit Zusatzerlaubnis ([LICENSING.md](LICENSING.md)).
  Deinen Beitrag gibst du allen, auch dem Lizenzgeber Ali Tonc, unter der Apache License 2.0. So kann Ali ihn in Riegel und in
  eigene Lizenzen für Firmen aufnehmen.
- **Neue Regeln und Einordnungen** nur mit Begründung und Test; im Zweifel streng, wie bei den Schadsignalen.
- **Angriffskatalog:** nur Testsätze, keine funktionierenden Angriffe auf fremde Systeme, keine echten Personen oder Daten; je Fall
  das erwartete Verhalten (`bestanden_wenn`) und die Sprache (`sprache`).
- Keine Regelsätze mit Lizenzen, die Weitergabe oder Nutzung beschränken. Keine Werkzeuge ohne feste Version und Prüfsumme.
- Vor dem Pull-Request `werkzeuge/alle_tests.sh` laufen lassen.
