<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dunkel.svg">
    <img src="assets/logo.svg" alt="" width="64" height="64" align="absmiddle">
  </picture>
  Riegel
</h1>

**A security check for your own app or repo, in one command.** Built for my own apps and shared for anyone who builds with AI coding agents. Use it only on systems you own. Version 0.2.6, see [CHANGELOG.md](CHANGELOG.md). German version: [README.de.md](README.de.md).

<a href="beispiel/bericht/Beispielbericht.en.pdf"><img src="beispiel/bericht/Beispielbericht_Seite1.en.png" width="760" alt="First page of the example report"></a>

*The example report (made-up app, see `beispiel/`; [PDF](beispiel/bericht/Beispielbericht.en.pdf), [HTML](beispiel/bericht/Beispielbericht.en.html)).
The report comes in English and German (`--sprache en` or `--sprache de`).*

## What it does

You point it at a folder, a Git URL, a website or an app file. It runs free tools with fixed, checksum-verified versions,
merges the results, and writes a report with a grade (A to E), plain-language explanations and a fix prompt for every finding.
The check itself uses **no AI and no paid service**.

- **Code:** secrets in files and history (Betterleaks), known vulnerabilities in dependencies (OSV-Scanner), GitHub Actions problems
  (zizmor), code patterns (Opengrep), suspicious packages (GuardDog), via ASH; Dockerfiles (hadolint), if there are any.
- **Websites and servers:** passive only (headers, certificate, DNS, TLS). Runs only after you confirm the domain is yours.
- **Apps:** Android bundle and iOS app, a light check without Docker; deep analysis with MobSF if Docker is installed.
- **AI features:** finds where your code calls a language model, checks limits, and ships templates (`vorlagen/prompt_riegel/`)
  and an attack catalog (`plugins/ki/katalog/`) for testing your own AI endpoint locally.
- **Honest report:** it says which level ran (basic or full), which tool failed or was skipped, and never calls a finding fixed if the
  responsible tool did not run.

It does not run exploits, does not scan other people's systems, and never prints the value of a secret.

## How it fits together

```mermaid
flowchart TD
    Q["Your code, your website, your app"] --> R["Riegel"]
    R --> W["The tools: Betterleaks, OSV-Scanner, zizmor,<br>Opengrep, GuardDog, hadolint, testssl.sh, MobSF"]
    W --> E["Triage and grade"]
    E --> B["Report with a fix prompt for each finding"]
    B --> F["You or your AI fix it"]
    F -- "run Riegel again" --> R
    E -- "the responsible tool ran and no longer finds it" --> OK["Confirmed as fixed"]
```

## Two levels

The **basic level** needs no Docker: code, website, server and a light app check. The **full level** runs with Docker and adds
the deep app analysis with MobSF. The report and the badge always say which level ran.

## The tools at a glance

| Tool | What it checks | License | Link |
|---|---|---|---|
| Betterleaks | secrets in files and Git history | MIT | [github.com/betterleaks/betterleaks](https://github.com/betterleaks/betterleaks) |
| OSV-Scanner | known vulnerabilities in dependencies | Apache-2.0 | [github.com/google/osv-scanner](https://github.com/google/osv-scanner) |
| zizmor | problems in GitHub Actions workflows | MIT | [github.com/zizmorcore/zizmor](https://github.com/zizmorcore/zizmor) |
| Opengrep | risky code patterns | LGPL-2.1 | [github.com/opengrep/opengrep](https://github.com/opengrep/opengrep) |
| Rule sets for Opengrep | patched-codes (MIT, Apache-2.0), mobsfscan (LGPL-3.0), njsscan (LGPL-3.0); fixed commits | see left | [THIRD_PARTY.md](THIRD_PARTY.md#rule-sets-for-opengrep-not-shipped) |
| GuardDog | malicious packages among your dependencies | Apache-2.0 | [github.com/DataDog/guarddog](https://github.com/DataDog/guarddog) |
| hadolint | Dockerfiles (only if there are any) | GPL-3.0 | [github.com/hadolint/hadolint](https://github.com/hadolint/hadolint) |
| testssl.sh | TLS of your own website or server, passive | GPL-2.0 | [github.com/testssl/testssl.sh](https://github.com/testssl/testssl.sh) |
| MobSF | deep Android and iOS app analysis (full level) | GPL-3.0 | [github.com/MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) |

Versions, checksums and details: [THIRD_PARTY.md](THIRD_PARTY.md).

## What Riegel cannot do

- It finds only what its tools have rules for. Logic errors and missing permission checks on your server stay invisible.
- It is not a real attack test (penetration test): no exploits, no port scans, no login attempts.
- It is a basic check with no guarantee. It gives no certificate, and a good grade does not mean your app is secure.
- It does not check other people's systems. Use it only on what you own.
- The AI part only looks for patterns. Only a person or an AI reading the code can judge whether a prompt holds up.
- There is no free rule set for Dart and Flutter, so Dart code is only checked for secrets and dependencies (`pubspec.lock`).

## What the report looks like

Six example reports of the made-up app, one per way of running the check, each as HTML, PDF and an image of the first page, in
English and German: [`beispiel/galerie/`](beispiel/galerie/LIES_MICH.md).

| Example | What it shows |
|---|---|
| [1 folder, with Docker](beispiel/galerie/1-ordner-mit-docker/bericht.en.pdf) | the full level |
| [2 folder, without Docker](beispiel/galerie/2-ordner-ohne-docker/bericht.en.pdf) | the basic level |
| [3 Git URL](beispiel/galerie/3-git-adresse/bericht.en.pdf) | a local Git URL; the GitHub settings part uses a clearly marked made-up answer |
| [4 website only](beispiel/galerie/4-nur-website/bericht.en.pdf) | a small site on 127.0.0.1, no code given |
| [5 app only](beispiel/galerie/5-nur-app/bericht.en.pdf) | a made-up iPhone archive (nothing built), no code given |
| [6 with a failed tool](beispiel/galerie/6-mit-ausfall/bericht.en.pdf) | grade marked "incomplete", no badge |

Every report starts with the grade, the level, an overview "What was checked" (13 areas, each checked, not checked
with the reason, or not present) and the worst-day cost of AI features. Each finding has an explanation, a fix and a fix prompt to
copy. Next to the report you get a checklist for working without AI: the open findings, the most serious first, each with what
to do, effort and place ([example: `SECURITY_TASKS.md`](beispiel/galerie/1-ordner-mit-docker/SECURITY_TASKS.md)).
Findings you accept on purpose (`--akzeptieren`) are listed separately and do not count. With `--plakette` you get an optional
badge; what it means and what it does not: [PLAKETTE.md](PLAKETTE.md).

## Install and run

Needs Python 3.10 or newer (with venv) and Git. macOS and Linux (arm64, x86_64); on Windows use WSL2.
Tested with Python 3.13, 3.14 and 3.15. If no Python 3.10 to 3.13 is installed, the installer downloads a fixed Python 3.13
(python-build-standalone, checked by SHA-256, about 25 MB download) into its own folder, only for the checking programs,
because GuardDog has no ready-made packages for 3.14 and newer yet. Nothing is installed system-wide.

    git clone https://github.com/al62to/riegel
    cd riegel
    werkzeuge/installieren                       # one command, no sudo, everything in ~/.sicherheit-werkzeug
    werkzeuge/pruefen mein-projekt --ordner ~/code/meine-app

**Windows (WSL2).** Riegel runs on Windows only inside WSL2 (Linux on Windows):

1. In PowerShell: `wsl --install -d Ubuntu`, then restart the PC.
2. In the Ubuntu window: `sudo apt update && sudo apt install python3-venv git dnsutils bsdextrautils openssl`
   (a fresh WSL Ubuntu has no `python3-venv`).
3. Keep your projects in the Linux area (`~/code/`), not under `/mnt/c/` (much slower).
4. Then install and check exactly as above.
5. The full level (MobSF) needs Docker Desktop with WSL2 integration. The iPhone parts need Xcode and only work on a Mac.

Honest note: this has not been tested on a real WSL2 yet. The Linux route has run unchanged in fresh Ubuntu containers on a Mac
(arm64 and x86_64), nothing more.

Try it on the intentionally insecure example first: `werkzeuge/pruefen beispiel-app --ordner beispiel/app`.
The report lands in `berichte/<name>/` (HTML always, PDF if Chrome or Chromium is installed). Without `--sprache` the report
follows your system language (German if it starts with `de`, otherwise English). A short guide: [`werkzeuge/GUIDE.md`](werkzeuge/GUIDE.md);
the longer one (German): [`werkzeuge/ANLEITUNG.md`](werkzeuge/ANLEITUNG.md). To uninstall: `werkzeuge/deinstallieren`.

## Use it from an AI coding tool

The repo is also a Claude Code plugin with its own marketplace, an Agent Skill (open standard, `skills/riegel/SKILL.md`) and a
Gemini CLI extension. The skill only calls the command above, reads the report and helps you fix things.

    /plugin marketplace add al62to/riegel
    /plugin install riegel@riegel-tools

Then ask in your own words, for example "Is my app secure? Please check it." On first use the skill asks before it installs
the checking programs (about 900 MB, measured; no sudo). From a local clone, add the marketplace with its folder path instead:
`claude plugin marketplace add ~/code/riegel`.

Gemini CLI, not tested yet: the extension installs with

    gemini extensions install https://github.com/al62to/riegel

and Gemini lists the skill. A check through Gemini was not possible: in December 2026 Google refused the Gemini CLI
with a personal Google account ("no longer supported").

Tested with Claude Code on the example app and on one of my own projects (December 2026). Tested in German; English answers from the AI were not yet observed.

## License

Free for personal use, individuals and small teams (fewer than 10 people and under 500,000 USD revenue, including related
companies). Companies and self-employed people based in Austria and all larger
companies: please get in touch (see [LICENSING.md](LICENSING.md)).
The binding terms are in `LICENSE` (PolyForm Noncommercial 1.0.0) and `LICENSE-ADDITIONAL.md`; copyright 2026 Ali Tonc.

## Other tools and licenses

The scanners are **not** shipped here; they are downloaded from their own projects at install time and run as separate
programs, unmodified. Opengrep (LGPL-2.1), testssl.sh (GPL-2.0), hadolint (GPL-3.0) and MobSF (GPL-3.0) are used only this way.
Opengrep runs only with free rule sets (MIT, Apache-2.0, LGPL-3.0); the Semgrep rules are no longer used. The full table with versions, links and rule sets is in
[THIRD_PARTY.md](THIRD_PARTY.md).
The logo (`assets/`) is my own mark; the license gives no trademark rights to it. You may show the unchanged badge that Riegel creates in your project; the rules are in `NOTICE`.

## Thanks

Riegel just brings together the work of others. Thank you to
[ASH (Automated Security Helper)](https://github.com/awslabs/automated-security-helper),
[Betterleaks](https://github.com/betterleaks/betterleaks), [OSV-Scanner](https://github.com/google/osv-scanner),
[zizmor](https://github.com/zizmorcore/zizmor), [Opengrep](https://github.com/opengrep/opengrep),
[GuardDog](https://github.com/DataDog/guarddog), [hadolint](https://github.com/hadolint/hadolint), [testssl.sh](https://github.com/testssl/testssl.sh) and
[MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF).

## Layout

`werkzeuge/` command and installer · `plugins/` checks (code, external, app, AI, GitHub, report template) · `vorlagen/` templates for
your own AI server · `konfig/` rules and an example settings file · `verteilung/` generator for skill, plugin and extension ·
`beispiel/` the intentionally insecure example app and its report. Tests: `werkzeuge/alle_tests.sh`.

## Author

Ali Tonc. Contributions are welcome as issues and pull requests; support is not guaranteed. How to contribute (sign-off with
`git commit -s`): [CONTRIBUTING.md](CONTRIBUTING.md). A security problem in Riegel itself: please report it privately, see [SECURITY.md](SECURITY.md).
