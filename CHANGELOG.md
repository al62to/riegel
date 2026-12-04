# Changelog

## 0.1.3 (December 2026)

- 0.1.3: Installation with Python 3.15 and newer. The installer now accepts any Python 3.10 or newer (no upper limit).
  The checking programs still use a system Python 3.10 to 3.13 if there is one, otherwise the fixed Python 3.13.18 from 0.1.2.

## 0.1.2 (December 2026)

- 0.1.2: Installation with Python 3.14. GuardDog needs packages (pygit2, yara-python) that have no ready-made builds for
  Python 3.14. If no Python 3.10 to 3.13 is found, the installer now downloads a fixed Python 3.13.18
  (python-build-standalone 20261110, SHA-256 checked) into its own folder and uses it only for the checking programs.
- README: which Python versions work. Gemini CLI extension: how to install it (`gemini extensions install`); still not
  tested, because Google refused the Gemini CLI with a personal Google account.

## 0.1.1 (December 2026)

- 0.1.1: README image, name of the example app in English. The README now shows the whole first page of the example
  report as a sheet; in the English report the made-up app is called "Example App".
- Dependabot: the intentionally vulnerable example app in `beispiel/` is excluded (`.github/dependabot.yml`).

## 0.1.0 (December 2026): first release

- One command (`werkzeuge/pruefen`) checks your own project: code (Opengrep with free rule sets, Betterleaks for leaked
  secrets, OSV for vulnerable dependencies, GuardDog for malicious packages, zizmor for GitHub workflows, hadolint for
  Dockerfiles), AI-call sites, websites and servers (passive only), Android and iPhone release files (MobSF).
- A report as HTML and PDF with a grade, plain-language findings, a fix prompt per finding, worst-day cost, accepted
  findings and an optional badge; a checklist for working without AI (SECURITY_TASKS.md).
- Findings are tracked between runs: fixed, still open, new; accepted findings stay accepted only for the same locations.
- Report, console and setup assistant in English and German.
- Installer without sudo, every downloaded tool checked by a SHA-256 checksum.
- Claude Code plugin with a skill (marketplace `riegel-tools`); Gemini CLI extension (built, not yet tested with Gemini).
- Example app with deliberate weaknesses, example report and gallery in both languages.
- License: PolyForm Noncommercial 1.0.0 with an additional permission for personal use and small teams (see LICENSING.md).

Deutsch: Erste Veröffentlichung von Riegel.
