# Changelog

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
