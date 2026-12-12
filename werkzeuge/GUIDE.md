# Short guide: the check command

The short English version of [`ANLEITUNG.md`](ANLEITUNG.md) (German, with all details). A basic check without guarantee,
only for systems you own.

## Set up

Run this once in the project folder:

    werkzeuge/installieren

It checks that Python (3.10 or newer, with `venv`), `git` and about 3 GB of free space are available, and tells you what is missing.
Then it downloads the checking tools in fixed versions and verifies every file against a checksum. No `sudo`, nothing in system
folders: everything goes into `~/.sicherheit-werkzeug` (about 900 MB, measured). To remove it: `werkzeuge/deinstallieren`.
macOS and Linux; on Windows use WSL2 (not tested on a real WSL2 yet): in PowerShell `wsl --install -d Ubuntu`, restart, then in the Ubuntu window
`sudo apt update && sudo apt install python3-venv git dnsutils bsdextrautils openssl`, keep projects in `~/code/` (not under `/mnt/c/`, which is slow)
and install as above. The full level (MobSF) needs Docker Desktop with WSL2; the iPhone parts only work on a Mac.

Opengrep runs only with free rule sets, each fetched at a fixed commit and checked with a SHA-256 over its content before every run:
patched-codes/semgrep-rules (MIT, Apache-2.0), MobSF/mobsfscan and ajinabraham/njsscan (LGPL-3.0).
They are not shipped. One rule of our own for unsafe YAML calls in Python (`plugins/ash/regeln/`) is shipped and always runs too. The Semgrep rules are no longer used. Versions and links: `THIRD_PARTY.md`.

If your project calls an AI model, you can let the setup assistant find those places and suggest a profile of what the AI may do:

    werkzeuge/einrichten my-app --lokal . --ja

It only reads the folder and saves a draft in `konfig/`. If it finds no AI call site, it asks no questions.

## Run a check

    werkzeuge/pruefen my-app --ordner .
    werkzeuge/pruefen my-app --git https://github.com/OWNER/NAME
    werkzeuge/pruefen my-app --website example.com --eigene-domains
    werkzeuge/pruefen my-app --app path/to/app.aab
    werkzeuge/pruefen my-app --app path/to/App.ipa        # iPhone: .ipa or the .xcarchive folder

The tool works on a copy and changes nothing in your project. Websites and servers are only checked passively and only after you
confirm with `--eigene-domains` that they are yours. The report lands in `berichte/<name>/`: HTML always, PDF if Chrome or
Chromium is installed. File names carry date and time, so a second run on the same day keeps the first report. Next to it, `SECURITY_TASKS.md` lists the open findings as a checklist for working without AI (what to do,
effort, place); a task counts as fixed only when the next run confirms it.

**GitHub settings.** With `--git` or `--ordner`, Riegel reads the GitHub settings (secret scanning, push protection, Dependabot,
branch protection; read only) when the Git address or `origin` points to GitHub. Otherwise it says at the start why this part is
skipped; add `github_einstellungen: [OWNER/NAME]` to the settings file to turn it on.

**App files.** `--app` takes Android (`.aab`, `.apk`) and iPhone (`.ipa` or the `.xcarchive` folder); no `release_ios` entry by hand
is needed. An archive that is not signed yet is normal (Xcode signs on export, Apple checks on upload): the report lists it as a
note, not as a finding.

**Folder check.** With `--ordner` in a Git repository, only the files Git knows are copied (tracked and new, not ignored); the
report names the number of ignored files. Without Git, known folders are skipped: `node_modules`, `build`, `dist`, `target`,
`.gradle`, `.venv`, `venv`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.tox`, `DerivedData`, `Pods`, `.next`, `.nuxt`,
`.dart_tool`, `.idea`, `.git`. Lock files and package manifests are always copied. Before copying, Riegel shows the number and
size of the files and stops above 2 GB or 100,000 files; then use `--git` or `--ausschluss PATTERN` (can be given more than once).
A key store (`.jks`, `.keystore`, `.p12`, `.pfx`) in the repository is a "high" finding with `--ordner` and `--git` alike; one that
is only on your disk is a note without effect on the grade. Its content is never copied, read or shown.

**Partial run.** With `--teile` (for example `--teile aussen`) you get a separate report with `_teil-...` in its name, without a
grade and with "partial run" at the top. The full report stays as it is. Badge and task list come only from full runs.

**Language.** `--sprache en` or `--sprache de`. Without it, the tool uses `sprache:` from the settings file
(`konfig/<name>.yaml`), and otherwise your system language (`LC_ALL` or `LANG`: German if it starts with `de`, English for
everything else). Messages of the scanners themselves stay in their original English.

## Shared computer (optional)

If several projects share one computer, Riegel can put itself on a "busy" note while it runs. This is **off** as long as nothing
is set: then Riegel creates no file and says nothing. To switch it on:

- for one run: `--belegt-ordner ~/path/to/folder` (optionally `--belegt-name my-app`);
- for good, in `konfig/lokal.yaml` (listed in `.gitignore`, never committed):

      belegt_ordner: ~/path/to/folder
      belegt_name: my-app

The folder must contain `mac_belegt.txt`. If a big run of another project is going on, Riegel adds itself to
`mac_warteliste.txt` and stops; start it again later.

## Two levels

The **basic level** runs without Docker: code, website, server and a light app check. The **full level** needs Docker (or colima on a
Mac) and adds the deep app analysis with MobSF. The report and the badge always say which level ran. Use `--ohne-docker`
to force the basic level.

## The grade

The grade goes from A (best) to E and only counts open findings:

| Grade | Rule (open findings) |
|---|---|
| A | no critical, no high, at most 2 medium |
| B | no critical, no high, 3 or more medium |
| C | no critical, 1 to 2 high |
| D | 1 critical, or 3 or more high |
| E | 2 or more critical |

Low-severity findings and notes do not change the grade. If a tool failed, the grade is marked **incomplete**: it may look better than it
is, and none of that tool's findings count as fixed. The overview "What was checked" lists all 13 areas, each checked, not checked
(with the reason) or not present.

## Accept a finding on purpose

If a finding is a false alarm or a risk you accept, say so with a reason:

    werkzeuge/pruefen my-app --akzeptieren X3 "test key without rights, preview only"

It is then listed with the reason and date under "Accepted on purpose" and does not count toward the grade. This only holds for
the code as it was: if that location changes, the finding is open again and marked "check again".

Some fixes Riegel cannot see because they live only in a console (for example a key restriction at the provider). Confirm them
with evidence and date (both required); the finding then counts as fixed and is marked "confirmed externally" in the report:

    werkzeuge/pruefen my-app --extern-bestaetigt X4 "restriction in the provider console, screenshot of 2026-12-04" 2026-12-04

## The badge

With `--plakette` you get an optional badge in `berichte/<name>/plakette/` (SVG, PNG and text), for example
"Checked with Riegel on 2026-12-03 | basic level, website only, grade A". It names the date, the level, the scope and the grade.
It is not a certificate and does not say your app is secure. There is no badge when a tool failed. More: [`PLAKETTE.md`](../PLAKETTE.md).

## Limits

- It finds only what its tools have rules for. Logic errors and missing permission checks on your server, for example, stay
  invisible.
- It is not a penetration test: no exploits, no port scans, no login attempts.
- It is no guarantee and no certificate.
- Use it only on your own systems.
- The AI part looks for patterns only. Only a person or an AI reading the code can judge whether a prompt holds up.
