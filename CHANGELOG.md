# Changelog

## 0.2.6 (December 2026)

Known false alarms now also work for single files, and a second run on the same day no longer overwrites the first report. Grades of the example app do not change.

- Known false alarms in files: `konfig/bekannte_fehlalarme.yaml` can now also list a Betterleaks or Opengrep finding in a file
  (`art: datei`). An entry counts only if the tool, the rule, the SHA-256 of the file and the line match exactly. The path is
  only shown, it never decides. Then the finding is called a known false alarm, does not count toward the grade and stays in
  the report with the reason. If anything differs, it shows up as usual with the note "please check again".
- A file in the checked project can never decide what Riegel accepts. Only Riegel's own list counts.
- Two new entries: one line of the official CycloneDX schema 1.6.1 (the word "password" in a description), and PyYAML 6.0.3
  (it loads Python modules only for special tags). The PyYAML entry is meant for projects that use only `yaml.safe_load`.
  Unsafe YAML calls are reported separately, see the next point.
- The list `konfig/bekannte_fehlalarme.yaml` is now really part of the public repository. In 0.2.4 and 0.2.5 it was left out by
  mistake (`.gitignore`), so a downloaded Riegel knew no false alarms.
- New rule for unsafe YAML calls in Python: Riegel now brings its own Opengrep rule (`plugins/ash/regeln/`). It reports
  `yaml.full_load`, `yaml.unsafe_load`, and `yaml.load` or `yaml.load_all` without a loader or with `Loader`, `FullLoader` or
  `UnsafeLoader` (severity medium). `yaml.safe_load` and `SafeLoader` are fine. The rule always runs together with the free rule
  sets. If a free rule also reports the same line, both findings appear.
- Two more entries for PDF and image packages: reportlab 5.1.3 (an `eval` in a test helper; the entry is meant only for projects
  that do not load `reportlab.lib.testutils`, please check that yourself) and pillow 13.0.0 (the function `Image.eval`, which
  changes pixels and does not run text).
- File names with the time: all files of a run now carry date and time, for example `2026-12-05_0930_pruefen.md`. Two runs in
  the same minute get a number (`_2`). `befunde.json`, the task list and the badge stay the current state, without a time in
  the name. Old files without a time stay as they are. The reports of the attack test (`angriff_lauf.py`) work the same way.

## 0.2.5 (December 2026)

Riegel says why a tool failed, no longer fails on packages it cannot look up, and folders can be left out of the dependency check on purpose. Grades of the example app do not change.

- Unknown packages: if a dependency file names a package that OSV-Scanner cannot look up (for example a private or made-up
  name), OSV-Scanner still counts as having run. Riegel then reads the pinned versions of that file in a second try without
  looking anything up. Only if there is no usable result at all, OSV-Scanner counts as failed.
- Reason for every failure: when a tool fails, the report, the list of tools, the appendix, the hand-over file and the fix
  task now say why, in one short line (at most 200 characters). Paths outside the checked folder are cut, your home folder
  is shown as `~`, and keys are masked as before.
- Leave a folder out of the dependency check: in the settings file, a repo can have `abhaengigkeiten_auslassen` with a
  `pfad` and a mandatory `grund`. OSV-Scanner and GuardDog skip that folder. Betterleaks and Opengrep still read it. Without
  a reason, Riegel stops before it starts. Findings in such a folder count as accepted, with the note that the folder was left
  out on purpose and the reason. They are never shown as fixed. The appendix lists the left-out folders per tool.
- Leaving out a folder now also works when you start Riegel with `--ordner` or `--git`. Before, the folder on the command
  line replaced the repo of the settings file, and `abhaengigkeiten_auslassen` (and `ausschluss`) got lost on the way. Now
  Riegel keeps both for the same repo (same name, ignoring capital letters, or same folder or Git address) and says so at
  the start. A `--ausschluss` on the command line still wins over the settings file.
- Self-check: if OSV-Scanner or GuardDog still read a file inside a left-out folder, Riegel does not stop. It shows the
  notice "Exclusion not effective: ..." in the report and on the console, so such a mistake shows up at once.
- The summary line "open findings" is right now: with only medium or low findings it no longer says "no open findings". It
  names the medium and low ones, and it also names open notes (singular and plural, German and English).
- The same repo written with capital letters or not (`Demo` and `demo`) is now one repo. Two findings that only differ in
  that spelling are merged when the list is loaded: the older ID stays, the newer one says "merged with ...". Nothing is deleted.
- Tests leave no `__pycache__` behind: `werkzeuge/alle_tests.sh` now runs Python without writing bytecode. At the end it
  deletes only the `__pycache__` folders that appeared during the run. Folders that were there before stay.
- Shared computer: an entry in the busy note counts as your own if its process ID is Riegel's own or that of a parent
  process (for example the session that started Riegel). Then the computer counts as free for this run, Riegel does not
  add a waiting line, and it leaves that entry alone. With the new option `--wer`, the name must match too. Entries of
  other processes work as before.
- Release check (maintainers only): commits that exist only in a branch that GitHub or a bot created on GitHub (such as a
  Dependabot branch) and in no local branch or tag no longer block a release. They show up as a note "foreign remote
  branch ..., will not be pushed". The content check still covers all branches, so a secret or a blocked path there still blocks.

## 0.2.4 (December 2026)

GuardDog findings now say where they are, and known false alarms can be listed. Grades of the example app do not change.

- Where it is: for each GuardDog rule that fires, the report shows the file and line inside the package and a short excerpt
  (at most 120 characters, one line). The excerpt is only in the HTML and PDF report. The hand-over file and the fix task
  name only the file and the line. If a rule fires in more than 3 places, the first 3 are shown and then "and N more".
- Known false alarms: the new file `konfig/bekannte_fehlalarme.yaml` lists findings that a person has checked and found
  harmless. An entry counts only if everything matches exactly: ecosystem, package, version, checksum of the file GuardDog
  really checks, the rules and the places. Then the finding does not count toward the grade, but it stays in the report with
  the reason (status "accepted", marked as a known false alarm).
- If anything differs (other version, other checksum, another or an additional place, a further rule), the entry does not
  apply. The finding shows up as usual with the note "Known as a false alarm before, now different: please check again".
  If the checksum cannot be looked up, the entry does not apply either.
- First entry: Pygments 2.21.0 (the Tcl and APL lexers look like network code and hidden characters, but are only text).
- README: short guide for Windows with WSL2 (what to install, where to keep projects, Docker Desktop for the full level,
  iPhone parts only on a Mac). Honest note: not tested on a real WSL2 yet.
- The guide no longer names a version number.

## 0.2.3 (December 2026)

Nothing is dropped silently any more. Grades of the example app do not change.

- Broken lines in a Gradle lockfile: Riegel skips them and checks the rest of the file as usual. Before, one broken
  line made Riegel ignore the whole file without a word.
- Two entries stuck together without a line break: if Riegel can split the line in only one way, it checks both
  entries.
- Each broken line gives a low finding "Dependency list is broken" with the file and the line numbers. The content
  of the line is shown only in the HTML and PDF report, not in the hand-over file.
- Every dependency file that was found but not read (for example a broken `package-lock.json`) is listed as "found,
  but not checked" with the reason, in the report and in the hand-over file. Then the grade is B at best.
- The hand-over file now also lists the dependency files (path, type, number of packages, status).
- Log lines that are only in test builds: if a log call sits in `if (BuildConfig.DEBUG)`, in `#if DEBUG`, or is
  removed by an R8 rule (`-assumenosideeffects` for exactly this log method, with shrinking on in the release build),
  the finding says "only in test builds (removed in the release)" and why. If the R8 rule is there but shrinking is
  off in the release build, the finding says so. The severity stays the same.
- Tests clean up their temporary folders. `alle_tests.sh` checks that no test folder is left over.

## 0.2.2 (December 2026)

Two gaps found in a real-world check. Grades of the example app do not change.

- Gradle lockfiles: Riegel now reads every Gradle lockfile. OSV-Scanner finds `gradle.lockfile` and
  `buildscript-gradle.lockfile` by itself. Files that end in `.lockfile` and look like a Gradle lockfile, but have
  their own name, are now passed to it on purpose. Before, such a file was not read.
- For each finding from a Gradle lockfile the report names the configurations the package is in. If the package is
  only in build or tool configurations (for example the Kotlin compiler), the report says "only used when building,
  not in the running app". The severity stays the same; the note only helps to judge it.
- The appendix of the report lists every dependency file that was read: path, type and number of packages.
- Tests: no test reads or writes the "busy" note of the computer any more. The tests that need it use their own
  note in a temporary folder. `alle_tests.sh` checks at the end that the note of the computer is unchanged.
- Shared computer note: comment lines (starting with `#`) in the note or the waiting list no longer count as a run.

## 0.2.1 (December 2026)

Small fixes after a second real-world test run. Grades of the example app do not change.

- iPhone: `--app` now also takes an `.ipa` or an `.xcarchive`. An archive that is not signed yet gets a note, not a finding.
- GitHub part: Riegel takes the GitHub repository from the Git address (`origin`) when the settings name none. If it
  cannot, it says why at the start.
- Clearer messages: Riegel says where and why it creates a settings file, the installer says why it picks its Python,
  and the README gives the measured size of the installation ("about 900 MB").
- Opengrep findings: 18 rules now have their own explanation. For all other rules the report shows Opengrep's own
  message instead of "no explanation yet".
- Website check: errors of the outside check are named in plain words (for example "name cannot be resolved" or "connection refused").
  Findings outside the code are kept per domain. A hoster's placeholder page is a note, not a list of findings.
- Fewer false alarms: logging and TLS rules in test folders and in build tools are sorted as noise; `allowBackup` with
  data extraction rules is a note; accepting a finding now also holds for files without a line (for example `.p12`).
- Android: Riegel reads the manifest itself when MobSF does not run (fewer checks, named in the report).
- AI part: spending limits that are set in a settings file are found.
- New status "confirmed outside" (`--extern-bestaetigt`) for fixes you can only see in a console, with proof and date.
- Grade: when only the website or only the app was checked, the grade says so ("grade for the website, code not checked").

## 0.2.0 (December 2026)

Most of these changes come from what we learned, thanks to a real-world test run.

- Shared computer note: the "busy" note for a shared computer is now off by default and gives no message. There is no
  built-in folder any more. You switch it on with `--belegt-ordner` or in `konfig/lokal.yaml` (never committed).
- Folder check (`--ordner`): in a Git repository Riegel copies only the files Git knows (tracked and new, not ignored)
  and names the number of ignored files in the report. Without Git it skips known folders such as `node_modules` and
  names them. Before copying it shows the number and size of the files and stops above 2 GB or 100,000 files with a
  hint to `--git` or the new option `--ausschluss` (can be given more than once).
- Key stores (`.jks`, `.keystore`, `.p12`, `.pfx`): one that is in the repository is a "high" finding, the same with
  `--ordner` and `--git`. One that is only on your disk (ignored by Git) is a note and does not change the grade. Riegel
  never copies, reads or shows its content.
- Docker: the installer now checks whether Docker really runs (`docker info`) and says what to do if it is installed but
  stopped, or missing.
- Domain expiry: if there is no public RDAP service for a domain ending (for example `.at`), the report says so in plain
  words ("check with your registrar"), marks the check as "not possible" and the run stays complete. Real errors still
  count as a failure, with an understandable message.
- Partial runs (`--teile`): a partial run writes its own report with `_teil-...` in the name, shows no grade and says at
  the top which parts were checked. The full report is not touched. The badge and the gallery come only from full runs.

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
