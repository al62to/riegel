---
name: riegel
description: >-
  Checks the security of the user's own project (code, leaked secrets, vulnerable dependencies, GitHub workflows,
  AI-call sites, website and server passively, Android and iPhone app) with the Riegel command-line tool, explains the
  grade and the main findings in plain language, and offers fixes one at a time. Use when the user asks to check,
  audit, scan or secure their app, repo, website or server, or asks "is my app safe?". Deutsch: Prueft die Sicherheit
  des eigenen Projekts mit einem Befehl, erklaert Note und Befunde einfach und bietet Korrekturen einzeln an. Nutzen bei
  "pruef meine App auf Sicherheit", "ist mein Repo sicher?", "Sicherheitscheck".
license: LicenseRef-Riegel (PolyForm Noncommercial 1.0.0 with additional permission, see LICENSE and LICENSE-ADDITIONAL.md)
compatibility: >-
  macOS or Linux (Windows only through WSL2), Python 3.10 or newer with venv and pip, git, about 3 GB free disk, network
  access to github.com for the one-time install. Docker is optional (adds the deep app check). Chrome is optional (adds a PDF).
metadata:
  author: Ali Tonc
  version: "0.2.6"
---
<!-- Erzeugt von verteilung/erzeugen.py aus verteilung/vorlagen/SKILL.md.tpl und verteilung/einstellung.json. Nicht von Hand aendern. -->

# Riegel: security check for your own project

This skill runs the Riegel command (`pruefen`), reads its report and helps the user fix what it finds.
The check itself uses no AI; you only start it, explain the result and help with fixes.
Answer in the language the user writes in (German texts below are ready to use).

**Language of the tool:** pass `--sprache` to every `einrichten` and `pruefen` command, in the language the user writes in:
`--sprache de` if the user writes German, `--sprache en` if they write English, and `--sprache en` for any other language.
The report, the summary and the tool's messages are then in that language (English: grade, finding, note, basic level,
full level, incomplete; German: Note, Befund, Hinweis, Grundstufe, volle Stufe, unvollständig).

## Hard rules (never break these)

1. **Never send the user's code to anyone.** The tool works on a local copy. Do not paste code, files or findings into
   web forms, issues, chats or other services.
2. **Never show secret values.** If a finding is a leaked key, name the file, line and kind only. Do not open, print or
   repeat the value. Tell the user to treat it as leaked: revoke it at the provider and create a new one.
3. **No active tests against live systems.** Websites and servers are checked passively and only after the user has
   confirmed they own them. No port scans, no login attempts, no attack tests against anything that is live.
4. **No attack test (`angriff`) without an explicit budget limit and a local copy.** It costs money and is not part of
   the normal flow. Do not start it on your own.
5. **Change nothing without a clear yes.** No installs, no edits in the user's project, no commits, no pushes, until the
   user agrees to that exact step. Offer fixes one at a time.
6. **Never say "fixed" on your own.** A finding is fixed only when a new run of the tool no longer finds it and the tool says so.
7. Never work around a refused command or a failed checksum. Stop, say what happened, ask the user.

## Step 1: Find the tool, install only with permission

Look for the tool folder (it contains `werkzeuge/pruefen` and `werkzeuge/installieren`) in this order, and call it `RIEGEL_DIR`:

1. the folder in the environment variable `RIEGEL_HOME`, if set;
2. the folder two levels above this `SKILL.md` (`../../`), which is where it sits when installed as a Claude Code plugin or Gemini extension;
3. `~/.riegel`.

Check the first one that exists: `RIEGEL_DIR/werkzeuge/pruefen --help`.

- **Tool folder missing** (only the skill was installed): say that the tool code has to be fetched from the project's
  public repository (`https://github.com/al62to/riegel`) with `git clone --depth 1 https://github.com/al62to/riegel ~/.riegel`,
  a small download, and **ask for permission**. Only after a yes, run it.
- **Tool folder there, tools not installed:** the tools are installed when the file `~/.sicherheit-werkzeug/installiert.json`
  (or `$SICHERHEIT_HOME/installiert.json`) exists. If it does not, tell the user in plain words:
  - *What:* the checking programs (Betterleaks, OSV-Scanner, zizmor, Opengrep, hadolint, ASH, testssl.sh) in fixed versions, each file verified against a checksum, downloaded from github.com only.
  - *Where:* the folder `~/.sicherheit-werkzeug`, no sudo, nothing in system folders, nothing changed in other programs. Remove later with `RIEGEL_DIR/werkzeuge/deinstallieren`.
  - *How big:* about 850 MB, needs about 3 GB free while installing; about one to three minutes.
  - **Ask for permission.** Only after a yes: `RIEGEL_DIR/werkzeuge/installieren`.
  German: "Ich muss die Prüfprogramme einmal installieren: feste Versionen mit Prüfsumme, nur von github.com, in den Ordner `~/.sicherheit-werkzeug`, ohne Administratorrechte, etwa 850 MB. Darf ich das tun?"
- Read the last lines the installer prints. If it says **"Docker nicht gefunden"**, tell the user they get the *basic level*
  (code, website, server and a light app check) and that Docker would add the deep app check. This is fine to start with.
- If the installer says something is missing (Python, git, space), pass on its message and how to get it. Do not install system packages with sudo yourself.

## Step 2: Set up for the current folder

Pick a project name from the folder name: lower case, only `a-z`, `0-9` and `-` (for example `my-app`). Then:

    RIEGEL_DIR/werkzeuge/einrichten my-app --lokal . --ja --sprache en

- The tool looks for places where the project calls an AI model. **If it finds none, it asks nothing** and you go on.
- **If it finds some**, show the user file and line (not the prompt texts) and say that the project uses AI. The tool
  writes a draft "Steckbrief" (what the AI may and may not do) under `RIEGEL_DIR/konfig/`. Tell the user the unsure fields
  (at most six short questions) and ask them in chat. Write answers into the draft only with their agreement.
  German: "Ich habe KI-Aufrufe gefunden (Datei und Zeile: …). Dafür gibt es einen Steckbrief. Ein paar Fragen dazu: …"
- This step reads the folder only. It changes nothing in the user's project.

## Step 3: Domains and servers only if they are the user's

Ask: "Do you own these domains or servers?" (German: "Gehören dir diese Domains und Server?"). Only on a clear yes add
`--website example.com --eigene-domains` (repeat `--website` per host) to the next command. Without that yes, do not
touch any domain. The check is passive: normal page request, TLS handshake, DNS, public RDAP. No scans, no logins.

## Step 4: Run the check

    RIEGEL_DIR/werkzeuge/pruefen my-app --ordner . --sprache en

- Use `--sprache de` instead of `--sprache en` if the user writes German.
- Instead of `--ordner .` use `--git <address>` if the user names a repository address. For an app file add `--app path/to/app.aab` (Android).
- It works on a copy in `RIEGEL_DIR/roh/` and deletes it afterwards. Nothing in the user's project is changed.
  It takes from about 15 seconds (code only) to a few minutes (website, app).
- Do not paste the raw tool output into the chat. Use the report files (next step).

## Step 5: Tell the user the result

The last lines look like `Done. Grade B (basic level) …` (German: `Fertig. Note B (Grundstufe) …`) followed by the paths of the report files.
Read `RIEGEL_DIR/berichte/my-app/<date>_<time>_pruefen.md` (the summary; if there are several, the newest) and tell the user, in their language:

1. **The grade (A best to E worst) and the level**: "basic level" / "Grundstufe" (no Docker, light app check) or "full level" / "volle Stufe".
   If the basic level ran, say in one sentence what was not checked and how to get the full check (install Docker).
2. **"incomplete" ("unvollständig").** If the grade says *incomplete* (*unvollständig*) or the report starts with a box "Incomplete", a tool
   failed. Say which one and that **the grade may look better than it is** and no finding of that tool counts as fixed.
   Offer to fix the cause (for example a missing program) and run again. Never present an incomplete grade as a clean result.
3. **The most important findings** (critical and high first, at most five) in plain words: what is wrong, where (file and line), why it matters, what to do. No secret values.
4. **Where the report is**: HTML and, if Chrome exists, PDF in `RIEGEL_DIR/berichte/my-app/` (`Sicherheitsbericht_*.html`). Offer to copy them to a folder the user chooses.

German: "Ergebnis: Note B in der Grundstufe. Das heißt: … Die wichtigsten Punkte: 1. … Der Bericht liegt in …"

## Step 6: Fixes, one at a time

The report has a fix prompt ("Fix-Auftrag" in German) for each finding. For each one, in order of severity:

1. Say what you would change, in which files, and what could break. Offer it: "Soll ich das umsetzen?"
2. Only after the user says yes, make that one change. Show the diff. Do not commit or push unless asked.
3. Go to the next finding only after the user asks for it.

After changes, offer a follow-up check (the same command as step 4). Only what the new report lists as fixed ("behoben" in German) may be called fixed.
On the same day a new run lists findings from the first run as "still open (first found today)" ("weiter offen (heute zuerst gefunden)"); only findings that were not there before are "new".

## What the tool will not do

No code leaves the machine (only package names and versions go to osv.dev for the dependency check). No passwords, no
logins, no port scans, no changes in the user's project, no AI in the check. The result is a basic check without
guarantee: findings are evidence-based, the rest is listed as a hint.

## Example conversation

> **User:** Check my app for security problems.
>
> **You:** Let me look for the tool first. … The checking programs are not installed yet. They are fixed versions with
> checksums, downloaded from github.com into `~/.sicherheit-werkzeug` (about 850 MB, no admin rights). May I install them?
>
> **User:** Yes.
>
> **You:** Installed in 40 seconds. Docker was not found, so you get the basic level: code, website, server and a light app
> check. Do you own a website or server that I should check passively too?
>
> **User:** No, only the code.
>
> **You:** Done. **Grade B, basic level.** No critical findings; three medium ones. The main points: (1) …
> Where I couldn't check: the deep app analysis (needs Docker). The report is at `…/berichte/my-app/`.
> Shall I fix finding 1 first? It means changing `src/net.py` line 40.

> **Nutzer:** Prüf meine App auf Sicherheit.
>
> **Du:** Ich suche zuerst das Werkzeug. … Die Prüfprogramme sind noch nicht installiert (feste Versionen mit Prüfsumme, von github.com, in `~/.sicherheit-werkzeug`, etwa 850 MB, ohne Administratorrechte). Darf ich sie installieren?
> … **Note C, Grundstufe, unvollständig:** Betterleaks ist ausgefallen, die Note kann besser aussehen, als sie ist. Soll ich die Ursache beheben und noch einmal prüfen?
