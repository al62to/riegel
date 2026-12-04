# Security policy

This page is about security problems **in Riegel itself**: for example a way to make Riegel run foreign code, leak a secret
into a report, send data somewhere, or report a problem as fixed when it is not. German below.

## How to report

Please report privately on GitHub: **Security → Report a vulnerability** in this repository
(<https://github.com/al62to/riegel/security/advisories/new>). Please do **not** open a public issue for it.

Helpful: the Riegel version or commit, your system, the steps, and what you expected. Do not send real keys, passwords or reports
with real secrets; a made-up example is enough.

## What you can expect

- An honest answer. Riegel is a project I build for my own apps in my spare time, so there is **no fixed deadline**.
- If the problem is real, I fix it as well as I can, publish the fix and name you in the advisory if you want.
- If I cannot fix it, or it is not a problem in Riegel, I tell you why.

## What does not belong here

- **Findings in other projects** that Riegel showed you (in your own code, a dependency or someone else's tool): please report
  them to that project.
- Problems in the scanners Riegel calls (Betterleaks, OSV-Scanner, zizmor, Opengrep, GuardDog, testssl.sh, MobSF): please report
  them to the tool's own project.
- False alarms and wrong grades: please open a normal issue ("False alarm").

Riegel is a basic check with no guarantee. A good grade does not mean your app is secure.

## Kurz auf Deutsch

Hier geht es um Lücken **in Riegel selbst**. Bitte privat melden: im Repo unter **Security → Report a vulnerability**, nicht als
öffentliches Issue. Keine echten Schlüssel, Passwörter oder Berichte mit echten Geheimnissen schicken. Du bekommst eine ehrliche
Antwort, aber keine feste Frist. Funde in fremden Projekten oder in den Werkzeugen, die Riegel aufruft, gehören zu diesen Projekten;
Fehlalarme bitte als normales Issue.
