# Security tasks: Beispiel-App (Example 1: local folder, with Docker)

From the check on 2026-12-03. Grade D. Open: 0 critical and 4 high findings.

Fixed something? Run the check again with the same options as before (`werkzeuge/pruefen beispiel-app`). A task counts as fixed only when Riegel confirms it in the next run; until then, leave the box open.

This list has only the open findings, the most serious first. It has no fix prompts for an AI and no tool messages; you find them in the report. Findings you accepted on purpose and places Riegel sorted out as not a finding are not listed.

## High (4)

- [ ] **X1: Key or password in the code**
  - Where: `app`: `server/config.py` line 3
  - Effort: medium
  - What to do:
    1. Revoke the key with the provider and create a new one (owner only).
    2. Never put the new one in the code; read it from an environment variable or a secrets store instead.
    3. If it is only a dummy or test value: accept it on purpose and give the reason.
- [ ] **X3: GitHub workflow uses third-party actions without a fixed version**
  - Where: `app`: `.github/workflows/ci.yml` line 9
  - Effort: small
  - What to do:
    1. Pin every action to the full commit hash (40 characters) and write the version as a comment after it.
    2. Then let Dependabot suggest updates.
- [ ] **X5: Library jinja2 2.10 has known vulnerabilities**
  - Where: `app`: `requirements.txt` line 4
  - Effort: small
  - What to do:
    1. Upgrade to a version without known holes (fixed in: 2.10.1, 2.11.3, 3.1.3, 3.1.4, 3.1.5, 3.1.6), then run the tests.
- [ ] **X6: Library requests 2.19.1 has known vulnerabilities**
  - Where: `app`: `requirements.txt` line 3
  - Effort: small
  - What to do:
    1. Upgrade to a version without known holes (fixed in: 2.20.0, 2.31.0, 2.32.0, 2.32.4, 2.33.0), then run the tests.

## Medium (2)

- [ ] **X2: GitHub workflow has more permissions than it needs**
  - Where: `app`: `.github/workflows/ci.yml` line 3, 6
  - Effort: small
  - What to do:
    1. Set `permissions: contents: read` at the top of the workflow and allow more only where a step really needs it.
- [ ] **X8: Container runs as root**
  - Where: `app`: `Dockerfile` line 8
  - Effort: small
  - What to do:
    1. Create your own user without special rights at the end and switch to it with `USER`.

## Low (1)

- [ ] **X4: GitHub workflow can run several times at once**
  - Where: `app`: `.github/workflows/ci.yml` line 4
  - Effort: small
  - What to do:
    1. Add a `concurrency:` block so a new run replaces the old one.
