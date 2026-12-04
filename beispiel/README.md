# beispiel/ (example): intentionally insecure

**EN:** This folder is a tiny, made-up app with deliberate weaknesses. It exists only to try the checker and to produce the
example report in `bericht/`. **Do not use it, do not copy code from it, do not deploy it.** Nothing here is ever run:
the key is a dummy, the old library is only listed in a dependency file, the AI call has no key and is never called, the
Dockerfile is never built.

**DE:** Dieser Ordner ist eine kleine, erfundene App mit absichtlichen Schwächen. Sie dient nur zum Ausprobieren des
Prüfwerkzeugs und für den Beispielbericht in `bericht/`. **Nicht verwenden, keinen Code daraus übernehmen, nicht
betreiben.** Nichts davon wird je ausgeführt: Der Schlüssel ist eine Attrappe, die alte Bibliothek steht nur in der
Abhängigkeitsdatei, die KI-Stelle hat keinen Schlüssel und wird nie aufgerufen, das Dockerfile wird nie gebaut.

The five planted weaknesses / die fünf eingebauten Schwächen:

| # | Where | What |
|---|---|---|
| 1 | `app/server/config.py` | a dummy payment key that looks like a real one (`sk_test_ATTRAPPE...`) |
| 2 | `app/requirements.txt` | an old library version with known vulnerabilities (listed only, never installed or run) |
| 3 | `app/.github/workflows/ci.yml` | a GitHub Action referenced by a moving branch instead of a fixed commit |
| 4 | `app/server/assistent.py` | an AI call with no output limit and user text pasted into the instructions (code only, no key, never called) |
| 5 | `app/Dockerfile` | the container runs as root (the last `USER` is `root`; never built) |

Example reports / Beispielberichte: `bericht/` (the main example) and `galerie/` (six variants: folder with and without Docker,
Git URL, website only, app only, a failed tool), see [galerie/LIES_MICH.md](galerie/LIES_MICH.md).

Try it / Ausprobieren (from the repo root):

    werkzeuge/installieren
    werkzeuge/pruefen beispiel-app --ordner beispiel/app

The freigabe gate of the maintainer treats exactly these five as known example findings, and only in this folder.
