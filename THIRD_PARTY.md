# Third-party tools and licenses / Fremdwerkzeuge und Lizenzen

Riegel itself is under its own license (see `LICENSING.md`, `LICENSE`, `LICENSE-ADDITIONAL.md`). **Nothing from the table below is shipped in this repository.**
`werkzeuge/installieren` downloads each tool in a fixed version from its own project, checks its SHA-256 against
`werkzeuge/pruefsummen_alle.txt`, and installs it into your user folder (`~/.sicherheit-werkzeug`). Each tool is run as a
separate program and is never modified. Licenses were read at the project's own license file on 2026-12-03 (the tag or commit
that is pinned).

| Tool | What for | Version | License | Link | Shipped here |
|---|---|---|---|---|---|
| ASH (automated-security-helper) | runs the code scanners and merges results | v3.8.0 | Apache-2.0 | https://github.com/awslabs/automated-security-helper | no (pinned commit, installed) |
| Betterleaks | secrets in files and history | v1.10.1 | MIT | https://github.com/betterleaks/betterleaks | no |
| OSV-Scanner | known vulnerabilities in dependencies | v2.7.1 | Apache-2.0 | https://github.com/google/osv-scanner | no |
| zizmor | GitHub Actions workflow problems | v1.33.1 | MIT | https://github.com/zizmorcore/zizmor | no |
| Opengrep | code patterns (static analysis) | v2.1.0 | LGPL-2.1 | https://github.com/opengrep/opengrep | no (stand-alone program, unmodified) |
| GuardDog | malicious packages among dependencies | 3.2.0 | Apache-2.0 | https://github.com/DataDog/guarddog | no (from PyPI, hash-locked) |
| hadolint | Dockerfiles (only if there are any) | v2.15.1 | GPL-3.0 | https://github.com/hadolint/hadolint | no (stand-alone program, unmodified; SHA-256 per platform) |
| testssl.sh | TLS of your own website or server (passive) | 3.2.5 | GPL-2.0 | https://github.com/testssl/testssl.sh | no (stand-alone program, unmodified) |
| MobSF | deep Android/iOS app analysis (optional, needs Docker) | v4.6.9 | GPL-3.0 | https://github.com/MobSF/Mobile-Security-Framework-MobSF | no (Docker image pulled by digest; runs with `--network none`; called only over a local port) |
| bundletool | reads Android app bundles | 1.18.3 | Apache-2.0 | https://github.com/google/bundletool | no (only if Java is present) |
| Python packages for ASH and GuardDog | libraries of the tools above | see `werkzeuge/anforderungen/` | see below | PyPI | no (installed hash-locked in a separate environment) |
| Chrome or Chromium (optional) | PDF of the report | system | proprietary / BSD | https://www.google.com/chrome/ | no (not installed by us; used if present) |
| dig, OpenSSL (system) | DNS and TLS helpers | system | ISC / Apache-2.0 | | no |

## Python packages (checked in the installed environments)

The hash-locked packages of the ASH environment (`werkzeuge/anforderungen/ash.txt`) are under MIT, BSD, Apache-2.0, ISC and
PSF terms, plus three under MPL-2.0 (`certifi`, `pathspec`, `orjson`). The GuardDog environment adds `pygit2`
(GPLv2 with linking exception) and `certifi` (MPL-2.0). None is modified or bundled; they are installed from PyPI with their own
license files.

## Rule sets for Opengrep (not shipped)

Riegel runs Opengrep only with free rule sets. `werkzeuge/installieren` downloads each one from its own project on GitHub at a
fixed commit and checks a SHA-256 over its content (`werkzeuge/pruefsummen_alle.txt`); `werkzeuge/pruefen` checks it again before
every run. The rule files are not part of this repository. Each license was read in the project's own LICENSE file on 2026-12-04.

| Rule set | Languages | Version (commit) | License | Link |
|---|---|---|---|---|
| patched-codes/semgrep-rules | Python, Java, JavaScript, TypeScript, Go, C#, Scala | 2024-07-05 (`1118d79`) | MIT (rules from GitLab SAST, MIT) and Apache-2.0 (rules from gosec) | https://github.com/patched-codes/semgrep-rules |
| MobSF/mobsfscan, folder `mobsfscan/rules/semgrep` | Kotlin, Java (Android), Swift (iOS) | 2026-12-01 (`27ff864`) | LGPL-3.0 | https://github.com/MobSF/mobsfscan |
| ajinabraham/njsscan, folder `njsscan/rules/semantic_grep` | JavaScript (Node.js) | 2026-10-26 (`7cf982f`) | LGPL-3.0 | https://github.com/ajinabraham/njsscan |

patched-codes/semgrep-rules has not been maintained since July 2024 (last commit 2024-07-05). Riegel uses it at that fixed
commit; new rules for these languages will not come from there.

One rule that Opengrep 2.1 cannot parse is left out when loading (a C# rule in patched-codes); a single unreadable rule would stop
the whole Opengrep run. The files on disk stay unchanged.

Riegel's own Opengrep rule for unsafe YAML calls (`plugins/ash/regeln/`) is part of this repository and under Riegel's license.

No longer used:

- **Semgrep registry rules** (`semgrep.dev`, *Semgrep Rules License v1.0*): they allow use only for your own internal business
  purposes and forbid sharing. Riegel stopped loading them in December 2026. An old setting such as `opengrep_regeln: [p/ci]`
  now runs the free rule sets and says so.
- Not chosen: the Opengrep rules fork (`opengrep/opengrep-rules`, archived, LGPL-2.1 with the Commons Clause), the GitLab SAST rules
  outside `rules/lgpl` (GitLab EE license or the Commons Clause), Trail of Bits (AGPL-3.0) and other copyleft sets (GPL-3.0).
  RobustaStudio/semsec (MIT) was tested and left out: in a comparison on four projects it rated most of its hits as critical
  (mostly secret-like patterns that Betterleaks already checks) and hit Opengrep's time limit.
  Dart has no free rule set yet; Dockerfiles are covered by hadolint, GitHub workflows by zizmor.

- The attack catalog in `plugins/ki/katalog/` and all tests are our own cases, under Riegel's license. No third-party datasets are included.

## What is not used / was looked at and left out

The research notes list more tools (for example TruffleHog, OpenSSF Scorecard, mobsfscan, OWASP ZAP, Lynis, garak and its
multilingual extension, promptfoo, PyRIT). None is installed, called or copied by Riegel. Of mobsfscan only the rule files are
used (see above), not the program.
