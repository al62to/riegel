# verteilung/

Skill, Claude-Code-Plugin und Gemini-CLI-Erweiterung für das Werkzeug (`verteilung/` im privaten Repo; im öffentlichen Repo liegen die erzeugten Dateien in der Wurzel).

- `einstellung.json`: einzige Stelle mit Name, Version, Repo. `python3 verteilung/erzeugen.py` erzeugt alles daraus; `--pruefen` vergleicht.
- `vorlagen/`: Vorlagen für `SKILL.md` und `GEMINI.md` (Platzhalter `@@NAME@@` und weitere).
- `skills/riegel/SKILL.md`: der Skill (Englisch mit deutschen Textbausteinen, ein Beispielgespräch je Sprache).
- `.claude-plugin/plugin.json` und `marketplace.json`: Plugin und eigener Marktplatz (Quelle `./`, derselbe Ordner).
- `gemini-extension.json`, `GEMINI.md`: Gemini-Erweiterung.
- `test_verteilung.py`: Tests (Form nach Standard, Regeln im Skill, Umbenennen, `claude plugin validate` in einem Wegwerf-Ordner).

Lokal ausprobieren (Wegwerf-Ordner, nie die echte Einrichtung):

    CLAUDE_CONFIG_DIR=$(mktemp -d) claude plugin marketplace add "$PWD"      # im Wurzelordner des Repos (im privaten Repo: "$PWD/verteilung")
