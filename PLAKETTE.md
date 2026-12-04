# Die Plakette „Geprüft mit Riegel“

*English summary below.*

Manche Projekte zeigen in ihrem README eine kleine Plakette wie diese:

> Geprüft mit Riegel am 03.12.2026 | Grundstufe, Note B

oder, wenn nur ein Teil geprüft wurde:

> Geprüft mit Riegel am 03.12.2026 | Grundstufe, nur Website geprüft, Note A
>
> Geprüft mit Riegel am 03.12.2026 | Volle Stufe, 7 von 13 Bereichen, Note D

## Was sie sagt

- An diesem Tag wurde das Projekt mit dem Werkzeug Riegel geprüft.
- Die Stufe sagt, wie tief: **Grundstufe** (ohne Docker, die App bekommt nur eine leichte Prüfung) oder **Volle Stufe** (mit Docker, die App wird zusätzlich mit MobSF untersucht).
- Der **Umfang**: Wurde nur ein Teil geprüft, steht er auf der Plakette, zum Beispiel „nur Website geprüft“ oder „7 von 13 Bereichen“ (dieselbe Zahl wie „Geprüfte Bereiche“ im Bericht). Ohne Umfang steht die Note nur, wenn der Code geprüft wurde und kein vorhandener Bereich ungeprüft blieb. Was nicht geprüft wurde und warum, steht im Bericht unter „Was geprüft wurde“.
- Die Note (A bis E) fasst die offenen Befunde dieses Laufs zusammen, nur für den geprüften Umfang. Wie sie entsteht, steht in jedem Bericht unter „Wie die Note entsteht“: A heißt keine kritischen, keine hohen und höchstens zwei mittlere offene Befunde; E heißt zwei oder mehr kritische.

## Was sie nicht sagt

- Sie sagt **nicht**, dass die App sicher ist. Ein Werkzeug findet nur, wofür es Regeln hat; vieles (zum Beispiel Logikfehler auf dem Server) sieht es nicht.
- Sie ist **kein Zertifikat** und keine Prüfung durch eine Stelle oder einen Menschen.
- Sie gilt nur für den Stand an diesem Tag. Später geänderter Code ist nicht geprüft.

## Wann es keine Plakette gibt

Ist im Lauf ein Werkzeug ausgefallen (der Bericht sagt dann „unvollständig“), erzeugt Riegel keine Plakette. Eine Plakette ist immer freiwillig: `werkzeuge/pruefen <projekt> --plakette` legt SVG, PNG und einen kurzen Text in `berichte/<projekt>/plakette/` ab.

## Wer sie zeigen darf

Jeder darf die unveränderte Plakette in seinem Projekt zeigen, um zu sagen, dass es mit Riegel geprüft wurde. Nicht erlaubt: das Logo für andere Werkzeuge oder Dienste zu nutzen oder den Eindruck zu erwecken, Ali Tonc oder das Projekt Riegel hätten ein Projekt geprüft, empfohlen oder zertifiziert. So steht es in `NOTICE`.

---

## English summary

With `--sprache en` the badge is in English, for example:

> Checked with Riegel on 2026-12-03 | basic level, website only, grade A

The badge ("Checked with Riegel on <date>", German "Geprüft mit Riegel am <date>") says that the project was checked with Riegel on that day, at the stated level (basic or full) and with the stated grade (A to E, from the open findings of that run). If only part of the project was checked, the badge says so, for example "website only" or "7 of 13 areas"; a grade without such a note appears only when the code was checked and no existing area was left out. It does **not** say the app is secure, it is **not** a certificate, and it only covers the code as it was on that day. Riegel creates no badge when a tool failed during the run. The badge is always optional. Anyone may show the unchanged badge in their own project; using the logo for other tools or services, or suggesting that Ali Tonc or the Riegel project reviewed, endorsed or certified a project, is not allowed (see `NOTICE`).
