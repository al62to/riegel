# plugins/app: App mit MobSF, nur bei geändertem Release

Teil von `werkzeuge/pruefen` (Option `--teile app`), gesteuert über `release_bundle` (`pfad`, `version`) in der
Einstellungsdatei.

1. SHA-256 des Bundles gegen `berichte/<projekt>/app_fingerabdruck.json`. Gleich: nichts weiter, Bericht
   „Release … unverändert seit <Datum>“. Anders: weiter.
2. Bundle nach `roh/` kopieren, sicher entpacken, Betterleaks darüber (Schwärzung 100 Prozent, nur Regel,
   Datei, Zeile).
3. AAB: bundletool 1.18.3 baut eine universelle APK, signiert mit einem Wegwerf-Schlüssel (EC, 1 Tag gültig,
   Passwort zufällig, alles nur in `roh/`, sofort gelöscht). Nie der Upload- oder Signaturschlüssel eines Projekts.
4. MobSF 4.6.9 im Container mit `--network none`, per Digest festgenagelt; ohne Netz gibt es auch keine
   Port-Bindung. APK und `im_container.py` per `docker cp` hinein, Bericht per `docker cp` heraus.
   Der API-Schlüssel ist zufällig, nur über eine Datei mit Rechten 600 übergeben, nie ausgegeben.
   colima nur starten, wenn es nicht läuft, und nur dann am Ende wieder stoppen. Container immer entfernen.
5. Übersetzen: Manifest- und Netzwerk-Meldungen (hoch = mittel, Warnung = niedrig) werden Funde mit
   `repo = "app:bundle"`, Werkzeug `mobsf`, Regel `manifest-<regel>`, Datei = Komponente. Der Rest nur als
   Zahlen (Berechtigungen, Tracker, Code-Warnungen, Zahl möglicher Geheimnisse). Felder mit Werten
   (`secrets`, `firebase_urls` und ähnliche) werden nicht gelesen. Jeder Text läuft durch `schwaerzen()`.
6. Neuer Fingerabdruck erst nach vollständigem Lauf.

Ohne Netz kann MobSF nicht prüfen, ob ein Schlüssel beim Anbieter beschränkt ist; solche Befunde stehen in
der Befundliste mit `"pruefung": "konto"`.

Tests ohne Docker: `python3 -I test_app.py`. Lauftest mit erfundener Mini-App (baut ein AAB mit dem
Android-SDK, trägt sich in den Belegt-Zettel ein, wenn er eingeschaltet ist, startet MobSF wirklich):
`werkzeuge/venv-ash/bin/python -I plugins/app/lauftest_mobsf.py` (über `werkzeuge/mac_warten.py`, wenn der Mac belegt ist).

## iPhone-Prüfung: `pruefung_ios.py`

Wiederverwendbar für jedes Projekt mit iPhone-App (jede App mit iOS-Build). Teil von `--teile app`. Am einfachsten mit
`werkzeuge/pruefen <projekt> --app <Datei>`: `--app` nimmt eine exportierte `.ipa` oder den Ordner `.xcarchive` (und für Android
`.aab` oder `.apk`), ohne Eintrag von Hand. Oder dauerhaft in der Einstellungsdatei (`archiv` darf auch eine `.ipa` sein):

    release_ios:
      version: 0.22.1
      build: "10"
      archiv: ~/Projekte/<Projekt>/…/<Name>.xcarchive     # vorhandenes Xcode-Archiv der Store-Version
      paket: at.beispiel.app

Es wird **nie gebaut, nichts signiert, nichts hochgeladen**, und am Archiv wird nichts verändert. Nur lesen, die `.app` als Kopie nach `roh/`.

1. Fingerabdruck der `.app` (SHA-256 über alle Dateien) gegen `berichte/<projekt>/ios_fingerabdruck.json`. Gleich: „unverändert seit <Datum>“.
2. Eigene Prüfungen, ohne Netz und ohne Modell: `Info.plist` (App Transport Security, eigene URL-Schemata, Berechtigungstexte leer oder zu kurz,
   heikle Berechtigungen als Hinweis), Entitlements (`get-task-allow`, Push-Umgebung, Platzhalter bei Domains und Schlüsselbund-Gruppen),
   Datenschutz-Manifest `PrivacyInfo.xcprivacy` (vorhanden, Tracking und Domains stimmig, bei jeder abgefragten Systemfunktion ein gültiger Grund),
   Frameworks im Bundle mit Version. Lücken in Bibliotheken per Lockfile prüft der Code-Teil (OSV-Scanner auf `Package.resolved`).
3. Betterleaks über die `.app` (Schwärzung 100 Prozent, nur Regel, Datei, Zeile).
   Fehlt die Signatur (`_CodeSignature` in der `.app`), etwa beim Xcode-Archiv vor dem Export oder bei einem Entwicklungs-Build,
   steht das als Hinweis `ios-signatur-archiv` im Bericht („Archiv vor dem Hochladen, Signatur prüft Apple“), nicht als Befund;
   die passenden MobSF-Meldungen (keine Signatur, nicht verschlüsselt) fallen dann weg. Eine `.ipa` wird nur unter `Payload/`
   entpackt (keine Pfade nach außen, keine Links, höchstens 4 GB) und danach gelöscht.
4. Unsignierte `.ipa` (Payload/<Name>.app) und MobSF im Container ohne Netz, dieselbe Docker-Klasse und derselbe Digest wie bei Android.
   Übernommen werden nur Meldungen mit Schwere hoch oder Warnung und Zahlen; Felder mit Werten werden nicht gelesen.
5. Funde tragen `repo = "app:ios"` (Android: `app:bundle`), Werkzeuge `ios-pruefung`, `betterleaks-ios`, `mobsf-ios`.

Tests ohne Docker, mit erfundener Mini-App: `python3 -I test_ios.py`.
Ohne Archiv: Teil übersprungen, im Bericht steht, dass nichts gebaut wurde.

## Grundstufe ohne MobSF: `pruefung_leicht.py`

Ohne Docker (oder mit `--ohne-docker`) laeuft statt MobSF die leichte Pruefung, nur mit der Standardbibliothek:
Manifest direkt aus dem Paket lesen (AAB: Protobuf, APK: binaeres XML; mit Java und bundletool alternativ `dump manifest`),
nur echte Luecken als Funde (`werkzeug = manifest-pruefung`, `repo = app:bundle`), der Rest als Zeilen; Bibliotheken aus
`META-INF/*.version` und den `.so`-Dateien. iPhone: dieselbe Pruefung wie sonst, ohne den MobSF-Teil. Der Fingerabdruck
(`app_fingerabdruck.json`, `ios_fingerabdruck.json`) merkt sich die Stufe (`grundstufe` oder `mobsf`): Ein Lauf mit Docker
prueft ein Grundstufen-Release neu. Frueher gefundene MobSF-Befunde gelten in der Grundstufe nie als behoben.
Tests: `python3 -I plugins/app/test_leicht.py`.

Manifest-Auswertung (AP-SEC12b Teil E), in der Grundstufe und auch neben MobSF, rein lesend: `manifest_holen()` nimmt
bei `.aab` zuerst `bundletool dump manifest` (XML, gelesen mit defusedxml, sonst ohne DOCTYPE/Entities), sonst den eigenen
Leser; fehlen Java oder bundletool, steht das als Zeile im Anhang. `manifest_pruefen()` ist eine reine Funktion und meldet
mit den Regel-Kennungen und der Schwere von MobSF: `manifest-explicitly_exported` bzw. `manifest-exported_intent_filter_exists`
(exportiert ohne `android:permission`, implizit nur bei Ziel-SDK unter 31; die Start-Aktivitaet nie),
`manifest-app_is_debuggable`, `manifest-app_in_test_mode`, `manifest-clear_text_traffic` (mittel) und
`manifest-app_allowbackup` (niedrig; mit `dataExtractionRules` oder `fullBackupContent` nur Hinweis, das gilt auch fuer die
gleiche MobSF-Meldung). Laeuft MobSF mit, gleicht `mit_mobsf_abgleichen()` ueber Art der Regel und Komponente ab: der
MobSF-Fund bleibt, der eigene faellt weg; der Anhang nennt, wie viele zusaetzlich und wie viele doppelt waren.
