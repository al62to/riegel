# plugins/aussen: Websites und Server, nur passiv

Teil von `werkzeuge/pruefen` (Option `--teile aussen`). Nur Standardbibliothek, dazu `dig` und testssl.sh 3.2.5
(`werkzeuge/testssl/`, Prüfsumme in `werkzeuge/pruefsummen.txt`, wird vor jedem Lauf geprüft).

**Schutzschalter:** Läuft nur, wenn in der Einstellungsdatei `eigene_domains_bestaetigt: true` steht. Fehlt der
Eintrag, wird der Teil mit klarer Meldung übersprungen. Nur eigene Systeme.

Einstellungen: `websites` (Liste von Hostnamen), `server` (`host_api` oder `hosts`), optional `domains`
(sonst die letzten zwei Teile jedes Namens).

Je Website oder Server: ein normaler Abruf der Startseite (HTTPS) und ein Abruf über HTTP ohne Umleitung zu
folgen, Sicherheits-Header (Websites: HSTS, nosniff, CSP auch per Meta, Schutz gegen Einbetten,
Permissions-Policy; Server: HSTS, nosniff), fremde Skripte und Stylesheets ohne `integrity`, Restlaufzeit
des Zertifikats (ein TLS-Handshake), CNAME ins Leere (auch GitHub Pages ohne Seite), TLS mit testssl.sh
(`-p -S -U`, nur Port 443, `--ids-friendly`, eine IP, nacheinander mit Pause).
Je Domain: SPF, DMARC, CAA, MX (nur ja/nein) und Ablaufdatum über RDAP (IANA-Verzeichnis).

Nicht: Portscan, nmap, ZAP, Nuclei, Lasttests, Anmeldeversuche, Formulare, SSH.

Ergebnis: Funde mit `repo = "aussen:<ziel>"`, Werkzeug (`header`, `sri`, `umleitung`, `zertifikat`, `dns-cname`,
`testssl`, `dns-spf`, `dns-dmarc`, `dns-caa`, `rdap`) und Regel (zum Beispiel `dmarc-p-none`, `caa-fehlt`,
`header-fehlt-hsts`, `tls-BREACH`). Die Befundliste erkennt Befunde über diese Muster wieder.
Aus DNS-Einträgen wird nur die Bewertung übernommen (zum Beispiel `p=none`, `?all`), nie der ganze Eintrag.

Tests ohne Netz: `python3 -I test_aussen.py` (im Ordner).
