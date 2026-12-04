# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Laeuft IM MobSF-Container (ohne Netz): wartet auf MobSF, laedt die APK hoch, startet die Analyse und
schreibt den JSON-Bericht in eine Datei. Gibt nichts aus ausser kurzen Statuszeilen (keine Werte).

Aufruf im Container:  python3 im_container.py <apk> <ausgabe.json>
Der API-Schluessel kommt aus der Umgebung (MOBSF_API_KEY), wird nie ausgegeben.
Nur Standardbibliothek.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

BASIS = "http://127.0.0.1:8000"


def anfrage(pfad, daten=None, kopf=None, timeout=60):
    k = {"Authorization": os.environ["MOBSF_API_KEY"], "X-Mobsf-Api-Key": os.environ["MOBSF_API_KEY"]}
    k.update(kopf or {})
    req = urllib.request.Request(BASIS + pfad, data=daten, headers=k, method="POST" if daten is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def warten(sekunden=300):
    ende = time.time() + sekunden
    while time.time() < ende:
        try:
            with urllib.request.urlopen(BASIS + "/login/", timeout=5) as r:
                if r.status in (200, 302):
                    return True
        except urllib.error.HTTPError as e:
            if e.code in (302, 401, 403, 405):
                return True
        except Exception:  # noqa: BLE001 (Server startet noch)
            pass
        time.sleep(3)
    return False


def hochladen(apk):
    grenze = uuid.uuid4().hex
    name = os.path.basename(apk)
    with open(apk, "rb") as f:
        inhalt = f.read()
    koerper = (f"--{grenze}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
               f"Content-Type: application/octet-stream\r\n\r\n").encode() + inhalt + f"\r\n--{grenze}--\r\n".encode()
    _, antwort = anfrage("/api/v1/upload", koerper, {"Content-Type": f"multipart/form-data; boundary={grenze}"}, 600)
    return json.loads(antwort)["hash"]


def formular(pfad, felder, timeout):
    return anfrage(pfad, urllib.parse.urlencode(felder).encode(),
                   {"Content-Type": "application/x-www-form-urlencoded"}, timeout)


def main():
    apk, aus = sys.argv[1], sys.argv[2]
    if not warten():
        print("MobSF startet nicht", flush=True)
        return 3
    print("MobSF bereit", flush=True)
    h = hochladen(apk)
    print("hochgeladen", flush=True)
    _, bericht = formular("/api/v1/scan", {"hash": h, "re_scan": "1"}, 3600)
    print("analysiert", flush=True)
    try:
        json.loads(bericht)
    except ValueError:
        # Aeltere Fassungen geben bei /scan keinen vollstaendigen Bericht zurueck.
        try:
            _, bericht = formular("/api/v1/report_json", {"hash": h}, 600)
        except urllib.error.HTTPError as e:
            print(f"report_json: HTTP {e.code}", flush=True)
            return 4
    fd = os.open(aus, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(bericht)
    print("bericht geschrieben", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
