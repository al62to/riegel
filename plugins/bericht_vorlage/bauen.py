#!/usr/bin/env python3
# Copyright 2026 Ali Tonc. License: see LICENSE and LICENSE-ADDITIONAL.md
# SPDX-License-Identifier: LicenseRef-Riegel
"""Baut aus einer Datendatei (JSON) und der gemeinsamen Vorlage einen Sicherheitsbericht
als eine einzelne HTML-Datei (offline, ohne fremde Dateien) und als PDF.

Nur Standardbibliothek. Das PDF entsteht mit dem schon vorhandenen Chrome im Hintergrund-Modus
(eigenes Wegwerf-Profil, es wird nichts aus dem Profil des Nutzers gelesen).

Aufruf:
  python3 -I bauen.py DATEN.json --html AUS.html [--pdf AUS.pdf] [--bild-html-hell X.png]
                      [--bild-html-dunkel X.png] [--bild-pdf-seite1 X.png]
"""
import argparse, html, json, os, re, shutil, string, subprocess, sys, tempfile

HIER = os.path.dirname(os.path.abspath(__file__))
# (Wert in den Daten, CSS-Klasse); die Anzeige kommt aus der Sprachdatei (AP-SEC9e)
STUFEN = [("kritisch", "krit"), ("hoch", "hoch"), ("mittel", "mittel"), ("niedrig", "niedrig")]
STATUS = ("neu", "offen", "behoben", "akzeptiert")
OFFEN = ("neu", "offen")
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
# Ring: Anteil gefuellt und Farbe je Note
RING = {"A": (1.00, "gut"), "B": (0.80, "gut"), "C": (0.60, "mittel"), "D": (0.35, "schlecht"), "E": (0.10, "schlecht"),
        "–": (0.0, "teil")}   # AP-SEC12a: Teil-Lauf ohne Note
NOTEN = "ABCDE"

# AP-SEC9e: Alle Texte aus konfig/erklaerungen/<sprache>.yaml, Abschnitt texte.vorlage. Diese Datei läuft ohne PyYAML
# (/usr/bin/python3 -I); pruefen gibt den Abschnitt deshalb als "ui" in den Berichtsdaten mit, dazu "sprache".
_UI: dict = {}


def ui_laden(sprache=None) -> dict:
    """Abschnitt texte.vorlage über werkzeuge/sprache.py (braucht PyYAML; nur ohne "ui" in den Daten, z. B. in Tests)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(HIER)), "werkzeuge"))
    try:
        import sprache as _sprache
    except ImportError:
        raise SystemExit("Berichtsdaten ohne Texte (\"ui\") und kein PyYAML: Bericht bitte über werkzeuge/pruefen bauen.")
    return _sprache.roh("vorlage", sprache or "de")


def u(schluessel, **werte):
    """Text der Vorlage; eins/mehr/null mit n=. Ohne baue() (Aufruf einzelner Funktionen, Tests): deutsch."""
    global _UI
    if not _UI:
        _UI = ui_laden()
    v = _UI
    for t in schluessel.split("."):
        v = v[t]
    if isinstance(v, dict) and "eins" in v:
        n = werte["n"]
        v = v.get("null", v["mehr"]) if n == 0 else (v["eins"] if n == 1 else v["mehr"])
    return re.sub(r"\{([a-z_]+)\}", lambda m: str(werte[m.group(1)]), str(v))


def stufe_name(n):
    return u("schwere." + n)


# AP-SEC9d Teil B: Eine Tabelle mit mehr Spalten passt nicht sicher auf eine A4-Seite (KI-Karte: 9 Spalten). Im HTML rollt
# sie seitlich, im PDF steht statt ihr je Zeile eine kleine Liste. Die Testsuite prüft jedes Galerie-PDF mit pdf_rand.py.
DRUCK_SPALTEN_MAX = 4


def druck_liste(t: dict) -> str:
    """Druckfassung einer breiten Tabelle: je Zeile eine Überschrift (erste Spalte) und „Merkmal: Stand“ für die übrigen."""
    kopf = [str(x) for x in t.get("kopf", [])]
    teile = []
    for z in t.get("zeilen", []):
        z = list(z) + [""] * (len(kopf) - len(z))
        k0 = kopf[0] if kopf else ""
        titel = inline(z[0]) if k0.strip() in ("", "Nr.", "Nr", "#", "No.", u("druck_nummer")) else f"{inline(k0)}: {inline(z[0])}"
        paare = "".join(f"<dt>{inline(k)}</dt><dd>{inline(v) if str(v).strip() else '–'}</dd>" for k, v in zip(kopf[1:], z[1:]))
        teile.append(f'<div class="tabzeile"><p class="tabtitel"><strong>{titel}</strong></p><dl>{paare}</dl></div>')
    return f'<div class="tabliste nurdruck">{"".join(teile)}</div>'


def esc(s):
    return html.escape(str(s), quote=True)


def inline(s):
    """Maskiert HTML und erlaubt nur `code` und **fett**."""
    t = esc(s)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    return t


def absaetze(liste, leer=None):
    if leer is None:
        leer = u("keine_angaben")
    if not liste:
        return f'<p class="leer">{esc(leer)}</p>'
    if isinstance(liste, str):
        liste = [liste]
    return "\n".join(f"<p>{inline(x)}</p>" for x in liste)


# ---------------------------------------------------------------- Datenregeln

def status(b):
    """Status eines Befunds. Alte Dateien: "schwere": "behoben" heisst Status behoben."""
    s = str(b.get("status", "")).strip().lower()
    if s in STATUS:
        return s
    return "behoben" if b.get("schwere") == "behoben" else "offen"


def schwere(b):
    """Echte Schwere oder None (unbekannt, z. B. alt "schwere": "behoben")."""
    s = str(b.get("schwere", "")).strip().lower()
    return s if s in [n for n, _ in STUFEN] else None


def zaehle_offen(befunde):
    z = {n: 0 for n, _ in STUFEN}
    for b in befunde:
        if status(b) in OFFEN and schwere(b):
            z[schwere(b)] += 1
    return z


def note(befunde):
    """Gesamtnote A bis E aus den offenen Befunden (Status neu oder offen).

    A: keine kritischen, keine hohen, hoechstens 2 mittlere
    B: keine kritischen, keine hohen, 3 oder mehr mittlere
    C: keine kritischen, 1 bis 2 hohe
    D: 1 kritischer oder 3 und mehr hohe
    E: 2 oder mehr kritische
    Niedrige Befunde und Hinweise aendern die Note nicht; behobene und akzeptierte zaehlen nicht.
    Rueckgabe: (buchstabe, satz)."""
    z = zaehle_offen(befunde)
    k, h, m = z["kritisch"], z["hoch"], z["mittel"]
    if k >= 2:
        return "E", u("note_satz.e", k=k)
    if k == 1:
        dazu = u("note_satz.d_krit_dazu", n=h) if h else ""
        return "D", u("note_satz.d_krit", dazu=dazu)
    if h >= 3:
        return "D", u("note_satz.d_hoch", h=h)
    if h >= 1:
        return "C", u("note_satz.c", n=h)
    if m >= 3:
        return "B", u("note_satz.b", m=m)
    if m == 0:
        return "A", u("note_satz.a_leer")
    return "A", u("note_satz.a", n=m)


def schlimmster_tag(daten):
    """Wert fuer die Kennzahl "Schlimmster Tag" und die restlichen alten Kennzahlen."""
    rest, wert = [], daten.get("schlimmster_tag")
    for t, w in daten.get("kennzahlen") or []:
        if str(t).lower().startswith("schlimmster tag") and wert is None:
            wert = w
        elif not str(t).lower().startswith("schlimmster tag"):
            rest.append((t, w))
    return wert, rest


# ---------------------------------------------------------------- HTML-Teile

def plakette(klasse, text):
    return f'<span class="plak {klasse}">{esc(text)}</span>'


def befund(b, offen, hinweis=False):
    st, sw = status(b), schwere(b)
    stufe = next((k for n, k in STUFEN if n == sw), "unbek")
    bez = stufe_name(sw) if sw else u("schwere_unbekannt")
    rand = "ok" if st == "behoben" else ("akz" if st == "akzeptiert" else stufe)
    i = re.sub(r"[^A-Za-z0-9_-]", "_", str(b["id"]))
    # Alte behobene Befunde ohne Schwere: kein Schwere-Etikett, nur die Plakette "behoben"
    plak = [] if (st == "behoben" and not sw) else [f'<span class="tag {stufe}">{esc(bez)}</span>']
    if hinweis:
        plak, rand = [f'<span class="tag hinweis">{esc(u("hinweis"))}</span>'], ("ok" if st == "behoben" else "hinweis")
    rechts = []
    if st == "neu":
        rechts.append(plakette("neu", u("plak_neu")))
    if st == "behoben":
        rechts.append(plakette("ok", u("plak_behoben")))
    if st == "akzeptiert":
        rechts.append(plakette("akz", u("plak_akzeptiert")))
    if b.get("in_diesem_lauf") is False:
        rechts.append(plakette("grau", b.get("lauf_hinweis") or u("plak_nicht_im_lauf")))
    if b.get("neu_pruefen") and st in OFFEN:
        rechts.append(plakette("neu", u("plak_neu_pruefen")))
    # AP-SEC9b Teil B: einfache Sprache zuerst ("Was kann passieren", "Was tun"), Belege danach
    felder = ["risiko", "vorschlag", "aufwand", "neu_pruefen", "ort", "beleg", "quelle", "erstmals", "zuletzt",
              "begruendung_akzeptiert", "behoben_am", "behoben_von", "wie_behoben"]
    # AP-SEC14a Teil A: Fundstellen mit Ausschnitt (GuardDog) stehen im Beleg, nur im HTML- und PDF-Bericht
    ausschnitte = (f'<p class="klein">{esc(u("ausschnitte"))}</p><ul class="ausschnitte">'
                   + "".join(f"<li>{inline(x)}</li>" for x in b["ausschnitte"]) + "</ul>") if b.get("ausschnitte") else ""
    dl = "".join(f"<dt>{esc(u('feld.' + k))}</dt><dd>{inline(b[k])}{ausschnitte if k == 'beleg' else ''}</dd>" for k in felder if b.get(k))
    if b.get("werkzeugtext"):
        # Original des Werkzeugs: im deutschen Bericht mit dem Hinweis „Original, englisch“, im englischen ohne (AP-SEC9e A7)
        vorn = f'<span class="leer">{esc(u("werkzeugtext_hinweis"))}</span> ' if u("werkzeugtext_hinweis") else ""
        dl += f'<dt>{esc(u("werkzeugtext"))}</dt><dd>{vorn}<q lang="en" class="orig">{inline(b["werkzeugtext"])}</q></dd>'
    if b.get("zeileninhalt"):   # AP-SEC13b: nicht lesbare Zeilen einer Abhängigkeitsliste, nur im HTML- und PDF-Bericht
        dl += f'<dt>{esc(u("zeileninhalt"))}</dt><dd>{"".join(f"<p>{inline(x)}</p>" for x in b["zeileninhalt"])}</dd>'
    if b.get("text"):   # alte Hinweise ohne Felder
        dl += f'<dt>{esc(u("hinweis"))}</dt><dd>{"".join(f"<p>{inline(x)}</p>" for x in ([b["text"]] if isinstance(b["text"], str) else b["text"]))}</dd>'
    fix = ""
    if b.get("fix_auftrag") and st in OFFEN:
        fix = (f'<div class="fixkasten"><div class="fixkopf">{esc(u("fix_auftrag"))} <span class="leer">{esc(u("fix_fuer"))}</span></div>'
               f'<pre id="fix_{i}">{esc(b["fix_auftrag"])}</pre>'
               f'<button type="button" class="kopieren" data-ziel="fix_{i}">{esc(u("fix_kopieren"))}</button></div>')
    klein = f'<p class="klein">{inline(b["kleingedruckt"])}</p>' if b.get("kleingedruckt") else ""
    return (f'<details class="befund {rand}" id="b_{i}"{" open" if offen else ""}><summary>'
            f'{"".join(plak)}<span class="titel">{esc(b["id"])}: {inline(b["titel"])}</span>'
            f'{"<span class=plaks>" + "".join(rechts) + "</span>" if rechts else ""}</summary>'
            f'<div class="body"><dl>{dl}</dl>{fix}{klein}</div></details>')


def ring(buchstabe, satz="", name=None):
    anteil, farbe = RING[buchstabe]
    r = 52
    umfang = 2 * 3.14159265 * r
    voll = umfang * anteil
    return (f'<svg class="ring {farbe}" viewBox="0 0 128 128" width="128" height="128" role="img" '
            f'aria-label="{esc(name or (u("gesamtnote") + " " + buchstabe))}{(". " + esc(satz)) if satz else ""}">'
            f'<circle class="spur" cx="64" cy="64" r="{r}" fill="none" stroke-width="12"/>'
            f'<circle class="wert" cx="64" cy="64" r="{r}" fill="none" stroke-width="12" stroke-linecap="butt" '
            f'stroke-dasharray="{voll:.1f} {umfang:.1f}" transform="rotate(-90 64 64)"/>'
            f'<text x="64" y="64" text-anchor="middle" dominant-baseline="central" class="buchst">{buchstabe}</text></svg>')


def verteilung(befunde):
    z = zaehle_offen(befunde)
    teile = [(z[n], k, stufe_name(n)) for n, k in STUFEN]
    teile.append((sum(1 for b in befunde if status(b) == "akzeptiert"), "akz", u("akzeptiert")))
    teile.append((sum(1 for b in befunde if status(b) == "behoben"), "ok", u("behoben")))
    ges = sum(n for n, _, _ in teile)
    if not ges:
        return '<div class="balken leerbalken" aria-hidden="true"></div><p class="legende leer">' + esc(u("keine_befunde")) + '</p>'
    seg = "".join(f'<span class="seg {k}" style="width:{100 * n / ges:.2f}%" title="{l}: {n}"></span>'
                  for n, k, l in teile if n)
    leg = "".join(f'<span><i class="pkt {k}"></i>{l} {n}</span>' for n, k, l in teile if n)
    return (f'<div class="balken" role="img" aria-label="{esc(u("verteilung"))}">{seg}</div>'
            f'<p class="legende">{leg}</p>')


def baue(daten, modus):
    """Aufbau (Entscheidung Ali 02.12.2026, Gestaltung vorlaeufig bis Alis Ja): Kopfleiste (nur Projekt, "Geprüft am", Plaketten), Ring mit Note (ohne Satz darunter, Alis Korrektur AP-SEC4b),
    Kennzahlen, Verteilungsbalken und Kurzfassung (im PDF Seite 1); danach Befunde, Hinweise, Kein Befund,
    Kosten, Behoben und Anhang "Wie geprueft" mit der Notenregel. Im HTML eine Seitenleiste zum Springen."""
    global _UI
    _UI = daten.get("ui") or ui_laden(daten.get("sprache"))
    pdf = modus == "pdf"
    bf = daten.get("befunde", [])
    z = zaehle_offen(bf)
    buchst, satz = note(bf)
    teil = daten.get("teil_lauf")   # AP-SEC12a Teil F: Teil-Lauf, keine Gesamtnote
    if teil:
        buchst, satz = "–", teil.get("text") or ""
    n_offen = sum(1 for b in bf if status(b) in OFFEN)
    n_beh = sum(1 for b in bf if status(b) == "behoben")
    n_akz = sum(1 for b in bf if status(b) == "akzeptiert")

    # Kopfleiste: hoechste offene Schwere
    hoechste = next((n for n, _ in STUFEN if z[n]), None)
    if z["kritisch"]:
        kopfplak = plakette("krit", u("kopf_hoechste_krit"))
    elif hoechste:
        k = next(k for n, k in STUFEN if n == hoechste)
        kopfplak = plakette("hell", u("kopf_keine_krit")) + plakette(k, u("kopf_hoechste", schwere=u("schwere_klein." + hoechste)))
    else:
        kopfplak = plakette("hell", u("kopf_keine_offen"))

    # AP-SEC8b: Kennzeichen der Stufe neben der Note und "unvollstaendig" (ein Werkzeug ist ausgefallen) sichtbar oben
    st = daten.get("stufe") or {}
    unv = daten.get("unvollstaendig") or []
    zus = []
    if unv:
        zus.append(plakette("krit", u("unvollstaendig_klein")))
    if st.get("name"):
        zus.append(plakette("stufe-voll" if st.get("voll") else "stufe-grund", st["name"]))
    bnote = (daten.get("bereich_note") or {}).get("text")   # AP-SEC12b Teil F4: Note nur für den geprüften Bereich
    if bnote and not teil:
        zus.insert(0, plakette("hell", (daten.get("bereich_note") or {}).get("kurz") or bnote))   # kurz, passt unter den Ring
    note_zusatz = f'<div class="zusatz">{"".join(zus)}</div>' if zus else ""
    kopfplak = (plakette("krit", u("unvollstaendig_gross")) if unv else "") + (plakette("hell", st["name"]) if st.get("name") else "") + kopfplak
    unvoll_html = ('<div class="unvoll" role="alert"><strong>' + esc(u("unvollstaendig_kasten")) + '</strong> '
                   + inline(daten.get("unvollstaendig_satz") or u("unvollstaendig_standard"))
                   + "<ul>" + "".join(f"<li>{inline(x)}</li>" for x in unv) + "</ul></div>") if unv else ""
    if teil:
        unvoll_html = (f'<div class="unvoll teillauf" role="alert"><strong>{inline(teil.get("text") or "")}</strong> '
                       f'{esc(u("teil_lauf_kasten"))}</div>') + unvoll_html
    stufe_html = (f'<div class="stufentext"><p><strong>{esc(st["name"])}.</strong> {inline(st.get("text", ""))}</p></div>'
                  if st.get("name") and st.get("text") else "")

    schweren = "".join(f'<span class="plak {k if z[n] else "null"}">{esc(stufe_name(n))} {z[n]}</span>' for n, k in STUFEN)

    tag, rest_kz = schlimmster_tag(daten)
    bereiche = daten.get("bereiche") or []
    ueb = daten.get("uebersicht") or []
    tag_satz = daten.get("schlimmster_tag_satz") or (u("kz_tag_satz") if tag is not None else u("kz_tag_nicht"))
    tag_klein = tag is None or not re.search(r"\d", str(tag))
    if ueb:
        gepr = [x["bereich"] for x in ueb if x["zustand"] == "geprüft"]
        bereich_karte = (u("kz_bereiche"), esc(u("kz_von", a=len(gepr), b=len(ueb))),
                         f'<a href="#wasgeprueft">{esc(u("kz_bereiche_link"))}</a>', False)
    else:
        bereich_karte = (u("kz_bereiche"), str(len(bereiche)) if bereiche else "–",
                         ", ".join(esc(x) for x in bereiche) if bereiche else esc(u("kz_nicht_angegeben")), False)
    karten = [
        (u("kz_tag"), inline(tag) if tag is not None else esc(u("kz_nicht_geprueft")), inline(tag_satz), tag_klein),
        (u("kz_offen"), str(n_offen), esc(u("kz_offen_satz") + (u("kz_offen_akz", n=n_akz) if n_akz else "")), False),
        (u("kz_behoben"), str(n_beh), esc(u("kz_behoben_satz") if n_beh else u("kz_behoben_keine")), False),
        bereich_karte,
    ]
    kennzahlen = "".join(f'<div class="kz"><div class="l">{esc(t)}</div><div class="n{" klein" if klein else ""}">{w}</div>'
                         f'<div class="s">{s}</div></div>' for t, w, s, klein in karten)

    # Befunde: offene nach Schwere, dann akzeptierte
    teile = []
    leer = lambda k: f'<p class="leer">{esc(u(k))}</p>'   # noqa: E731
    for n, k in STUFEN:
        bs = [b for b in bf if status(b) in OFFEN and schwere(b) == n]
        teile.append(f'<h3>{esc(u("abschnitt_zahl", name=stufe_name(n), n=len(bs)))}</h3>')
        teile.append("".join(befund(b, pdf) for b in bs) if bs else leer("keine_belegbaren"))
    ohne = [b for b in bf if status(b) in OFFEN and not schwere(b)]
    if ohne:
        teile.append(f'<h3>{esc(u("abschnitt_zahl", name=u("schwere_unbekannt"), n=len(ohne)))}</h3>' + "".join(befund(b, pdf) for b in ohne))
    akz = [b for b in bf if status(b) == "akzeptiert"]
    akzeptiert = (leer("akzeptiert_text") + "".join(befund(b, pdf) for b in akz)) if akz else leer("nichts_akzeptiert")

    beh = [b for b in bf if status(b) == "behoben"]
    behoben = "".join(befund(b, pdf) for b in beh) if beh else leer("keine_behobenen")

    hin = "".join(befund(h, pdf, hinweis=True) for h in daten.get("hinweise", [])) or leer("keine_hinweise")
    kb = daten.get("kein_befund", [])
    kbh = (f'<div class="table-wrap"><table><thead><tr><th>{esc(u("spalte_ort"))}</th><th>{esc(u("spalte_werkzeug"))}</th>'
           f'<th>{esc(u("spalte_begruendung"))}</th></tr></thead><tbody>'
           + "".join(f'<tr><td>{inline(x["ort"])}</td><td>{inline(x["werkzeug"])}</td><td>{inline(x["begruendung"])}</td></tr>' for x in kb)
           + "</tbody></table></div>") if kb else leer("keine_eintraege")
    # AP-SEC7a: automatisch eingeordnete Meldungen bleiben sichtbar, mit Regel und Begruendung.
    kba = daten.get("kein_befund_auto", [])
    if kba:
        kbh += (f'<h3>{esc(u("auto_titel"))}</h3>' + leer("auto_text")
                + f'<div class="table-wrap"><table><thead><tr><th>{esc(u("spalte_ort"))}</th><th>{esc(u("spalte_werkzeug_regel"))}</th>'
                f'<th>{esc(u("spalte_begruendung"))}</th></tr></thead><tbody>'
                + "".join(f'<tr><td>{inline(x["ort"])}</td><td>{inline(x["werkzeug"])}</td><td>{inline(x["begruendung"])}</td></tr>' for x in kba)
                + "</tbody></table></div>")

    # AP-SEC9b Teil A: Übersicht "Was geprüft wurde", eine Zeile je Bereich
    zeichen = {"geprüft": "ok", "nicht geprüft": "mittel", "nicht vorhanden": "null"}   # Kennwerte bleiben deutsch
    if ueb:
        wasgeprueft = (f'<div class="table-wrap"><table class="uebers"><thead><tr><th>{esc(u("spalte_bereich"))}</th><th>{esc(u("spalte_stand"))}</th>'
                       f'<th>{esc(u("spalte_was"))}</th></tr></thead><tbody>'
                       + "".join(f'<tr><td>{esc(x.get("bereich_text") or x["bereich"])}</td>'
                                 f'<td>{plakette(zeichen.get(x["zustand"], "grau"), x.get("zustand_text") or _UI.get("zustand", {}).get(x["zustand"], x["zustand"]))}</td>'
                                 f'<td>{inline(x.get("text") or "")}</td></tr>' for x in ueb)
                       + "</tbody></table></div>")
    else:
        wasgeprueft = leer("nicht_angegeben_bericht")

    # Kosten
    if daten.get("kosten"):
        kosten = absaetze(daten["kosten"])
    elif tag is not None:
        kosten = f"<p>{inline(u('kosten_tag', wert=tag))}</p>"
    else:
        kosten = leer("kosten_nicht")
    if rest_kz:
        kosten += (f'<div class="table-wrap"><table><thead><tr><th>{esc(u("spalte_kennzahl"))}</th><th>{esc(u("spalte_wert"))}</th></tr></thead><tbody>'
                   + "".join(f"<tr><td>{inline(t)}</td><td>{inline(w)}</td></tr>" for t, w in rest_kz) + "</tbody></table></div>")

    def anhang_teil(a):
        if a.get("tabelle"):
            t = a["tabelle"]
            kopf = "".join(f"<th>{inline(x)}</th>" for x in t.get("kopf", []))
            zeilen = "".join("<tr>" + "".join(f"<td>{inline(x)}</td>" for x in z) + "</tr>" for z in t.get("zeilen", []))
            breit = len(t.get("kopf", [])) > DRUCK_SPALTEN_MAX
            tab = (f'<div class="table-wrap{" nurscreen" if breit else ""}"><table><thead><tr>{kopf}</tr></thead>'
                   f'<tbody>{zeilen}</tbody></table></div>')
            if breit:   # AP-SEC9d Teil B: im PDF nie abschneiden, je Zeile eine kleine Liste „Merkmal: Stand“
                tab += druck_liste(t)
            return tab + (absaetze(a.get("text")) if a.get("text") else "")
        if a.get("punkte"):
            return "<ul>" + "".join(f"<li>{inline(x)}</li>" for x in a["punkte"]) + "</ul>"
        return absaetze(a.get("text"))

    anh = "".join(f'<h3>{esc(a["titel"])}</h3>' + anhang_teil(a) for a in daten.get("anhang", []))
    # Optionaler eigener Abschnitt (AP-SECV1): Bedrohungsanalyse o. ae.; zaehlt nicht zur Note, hat keine Befund-Karten.
    an = daten.get("analyse")
    if an:
        analyse = (f'<h2 id="analyse">{esc(an.get("titel") or u("analyse"))}</h2>'
                   + (f'<p class="leer">{inline(an["hinweis"])}</p>' if an.get("hinweis") else "")
                   + "".join(f'<h3>{esc(a["titel"])}</h3>' + anhang_teil(a) for a in an.get("abschnitte", [])))
        nav_analyse = f'<a href="#analyse">{esc(u("nav_analyse"))}</a>'
    else:
        analyse = nav_analyse = ""
    ps = daten.get("pruefstand")
    pruefstand = f"<h3>{esc(u('pruefstand'))}</h3>{absaetze(ps)}" if ps else ""
    regel = "".join(f'<tr{" class=aktuell" if b == buchst else ""}><td><strong>{b}</strong></td><td>{esc(u("notenregel." + b))}</td></tr>'
                    for b in NOTEN)

    with open(os.path.join(HIER, "vorlage.html.tpl"), encoding="utf-8") as f:
        vorlage = f.read()
    return string.Template(vorlage).substitute(
        MODUS=modus, TITEL=esc(daten["titel"]), PROJEKT=esc(daten["projekt"]), DATUM=esc(daten["datum"]),
        PL=esc(daten.get("pl", "")), KOPFPLAK=kopfplak, RING=ring(buchst, satz, bnote if bnote and not teil else None), NOTE=buchst, NOTE_KLASSE=RING[buchst][1], NOTESATZ=esc(satz),
        ERGEBNIS=inline(daten.get("ergebnis", "")), SCHWEREN=schweren, KENNZAHLEN=kennzahlen,
        VERTEILUNG=verteilung(bf), NOTEZUSATZ=note_zusatz, UNVOLL=unvoll_html, STUFETEXT=stufe_html, PRUEFSTAND=pruefstand, KOSTEN=kosten, NOTENREGEL=regel,
        WERKZEUGE="".join(f"<tr><td>{inline(a)}</td><td>{inline(b)}</td></tr>" for a, b in daten.get("werkzeuge", []))
        or f'<tr><td colspan="2">{esc(u("keine_werkzeuge"))}</td></tr>',   # nie eine leere Tabelle (AP-SEC9d)
        KURZ=absaetze(daten.get("kurzfassung")), BEFUNDE="\n".join(teile), HINWEISE=hin,
        T_JS_kopiert=json.dumps(u("kopiert")), T_JS_kopieren_fehler=json.dumps(u("kopieren_fehler")),
        KEINBEFUND=kbh, ANHANG=anh, **{"T_" + k: (inline(v) if k.endswith("erklaerung") else esc(v))
                                        for k, v in _UI.items() if isinstance(v, str)}, WASGEPRUEFT=wasgeprueft, AKZEPTIERT=akzeptiert, N_AKZ=len(akz), ANALYSE=analyse, NAV_ANALYSE=nav_analyse, BEHOBEN=behoben, N_BEHOBEN=len(beh), FUSS=esc(daten.get("fuss", "")))


# ---------------------------------------------------------------- Chrome

def chrome_finden():
    """Pfad eines Chrome oder Chromium oder None (AP-SEC8a: ohne Browser gibt es kein PDF, die HTML-Datei kommt immer).
    SICHERHEIT_CHROME=<Pfad> waehlt einen Browser; leer gesetzt heisst bewusst keiner (Tests)."""
    e = os.environ.get("SICHERHEIT_CHROME")
    if e is not None:
        return e if e and os.access(e, os.X_OK) else None
    fest = [CHROME, os.path.expanduser("~" + CHROME[len("/Applications"):]), "/Applications/Chromium.app/Contents/MacOS/Chromium"]
    for p in fest:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        w = shutil.which(n)
        if w:
            return w
    return None


def chrome(args, profil):
    browser = chrome_finden()
    if not browser:
        raise RuntimeError("Kein Chrome oder Chromium gefunden")
    # AP-SEC8b: Chrome ganz unsichtbar und ohne jeden Zugriff auf den Rechner des Nutzers starten.
    # - headless=new und eigenes Wegwerf-Profil (--user-data-dir): ein schon offenes Chrome des Nutzers wird weder benutzt noch gestoert.
    # - --use-mock-keychain und --password-store=basic: kein Zugriff auf den macOS-Schluesselbund (sonst fragt macOS mit einem Fenster
    #   "Chrome moechte den Schluesselbund benutzen"), das war die wahrscheinliche Ursache der Fenster in AP-SEC8a.
    # - keine Erststart-, Standardbrowser-, Anmelde-, Erweiterungs- und Update-Fragen; keine Absturzmeldung.
    cmd = [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
           "--use-mock-keychain", "--password-store=basic", "--noerrdialogs", "--disable-extensions", "--disable-sync",
           "--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--disable-breakpad",
           "--disable-notifications", "--disable-features=MediaRouter,Translate,OptimizationHints,DialMediaRouteProvider",
           f"--user-data-dir={profil}", "--hide-scrollbars"] \
        + (["--no-sandbox"] if hasattr(os, "geteuid") and os.geteuid() == 0 else []) + args
    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180,
                       start_new_session=True)
    if r.returncode != 0:
        # Chrome meldet beim Beenden manchmal Fehler (Teardown watchdog), obwohl die Datei fertig ist: dann gilt sie.
        ziele = [a.split("=", 1)[1] for a in args if a.startswith(("--print-to-pdf=", "--screenshot="))]
        if not ziele or not all(os.path.isfile(z) and os.path.getsize(z) > 0 for z in ziele):
            raise subprocess.CalledProcessError(r.returncode, cmd)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("daten"); p.add_argument("--html"); p.add_argument("--pdf")
    p.add_argument("--bild-html-hell"); p.add_argument("--bild-html-dunkel"); p.add_argument("--bild-pdf-seite1")
    a = p.parse_args()
    if (a.bild_html_hell or a.bild_html_dunkel) and not a.html:
        p.error("--bild-html-hell/--bild-html-dunkel brauchen --html")
    with open(a.daten, encoding="utf-8") as f:
        d = json.load(f)
    global _UI
    _UI = d.get("ui") or ui_laden(d.get("sprache"))
    if a.html:
        with open(a.html, "w", encoding="utf-8") as f:
            f.write(baue(d, "html"))
    tmp = tempfile.mkdtemp(prefix="bericht_")
    try:
        if a.pdf and not a.bild_pdf_seite1 and not chrome_finden():
            print(u("kein_chrome"), file=sys.stderr)
        elif a.pdf or a.bild_pdf_seite1:
            q = os.path.join(tmp, "pdf.html")
            with open(q, "w", encoding="utf-8") as f:
                f.write(baue(d, "pdf"))
            out = a.pdf or os.path.join(tmp, "p.pdf")
            chrome([f"--print-to-pdf={out}", "--no-pdf-header-footer", "file://" + q], os.path.join(tmp, "prof1"))
            if a.bild_pdf_seite1:
                subprocess.run(["sips", "-s", "format", "png", out, "--out", a.bild_pdf_seite1], check=True, stdout=subprocess.DEVNULL)
        for opt, thema in ((a.bild_html_hell, "hell"), (a.bild_html_dunkel, "dunkel")):
            if opt:
                chrome([f"--screenshot={opt}", "--window-size=1100,1500", "file://" + os.path.abspath(a.html) + "#" + thema],
                       os.path.join(tmp, "prof_" + thema))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
