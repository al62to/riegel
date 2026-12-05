<!DOCTYPE html>
<!--
Copyright 2026 Ali Tonc. Riegel report template. License: see LICENSE and LICENSE-ADDITIONAL.md in the Riegel repository
SPDX-License-Identifier: LicenseRef-Riegel
-->
<html lang="$T_html_lang" data-modus="$MODUS">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<meta name="color-scheme" content="light dark">
<title>$TITEL</title>
<style>
/* Farben: hell als Grundwert, dunkel ueber prefers-color-scheme oder #dunkel in der Adresse. Flach: keine Verlaeufe, keine Schatten. */
:root{color-scheme:light;
--bg:#ffffff;--fg:#1c1b22;--muted:#5b5866;--line:#e3e1ea;--card:#f6f5f9;--link:#4f35a1;--kopf:#2b1a4a;--kopf-fg:#ffffff;--kopf-muted:#d6cdea;
--krit:#b4123a;--krit-fg:#ffffff;--hoch:#a3122f;--hoch-bg:#fde8ec;--mittel:#7a4b00;--mittel-bg:#fdefcc;--niedrig:#1d4f99;--niedrig-bg:#e3edfb;
--null:#5f5c6b;--null-bg:#efeef3;--ok:#1b6b3a;--ok-bg:#e2f3e8;--akz:#4d3d80;--akz-bg:#ece8f6;--neu:#4f35a1;--neu-fg:#ffffff;
--r-krit:#b4123a;--r-hoch:#e0475f;--r-mittel:#d99a00;--r-niedrig:#3b78d8;--r-ok:#2f9e5a;--r-akz:#8a7cc0;--r-grau:#a19eab;
--ring-gut:#2f9e5a;--ring-mittel:#d9a400;--ring-schlecht:#d23a54;--aktuell:#efeafb}
@media screen and (prefers-color-scheme:dark){:root:not([data-theme=hell]){color-scheme:dark;
--bg:#121117;--fg:#ecebf1;--muted:#aba8b8;--line:#2f2d3a;--card:#1c1b25;--link:#c0aef7;--kopf:#2e1d52;--kopf-fg:#ffffff;--kopf-muted:#cfc4ea;
--krit:#ff6b86;--krit-fg:#1a070c;--hoch:#ffa3b3;--hoch-bg:#3d1720;--mittel:#f5c96a;--mittel-bg:#3a2c0c;--niedrig:#9cc2f7;--niedrig-bg:#142640;
--null:#a7a4b3;--null-bg:#24232d;--ok:#86dca6;--ok-bg:#13301f;--akz:#c9bcf5;--akz-bg:#2a2440;--neu:#a48ef0;--neu-fg:#120d20;
--r-krit:#ff6b86;--r-hoch:#ff8fa3;--r-mittel:#f2c14e;--r-niedrig:#6fa6f0;--r-ok:#5fd08a;--r-akz:#a597dc;--r-grau:#6d6a7a;
--ring-gut:#5fd08a;--ring-mittel:#f2c94c;--ring-schlecht:#ff7d8f;--aktuell:#262036}}
@media screen{html[data-theme=dunkel]{color-scheme:dark;
--bg:#121117;--fg:#ecebf1;--muted:#aba8b8;--line:#2f2d3a;--card:#1c1b25;--link:#c0aef7;--kopf:#2e1d52;--kopf-fg:#ffffff;--kopf-muted:#cfc4ea;
--krit:#ff6b86;--krit-fg:#1a070c;--hoch:#ffa3b3;--hoch-bg:#3d1720;--mittel:#f5c96a;--mittel-bg:#3a2c0c;--niedrig:#9cc2f7;--niedrig-bg:#142640;
--null:#a7a4b3;--null-bg:#24232d;--ok:#86dca6;--ok-bg:#13301f;--akz:#c9bcf5;--akz-bg:#2a2440;--neu:#a48ef0;--neu-fg:#120d20;
--r-krit:#ff6b86;--r-hoch:#ff8fa3;--r-mittel:#f2c14e;--r-niedrig:#6fa6f0;--r-ok:#5fd08a;--r-akz:#a597dc;--r-grau:#6d6a7a;
--ring-gut:#5fd08a;--ring-mittel:#f2c94c;--ring-schlecht:#ff7d8f;--aktuell:#262036}}
*{box-sizing:border-box}
html{scroll-behavior:smooth;scroll-padding-top:1rem}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--link)}
code{font:.9em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--card);border:1px solid var(--line);padding:0 .3em;border-radius:4px;overflow-wrap:anywhere}
p{margin:.5rem 0}

/* Seitenleiste (nur Bildschirm) */
nav.seite{position:fixed;top:0;left:0;bottom:0;width:212px;padding:1.4rem 1rem;border-right:1px solid var(--line);background:var(--card);overflow-y:auto}
nav.seite .marke{display:flex;align-items:center;gap:.6rem;margin:0 0 1.2rem .4rem}
nav.seite .marke b{display:inline-grid;place-items:center;width:2rem;height:2rem;border-radius:50%;font-size:1rem;color:#fff}
nav.seite .marke b.teil{background:#5f5c6b}nav.seite .marke b.gut{background:#1f7a43}nav.seite .marke b.mittel{background:#8a6400}nav.seite .marke b.schlecht{background:#b4123a}
nav.seite .marke span{font-size:.85rem;color:var(--muted);line-height:1.25}
nav.seite a{display:block;padding:.45rem .6rem;border-radius:6px;color:var(--fg);text-decoration:none;font-weight:500}
nav.seite a:hover,nav.seite a:focus-visible{background:var(--line)}
nav.seite a:focus-visible{outline:2px solid var(--link);outline-offset:1px}
nav.seite a small{color:var(--muted);font-weight:400}
main{min-width:0;margin-left:212px;padding:1.6rem 2.2rem 4rem;max-width:calc(212px + 980px)}
.inhalt{max-width:940px}

/* Kopfleiste */
.kopf{background:var(--kopf);color:var(--kopf-fg);border-radius:10px;padding:.75rem 1.1rem;display:flex;flex-wrap:wrap;align-items:center;gap:.4rem 1rem;justify-content:space-between;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.kopf .wer{font-weight:650;font-size:1.05rem}
.kopf .wann{color:var(--kopf-muted);font-size:.92rem;margin-left:.5rem;display:inline-block}
.kopf .plaks{display:flex;gap:.4rem;flex-wrap:wrap}
h1{font-size:1.75rem;line-height:1.2;margin:1.4rem 0 1rem;font-weight:700;letter-spacing:-.01em}
h2{font-size:1.3rem;margin:2.6rem 0 .9rem;padding-bottom:.35rem;border-bottom:1px solid var(--line);font-weight:650}
h3{font-size:1.05rem;margin:1.4rem 0 .5rem;font-weight:650}

/* Plaketten */
.plak{display:inline-block;font-size:.8rem;font-weight:650;border-radius:999px;padding:.15rem .65rem;line-height:1.5;white-space:nowrap;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.plak.krit{background:var(--krit);color:var(--krit-fg)}
.plak.hoch{background:var(--hoch-bg);color:var(--hoch)}
.plak.mittel{background:var(--mittel-bg);color:var(--mittel)}
.plak.niedrig{background:var(--niedrig-bg);color:var(--niedrig)}
.plak.null,.plak.grau{background:var(--null-bg);color:var(--null)}
.plak.ok{background:var(--ok-bg);color:var(--ok)}
.plak.akz{background:var(--akz-bg);color:var(--akz)}
.plak.neu{background:var(--neu);color:var(--neu-fg)}
.kopf .plak.hell{background:rgba(255,255,255,.14);color:#fff}
.kopf .plak.mittel{background:#fdefcc;color:#5e3a00}.kopf .plak.niedrig{background:#e3edfb;color:#1d4f99}.kopf .plak.hoch{background:#fde8ec;color:#8f0f29}.kopf .plak.krit{background:#ff6b86;color:#1a070c}

/* Ring und Ergebnis */
.held{display:grid;grid-template-columns:200px minmax(0,1fr);gap:1.6rem;align-items:center;margin:.4rem 0 1.4rem}
.zusatz{display:flex;flex-direction:column;align-items:center;gap:.3rem;margin-top:.5rem}
.zusatz .plak{font-size:.85rem}
.plak.stufe-grund{background:var(--mittel-bg);color:var(--mittel);border:1px solid var(--mittel)}
.plak.stufe-voll{background:var(--ok-bg);color:var(--ok);border:1px solid var(--ok)}
.unvoll{border:2px solid var(--krit);border-radius:10px;padding:.7rem 1rem;margin:.2rem 0 1rem;break-inside:avoid;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.unvoll ul{margin:.3rem 0 0 1.1rem;padding:0}
.stufentext{border-left:4px solid var(--mittel);padding:.2rem .9rem;margin:0 0 1rem;break-inside:avoid}
.notebox{text-align:center}
.ring{display:block;margin:0 auto}
.ring .spur{stroke:var(--line)}
.ring.gut .wert{stroke:var(--ring-gut)}.ring.mittel .wert{stroke:var(--ring-mittel)}.ring.schlecht .wert{stroke:var(--ring-schlecht)}.ring.teil .wert{stroke:none}
.unvoll.teillauf{border-color:var(--fg)}
.ring .buchst{font:700 56px system-ui,-apple-system,"Segoe UI",sans-serif;fill:var(--fg)}
.ergebnis{font-size:1.2rem;font-weight:600;line-height:1.45;margin:0 0 .9rem}
.schweren{display:flex;gap:.45rem;flex-wrap:wrap}
.schweren .plak{font-size:.88rem;padding:.25rem .8rem}

/* Kennzahlen */
.kzreihe{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.8rem;margin:1rem 0 1rem}
.kz{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.8rem .95rem;min-width:0}
.kz .l{font-size:.82rem;color:var(--muted);font-weight:600}
.kz .n{font-size:1.7rem;font-weight:700;line-height:1.2;margin:.2rem 0 .15rem;overflow-wrap:anywhere}
.kz .n.klein{font-size:1.1rem;line-height:1.5;color:var(--muted)}
.kz .s{font-size:.8rem;color:var(--muted);line-height:1.35}
.balken{display:flex;gap:2px;height:10px;border-radius:5px;overflow:hidden;background:var(--line);margin:.4rem 0 .5rem;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.leerbalken{background:var(--line)}
.seg{display:block;height:100%}
.seg.krit,.pkt.krit{background:var(--r-krit)}.seg.hoch,.pkt.hoch{background:var(--r-hoch)}.seg.mittel,.pkt.mittel{background:var(--r-mittel)}
.seg.niedrig,.pkt.niedrig{background:var(--r-niedrig)}.seg.ok,.pkt.ok{background:var(--r-ok)}.seg.akz,.pkt.akz{background:var(--r-akz)}
.legende{display:flex;flex-wrap:wrap;gap:.3rem 1.1rem;font-size:.82rem;color:var(--muted);margin:0}
.legende span{display:inline-flex;align-items:center;gap:.35rem}
.pkt{display:inline-block;width:.65rem;height:.65rem;border-radius:2px;-webkit-print-color-adjust:exact;print-color-adjust:exact}

/* Befund-Karten */
details.befund{border:1px solid var(--line);border-left:5px solid var(--r-grau);border-radius:8px;margin:.55rem 0;background:var(--bg)}
details.befund.krit{border-left-color:var(--r-krit)}details.befund.hoch{border-left-color:var(--r-hoch)}
details.befund.mittel{border-left-color:var(--r-mittel)}details.befund.niedrig{border-left-color:var(--r-niedrig)}
details.befund.ok{border-left-color:var(--r-ok)}details.befund.akz{border-left-color:var(--r-akz)}
details.befund>summary{cursor:pointer;padding:.65rem .9rem;font-weight:600;list-style:none;display:flex;gap:.6rem;align-items:baseline;flex-wrap:wrap}
details.befund>summary::-webkit-details-marker{display:none}
details.befund>summary::before{content:"+";font-weight:700;width:.8rem;color:var(--muted)}
details.befund[open]>summary::before{content:"\2212"}
details.befund>summary:focus-visible{outline:2px solid var(--link);outline-offset:2px;border-radius:6px}
details.befund .titel{flex:1 1 16rem;min-width:0}
details.befund .plaks{display:flex;gap:.35rem;flex-wrap:wrap}
.tag{font-size:.74rem;font-weight:700;border-radius:4px;padding:.05rem .45rem;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.tag.krit{background:var(--krit);color:var(--krit-fg)}.tag.hoch{background:var(--hoch-bg);color:var(--hoch)}
.tag.mittel{background:var(--mittel-bg);color:var(--mittel)}.tag.niedrig{background:var(--niedrig-bg);color:var(--niedrig)}
.tag.unbek,.tag.hinweis{background:var(--null-bg);color:var(--null)}
.body{padding:0 1rem 1rem 2.2rem}
dl{margin:.2rem 0;display:grid;grid-template-columns:11rem 1fr;gap:.35rem 1rem}
dt{font-weight:600;color:var(--muted);font-size:.92rem}dd{margin:0;min-width:0}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:.6rem .7rem;margin:0 0 .4rem;font:.88rem/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.fixkasten{margin:.7rem 0 .2rem;border:1px solid var(--link);border-radius:8px;padding:.6rem .7rem;break-inside:avoid}
.fixkopf{font-weight:650;margin:0 0 .4rem}
.fixkopf .leer{font-weight:400;font-size:.88rem}
p.klein{font-size:.8rem;color:var(--muted);margin:.6rem 0 0}
q{quotes:"„" "“"}
details.befund.hinweis{border-left-color:var(--r-grau)}
table.uebers td:nth-child(1){font-weight:600;white-space:nowrap}
table.uebers td:nth-child(2){white-space:nowrap}
button.kopieren{font:inherit;font-size:.9rem;font-weight:600;cursor:pointer;border:1px solid var(--link);color:var(--link);background:transparent;border-radius:6px;padding:.35rem .8rem}
button.kopieren:hover,button.kopieren:focus-visible{background:var(--link);color:var(--bg)}
button.kopieren:focus-visible{outline:3px solid var(--fg);outline-offset:2px}

table{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.93rem}
th,td{border-bottom:1px solid var(--line);padding:.45rem .6rem;text-align:left;vertical-align:top}
th{font-weight:600;color:var(--muted);border-bottom-width:2px}
tr.aktuell td{background:var(--aktuell)}
.table-wrap{overflow-x:auto}
.nurdruck{display:none}
.leer{color:var(--muted)}
ul{padding-left:1.3rem}li{margin:.25rem 0}
footer{margin-top:3rem;color:var(--muted);font-size:.88rem;border-top:1px solid var(--line);padding-top:.8rem}

@media (max-width:960px){
 nav.seite{position:sticky;width:auto;bottom:auto;height:auto;z-index:2;border-right:none;border-bottom:1px solid var(--line);padding:.4rem .6rem;display:flex;flex-wrap:wrap;gap:.1rem;align-items:center}
 nav.seite .marke{margin:0 .6rem 0 0}nav.seite .marke span{display:none}
 nav.seite a{padding:.3rem .55rem}
 main{margin-left:0;padding:1rem 1rem 3rem}
 .kzreihe{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media (max-width:620px){
 .held{grid-template-columns:minmax(0,1fr)}
 .plak{white-space:normal}
 .kopf .wann{margin-left:0;display:block}
 dl{grid-template-columns:minmax(0,1fr)}dt{margin-top:.4rem}
 .body{padding-left:1rem}
}

@page{size:A4;margin:16mm 16mm 20mm 16mm;@bottom-center{content:counter(page) " / " counter(pages);font:9pt system-ui,sans-serif;color:#555}}
@media print{
 :root{--fg:#000;--muted:#444;--line:#cfcdd6;--link:#000}
 body{font-size:10.5pt;line-height:1.45}
 nav.seite,button.kopieren,.nurscreen{display:none!important}
 /* AP-SEC9d Teil B: im PDF nie abschneiden. Breite Tabellen stehen dort als Liste (.tabliste). Den Rollbereich nicht auf
    „sichtbar“ stellen: dann verkleinert Chrome die ganze Seite. Die Testsuite prüft jedes Galerie-PDF mit pdf_rand.py. */
 .nurdruck{display:block}
 /* Der Fußtext steht nie allein auf der letzten Seite (Variante 5 hatte sonst eine Seite nur mit dem Fußtext) */
 footer{margin-top:1rem;padding-top:.4rem;font-size:8.5pt;line-height:1.3;break-before:avoid;break-inside:avoid}
 .tabzeile{display:flow-root;break-inside:avoid;border-top:1px solid var(--line);padding:.35rem 0 .15rem}
 .tabzeile:last-child{border-bottom:1px solid var(--line)}
 .tabtitel{margin:0 0 .2rem}
 .tabliste dd{overflow-wrap:anywhere}
 /* Merkmal und Stand fest nebeneinander: bricht ein langes Merkmal um, bleibt sein Stand in derselben Zeile (Raster statt
    schwebender linker Spalte; eine Zeile ist klein und wird nicht über Seiten geteilt, darum hier kein Umbruchproblem) */
 .tabliste dl{display:grid;grid-template-columns:11rem minmax(0,1fr);gap:.1rem .8rem;margin:0}
 .tabliste dt{float:none;clear:none;width:auto;margin:0}
 .tabliste dd{margin:0}
 .fixkasten{border-width:1.5px}
 table.uebers{font-size:9.5pt}
 main{margin:0;padding:0;max-width:none}
 .inhalt{max-width:none}
 /* AP-SEC9c Teil E: kein erzwungener Umbruch nach der Übersicht; „Was geprüft wurde“ folgt direkt (keine fast leeren Seiten) */
 h1{font-size:20pt;margin:1rem 0 .6rem}
 h2{break-after:avoid;margin-top:1.6rem}h3{break-after:avoid}
 .held{grid-template-columns:170px minmax(0,1fr);gap:1.2rem;margin-bottom:1rem}
 .kzreihe{grid-template-columns:repeat(4,minmax(0,1fr))}
 details.befund>summary{break-after:avoid;break-inside:avoid}
 details.befund>summary::before,details.befund[open]>summary::before{display:none}
 /* Chrome bricht ein Grid im Druck nicht um (ganze Karte rutscht auf die nächste Seite, AP-SEC9c Teil E): Liste als Block */
 dl{display:block}
 dt{float:left;clear:left;width:9.5rem;break-inside:avoid;break-after:avoid}
 dd{margin:0 0 .3rem 10rem}
 .body{padding-left:1rem}
 a{text-decoration:none;color:inherit}
 pre{font-size:8.6pt;line-height:1.4}
}
</style>
</head>
<body>
<nav class="seite" aria-label="$T_abschnitte">
<div class="marke"><b class="$NOTE_KLASSE" aria-hidden="true">$NOTE</b><span>$T_gesamtnote $NOTE<br>$T_stand $DATUM</span></div>
<a href="#uebersicht">$T_nav_uebersicht</a>
<a href="#wasgeprueft">$T_nav_wasgeprueft</a>
<a href="#befunde">$T_nav_befunde</a>
$NAV_ANALYSE<a href="#kosten">$T_nav_kosten</a>
<a href="#akzeptiert">$T_nav_akzeptiert <small>($N_AKZ)</small></a>
<a href="#behoben">$T_nav_behoben <small>($N_BEHOBEN)</small></a>
<a href="#anhang">$T_nav_anhang</a>
</nav>
<main><div class="inhalt">
<section class="deck" id="uebersicht">
<header class="kopf">
<div><span class="wer">$PROJEKT</span><span class="wann">$T_geprueft_am $DATUM</span></div>
<div class="plaks">$KOPFPLAK</div>
</header>
<h1>$TITEL</h1>
$UNVOLL
<div class="held">
<div class="notebox">$RING$NOTEZUSATZ</div>
<div><p class="ergebnis">$ERGEBNIS</p>
<div class="schweren" role="list" aria-label="$T_schweren_label">$SCHWEREN</div></div>
</div>
<div class="kzreihe">$KENNZAHLEN</div>
$STUFETEXT
$VERTEILUNG
<h2 id="kurz">$T_kurzfassung</h2>
$KURZ
</section>

<h2 id="wasgeprueft">$T_wasgeprueft</h2>
$WASGEPRUEFT

<h2 id="befunde">$T_befunde_titel</h2>
<p class="nurscreen leer">$T_befunde_hilfe</p>
$BEFUNDE

<h2 id="hinweise">$T_hinweise</h2>
$HINWEISE

<h2 id="keinbefund">$T_kein_befund_titel</h2>
$KEINBEFUND

$ANALYSE
<h2 id="kosten">$T_kosten</h2>
$KOSTEN

<h2 id="akzeptiert">$T_akzeptiert_titel ($N_AKZ)</h2>
$AKZEPTIERT

<h2 id="behoben">$T_behoben_titel ($N_BEHOBEN)</h2>
$BEHOBEN

<h2 id="anhang">$T_anhang_titel</h2>
$PRUEFSTAND
<h3>$T_werkzeug_versionen</h3>
<div class="table-wrap"><table><thead><tr><th>$T_spalte_werkzeug</th><th>$T_spalte_version</th></tr></thead><tbody>$WERKZEUGE</tbody></table></div>
$ANHANG
<h3 id="note">$T_note_entsteht</h3>
<div class="table-wrap"><table><thead><tr><th>$T_spalte_note</th><th>$T_spalte_regel</th></tr></thead><tbody>$NOTENREGEL</tbody></table></div>
<p>$T_note_erklaerung</p>
<p>$T_akzeptiert_erklaerung</p>
<p>$T_schwere_erklaerung</p>

<footer>$FUSS</footer>
</div></main>
<script>
(function(){
 var T_KOPIERT=$T_JS_kopiert, T_FEHLER=$T_JS_kopieren_fehler;
 var h=(location.hash||"").replace("#","").split("&");
 if(h[0]==="hell"||h[0]==="dunkel"){document.documentElement.setAttribute("data-theme",h[0]);}
 h.forEach(function(x){if(x.indexOf("auf=")===0){var d=document.getElementById("b_"+x.slice(4));if(d){d.open=true;}}});
 document.querySelectorAll("button.kopieren").forEach(function(b){
  b.addEventListener("click",function(){
   var t=document.getElementById(b.getAttribute("data-ziel")).innerText;
   function ok(){var o=b.textContent;b.textContent=T_KOPIERT;setTimeout(function(){b.textContent=o;},1800);}
   function fallback(){var a=document.createElement("textarea");a.value=t;a.style.position="fixed";a.style.opacity="0";document.body.appendChild(a);a.select();try{document.execCommand("copy");ok();}catch(e){b.textContent=T_FEHLER;}document.body.removeChild(a);}
   if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(ok,fallback);}else{fallback();}
  });
 });
})();
</script>
</body>
</html>
