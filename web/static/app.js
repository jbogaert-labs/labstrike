// =============================================================================
// web/static/app.js  -  Al het JavaScript van het dashboard, uit één bestand
// =============================================================================
// WAT:   (1) bevestigingen: <form data-bevestig="tekst"> (of op de submit-knop)
//            vraagt eerst confirm();
//        (2) <select data-auto-submit> verstuurt zijn formulier bij een keuze;
//        (3) het dubbel-formulier (doelpagina) kiest zelf zijn actie-URL;
//        (4) tabs op het dashboard (<nav id="tabs">), keuze onthouden;
//        (5) filterbalk boven tabellen met data-filter;
//        (6) bulk-triage op de doelpagina: teller, knop, "alles zichtbaar" (D11);
//        (7) live updatelog op Beheer > Over & updates (19-12);
//        (9) statusblok tijdens een run verversen, zonder de pagina te herladen;
//        (10) pagina's van een lopende run volgen vanzelf mee (data-ververs);
//        (11) een formulier gaat maar één keer weg, ook na een dubbele klik;
//        (12) melding als de verbinding wegvalt terwijl de pagina iets volgt;
//        (8) kleurkiezer op Beheer > Huisstijl: hex, RGB en een direct voorbeeld.
// WAAROM: Zonder inline scripts en on*-attributen kan de CSP
//        script-src 'self' zijn (zonder 'unsafe-inline'). Een geïnjecteerd
//        <script> of onclick in een hostnaam/titel wordt dan door de browser
//        geweigerd, ook als ergens een escape zou ontbreken. De bevestigingstekst
//        staat in een data-attribuut: Jinja escapet die als HTML, en wij lezen ze
//        als tekst, dus een apostrof in een hostnaam kan geen script meer worden.
// =============================================================================
(function () {
  "use strict";

  // i18n: teksten komen uit de vertaalbestanden (js.*), door _gebruiker.html als JSON
  // in data-teksten gezet. Ontbreekt dat blok, dan de Nederlandse tekst als terugval.
  var TXT = {};
  try { TXT = JSON.parse(document.getElementById("js-teksten").getAttribute("data-teksten")) || {}; } catch (e) { TXT = {}; }
  var T = function (k, terug) { return TXT[k] || terug; };

  // (11) Een POST die al onderweg is, gaat niet nog eens weg: op een trage verbinding
  // startte of bewaarde een tweede klik alles dubbel. Alles wat STOPT valt erbuiten: een
  // stopknop moet altijd werken, ook als de vorige klik bleef hangen. Na 30 s (of als je
  // met 'terug' op de pagina komt) mag het formulier weer.
  var STOPPEN = /\/(stop|killswitch|afbreken)$/;
  var onderweg = [];
  var vrijgeven = function (f) {
    f.removeAttribute("data-onderweg");
    f.querySelectorAll("[aria-busy]").forEach(function (k) { k.removeAttribute("aria-busy"); });
  };
  var eenmalig = function (f) {
    return (f.getAttribute("method") || "").toLowerCase() === "post" &&
           !STOPPEN.test(f.getAttribute("action") || "");
  };
  window.addEventListener("pageshow", function () { onderweg.splice(0).forEach(vrijgeven); });

  // (1) Bevestigen vóór versturen. Ook voor forms die later in de pagina komen.
  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (!(f instanceof HTMLFormElement)) return;
    if (f.hasAttribute("data-onderweg")) { ev.preventDefault(); return; }
    // Ook op de aangeklikte knop zelf ("Importeren" vraagt bevestiging,
    // "Opnieuw controleren" in hetzelfde formulier niet).
    var knop = ev.submitter;
    var tekst = (knop && knop.getAttribute && knop.getAttribute("data-bevestig")) ||
                f.getAttribute("data-bevestig");
    if (tekst && !window.confirm(tekst)) {
      ev.preventDefault();
      return;
    }
    // (3) Dubbel markeren: actie = /findings/<gekozen dubbel>/dubbel, en de twee
    // keuzes moeten verschillen.
    if (f.hasAttribute("data-dubbel-form")) {
      if (f.dubbel.value === f.hoofd_id.value) {
        ev.preventDefault();
        window.alert(T("dubbel_kies", "Kies twee verschillende bevindingen"));
        return;
      }
      f.action = "/findings/" + encodeURIComponent(f.dubbel.value) + "/dubbel";
    }
    if (eenmalig(f)) {
      f.setAttribute("data-onderweg", "");
      if (knop) knop.setAttribute("aria-busy", "true");
      onderweg.push(f);
      setTimeout(function () { vrijgeven(f); }, 30000);
    }
  }, true);

  // (2) Automatisch versturen bij een keuze in een lijst.
  document.addEventListener("change", function (ev) {
    var el = ev.target;
    if (el && el.hasAttribute && el.hasAttribute("data-auto-submit") && el.form) {
      el.form.submit();
    }
  });

  // (5) Filterbalk boven elke <table data-filter>. Zoekt in de tekst van
  // de rij, filtert op minimale ernst (rijen met data-ernst) en, met
  // data-filter-gesloten, verbergt standaard de gesloten rijen (class "gesloten").
  // Puur weergave in de browser: er gaat niets naar de server.
  var RANG = { INFO: 0, LAAG: 1, MIDDEL: 2, HOOG: 3, KRITIEK: 4 };
  document.querySelectorAll("table[data-filter]").forEach(function (tabel) {
    var rijen = Array.prototype.slice.call(tabel.querySelectorAll("tr[data-ernst]"));
    if (rijen.length < 2) return;
    var balk = document.createElement("div");
    balk.className = "filterbalk row";
    var zoek = document.createElement("input");
    zoek.type = "search"; zoek.placeholder = T("zoek", "zoeken (titel, doel, poort, id…)"); zoek.size = 28;
    zoek.setAttribute("aria-label", zoek.placeholder);
    var ernst = document.createElement("select");
    ernst.setAttribute("aria-label", T("alle_ernst", "alle ernst"));
    [["", T("alle_ernst", "alle ernst")], ["KRITIEK", T("kritiek", "kritiek")], ["HOOG", T("hoog", "≥ hoog")], ["MIDDEL", T("middel", "≥ middel")], ["LAAG", T("laag", "≥ laag")]]
      .forEach(function (o) { var e = document.createElement("option"); e.value = o[0]; e.textContent = o[1]; ernst.appendChild(e); });
    var gesloten = null;
    if (tabel.hasAttribute("data-filter-gesloten")) {
      var lbl = document.createElement("label"); lbl.className = "muted";
      gesloten = document.createElement("input"); gesloten.type = "checkbox";
      lbl.appendChild(gesloten); lbl.appendChild(document.createTextNode(" " + T("ook_gesloten", "ook gesloten")));
    }
    var teller = document.createElement("span"); teller.className = "muted";
    balk.appendChild(zoek); balk.appendChild(ernst); if (gesloten) balk.appendChild(gesloten.parentNode); balk.appendChild(teller);
    tabel.parentNode.insertBefore(balk, tabel);
    var pas = function () {
      var q = zoek.value.trim().toLowerCase(), min = RANG[ernst.value] || 0, n = 0;
      rijen.forEach(function (r) {
        var ok = (!q || r.textContent.toLowerCase().indexOf(q) >= 0)
          && (RANG[r.getAttribute("data-ernst")] || 0) >= min
          && (!gesloten || gesloten.checked || !r.classList.contains("gesloten"));
        r.hidden = !ok; if (ok) n++;
        // Een verborgen rij mag nooit stil mee in een bulkactie.
        if (!ok) r.querySelectorAll("input[data-bulk]").forEach(function (v) { v.checked = false; });
      });
      teller.textContent = n + " " + T("van", "van") + " " + rijen.length;
      document.dispatchEvent(new Event("bulk-telling"));
    };
    zoek.addEventListener("input", pas); ernst.addEventListener("change", pas);
    if (gesloten) gesloten.addEventListener("change", pas);
    pas();
  });

  // (6) Bulk-triage op de doelpagina. Telt de aangevinkte (zichtbare)
  // bevindingen, zet de knop pas aan vanaf 1, en "alles" vinkt enkel zichtbare rijen.
  var bulkForm = document.getElementById("bulkform");
  if (bulkForm) {
    var vinkjes = function () { return Array.prototype.slice.call(document.querySelectorAll("input[data-bulk]")); };
    var tel = function () {
      var n = vinkjes().filter(function (v) { return v.checked; }).length;
      var t = bulkForm.querySelector("[data-bulk-teller]"); if (t) t.textContent = n;
      var k = bulkForm.querySelector("[data-bulk-knop]"); if (k) k.disabled = n === 0;
      // "Alles"-vinkje volgt de werkelijkheid: aan enkel als elke zichtbare rij aan staat.
      var a = document.querySelector("input[data-bulk-alles]");
      var zichtbaar = vinkjes().filter(function (v) { return !v.closest("tr").hidden; });
      if (a) a.checked = zichtbaar.length > 0 && zichtbaar.every(function (v) { return v.checked; });
    };
    vinkjes().forEach(function (v) { v.addEventListener("change", tel); });
    var alles = document.querySelector("input[data-bulk-alles]");
    if (alles) alles.addEventListener("change", function () {
      vinkjes().forEach(function (v) { if (!v.closest("tr").hidden) v.checked = alles.checked; });
      tel();
    });
    document.addEventListener("bulk-telling", tel);
    tel();
  }

  // (4) Tabs op het dashboard. Puur weergave, verandert niets.
  var nav = document.getElementById("tabs");
  if (nav) {
    var namen = [];
    nav.querySelectorAll("button[data-tab]").forEach(function (b) { namen.push(b.getAttribute("data-tab")); });
    var kies = function (naam) {
      if (namen.indexOf(naam) < 0) naam = namen[0];
      document.querySelectorAll("section[data-tab]").forEach(function (s) {
        s.hidden = s.getAttribute("data-tab") !== naam;
      });
      nav.querySelectorAll("button[data-tab]").forEach(function (b) {
        var actief = b.getAttribute("data-tab") === naam;
        b.classList.toggle("actief", actief);
        if (actief) b.setAttribute("aria-current", "true"); else b.removeAttribute("aria-current");
      });
      try { localStorage.setItem("orch-tab", naam); } catch (e) {}
      history.replaceState(null, "", location.pathname + location.search + "#" + naam);
    };
    nav.querySelectorAll("button[data-tab]").forEach(function (b) {
      b.addEventListener("click", function () { kies(b.getAttribute("data-tab")); });
    });
    var start = (location.hash || "").slice(1);
    if (!start) { try { start = localStorage.getItem("orch-tab") || ""; } catch (e) {} }
    kies(start);
    // Een link naar "#bevindingen" (KPI-tegels) wisselt van tab zonder
    // herladen. replaceState in kies() vuurt geen hashchange, dus geen lus.
    window.addEventListener("hashchange", function () {
      var naam = (location.hash || "").slice(1);
      if (namen.indexOf(naam) >= 0) { kies(naam); nav.scrollIntoView({ block: "start" }); }
    });
  }

  // (7) Live updatelog (Beheer > Over & updates). Zolang een update loopt (of net
  // aangevraagd is) elke 2 s /api/over/updatelog?vanaf=<byte> vragen en enkel de
  // nieuwe regels toevoegen (textContent: nooit HTML). Tijdens de herstart van de
  // orchestrator lukt dat even niet: dan "herstart…" tonen en blijven proberen. Is de
  // update klaar (of draait er een andere versie), dan de pagina herladen zodat de
  // nieuwe versie en status zichtbaar worden. Zonder update: niets vragen.
  var ulog = document.getElementById("updatelog");
  if (ulog && ulog.getAttribute("data-bron")) {
    var bron = ulog.getAttribute("data-bron");
    var pos = parseInt(ulog.getAttribute("data-positie") || "0", 10) || 0;
    var versie0 = ulog.getAttribute("data-versie") || "";
    var stat = document.getElementById("updatelog-status");
    var leeg = ulog.getAttribute("data-leeg") || "";
    var zetStatus = function (t) { if (stat) stat.textContent = t; };
    var fouten = 0, gezienBezig = ulog.getAttribute("data-bezig") === "1";
    var voegToe = function (regels) {
      if (!regels.length) return;
      if (ulog.textContent.trim() === leeg.trim()) ulog.textContent = "";
      var onderaan = ulog.scrollHeight - ulog.scrollTop - ulog.clientHeight < 40;
      ulog.textContent += regels.join("\n") + "\n";
      if (onderaan) ulog.scrollTop = ulog.scrollHeight;
    };
    var vraag = function () {
      fetch(bron + "?vanaf=" + pos, { credentials: "same-origin", cache: "no-store" })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (d) {
          fouten = 0;
          if (d.positie < pos) { ulog.textContent = ""; }   // nieuw log (nieuwe update)
          pos = d.positie || 0;
          voegToe(d.regels || []);
          if (d.bezig) { gezienBezig = true; zetStatus(T("updatelog_live", "Live…") + " " + (d.stap || "")); }
          var klaar = !d.bezig && gezienBezig;
          if (klaar || (d.versie && versie0 && d.versie !== versie0)) {
            zetStatus(ulog.getAttribute("data-klaar") || "");
            setTimeout(function () { location.reload(); }, 3000);
            return;
          }
          if (d.bezig) setTimeout(vraag, 2000);
        })
        .catch(function () {
          // App onbereikbaar = de orchestrator herstart tijdens de update.
          fouten++;
          zetStatus(ulog.getAttribute("data-herstart") || "…");
          if (fouten < 300) setTimeout(vraag, fouten < 10 ? 2000 : 5000);
        });
    };
    ulog.scrollTop = ulog.scrollHeight;
    if (gezienBezig) vraag();
  }

  // Gedeeld door (9) en (10): is er iets ingevuld, of staat iemand net in een veld? Dan
  // nooit vanzelf herladen.
  var ingevuld = false, bezigMetKeuze = function () {
    var a = document.activeElement;
    return !!a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName);
  };
  ["input", "change"].forEach(function (soort) {
    document.addEventListener(soort, function () { ingevuld = true; }, true);
  });

  // (12) Valt de verbinding weg, dan bleef er "bezig" staan alsof alles nog klopte. Na
  // twee mislukte pogingen een regel onderaan; lukt het weer, dan verdwijnt hij.
  var balk = null, mislukt = 0;
  var toonBalk = function (tekst, metLink) {
    if (!balk) {
      balk = document.createElement("div");
      balk.id = "verbinding"; balk.setAttribute("role", "status");
      document.body.appendChild(balk);
    }
    balk.textContent = tekst + " ";
    if (metLink) {
      var a = document.createElement("a");
      a.href = ""; a.textContent = T("herlaad", "Pagina herladen");
      balk.appendChild(a);
    }
  };
  var verbonden = function () { mislukt = 0; if (balk) { balk.remove(); balk = null; } };
  var nietVerbonden = function () {
    if (++mislukt === 2) toonBalk(T("geen_verbinding", "Geen verbinding met het dashboard. Wat je hier ziet, kan verouderd zijn."), false);
  };
  // Doorgestuurd of geweigerd = de sessie is voorbij. Dan heeft verder vragen geen zin.
  var afgemeld = function (r) {
    if (!r.redirected && r.status !== 401 && r.status !== 403) return false;
    toonBalk(T("afgemeld", "Je bent niet meer ingelogd."), true);
    return true;
  };

  // (10) Pagina van een lopende run: <p id="bezig" data-ververs="8">. Haalt om de zoveel
  // seconden dezelfde pagina op en neemt enkel dat blok over. Staat het er niet meer in,
  // dan is de run klaar: de hele pagina herladen.
  var volg = document.querySelector("[data-ververs][id]");
  if (volg) {
    var wacht = Math.max(2, parseInt(volg.getAttribute("data-ververs"), 10) || 8) * 1000;
    var haal = function () {
      if (document.hidden) { setTimeout(haal, wacht); return; }
      fetch(location.pathname + location.search, { credentials: "same-origin", cache: "no-store" })
        .then(function (r) {
          if (afgemeld(r)) return;
          if (!r.ok) throw new Error(r.status);
          return r.text().then(function (html) {
            verbonden();
            var nieuw = new DOMParser().parseFromString(html, "text/html").getElementById(volg.id);
            if (!nieuw && !ingevuld && !bezigMetKeuze()) { location.reload(); return; }
            if (nieuw && nieuw.textContent !== volg.textContent) volg.textContent = nieuw.textContent;
            setTimeout(haal, wacht);
          });
        })
        .catch(function () { nietVerbonden(); setTimeout(haal, 15000); });
    };
    setTimeout(haal, wacht);
  }

  // (9) Statusblok. Zolang er een aanval of AI-sweep loopt: elke 8 s enkel dat blok
  // ophalen. WAAROM niet de hele pagina: dan verdween een half ingevulde triage. Eindigt
  // of start er een run, dan klopt de rest van de pagina niet meer: herladen, tenzij je
  // iets ingevuld of aangevinkt hebt; dan verschijnt er een regel met een link.
  var live = document.getElementById("live");
  if (live && live.getAttribute("data-actief") === "1") {
    var stempel = live.getAttribute("data-stempel");
    var nieuw = document.getElementById("live-nieuw");
    var ververs = function () {
      if (document.hidden) { setTimeout(ververs, 8000); return; }
      fetch(live.getAttribute("data-bron"), { credentials: "same-origin", cache: "no-store" })
        .then(function (r) {
          if (afgemeld(r)) return;
          var s = r.headers.get("X-Live-Stempel");
          if (!r.ok || s === null) throw new Error("geen statusblok");   // bv. de loginpagina
          return r.text().then(function (html) {
            verbonden();
            live.innerHTML = html;
            if (s !== stempel) {
              if (!ingevuld && !bezigMetKeuze()) { location.reload(); return; }
              if (nieuw) nieuw.hidden = false;
            }
            // Loopt er niets meer, dan valt er niets meer te verversen.
            if (s) setTimeout(ververs, 8000);
          });
        })
        .catch(function () { nietVerbonden(); setTimeout(ververs, 15000); });
    };
    setTimeout(ververs, 8000);
  }

  // (8) Huisstijl: de kiezer, het hexveld en de drie RGB-velden volgen elkaar, en de
  // pagina toont de kleur meteen. Bewaren doet pas de knop. Knoptekst: zelfde regel als
  // backend/uiterlijk.py (luminantie boven 0,179 = bijna zwart, anders wit).
  var kleurblok = document.querySelector("[data-kleurkiezer]");
  if (kleurblok) {
    var veld = document.getElementById("kleur"), hex = document.getElementById("kleur-hex");
    var kanalen = kleurblok.querySelectorAll("[data-kanaal]");
    var toon = function (kleur, voorbeeld) {
      var rgb = [1, 3, 5].map(function (i) { return parseInt(kleur.substr(i, 2), 16); });
      veld.value = kleur;
      if (document.activeElement !== hex) hex.value = kleur;
      kanalen.forEach(function (k, i) { if (document.activeElement !== k) k.value = rgb[i]; });
      if (!voorbeeld) return;
      var l = rgb.map(function (v) { v /= 255; return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); });
      var op = 0.2126 * l[0] + 0.7152 * l[1] + 0.0722 * l[2] > 0.179 ? "#0b0d11" : "#ffffff";
      var stijl = document.documentElement.style;
      stijl.setProperty("--accent", kleur);
      stijl.setProperty("--accent-op", op);
    };
    toon(veld.value, false);
    veld.addEventListener("input", function () { toon(veld.value, true); });
    hex.addEventListener("input", function () {
      if (/^#[0-9a-f]{6}$/i.test(hex.value)) toon(hex.value.toLowerCase(), true);
    });
    kanalen.forEach(function (k) {
      k.addEventListener("input", function () {
        toon("#" + Array.prototype.map.call(kanalen, function (x) {
          var n = Math.max(0, Math.min(255, parseInt(x.value, 10) || 0));
          return ("0" + n.toString(16)).slice(-2);
        }).join(""), true);
      });
    });
  }
})();
