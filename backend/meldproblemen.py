# =============================================================================
# backend/meldproblemen.py  -  Problemen i.p.v. een berichtenstroom (centraal meldsysteem)
# =============================================================================
# WAT:   Houdt per "probleem" bij wat er open staat en stuurt daarvoor ntfy-meldingen
#        met een VASTE probleem-ID (ntfy sequence_id):
#          - probleem gaat open (of iets nieuws/ergers komt erbij)  -> melding;
#          - herhaling van iets dat al open staat                    -> enkel tellen;
#          - alles weg                                               -> "Opgelost" met
#            DEZELFDE ID, die de melding op de gsm vervangt (sluit).
#        Twee soorten problemen voor pentest (enkel eigen, functionele zaken):
#          - pentest-doel-<id>     : nieuwe/ergere bevindingen op één doel;
#          - pentest-run-mislukt   : scans/runs die mislukten (alle doelen samen),
#                                    opgelost zodra elke mislukte scan weer slaagde.
# WAAROM: centraal meldingsysteem (plan goedgekeurd 8/12/2026):
#        (1) elke melding heeft een vaste probleem-ID en "Opgelost" met dezelfde ID
#            sluit hem; (2) herhalingen bundelen; (3) vaste prioriteitentabel voor
#            alle apps (zie ntfy.py). Infra (dienst down, schijf, back-ups ...) meldt
#            ClusterForge; dit bestand meldt NOOIT infra.
# WAAROM in de DB (tabel meld_problemen) en niet in het geheugen: de orchestrator
#        herstart bij elke uitrol. Zonder bewaarde toestand zou een open probleem na
#        een herstart nooit meer een "Opgelost" krijgen.
#
# PRIORITEIT (centrale tabel, ntfy.PRIO_*):
#   bevinding KRITIEK/HOOG nieuw of erger -> 4 (beveiliging aangetast = degraded)
#   bevinding MIDDEL                      -> 3 (waarschuwing)
#   bevinding LAAG                        -> 2 (info)
#   bevinding INFO                        -> 1 (ruis)
#   scan/run mislukt                      -> 4 (mislukt)
#   Opgelost                              -> 1 (gelukt; vervangt stil de melding)
#   5 (dienst plat/dataverlies) gebruikt pentest nooit: dat ziet ClusterForge.
#
# RUST: een probleem maakt hooguit één keer per NTFY_DEDUP_MIN geluid, tenzij de
#        prioriteit stijgt. Onder NTFY_MIN_PRIORITEIT gaat niets weg (enkel "Opgelost"
#        van een probleem dat al op de gsm staat: anders blijft dat daar hangen).
# NIET-FATAAL: elke fout (DB of ntfy) wordt gelogd; een run faalt nooit op een melding.
# GEEN IP's / evidence in de melding: enkel hostnaam of 'doel #id', ernst, titel, poort.
# =============================================================================
from __future__ import annotations

import contextlib
import copy
import json
import re
import threading
from datetime import datetime, timedelta, timezone

from . import db
from . import i18n
from . import ntfy
from .config import config
from .logging_setup import log

_log = log("meldproblemen")

SOORT_BEVINDINGEN = "bevindingen"
SOORT_RUN_MISLUKT = "run-mislukt"

# Eén probleem voor alle mislukte scans samen. WAAROM niet per doel: valt de
# attacker-container weg, dan mislukt alles tegelijk; één melding "N scans mislukt"
# is dan genoeg (bundelen), niet tien.
PROBLEEM_RUN_MISLUKT = "pentest-run-mislukt"

# Ernst van een bevinding -> centrale prioriteit (zie kop).
SEVERITY_PRIO = {
    "KRITIEK": ntfy.PRIO_DEGRADED,
    "HOOG": ntfy.PRIO_DEGRADED,
    "MIDDEL": ntfy.PRIO_WAARSCHUWING,
    "LAAG": ntfy.PRIO_INFO,
    "INFO": ntfy.PRIO_RUIS,
}
SEVERITY_RANG = {"INFO": 0, "LAAG": 1, "MIDDEL": 2, "HOOG": 3, "KRITIEK": 4}

# Maximaal aantal regels in één melding; de rest als '… en N meer'.
MAX_REGELS = 20
NTFY_UIT = "ntfy uit"
ONDERHOUD_SEC = 300


def probleem_id_doel(target_id) -> str:
    """Vaste probleem-ID voor de bevindingen van één doel (geldig als ntfy sequence_id)."""
    return f"pentest-doel-{int(target_id)}"


def prio_voor_severity(sev) -> int:
    return SEVERITY_PRIO.get(str(sev or "INFO").strip().upper(), ntfy.PRIO_RUIS)


def _nu() -> datetime:
    return datetime.now(timezone.utc)


# -----------------------------------------------------------------------------
# 1. Opslag van de probleemtoestand
# -----------------------------------------------------------------------------
# Toestand van één probleem (dict):
#   open        : staat het probleem open?
#   items       : {sleutel: {..., prio}} wat er nu open staat (bevindingen of scans)
#   op_gsm      : de laatste melding voor deze ID was een PROBLEEM (geen "Opgelost"),
#                 dus bij sluiten moet er een "Opgelost" komen;
#   prioriteit  : prioriteit van de laatste luide melding;
#   laatst_luid : tijdstip van de laatste luide melding (ontdubbelen);
#   herhalingen : hoe vaak iets dat al open stond opnieuw gezien werd (bundelen);
#   sinds       : begin van de huidige open periode;  opgelost_op; info.
def _lege_toestand() -> dict:
    return {"open": False, "items": {}, "op_gsm": False, "prioriteit": None,
            "laatst_luid": None, "herhalingen": 0, "sinds": None, "opgelost_op": None,
            "info": ""}


class DbOpslag:
    """Toestand in tabel meld_problemen. vergrendel() houdt de rij vast (SELECT ...
    FOR UPDATE) tot de toestand bewaard is. WAAROM: de scheduler-thread en een
    handmatige hertest in de UI kunnen tegelijk hetzelfde probleem bijwerken; zonder
    slot zou één van beide zijn wijziging (of zijn "Opgelost") kwijtraken."""

    @contextlib.contextmanager
    def vergrendel(self, pid: str, soort: str, target_id):
        with db.connect() as conn, conn.cursor() as cur:
            # Het doel kan intussen verwijderd zijn: dan zonder verwijzing.
            cur.execute("""INSERT INTO meld_problemen (probleem_id, soort, target_id)
                           VALUES (%s, %s, (SELECT id FROM targets WHERE id = %s))
                           ON CONFLICT (probleem_id) DO NOTHING""",
                        (pid, soort, target_id))
            cur.execute("""SELECT open, items, op_gsm, prioriteit, laatst_luid, herhalingen,
                                  sinds, opgelost_op, info
                           FROM meld_problemen WHERE probleem_id = %s FOR UPDATE""", (pid,))
            rij = cur.fetchone()
            t = _lege_toestand()
            t.update({k: rij[k] for k in t if k in rij and rij[k] is not None})
            t["items"] = dict(rij.get("items") or {})
            yield t
            cur.execute("""UPDATE meld_problemen
                           SET open = %s, items = %s::jsonb, op_gsm = %s, prioriteit = %s,
                               laatst_luid = %s, herhalingen = %s, sinds = %s,
                               opgelost_op = %s, info = %s, target_id = COALESCE((SELECT id FROM targets WHERE id = %s), target_id),
                               bijgewerkt = now()
                           WHERE probleem_id = %s""",
                        (t["open"], json.dumps(t["items"], default=str), t["op_gsm"],
                         t["prioriteit"], t["laatst_luid"], t["herhalingen"], t["sinds"],
                         t["opgelost_op"], str(t["info"] or "")[:300], target_id, pid))
            conn.commit()

    def nog_open_bevindingen(self, ids: list[str], open_statussen) -> set[str]:
        """Welke van deze bevindingen staan nog open in de tracker? WAAROM: zet iemand
        een gemelde bevinding handmatig op 'Vals positief' of 'Gefixt', dan hoort ze
        niet meer bij het probleem (anders sluit het nooit)."""
        if not ids:
            return set()
        rijen = db.query("SELECT id FROM findings WHERE id = ANY(%s) AND status = ANY(%s)",
                         (list(ids), list(open_statussen)))
        return {r["id"] for r in rijen}

    def overzicht(self, limiet: int = 20) -> list[dict]:
        return db.query(
            """SELECT probleem_id, soort, target_id, open, items, op_gsm, prioriteit,
                      laatst_luid, herhalingen, sinds, opgelost_op, info, bijgewerkt
               FROM meld_problemen
               WHERE open OR opgelost_op > now() - interval '7 days'
               ORDER BY open DESC, bijgewerkt DESC LIMIT %s""", (limiet,))


class GeheugenOpslag:
    """Zelfde gedrag in het geheugen: voor tests zonder database (conftest zet deze
    standaard). nog_open bepaalt welke bevindingen als 'nog open' gelden (None = alle)."""

    def __init__(self):
        self.rijen: dict[str, dict] = {}
        self.nog_open: set[str] | None = None
        self._slot = threading.Lock()

    @contextlib.contextmanager
    def vergrendel(self, pid: str, soort: str, target_id):
        with self._slot:
            t = copy.deepcopy(self.rijen.get(pid) or _lege_toestand())
            yield t
            self.rijen[pid] = {**t, "soort": soort, "target_id": target_id}

    def nog_open_bevindingen(self, ids, open_statussen) -> set[str]:
        return set(ids) if self.nog_open is None else set(ids) & self.nog_open

    def overzicht(self, limiet: int = 20) -> list[dict]:
        return [{"probleem_id": k, **v} for k, v in list(self.rijen.items())[:limiet]]


_opslag = DbOpslag()


def zet_opslag(opslag) -> None:
    """Voor tests: een andere opslag (bv. GeheugenOpslag) gebruiken."""
    global _opslag
    _opslag = opslag


def overzicht(limiet: int = 20) -> list[dict]:
    """Open problemen (en de recent opgeloste) voor de pagina /instellingen/meldingen.
    Niet-fataal: een DB-fout geeft een lege lijst."""
    try:
        return _opslag.overzicht(limiet)
    except Exception as e:
        _log.warning("meldproblemen-overzicht mislukt: %s", type(e).__name__)
        return []


# -----------------------------------------------------------------------------
# 2. Kern: een probleem bijwerken en beslissen wat er naar ntfy gaat
# -----------------------------------------------------------------------------
def bijwerken(pid: str, soort: str, *, erbij: dict[str, dict], eraf=(), target_id=None,
              maak_tekst, opgelost_tekst, click: str = "", tags=None,
              open_statussen=None) -> dict:
    """Werkt probleem 'pid' bij en meldt wat nodig is. Geeft {actie, info} terug:
      actie = 'gemeld' | 'opgelost' | 'stil' (toestand bijgewerkt, niets verstuurd).
    erbij          : {sleutel: item} wat (opnieuw) gezien werd; item heeft 'prio'.
    eraf           : sleutels die weg zijn (opgelost / weer geslaagd).
    maak_tekst     : fn(items_open, sleutels_nieuw, toestand) -> (titel, tekst)
    opgelost_tekst : (titel, tekst) voor de "Opgelost"-melding.
    open_statussen : enkel bij bevindingen: items die niet meer in deze statussen
                     staan (handmatig afgehandeld) vallen uit het probleem.
    Nooit-fataal: een fout wordt gelogd en geeft actie 'fout'.

    In twee korte stappen, met het versturen ertussen. WAAROM: vroeger bleef de rij (en een
    transactie) vast tijdens de aanvraag aan ntfy; alle mislukte runs delen één rij en
    wachtten dus op elkaar. Wat nog verstuurd moet worden, staat al vóór het versturen in de
    rij: valt de app dan uit, dan stuurt onderhoud() het later."""
    try:
        with _opslag.vergrendel(pid, soort, target_id) as t:
            uit = _beslis(pid, t, erbij, eraf, maak_tekst, opgelost_tekst, open_statussen)
        plan = uit.pop("plan", None)
        if plan is None:
            return uit
        fout = _stuur(plan["titel"], plan["tekst"], plan["prio"], pid, click,
                      ["white_check_mark"] if plan["opgelost"] else (tags or []),
                      negeer_minimum=plan["opgelost"])
        with _opslag.vergrendel(pid, soort, target_id) as t:
            return _na_versturen(t, plan, fout)
    except Exception as e:
        _log.warning("probleem %s bijwerken mislukt: %s", pid, type(e).__name__)
        return {"actie": "fout", "info": f"meldproblemen-fout ({type(e).__name__})"}


def _beslis(pid, t, erbij, eraf, maak_tekst, opgelost_tekst, open_statussen):
    """Werkt de toestand bij. Moet er iets verstuurd worden, dan staat dat in 'plan'."""
    nu = _nu()
    items: dict = dict(t["items"]) if t["open"] else {}
    if open_statussen is not None and items:
        # Handmatig afgehandelde bevindingen vallen uit het probleem.
        nog = _opslag.nog_open_bevindingen(list(items), open_statussen)
        items = {k: v for k, v in items.items() if k in nog}

    # Eerder gebundeld en nog niet verstuurd (zie hieronder): telt mee als nieuw zodra
    # het venster voorbij is.
    wachtend = {k for k, v in items.items() if v.get("wacht")}

    # Wat is ECHT nieuw (of erger) t.o.v. wat al open stond? De rest is een herhaling.
    nieuw = [k for k, v in erbij.items()
             if k not in items or v.get("prio", 0) > items[k].get("prio", 0)]
    t["herhalingen"] = int(t.get("herhalingen") or 0) + (len(erbij) - len(nieuw))
    items.update(erbij)
    for k in eraf:
        items.pop(k, None)
    nieuw += [k for k in items if k in wachtend and k not in nieuw]

    was_open = bool(t["open"])
    t["items"] = items
    t["open"] = bool(items)
    if t["open"] and not was_open:
        t["sinds"], t["herhalingen"], t["opgelost_op"] = nu, 0, None

    if nieuw and t["open"]:
        prio = max(items[k].get("prio", ntfy.PRIO_RUIS) for k in nieuw)
        if prio < ntfy.min_prioriteit():
            return _klaar(t, "stil", f"onder minimale prioriteit ({ntfy.PRIORITEIT_NAMEN[prio]})")
        laatst = t.get("laatst_luid")
        venster = timedelta(minutes=max(0, config.NTFY_DEDUP_MIN))
        if laatst and nu - laatst < venster and prio <= int(t.get("prioriteit") or 0):
            # Bundelen: dit probleem maakte binnen het venster al geluid met minstens
            # deze prioriteit. Bewaren, niet opnieuw laten piepen; na het venster gaan
            # alle bewaarde items samen in één melding (hier of via onderhoud()).
            _markeer_wachtend(items, nieuw)
            return _klaar(t, "stil", f"gebundeld (al gemeld < {config.NTFY_DEDUP_MIN} min)")
        titel, tekst = maak_tekst(items, nieuw, t)
        plan = {"opgelost": False, "titel": titel, "tekst": tekst, "prio": prio, "nieuw": nieuw,
                "wachtte": wachtend, "nu": nu, "voor": {k: t.get(k) for k in ("op_gsm", "laatst_luid", "prioriteit")}}
        # Alvast 'gemeld' invullen: wie intussen hetzelfde probleem bijwerkt, bundelt dan.
        # 'wacht' blijft staan tot het echt verstuurd is.
        _markeer_wachtend(items, nieuw)
        t.update(op_gsm=True, laatst_luid=nu, prioriteit=prio)
        return {**_klaar(t, "stil", "wordt verstuurd"), "plan": plan}

    if not t["open"]:
        if was_open:
            t["opgelost_op"] = nu
        if t["op_gsm"]:
            # "Opgelost" met dezelfde ID vervangt de melding op de gsm. Prioriteit 1
            # (gelukt), los van de minimale prioriteit: anders blijft het probleem
            # daar eeuwig open staan. Mislukt het, dan blijft op_gsm staan en
            # proberen we het bij de volgende bijwerking opnieuw.
            return {**_klaar(t, "stil", "Opgelost wordt verstuurd"),
                    "plan": {"opgelost": True, "titel": opgelost_tekst[0], "tekst": opgelost_tekst[1],
                             "prio": ntfy.PRIO_RUIS}}
        return _klaar(t, "stil", "gesloten (stond niet op de gsm)" if was_open else "niets open")
    return _klaar(t, "stil", "bijgewerkt (herhaling of deels opgelost)")


def _na_versturen(t: dict, plan: dict, fout: str) -> dict:
    """Het resultaat van het versturen bewaren. De toestand kan intussen veranderd zijn: raak
    enkel aan wat nog van dit plan is."""
    if plan["opgelost"]:
        if fout:
            return _klaar(t, "stil", f"Opgelost niet verstuurd: {fout}")
        if not t["open"]:                # intussen niet opnieuw open gegaan
            t["op_gsm"] = False
        return _klaar(t, "opgelost", "Opgelost verstuurd")
    if fout:
        if t.get("laatst_luid") == plan["nu"]:
            t.update(plan["voor"])
        if fout == NTFY_UIT:             # uitgezet: niets bewaren om later te versturen
            _wacht_weg(t["items"], [k for k in plan["nieuw"] if k not in plan["wachtte"]])
        return _klaar(t, "stil", fout)
    _wacht_weg(t["items"], plan["nieuw"])
    if not t["open"]:
        # Intussen opgelost: de "Opgelost" kan vóór deze trage melding aangekomen zijn, en dan
        # staat het probleem voorgoed op de gsm. onderhoud() stuurt "Opgelost" nog eens.
        t["op_gsm"] = True
    return _klaar(t, "gemeld", "verstuurd")


def _wacht_weg(items: dict, sleutels: list[str]) -> None:
    for k in sleutels:
        if k in items:
            items[k] = {n: v for n, v in items[k].items() if n != "wacht"}


def _markeer_wachtend(items: dict, sleutels: list[str]) -> None:
    for k in sleutels:
        items[k] = {**items[k], "wacht": True}


def _klaar(t: dict, actie: str, info: str) -> dict:
    t["info"] = info
    return {"actie": actie, "info": info}


def _stuur(titel, tekst, prio, pid, click, tags, negeer_minimum=False) -> str:
    """Verstuurt; geeft '' bij succes, anders de reden (nooit URL/token/topic)."""
    if not ntfy.enabled():
        return NTFY_UIT
    try:
        # Ontdubbelen doet dit register zelf (per probleem, bewaard in de DB).
        ntfy.verstuur(titel, tekst, prioriteit=prio, tags=tags, click=click,
                      ontdubbel=False, negeer_minimum=negeer_minimum, probleem_id=pid)
        return ""
    except ntfy.NtfyError as e:
        return str(e)[:200]
    except Exception as e:
        # Bv. httpx.InvalidURL: de tekst kan de URL met het topic bevatten -> enkel het type.
        return f"ntfy-fout ({type(e).__name__})"


# -----------------------------------------------------------------------------
# 3. Opmaak
# -----------------------------------------------------------------------------
def _poort(i: dict) -> str:
    return f" :{i['port']}/{i.get('proto') or 'tcp'}" if i.get("port") else ""


def _rang(i: dict) -> int:
    return SEVERITY_RANG.get(str(i.get("severity") or "INFO").upper(), 0)


def _z(zin: str, **velden) -> str:
    """ntfy-zin in de taal van de box (APP_TAAL), webcheck 14-12: de NL-zin met {velden}
    is de sleutel in web/locales (i18n.sjabloon). Waarden uit de DB (ernst, titels,
    redenen) gaan apart door i18n.waarde."""
    return i18n.sjabloon(zin, None, **velden)


def _w(waarde) -> str:
    return i18n.waarde(waarde) if isinstance(waarde, str) else ("" if waarde is None else str(waarde))


def _knip(regels: list[str]) -> list[str]:
    if len(regels) > MAX_REGELS:
        rest = len(regels) - MAX_REGELS
        regels = regels[:MAX_REGELS] + [_z("… en {n} regel(s) meer — zie de doelpagina", n=rest)]
    return regels


def tekst_bevindingen(doel: str):
    """Opmaak voor probleem pentest-doel-<id>: alle open (gemelde) bevindingen, de
    nieuwe/ergere van deze keer gemarkeerd, zwaarste eerst."""
    def maak(items: dict, nieuw: list[str], t: dict):
        n = len(items)
        titel = (_z("LabStrike: {n} open bevinding op {doel}", n=n, doel=doel) if n == 1 else
                 _z("LabStrike: {n} open bevindingen op {doel}", n=n, doel=doel))
        regels = []
        for k, i in sorted(items.items(), key=lambda kv: -_rang(kv[1])):
            merk = (_z("↑ erger") if i.get("was") else _z("+ nieuw")) if k in nieuw else _z("• open")
            extra = _z(" (teruggekeerd)") if k in nieuw and i.get("teruggekeerd") else ""
            was = f"{_w(i['was'])}→" if k in nieuw and i.get("was") else ""
            regels.append(f"{merk} [{was}{_w(i.get('severity'))}] {_w(i.get('title') or '')}{_poort(i)}{extra}")
        regels = _knip(regels)
        if t.get("herhalingen"):
            regels.append(_z("({n}x opnieuw gezien sinds de eerste melding)", n=t["herhalingen"]))
        return titel, "\n".join(regels)
    return maak


def tekst_run_mislukt(items: dict, nieuw: list[str], t: dict):
    """Opmaak voor probleem pentest-run-mislukt: welke scans mislukten (doel + aanval)."""
    n = len(items)
    titel = (_z("LabStrike: {n} scan mislukt", n=n) if n == 1 else _z("LabStrike: {n} scans mislukt", n=n))
    regels = []
    for k, i in sorted(items.items(), key=lambda kv: (str(kv[1].get("doel")), kv[0])):
        merk = "+" if k in nieuw else "•"
        regels.append(f"{merk} {i.get('doel')}: {i.get('exploit_id')} ({_w(i.get('reden'))})")
    regels = _knip(regels)
    regels.append(_z("Opgelost volgt vanzelf zodra deze scans weer slagen."))
    if t.get("herhalingen"):
        regels.append(_z("({n}x opnieuw mislukt sinds de eerste melding)", n=t["herhalingen"]))
    return titel, "\n".join(regels)


# -----------------------------------------------------------------------------
# 4. Ingangen
# -----------------------------------------------------------------------------
def bevindingen_bijwerken(target_id: int, doel: str, *, erbij: list[dict], eraf: list[str],
                          open_statussen, opdracht_nr=None) -> dict:
    """Probleem 'nieuwe/ergere bevindingen op dit doel' bijwerken.
    erbij: items uit het run-verschil (nieuw + erger, al gefilterd op NTFY_MIN_SEVERITY).
    eraf : id's van bevindingen die weg zijn (hertest)."""
    voorvoegsel = _z("[opdracht #{nr}] ", nr=opdracht_nr) if opdracht_nr else ""
    maak = tekst_bevindingen(doel)

    def maak_met_nr(items, nieuw, t):
        titel, tekst = maak(items, nieuw, t)
        return voorvoegsel + titel, tekst
    return bijwerken(
        probleem_id_doel(target_id), SOORT_BEVINDINGEN, target_id=target_id,
        erbij={i["id"]: {**i, "prio": prio_voor_severity(i.get("severity"))} for i in erbij},
        eraf=eraf, maak_tekst=maak_met_nr,
        opgelost_tekst=(voorvoegsel + _z("Opgelost: bevindingen op {doel}", doel=doel),
                        _z("Alle gemelde bevindingen op dit doel zijn verdwenen of afgehandeld.")),
        click=ntfy.link(f"/targets/{int(target_id)}"), tags=["shield"],
        open_statussen=open_statussen)


def _run_sleutel(target_id, exploit_id) -> str:
    return f"{int(target_id)}:{exploit_id}"


_OPGELOST_RUNS = ("Opgelost: pentest-scans slagen weer",
                  "Alle eerder mislukte scans zijn bij hun volgende run geslaagd.")


def runs_bijwerken(mislukt: list[tuple[dict, str, str]], geslaagd: list[tuple[int, str]]) -> dict:
    """Probleem 'scan/run mislukt' bijwerken met de runs van één cyclus (of één losse run).
    mislukt : [(target, exploit_id, reden)] -> prioriteit 4. 'reden' is een korte vaste
              categorie (bv. 'engine-fout', 'exit-code 1', 'afgebroken door watchdog'),
              nooit ruwe foutuitvoer: die kan een IP of pad bevatten.
    geslaagd: [(target_id, exploit_id)] -> uit het probleem; leeg = "Opgelost"
              (enkel als het probleem op de gsm stond)."""
    erbij = {}
    for target, exploit_id, reden in mislukt:
        erbij[_run_sleutel(target["id"], exploit_id)] = {
            "doel": doel_label(target), "target_id": target["id"],
            "exploit_id": str(exploit_id), "reden": str(reden)[:60], "prio": ntfy.PRIO_DEGRADED}
    return bijwerken(
        PROBLEEM_RUN_MISLUKT, SOORT_RUN_MISLUKT, erbij=erbij,
        eraf=[_run_sleutel(t, e) for t, e in geslaagd], maak_tekst=tekst_run_mislukt,
        opgelost_tekst=tuple(_z(x) for x in _OPGELOST_RUNS), click=ntfy.link("/"), tags=["warning"])


def doel_label(target: dict) -> str:
    """Hostnaam, anders 'doel #id'. Nooit het IP (meldingen staan 72 u in de cache
    van de server en gaan via de gsm)."""
    host = str(target.get("hostname") or "").strip()
    return host or f"doel #{target.get('id', '?')}"


# -----------------------------------------------------------------------------
# 5. Onderhoud: open problemen bijwerken zonder dat er een nieuwe scan liep
# -----------------------------------------------------------------------------
# WAAROM: een probleem werd enkel bijgewerkt door de volgende run. Daardoor kwam een
# gebundelde bevinding nooit op de gsm, bleef een met de hand afgehandelde bevinding een
# open probleem, en verdween "scan mislukt" van een gearchiveerd of verwijderd doel nooit.
def _moet_opnieuw(p: dict) -> bool:
    """Staat er iets klaar om (opnieuw) te versturen?"""
    if not p["open"]:
        return bool(p["op_gsm"])             # "Opgelost" kwam er de vorige keer niet door
    if not any(i.get("wacht") for i in (p["items"] or {}).values()):
        return False
    laatst = p.get("laatst_luid")
    return not laatst or _nu() - laatst >= timedelta(minutes=max(0, config.NTFY_DEDUP_MIN))


def _onderhoud_doel(p: dict) -> dict | None:
    from . import rundiff
    tid = int(p["probleem_id"].rsplit("-", 1)[1])
    items = p["items"] or {}
    afgehandeld = set(items) - _opslag.nog_open_bevindingen(list(items), rundiff.OPEN_STATUSSEN)
    if not afgehandeld and not _moet_opnieuw(p):
        return None
    doel = db.query("SELECT id, hostname FROM targets WHERE id = %s", (tid,))
    return bevindingen_bijwerken(tid, doel_label(doel[0] if doel else {"id": tid}), erbij=[], eraf=[],
                                 open_statussen=rundiff.OPEN_STATUSSEN, opdracht_nr=rundiff.opdracht_nummer())


def _onderhoud_runs(p: dict) -> dict | None:
    items = p["items"] or {}
    ids = {int(i["target_id"]) for i in items.values() if i.get("target_id")}
    actief = {r["id"] for r in db.query(
        "SELECT id FROM targets WHERE id = ANY(%s) AND gearchiveerd IS NOT TRUE", (list(ids),))} if ids else set()
    weg = [(i["target_id"], i["exploit_id"]) for i in items.values()
           if i.get("target_id") and int(i["target_id"]) not in actief]
    return runs_bijwerken([], weg) if weg or _moet_opnieuw(p) else None


def onderhoud() -> list[dict]:
    """Eén ronde over de open problemen. Nooit-fataal per probleem."""
    uit = []
    for p in _opslag.overzicht(500):
        pid = p["probleem_id"]
        try:
            if re.fullmatch(r"pentest-doel-\d+", pid):
                r = _onderhoud_doel(p)
            elif pid == PROBLEEM_RUN_MISLUKT:
                r = _onderhoud_runs(p)
            else:
                from . import lichtescans
                r = lichtescans.onderhoud_probleem(p, _moet_opnieuw(p))
            if r:
                uit.append({"probleem_id": pid, **r})
        except Exception as e:
            _log.warning("onderhoud van probleem %s mislukt: %s", pid, type(e).__name__)
    return uit


_stop = threading.Event()
_thread: threading.Thread | None = None


def _lus() -> None:
    while not _stop.wait(ONDERHOUD_SEC):
        try:
            onderhoud()
        except Exception as e:
            _log.warning("onderhoud van de meldingen mislukt (volgende ronde opnieuw): %s", type(e).__name__)


def start() -> None:
    global _thread
    _stop.clear()
    if _thread and _thread.is_alive():
        return
    _thread = threading.Thread(target=_lus, name="meldingen-onderhoud", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()
