# =============================================================================
# backend/weekoverzicht.py  -  Wekelijkse hardening-samenvatting
# =============================================================================
# WAT:   Elke maandag (standaard 08:00 in de ingestelde tijdzone) een samenvatting van de
#        eigen homelab over de afgelopen 7 dagen:
#          - per doel (in scope, niet gearchiveerd): hardening-score en de trend
#            t.o.v. vorige week, open bevindingen per ernst;
#          - nieuw deze week, opgelost deze week, open HOOG/KRITIEK in totaal;
#          - aantal runs en hoeveel daarvan mislukten.
#        Bewaard in de tabel weekoverzichten (pagina /samenvatting) en, als ntfy
#        aan staat, als één korte melding.
# WAAROM: "een wekelijkse samenvatting van de hardening van de eigen
#        homelab". Het dashboard toont het nu; dit toont de richting.
# VEILIG: enkel lezen + één rij schrijven. Start geen run, raakt geen poort. De
#        melding bevat enkel hostnamen/IP's, scores en tellingen, nooit bewijs.
# =============================================================================
from __future__ import annotations

import json
import threading
from datetime import date, datetime, time, timedelta

from . import db, i18n, ntfy, tijdzone
from .config import config
from .logging_setup import log

_log = log("weekoverzicht")
_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)
ERNSTEN = ("KRITIEK", "HOOG", "MIDDEL", "LAAG", "INFO")
GESLOTEN = ("Gefixt", "Opgelost", "Vals positief", "Geaccepteerd risico", "Buiten scope", "Dubbel")
OPGELOST = ("Gefixt", "Opgelost")


def week_start(d: date) -> date:
    """Maandag van de week waarin d valt."""
    return d - timedelta(days=d.weekday())


def _grens(d: date) -> datetime:
    return datetime.combine(d, time(0, 0), tzinfo=_TZ)


def vorige(ws: date) -> dict | None:
    r = db.query("SELECT week_start, inhoud FROM weekoverzichten WHERE week_start < %s "
                 "ORDER BY week_start DESC LIMIT 1", (ws,))
    if not r or not isinstance(r[0]["inhoud"], dict):
        return None
    # Q7: onthouden met welke week we vergelijken. WAAROM: was de box een paar
    # maandagen uit, dan is "vorige" een oudere week en heette de trend toch
    # "t.o.v. vorige week".
    return {**r[0]["inhoud"], "_week_start": r[0]["week_start"]}


def _getal(waarde) -> float | None:
    """Q7: een eindig getal of None. WAAROM: een oud of handmatig aangepast overzicht
    (score ontbreekt, is tekst of null) liet de hele berekening crashen, en dus
    ook de maandagmelding."""
    if isinstance(waarde, bool):
        return None
    try:
        f = float(waarde)
    except (TypeError, ValueError):
        return None
    return f if f == f and f not in (float("inf"), float("-inf")) else None


def _oude_scores(oud: dict) -> dict:
    """{doel-id: score} uit een vorig overzicht; rare rijen worden overgeslagen (Q7)."""
    uit = {}
    lijst = oud.get("doelen")
    for d in lijst if isinstance(lijst, list) else []:
        if isinstance(d, dict) and isinstance(d.get("id"), int) and _getal(d.get("score")) is not None:
            uit[d["id"]] = int(_getal(d["score"]))
    return uit


def bereken(ws: date) -> dict:
    """Samenvatting voor de 7 dagen vóór maandag ws (dus de afgelopen week)."""
    van, tot = _grens(ws - timedelta(days=7)), _grens(ws)
    doelen = db.query(
        """SELECT t.id, host(t.ip) AS ip, t.hostname, t.doeltype, h.score
           FROM targets t JOIN v_hardening_score h ON h.target_id = t.id
           WHERE t.in_scope = TRUE AND NOT COALESCE(t.gearchiveerd, FALSE)
           ORDER BY h.score, t.ip""")
    open_per = {}
    for r in db.query("""SELECT target_id, severity::text AS sev, COUNT(*) AS n FROM findings
                         WHERE status <> ALL(%s) GROUP BY target_id, severity""", (list(GESLOTEN),)):
        open_per.setdefault(r["target_id"], {})[r["sev"]] = r["n"]
    nieuw = db.query("""SELECT target_id, severity::text AS sev, COUNT(*) AS n FROM findings
                        WHERE created_at >= %s AND created_at < %s GROUP BY target_id, severity""",
                     (van, tot))
    opgelost = db.query("""SELECT f.target_id, COUNT(DISTINCT f.id) AS n FROM findings f
                           WHERE f.status = ANY(%s) AND f.updated_at >= %s AND f.updated_at < %s
                           GROUP BY f.target_id""", (list(OPGELOST), van, tot))
    runs = db.query("""SELECT COUNT(*) AS n, COUNT(*) FILTER (WHERE status IN ('mislukt','afgebroken')) AS fout
                       FROM attack_runs WHERE created_at >= %s AND created_at < %s""", (van, tot))[0]

    oud = vorige(ws) or {}
    oud_score = _oude_scores(oud)
    oud_totaal = oud.get("totaal") if isinstance(oud.get("totaal"), dict) else {}
    vorige_gem = _getal(oud_totaal.get("gem_score"))
    # Q7: totalen enkel over de doelen in het overzicht. WAAROM: "nieuw" telde ook
    # bevindingen van gearchiveerde of uit-scope doelen (en verweesde), zodat het
    # totaal niet klopte met de som per doel. Wat erbuiten valt, staat apart.
    zichtbaar = {d["id"] for d in doelen}
    nieuw_per, nieuw_buiten = {}, 0
    for r in nieuw:
        if r["target_id"] in zichtbaar:
            nieuw_per[r["target_id"]] = nieuw_per.get(r["target_id"], 0) + r["n"]
        else:
            nieuw_buiten += r["n"]
    nieuw = [r for r in nieuw if r["target_id"] in zichtbaar]
    opgelost_per = {r["target_id"]: r["n"] for r in opgelost if r["target_id"] in zichtbaar}

    lijst = []
    for d in doelen:
        o = open_per.get(d["id"], {})
        vorig = oud_score.get(d["id"])
        lijst.append({
            "id": d["id"], "ip": d["ip"], "hostname": d["hostname"], "doeltype": d["doeltype"],
            "score": int(d["score"]), "vorige_score": vorig,
            "trend": (int(d["score"]) - vorig) if vorig is not None else None,
            "open": {e: o.get(e, 0) for e in ERNSTEN},
            "nieuw": nieuw_per.get(d["id"], 0), "opgelost": opgelost_per.get(d["id"], 0),
        })
    scores = [d["score"] for d in lijst]
    return {
        "week_start": ws.isoformat(),
        "periode": [(ws - timedelta(days=7)).isoformat(), (ws - timedelta(days=1)).isoformat()],
        "doelen": lijst,
        "totaal": {
            "doelen": len(lijst),
            "gem_score": round(sum(scores) / len(scores), 1) if scores else None,
            "vorige_gem_score": vorige_gem,
            # Q7: met welke week vergeleken is (None = eerste overzicht).
            "vergeleken_met": oud["_week_start"].isoformat() if oud.get("_week_start") else None,
            "nieuw": sum(r["n"] for r in nieuw),
            "nieuw_buiten_overzicht": nieuw_buiten,
            "nieuw_hoog": sum(r["n"] for r in nieuw if r["sev"] in ("KRITIEK", "HOOG")),
            "opgelost": sum(opgelost_per.values()),
            "open_hoog": sum(d["open"]["KRITIEK"] + d["open"]["HOOG"] for d in lijst),
            "runs": runs["n"], "runs_fout": runs["fout"],
        },
    }


def melding(inhoud: dict) -> tuple[str, str]:
    """(titel, tekst) voor ntfy: kort, zonder bewijs."""
    t = inhoud["totaal"]
    p = inhoud["periode"]
    # ntfy in de taal van de box (APP_TAAL): elke zin is een NL-sjabloon met velden.
    def z(zin: str, **velden) -> str:
        return i18n.sjabloon(zin, None, **velden)
    trend = ""
    gem, vorig = _getal(t.get("gem_score")), _getal(t.get("vorige_gem_score"))
    if gem is not None and vorig is not None:
        delta = round(gem - vorig, 1)
        trend = f" ({'+' if delta >= 0 else ''}{delta}"
        # Q7: vergelijkt het met een oudere week dan de vorige, zeg dat erbij.
        vgl, ws = t.get("vergeleken_met"), inhoud.get("week_start")
        verwacht = (date.fromisoformat(ws) - timedelta(days=7)).isoformat() if ws else vgl
        trend += z(" t.o.v. week van {vgl})", vgl=vgl) if vgl and vgl != verwacht else ")"
    regels = [z("Gemiddelde score {score}{trend} over {n} doel(en).",
                score=t['gem_score'] if t['gem_score'] is not None else '—', trend=trend, n=t['doelen']),
              z("Nieuw: {nieuw} (waarvan {hoog} hoog/kritiek) · opgelost: {opgelost} · open hoog/kritiek: {open}.",
                nieuw=t['nieuw'], hoog=t['nieuw_hoog'], opgelost=t['opgelost'], open=t['open_hoog']),
              z("Runs: {runs} ({fout} mislukt/afgebroken).", runs=t['runs'], fout=t['runs_fout'])]
    slechtste = [d for d in inhoud["doelen"] if d["score"] < 100][:3]
    if slechtste:
        regels.append(z("Laagste scores: {lijst}.", lijst=", ".join(
            f"{d['hostname'] or d['ip']} {d['score']}" for d in slechtste)))
    return z("Weekoverzicht hardening {van} – {tot}", van=p[0], tot=p[1]), "\n".join(regels)


# Zonder tijdstip (een claim van vóór deze kolom) telt wanneer de rij gemaakt werd.
_CLAIM_OUD = "(COALESCE(melding_sinds, created_at) < now() - interval '10 minutes')"


def maak(ws: date | None = None, *, melden: bool = True) -> dict:
    """Berekent en bewaart het overzicht van week ws (standaard: de huidige maandag).
    Idempotent: bestaat de week al, dan wordt ze herberekend maar niet opnieuw gemeld."""
    ws = ws or week_start(datetime.now(_TZ).date())
    inhoud = bereken(ws)
    bestaand = db.query("SELECT gemeld FROM weekoverzichten WHERE week_start = %s", (ws,))
    db.execute("""INSERT INTO weekoverzichten (week_start, inhoud) VALUES (%s, %s)
                  ON CONFLICT (week_start) DO UPDATE SET inhoud = EXCLUDED.inhoud""",
               (ws, json.dumps(inhoud)))
    # O7: de melding eerst atomair "claimen". WAAROM: lezen-en-dan-sturen liet twee
    # gelijktijdige aanroepen (lus + een tweede worker, of een herstart midden in
    # de lus) elk een melding sturen. Enkel wie de rij van leeg naar 'bezig' zet,
    # verstuurt. Een vorige poging (verstuurd, ntfy uit, ntfy-fout) telt als gedaan,
    # net als in de lus (I6); "Nu berekenen" (melden=False) claimt niets.
    # Een claim ouder dan 10 minuten is van een app die onderweg stopte: opnieuw proberen.
    claim = melden and not (bestaand and bestaand[0]["gemeld"]) and db.execute(
        f"""UPDATE weekoverzichten SET melding_info = 'bezig', melding_sinds = now()
           WHERE week_start = %s AND NOT gemeld
             AND (melding_info IS NULL OR melding_info <> 'bezig' OR {_CLAIM_OUD})
           RETURNING week_start""", (ws,))
    if claim:
        info, gemeld = "ntfy staat uit", False
        if ntfy.enabled():
            try:
                titel, tekst = melding(inhoud)
                # Klik-link naar het weekoverzicht zelf.
                # Centrale prioriteitentabel (8/12): een weekoverzicht is INFO (2), dus
                # zonder geluid. negeer_minimum: het is één gevraagd bericht per week en
                # moet ook aankomen als NTFY_MIN_PRIORITEIT=3. Vaste probleem-ID: het
                # nieuwe overzicht vervangt dat van vorige week op de gsm.
                ntfy.verstuur(titel, tekst, prioriteit=ntfy.PRIO_INFO, tags=["bar_chart"],
                              click=ntfy.link("/samenvatting"), negeer_minimum=True,
                              probleem_id="pentest-weekoverzicht")
                info, gemeld = "verstuurd", True
            except ntfy.NtfyError as e:
                info = f"ntfy-fout: {e}"[:200]
            except Exception as e:
                # O7: enkel het soort fout bewaren; de tekst van bv. httpx.InvalidURL
                # bevat de ntfy-URL met het topic. (Zelfde regel als rundiff, N5.)
                _log.warning("weekoverzicht-melding mislukt: %s", type(e).__name__)
                info = f"ntfy-fout ({type(e).__name__})"
        db.execute("UPDATE weekoverzichten SET gemeld = %s, melding_info = %s WHERE week_start = %s",
                   (gemeld, info, ws))
    _log.info("weekoverzicht %s: %s doelen, gem. score %s", ws, inhoud["totaal"]["doelen"],
              inhoud["totaal"]["gem_score"])
    return inhoud


def is_tijd(nu: datetime) -> bool:
    """Op de ingestelde dag, vanaf het ingestelde uur (in de ingestelde tijdzone)."""
    nu = nu.astimezone(_TZ)
    return nu.weekday() == config.WEEKOVERZICHT_DAG and nu.hour >= config.WEEKOVERZICHT_UUR


def _gemist(nu: datetime, ws: date) -> bool:
    """Stond de box uit op het moment zelf, dan komt het overzicht later die week alsnog.
    Enkel als er al ooit een overzicht was: een verse installatie begint niet midden in
    een week met een leeg overzicht."""
    nu = nu.astimezone(_TZ)
    if (nu.weekday(), nu.hour) < (config.WEEKOVERZICHT_DAG, config.WEEKOVERZICHT_UUR):
        return False
    return bool(db.query("SELECT 1 FROM weekoverzichten WHERE week_start < %s LIMIT 1", (ws,)))


_thread: threading.Thread | None = None
_stop = threading.Event()


def _lus() -> None:
    while not _stop.is_set():
        try:
            nu = datetime.now(_TZ)
            ws = week_start(nu.date())
            # Kijken of er al een MELDING (of poging) was, niet of de rij
            # bestaat. WAAROM: "Nu berekenen" op /samenvatting maakt de rij zonder
            # melding. Klikte je dat op maandag vóór 08:00, dan zag de lus de rij en
            # kwam de wekelijkse melding die week nooit. melding_info is gezet na elke
            # poging (ook "ntfy staat uit" of een ntfy-fout): geen herhaalde pogingen.
            al = db.query("SELECT 1 FROM weekoverzichten WHERE week_start = %s "
                          f"AND (gemeld OR melding_info <> 'bezig' OR (melding_info = 'bezig' AND NOT {_CLAIM_OUD}))",
                          (ws,))
            if not al and (is_tijd(nu) or _gemist(nu, ws)):
                maak(ws)
        except Exception as e:  # nooit de thread laten sterven
            _log.warning("weekoverzicht mislukt: %s", e)
        _stop.wait(15 * 60)


def start() -> None:
    """Start de controle (elke 15 min). Doet niets met WEEKOVERZICHT_ENABLED=false."""
    global _thread
    if not config.WEEKOVERZICHT_ENABLED or (_thread and _thread.is_alive()):
        return
    _stop.clear()
    _thread = threading.Thread(target=_lus, name="weekoverzicht", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()
