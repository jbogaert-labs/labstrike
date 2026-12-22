# =============================================================================
# backend/watchdog.py  -  Vastgelopen runs afbreken (met reden)
# =============================================================================
# WAT:   Een lichte achtergrond-thread die elke RUN_WATCHDOG_INTERVAL_SEC seconden
#        kijkt welke runs nog op 'bezig' staan zonder voortgang sinds meer dan
#        RUN_WATCHDOG_MIN minuten. Zo'n run krijgt status 'afgebroken', een
#        finished_at en een leesbare afbreek_reden (zichtbaar in de UI).
# WAAROM: een run die op 'bezig' blijft hangen (orchestrator herstart midden in
#        een run, docker-socket hangt, ...) bleef voor altijd 'live' lijken, hield
#        de dashboard-autorefresh aan en vertroebelde de historiek (run #122). Voor
#        klantopdrachten moet elke run een eindstatus mét verklaring hebben.
#
# VEILIG / NIET-DESTRUCTIEF:
#   - De watchdog werkt UITSLUITEND op de attack_runs-rij in de DB. Hij raakt geen
#     snapshot, VM/CT, Proxmox of attacker-container aan. Een gekoppelde snapshot
#     blijft staan (bv. op een testcontainer) en wordt in de reden vermeld, zodat een mens
#     bewust beslist wat ermee moet gebeuren.
#   - De UPDATE heeft 'AND status = bezig' als voorwaarde: een run die net op
#     tijd zelf afrondt wordt nooit overschreven (geen race met de runner).
#   - Een fout in een ronde doodt de thread niet; de volgende ronde probeert opnieuw.
# =============================================================================
from __future__ import annotations

import math
import threading
from datetime import datetime, timezone

from . import db
from .config import config
from .logging_setup import log

_log = log("watchdog")

_thread: threading.Thread | None = None
MAX_DREMPEL_MIN = 365 * 24 * 60   # P4: zie drempel_min()

# P4: het laatste teken van leven, maar een tijdstip in de toekomst telt niet mee.
# WAAROM: een hartslag of starttijd in de toekomst (klok van een container of host
# die verkeerd stond, een handmatige DB-wijziging) liet COALESCE(...) nooit oud
# genoeg worden: zo'n run bleef voor altijd 'bezig'. Dan vallen we terug op de
# volgende kolom; created_at zet de database zelf. 5 min speling voor klokverschil.
_TOEKOMST = "now() + interval '5 minutes'"
_LAATSTE_MOMENT = (f"COALESCE(CASE WHEN r.laatste_voortgang <= {_TOEKOMST} THEN r.laatste_voortgang END, "
                   f"CASE WHEN r.started_at <= {_TOEKOMST} THEN r.started_at END, r.created_at)")
_stop = threading.Event()


def drempel_min() -> int:
    """De effectieve drempel in minuten (0 = watchdog uit).
    WAAROM een ondergrens: tijdens het aanval-commando zelf (docker exec) meldt de
    runner geen tussentijdse voortgang; het commando mag tot ATTACK_TIMEOUT duren.
    Een drempel daaronder zou een gezonde, lange scan ten onrechte afbreken. Daarom
    minstens ATTACK_TIMEOUT (in minuten, naar boven afgerond) + 5 min marge."""
    if config.RUN_WATCHDOG_MIN <= 0:
        return 0
    ondergrens = math.ceil(config.ATTACK_TIMEOUT / 60) + 5
    # P4: bovengrens één jaar. WAAROM: make_interval(mins => …) neemt een int4; een
    # tikfout als RUN_WATCHDOG_MIN=3000000000 gaf elke ronde een DB-fout en zette de
    # watchdog zo stil uit. Een jaar is ruim "nooit" en blijft binnen int4.
    return min(max(config.RUN_WATCHDOG_MIN, ondergrens), MAX_DREMPEL_MIN)


def _duur(min_: int | None) -> str:
    """Leesbare duur: '45 min', '3 u 20 min', '7 d 2 u'. WAAROM: '10080 min' zegt
    in de UI weinig; een hangende run van een week moet er ook zo uitzien."""
    if min_ is None:
        return "?"
    if min_ < 60:
        return f"{min_} min"
    if min_ < 24 * 60:
        return f"{min_ // 60} u {min_ % 60} min"
    return f"{min_ // (24 * 60)} d {(min_ % (24 * 60)) // 60} u"


def _reden(run: dict, minuten: int) -> str:
    """Bouwt de leesbare reden voor de UI: hoe lang stil, laatste stap, en wat er
    met een eventuele snapshot is (niets: die blijft bewust staan)."""
    laatste = run.get("laatste_moment")
    if laatste is not None and getattr(laatste, "tzinfo", None) is None:
        laatste = laatste.replace(tzinfo=timezone.utc)
    stil_min = (
        int((datetime.now(timezone.utc) - laatste).total_seconds() // 60) if laatste else None
    )
    delen = [
        f"Afgebroken door watchdog: geen voortgang sinds "
        f"{_duur(stil_min)} (drempel {minuten} min)."
    ]
    delen.append(f"Laatste stap: {run.get('voortgang_fase') or 'onbekend (run van vóór de watchdog)'}.")
    if run.get("tijd_in_toekomst"):
        # P4: zeg erbij waarom de run zo lang ongemoeid bleef.
        delen.append("De hartslag of starttijd lag in de toekomst (klok verkeerd?); "
                     "gerekend vanaf het aanmaken van de run.")
    if run.get("snapshot_id"):
        delen.append(
            f"Gekoppelde snapshot {run.get('proxmox_snapname') or '#' + str(run['snapshot_id'])} "
            "is NIET aangeraakt (niet teruggerold, niet verwijderd); beslis zelf."
        )
    return " ".join(delen)


def controleer() -> list[dict]:
    """Eén watchdog-ronde. Breekt elke run af die te lang zonder voortgang op 'bezig'
    staat en geeft de afgebroken runs terug ([{id, reden}]). Ook bruikbaar los van de
    thread (bv. in een test of vanuit een beheer-route)."""
    minuten = drempel_min()
    if minuten <= 0:
        return []

    # Laatste teken van leven = hartslag van de runner; voor runs van vóór deze
    # wijziging (zonder hartslag, zoals #122) vallen we terug op started_at/created_at.
    kandidaten = db.query(
        f"""SELECT r.id, r.target_id, r.exploit_id, r.snapshot_id, r.voortgang_fase,
                  s.proxmox_snapname, t.hostname,
                  {_LAATSTE_MOMENT} AS laatste_moment,
                  COALESCE(r.laatste_voortgang > {_TOEKOMST}
                           OR r.started_at > {_TOEKOMST}, false) AS tijd_in_toekomst
           FROM attack_runs r
           LEFT JOIN snapshots s ON s.id = r.snapshot_id
           LEFT JOIN targets t ON t.id = r.target_id
           WHERE r.status = 'bezig'
             AND {_LAATSTE_MOMENT} < now() - make_interval(mins => %s)
           ORDER BY r.id""",
        (minuten,),
    )

    afgebroken: list[dict] = []
    for run in kandidaten:
        reden = _reden(run, minuten)
        # 'AND status = bezig': rondt de run net zelf af, dan raakt dit 0 rijen en
        # blijft zijn echte eindstatus staan.
        rij = db.execute(
            """UPDATE attack_runs
               SET status = 'afgebroken', finished_at = now(), afbreek_reden = %s
               WHERE id = %s AND status = 'bezig'
               RETURNING id""",
            (reden, run["id"]),
        )
        if rij:
            _log.warning("run %s afgebroken: %s", run["id"], reden)
            # Integratie actielogboek: een automatisch afgebroken run is een handeling
            # van het systeem en hoort in het onveranderlijke logboek (wie = watchdog).
            # Niet-streng: de statuswijziging is al gebeurd; een logfout mag de
            # watchdog niet stilleggen (komt dan als waarschuwing in de containerlog).
            try:
                from . import actielog
                actielog.log_actie("watchdog.afgebroken", actor="watchdog", run_id=run["id"],
                                   resultaat=reden,
                                   details={"voortgang_fase": run.get("voortgang_fase"),
                                            "snapshot": run.get("proxmox_snapname")})
            except Exception as e:
                _log.warning("watchdog: actielog-regel voor run %s mislukt: %s", run["id"], e)
            # Centraal meldsysteem: een afgebroken run is een mislukte scan
            # (prioriteit 4); "Opgelost" volgt bij de volgende geslaagde run van
            # hetzelfde doel + dezelfde aanval. Nooit-fataal (run_resultaat vangt alles).
            if run.get("target_id") is not None:
                from . import rundiff
                rundiff.run_resultaat({"id": run["target_id"], "hostname": run.get("hostname")},
                                      run.get("exploit_id"), False, "afgebroken door watchdog")
            if run.get("snapshot_id") and run.get("target_id") is not None:
                _zet_doel_op_slot(run)
            afgebroken.append({"id": run["id"], "reden": reden})
    return afgebroken


def _zet_doel_op_slot(run: dict) -> None:
    """Bugaudit H1: een afgebroken destructieve run zonder rollback laat het doel
    mogelijk aangevallen achter (bv. na een herstart van de orchestrator). Zet het doel
    op slot: geen nieuwe destructieve run en de cleanup laat het terugrolpunt staan, tot
    "Nagekeken". Komt de run toch nog terug en lukt zijn rollback, dan haalt de runner
    het slot weg. Een bestaande rollback-fout blijft staan. Nooit-fataal."""
    try:
        db.execute(
            """UPDATE targets t SET rollback_fout = %s, rollback_fout_snap = s.proxmox_snapname,
                      rollback_fout_at = now()
               FROM snapshots s
               WHERE t.id = %s AND t.rollback_fout IS NULL
                 AND s.id = %s AND s.rolled_back = FALSE""",
            (f"run {run['id']} afgebroken vóór de rollback naar {run.get('proxmox_snapname')}",
             run["target_id"], run["snapshot_id"]))
    except Exception as e:
        _log.error("doel %s na afgebroken run %s niet op slot gezet: %s", run["target_id"], run["id"], e)


def _loop():
    """Achtergrond-lus: elke interval één ronde; fouten worden gelogd, niet fataal."""
    while not _stop.is_set():
        try:
            controleer()
        except Exception as e:
            _log.error("watchdog-ronde mislukt (volgende ronde probeert opnieuw): %s", e)
        _stop.wait(max(10, config.RUN_WATCHDOG_INTERVAL_SEC))


def start() -> None:
    """Start de watchdog-thread (doet niets als RUN_WATCHDOG_MIN=0)."""
    global _thread
    minuten = drempel_min()
    if minuten <= 0:
        _log.info("run-watchdog staat uit (RUN_WATCHDOG_MIN=0)")
        return
    if _thread and _thread.is_alive():
        return
    if minuten != config.RUN_WATCHDOG_MIN:
        _log.warning("RUN_WATCHDOG_MIN=%s ligt onder ATTACK_TIMEOUT+5 min -> drempel opgetrokken tot %s min",
                     config.RUN_WATCHDOG_MIN, minuten)
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="run-watchdog", daemon=True)
    _thread.start()
    _log.info("run-watchdog gestart (drempel %s min zonder voortgang, elke %s s)",
              minuten, config.RUN_WATCHDOG_INTERVAL_SEC)


def stop() -> None:
    """Stopt de thread netjes bij het afsluiten van de app."""
    _stop.set()
