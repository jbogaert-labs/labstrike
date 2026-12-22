# =============================================================================
# backend/gezondheid.py  -  Gezondheidscheck voor /health (monitoring, deploy)
# =============================================================================
# WAT:   Eén functie toestand() die per onderdeel zegt of het werkt: database,
#        achtergrond-threads (scheduler, watchdog, AI-sweep, CF-sync, CVE, ...), kill-switch
#        en AI-pauze. /health geeft dat als JSON terug: 200 als de database werkt,
#        503 als niet (zonder DB kan de orchestrator niets veilig doen).
# WAAROM: de deploy-timer en een monitor (bv. Uptime Kuma) moeten kunnen zien of
#        de box na een rebuild echt draait, zonder in te loggen en zonder het
#        dashboard te scrapen. Bewust GEEN IP's, hostnamen, paden of secrets in de
#        uitvoer: /health is zonder login bereikbaar (zie auth.OPEN_PADEN).
#        Raakt niets aan: enkel lezen (SELECT 1 en thread-status).
# =============================================================================
from __future__ import annotations

from . import db
from .config import config
from .logging_setup import log

_log = log("gezondheid")


def _thread_leeft(module, naam: str) -> bool | None:
    """True/False als de thread bestaat en (niet) leeft; None als die bewust niet
    gestart is (bv. SCHEDULER_ENABLED=false). WAAROM None: 'uit' is geen fout."""
    t = getattr(module, naam, None)
    if t is None:
        return None
    try:
        return bool(t.is_alive())
    except Exception:
        return False


def veilige_versie() -> str:
    """ORCH_VERSIE als één onschuldig woord (backlog T3): enkel letters, cijfers en
    -._, max. 40 tekens. WAAROM: /health staat buiten de login; een ORCH_VERSIE met
    een pad, hostnaam of build-tekst zou daar anders letterlijk verschijnen. Zelfde
    regel als het versielabel in /metrics."""
    return veilig_woord(config.ORCH_VERSIE)


def veilig_woord(waarde) -> str:
    """Eerste woord van de tekst, gefilterd op [A-Za-z0-9._-], max. 40 tekens.
    WAAROM het eerste woord: 'abc123 host=x.lan' mag niet 'abc123hostx.lan' worden."""
    delen = str(waarde or "").split()
    v = "".join(c for c in (delen[0] if delen else "")
                if c.isascii() and (c.isalnum() or c in "-._"))[:40]
    return v or "onbekend"


def schijf(pad: str | None = None) -> dict:
    """Vrije ruimte op de schijf waar RESULTS_DIR op staat (backlog T1).
    {"vrij_procent": 12.3, "laag": False}; onbekend (pad weg, geen rechten) = None
    voor beide. Enkel getallen: geen pad of fouttekst naar buiten (T3)."""
    import math
    import shutil
    try:
        d = shutil.disk_usage(pad or config.RESULTS_DIR)
        procent = 100.0 * d.free / d.total if d.total else None
    except (OSError, ValueError, TypeError) as e:
        _log.warning("health: schijfruimte niet leesbaar: %s", e)
        procent = None
    if procent is None or not math.isfinite(procent):
        return {"vrij_procent": None, "laag": None}
    drempel = config.SCHIJF_MIN_VRIJ_PROCENT
    return {"vrij_procent": round(procent, 1), "laag": bool(drempel) and procent < drempel}


def toestand() -> dict:
    """De gezondheid per onderdeel. Nooit-fataal: elke check vangt zijn eigen fout."""
    from . import (ai, clusterforge, cve, lichtescans, opruimen, rapportjob, risico, scheduler,
                   meldproblemen, watchdog, weekoverzicht)

    uit: dict = {"versie": veilige_versie()}

    # Database: de enige harde voorwaarde (bepaalt 200/503).
    try:
        db.query("SELECT 1 AS ok")
        uit["database"] = "ok"
    except Exception as e:
        _log.warning("health: database onbereikbaar: %s", e)
        uit["database"] = "fout"

    uit["threads"] = {
        "scheduler": _thread_leeft(scheduler, "_thread"),
        "watchdog": _thread_leeft(watchdog, "_thread"),
        # 13-12: de lus van de autonome lichte scans (None = uit via LICHTE_SCANS_ENABLED).
        "lichtescans": _thread_leeft(lichtescans, "_thread"),
        "ai_sweep": _thread_leeft(ai, "_periodiek_thread"),
        "cf_sync": _thread_leeft(clusterforge, "_sync_thread"),
        "weekoverzicht": _thread_leeft(weekoverzicht, "_thread"),
        "meldingen": _thread_leeft(meldproblemen, "_thread"),
        "opruimen": _thread_leeft(opruimen, "_thread"),
        "risico": _thread_leeft(risico, "_thread"),
        # Backlog E7: ook deze twee. De CVE-verrijking start bij het opstarten (tenzij
        # uit); de rapport-PDF-thread pas bij de eerste PDF (tot dan None = niet gestart).
        "cve": _thread_leeft(cve, "_thread"),
        # P7: meerdere werkthreads mogelijk; rapportjob zegt zelf of er een gezonde is.
        "rapport_pdf": rapportjob.thread_leeft(),
    }

    try:
        if uit["database"] == "ok":
            uit["killswitch"] = bool(scheduler.killswitch_actief())
        else:
            # P8: zonder DB is de UI-vlag niet leesbaar. killswitch_actief() gaf dan
            # False (enkel het bestand telt), en /health meldde "geen STOP" terwijl de
            # STOP-knop misschien aan stond. Nu: True als het bestand er is, anders
            # None = onbekend.
            import os
            bestanden = (config.SCHEDULER_KILLSWITCH_FILE, scheduler.ui_stopbestand())
            uit["killswitch"] = True if any(b and os.path.exists(b) for b in bestanden) else None
    except Exception:
        uit["killswitch"] = None
    try:
        uit["ai_gepauzeerd"] = bool(ai.sweep_status().get("backoff", {}).get("gepauzeerd"))
    except Exception:
        uit["ai_gepauzeerd"] = None

    uit["schijf"] = schijf()

    # 'ok' = DB werkt en geen enkele gestarte thread is gestorven.
    # T1: een lage schijf maakt 'ok' NIET onwaar en geeft geen 503. WAAROM: een 503
    # laat sommige monitors de container herstarten, en dat lost een volle schijf
    # niet op (het kan een lopende run wel afbreken). Het is een waarschuwing.
    dood = [k for k, v in uit["threads"].items() if v is False]
    uit["dode_threads"] = dood
    uit["ok"] = uit["database"] == "ok" and not dood
    return uit
