# =============================================================================
# backend/metrics.py  -  /metrics in Prometheus-tekstformaat (backlog D4)
# =============================================================================
# WAT:   Geaggregeerde cijfers voor Prometheus/Grafana: open bevindingen per ernst,
#        over termijn (D1), runs per status, doelen per doeltype, kill-switch,
#        AI-pauze, database en achtergrond-threads (zelfde bron als /health), versie.
# Tweetaligheid (16-12): HELP-teksten in het Engels (Prometheus-conventie, machinegericht);
#        metric- en labelnamen blijven ongewijzigd (dashboards/alerts hangen ervan af).
# WAAROM: /health zegt "leeft het"; dit zegt "hoe gaat het", over tijd, in de
#        monitoring die de homelab al heeft. Zonder het dashboard te scrapen.
# VEILIG: enkel tellers. Geen IP's, hostnamen, titels of commando's (labels zijn
#        vaste waarden: ernst, status, doeltype, threadnaam). De route vraagt een
#        eigen read-only token (METRICS_TOKEN_FILE, 600); zonder bestand staat
#        /metrics uit (404). Leest enkel.
# =============================================================================
from __future__ import annotations

import secrets
from datetime import datetime
from zoneinfo import ZoneInfo

from . import db, scope, sla
from .config import config
from .logging_setup import log

_log = log("metrics")
ERNSTEN = ("KRITIEK", "HOOG", "MIDDEL", "LAAG", "INFO")
RUN_STATUSSEN = ("gepland", "bezig", "geslaagd", "mislukt", "geblokkeerd", "afgebroken")


def token() -> str:
    """Het verwachte token uit het 600-bestand, of '' (= /metrics uit)."""
    try:
        with open(config.METRICS_TOKEN_FILE, encoding="utf-8") as f:
            t = f.read().strip()
    except OSError:
        return ""
    return t if len(t) >= 16 else ""   # te kort = niet ingesteld (nooit een zwak token)


def toegelaten(authorization: str | None) -> bool | None:
    """None = /metrics staat uit; True/False = token klopt of niet. Vergelijking in
    constante tijd (compare_digest) tegen timing-aanvallen."""
    verwacht = token()
    if not verwacht:
        return None
    gegeven = (authorization or "").removeprefix("Bearer ").strip()
    return bool(gegeven) and secrets.compare_digest(gegeven.encode(), verwacht.encode())


def _esc(waarde) -> str:
    # Q6: eerst stuurtekens weg en alles op één regel (ook \r, NUL, ANSI, bidi), dan
    # de escapes van het Prometheus-tekstformaat (\\ en "). WAAROM: het formaat kent
    # enkel \\, \" en \n; een kale \r of NUL brak sommige scrapers.
    from . import stuurtekens
    w = stuurtekens.zonder_stuurtekens(str(waarde), een_regel=True)
    return w.replace("\\", "\\\\").replace('"', '\\"')


def _regel(uit: list, naam: str, help_: str, waarden: list[tuple[dict, float]], soort="gauge"):
    uit.append(f"# HELP {naam} {help_}")
    uit.append(f"# TYPE {naam} {soort}")
    for labels, w in waarden:
        # Backlog L7: labelwaarden escapen volgens het Prometheus-tekstformaat (\\, ", \n).
        # Vandaag zijn het vaste waarden, maar een aanhalingsteken of regeleinde in een
        # threadnaam of versie mocht nooit een extra (verzonnen) meetregel maken.
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
        uit.append(f"{naam}{{{lab}}} {w}" if lab else f"{naam} {w}")


def tekst() -> str:
    from . import gezondheid
    uit: list[str] = []
    try:
        g = gezondheid.toestand()
    except Exception as e:
        # Q6: ook dan een geldige scrape met orch_up 0, geen 500.
        _log.warning("metrics: gezondheid niet bepaald: %s", e)
        g = {"database": "onbekend", "threads": {}, "versie": config.ORCH_VERSIE}
    _regel(uit, "orch_up", "1 if the database is reachable", [({}, 1 if g["database"] == "ok" else 0)])
    # Versie als label met vaste vorm (git-commit), zoals gebruikelijk bij *_info.
    # T3: zelfde filter als /health (eerste woord, enkel [A-Za-z0-9._-]).
    versie = gezondheid.veilig_woord(g.get("versie"))
    _regel(uit, "orch_info", "Orchestrator version", [({"versie": versie}, 1)])
    _regel(uit, "orch_thread_up", "Background thread alive (1), dead (0); not started = absent",
           [({"thread": k}, 1 if v else 0) for k, v in sorted(g["threads"].items()) if v is not None])
    _regel(uit, "orch_killswitch", "Kill switch active (1) or not (0)", [({}, 1 if g.get("killswitch") else 0)])
    _regel(uit, "orch_ai_sweep_gepauzeerd", "Automatic AI sweep paused",
           [({}, 1 if g.get("ai_gepauzeerd") else 0)])
    # T1: vrije schijfruimte (fractie 0-1) en of ze onder de drempel zit. Ook zonder
    # DB: een volle schijf is net een reden waarom de DB kan haperen.
    sch = g.get("schijf") or {}
    if isinstance(sch.get("vrij_procent"), (int, float)):
        _regel(uit, "orch_schijf_vrij_ratio", "Free disk space of RESULTS_DIR (0-1)",
               [({}, round(sch["vrij_procent"] / 100.0, 4))])
        _regel(uit, "orch_schijf_laag", "Free disk space below SCHIJF_MIN_VRIJ_PROCENT (1)",
               [({}, 1 if sch.get("laag") else 0)])
    if g["database"] != "ok":
        return "\n".join(uit) + "\n"
    # Q6: elk DB-deel apart. WAAROM: een fout in één query (bv. sla.verrijk) gaf een
    # 500 voor de hele scrape, en dan verdween ook orch_up: de monitor zag "box weg"
    # i.p.v. "één teller kapot". Nu komt er orch_metrics_fout{deel=...} 1 bij.
    fouten = []
    for deel, functie in (("bevindingen", _bevindingen), ("runs", _runs), ("doelen", _doelen),
                          ("cf", _cf_sync)):
        try:
            functie(uit)
        except Exception as e:
            _log.warning("metrics: deel %s mislukt: %s", deel, e)
            fouten.append(deel)
    _regel(uit, "orch_metrics_fout", "Part of /metrics that could not be computed (1)",
           [({"deel": d}, 1) for d in fouten])
    return "\n".join(uit) + "\n"


def _bevindingen(uit: list) -> None:
    # Open bevindingen op doelen in scope (zelfde werklijst als het dashboard).
    open_f = db.query(
        """SELECT f.severity, f.deadline, f.created_at, f.status,
                  host(t.ip) AS tgt_ip, t.gearchiveerd AS tgt_gearchiveerd
           FROM v_open_findings f JOIN targets t ON t.id = f.target_id
           WHERE t.in_scope AND NOT COALESCE(t.gearchiveerd, FALSE)""")
    # Webcheck 13-12 punt 1: nooit-aanraken-doelen tellen niet mee (zelfde regel
    # als dashboard en rapport).
    open_f = [f for f in open_f if scope.finding_telt_mee(f)]
    per = {e: 0 for e in ERNSTEN}
    for f in open_f:
        per[f["severity"]] = per.get(f["severity"], 0) + 1
    _regel(uit, "orch_open_bevindingen", "Open findings per severity (targets in scope)",
           [({"ernst": e}, per[e]) for e in ERNSTEN])
    over = sla.verrijk(open_f, datetime.now(ZoneInfo("Europe/Brussels")).date())
    _regel(uit, "orch_over_termijn", "Open findings past their deadline or SLA", [({}, len(over))])


def _runs(uit: list) -> None:
    runs = {r["status"]: r["n"] for r in db.query(
        "SELECT status::text AS status, count(*) AS n FROM attack_runs GROUP BY status")}
    _regel(uit, "orch_runs", "Runs per status (total since the start)",
           [({"status": s}, runs.get(s, 0)) for s in RUN_STATUSSEN])


def _cf_sync(uit: list) -> None:
    """U7: leeftijd van de laatste GESLAAGDE inventaris-sync en of de laatste poging
    lukte. WAAROM: het CF-paneel toont een falende sync enkel wie het dashboard
    opent. Een sync die al uren faalt, betekent doelen met een verouderd doeltype en
    verouderde toestemmingen (CF trekt pentest_allowed in, wij weten het niet).
    Staat de sync uit (geen URL of leestoken), dan komen deze regels er niet: dan is
    er niets om op te alarmeren. Eén query, los van het aantal doelen."""
    from . import clusterforge
    if not clusterforge.inventory_enabled():
        return
    rij = db.query(
        """SELECT EXTRACT(EPOCH FROM now() - max(created_at) FILTER (WHERE ok)) AS leeftijd,
                  (array_agg(ok ORDER BY id DESC))[1] AS laatste_ok
           FROM cf_sync_log WHERE soort = 'inventaris'""")
    r = rij[0] if rij else {}
    if r.get("laatste_ok") is not None:
        _regel(uit, "orch_cf_sync_laatste_ok", "Last CF inventory sync succeeded (1) or failed (0)",
               [({}, 1 if r["laatste_ok"] else 0)])
    # Nog nooit gelukt: geen leeftijd (absent), wel de 0 hierboven.
    if r.get("leeftijd") is not None:
        _regel(uit, "orch_cf_sync_leeftijd_seconden", "Seconds since the last successful CF inventory sync",
               [({}, max(0, int(float(r["leeftijd"]))))])


def _doelen(uit: list) -> None:
    doelen = {r["dt"]: r["n"] for r in db.query(
        """SELECT doeltype::text AS dt, count(*) AS n FROM targets
           WHERE in_scope AND NOT COALESCE(gearchiveerd, FALSE) GROUP BY 1""")}
    _regel(uit, "orch_doelen", "Targets in scope per target type",
           [({"doeltype": d}, doelen.get(d, 0)) for d in ("productie", "wegwerp")])
