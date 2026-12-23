# =============================================================================
# backend/bewaren.py  -  Oude historiek uit de database opruimen
# =============================================================================
# WAT:   Eén keer per dag (vanuit opruimen.py) rijen wissen die ouder zijn dan de
#        ingestelde termijn, in drie groepen:
#          BEWAAR_LOGS_DAGEN      cycluslog, sync-log, lichte scans, ongebruikte
#                                 CVE- en EPSS-gegevens;
#          BEWAAR_VERGELIJK_DAGEN waarnemingen per run en run-verschillen;
#          BEWAAR_RUNS_DAGEN      de runs zelf (aanval, web, database, infra, code).
#        0 = nooit wissen. Dat is de standaard: een bestaande installatie verliest niets
#        zonder dat iemand ervoor koos. De installers vullen bij een NIEUWE installatie
#        90, 180 en 365 in.
# WAAROM: een box die elk uur scant voegt per jaar honderdduizenden rijen toe; back-ups
#        en schema-ladingen worden daar elk jaar trager van.
# VEILIG:
#   - Nooit gewist: bevindingen, hun historiek, fixes, opdrachten en het actielogboek.
#   - Een aanvalsrun blijft zolang een bevinding, fix, historiekregel of de inventaris
#     ernaar verwijst, zolang zijn snapshot nog bestaat, en zolang de einddatum van zijn
#     opdracht nog geen volledige termijn voorbij is. Een opdracht zonder einddatum telt
#     hier niet mee: op een box die altijd dezelfde opdracht heeft, zou nooit iets weggaan.
#   - De laatste geslaagde run per doel en check blijft altijd.
#   - Blokken van BLOK rijen, elk een eigen korte transactie: de app wacht er niet op.
#   - Een termijn korter dan MIN_DAGEN telt als MIN_DAGEN (tikfout 1 i.p.v. 100).
# =============================================================================
from __future__ import annotations

import time
from datetime import datetime

from . import clusterslot, db
from .config import config
from .logging_setup import log

_log = log("bewaren")

BLOK = 1000
PAUZE_S = 0.05
MIN_DAGEN = 30

# Per tabel: (datum van een rij, sleutel van "hetzelfde doel", voorwaarde "geslaagd").
# Vaste namen uit deze module: er komt nooit invoer in de SQL.
_RUNTABELLEN = {
    "webpentest_runs": ("aangemaakt_op", "COALESCE(app, host)", "status = 'klaar'"),
    "dbpentest_runs": ("aangemaakt_op", "COALESCE(doel_id::text, doel_naam)", "status = 'klaar'"),
    "infra_runs": ("aangemaakt_op", "module, COALESCE(doel_id::text, doel_naam)", "status = 'klaar'"),
    "codescan_runs": ("aangemaakt_op", "project", "status = 'klaar'"),
}
_BEZIG = ("wachtrij", "bezig")

# Een aanvalsrun waar nog iets van afhangt.
_RUN_NODIG = """(
       EXISTS (SELECT 1 FROM findings f WHERE f.first_run_id = r.id)
    OR EXISTS (SELECT 1 FROM findings f WHERE f.last_seen_run = r.id)
    OR EXISTS (SELECT 1 FROM findings f WHERE f.hertest_run_id = r.id)
    OR EXISTS (SELECT 1 FROM fixes x WHERE x.verified_run_id = r.id)
    OR EXISTS (SELECT 1 FROM finding_events fe WHERE fe.run_id = r.id)
    OR EXISTS (SELECT 1 FROM software_inventory s WHERE s.first_seen_run = r.id OR s.last_seen_run = r.id)
    OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.id = r.snapshot_id
                  AND NOT sn.rolled_back AND sn.opgeruimd_at IS NULL)
    OR EXISTS (SELECT 1 FROM engagements e WHERE e.id = r.engagement_id
                  AND e.venster_eind >= now() - make_interval(days => %(dagen)s))
)"""


def _dagen(waarde) -> int:
    """Enkel een positief geheel getal telt; al de rest is 'nooit wissen'."""
    if isinstance(waarde, bool) or not isinstance(waarde, int) or waarde <= 0:
        return 0
    return max(MIN_DAGEN, waarde)


def _in_blokken(tabel: str, datum: str, dagen: int, wis: str, params: dict | None = None) -> int:
    """Loopt de oude rijen van 'tabel' af op id en voert 'wis' uit per blok. In 'wis' is
    %(ids)s het blok. Eén keer langs elke rij: wat moet blijven, wordt niet opnieuw bekeken."""
    gewist, laatste = 0, 0
    while True:
        ids = [r["id"] for r in db.query(
            f"SELECT id FROM {tabel} WHERE id > %s AND {datum} < now() - make_interval(days => %s) "  # noqa: S608
            "ORDER BY id LIMIT %s", (laatste, dagen, BLOK))]
        if not ids:
            return gewist
        laatste = ids[-1]
        rij = db.execute(f"WITH weg AS ({wis} RETURNING 1) SELECT count(*) AS n FROM weg",  # noqa: S608
                         {**(params or {}), "ids": ids, "dagen": dagen})
        gewist += int(rij["n"])
        time.sleep(PAUZE_S)


def _onthoud_grens(groep: str, dagen: int) -> None:
    """Bewaart tot welk moment er gewist is, vóór het wissen begint. WAAROM: een run waarvan
    de waarnemingen weg zijn, ziet er anders uit als een run die niets vond."""
    db.execute(
        """INSERT INTO app_instellingen (sleutel, waarde, gewijzigd_door)
           VALUES (%s, (now() - make_interval(days => %s))::text, 'opruimen')
           ON CONFLICT (sleutel) DO UPDATE SET gewijzigd_op = now(),
               waarde = GREATEST(app_instellingen.waarde::timestamptz, EXCLUDED.waarde::timestamptz)::text""",
        (f"gewist_tot_{groep}", dagen))


def gewist_tot(groep: str) -> datetime | None:
    """Runs van vóór dit moment kunnen gewist zijn (groep 'runs') of hun waarnemingen kwijt
    zijn (groep 'vergelijk'). None = er is nooit iets gewist."""
    r = db.query("SELECT waarde::timestamptz AS t FROM app_instellingen WHERE sleutel = %s",
                 (f"gewist_tot_{groep}",))
    return r[0]["t"] if r else None


def _laatste(tabel: str, sleutel: str, voorwaarde: str = "TRUE") -> list[int]:
    return [r["id"] for r in db.query(
        f"SELECT max(id) AS id FROM {tabel} WHERE {voorwaarde} GROUP BY {sleutel}")]  # noqa: S608


def _ruim_logs(dagen: int) -> dict:
    houd = _laatste("lichte_scans", "soort, doel_sleutel") + \
        _laatste("lichte_scans", "soort, doel_sleutel", "status = 'klaar'")
    uit = {
        "scheduler_log": _in_blokken("scheduler_log", "started_at", dagen,
                                     "DELETE FROM scheduler_log WHERE id = ANY(%(ids)s) AND id <> ALL(%(houd)s)",
                                     {"houd": _laatste("scheduler_log", "trigger")}),
        "cf_sync_log": _in_blokken("cf_sync_log", "created_at", dagen,
                                   "DELETE FROM cf_sync_log WHERE id = ANY(%(ids)s) AND id <> ALL(%(houd)s)",
                                   {"houd": _laatste("cf_sync_log", "soort, target_id")}),
        "lichte_scans": _in_blokken("lichte_scans", "gestart_op", dagen,
                                    "DELETE FROM lichte_scans WHERE id = ANY(%(ids)s) AND id <> ALL(%(houd)s) "
                                    "AND status <> 'bezig'", {"houd": houd}),
    }
    # Opgehaalde CVE's van software die nergens meer voorkomt, en daarna de EPSS-scores van
    # CVE's die in geen enkele cache-rij meer staan. Komt de software terug, dan haalt de
    # achtergrondtaak ze opnieuw op.
    uit["cve_cache"] = int(db.execute(
        """WITH gebruikt AS (
               SELECT cpe FROM software_inventory WHERE cpe IS NOT NULL
               UNION SELECT w.v->>'cpe' FROM webpentest_runs r, jsonb_array_elements(r.software) AS w(v)
               UNION SELECT w.v->>'cpe' FROM dbpentest_runs r, jsonb_array_elements(r.software) AS w(v)
               UNION SELECT w.v->>'cpe' FROM infra_runs r, jsonb_array_elements(r.software) AS w(v)
           ), weg AS (
               DELETE FROM cve_cache c WHERE c.opgehaald_at < now() - make_interval(days => %s)
                  AND NOT EXISTS (SELECT 1 FROM gebruikt g WHERE g.cpe = c.cpe) RETURNING 1)
           SELECT count(*) AS n FROM weg""", (dagen,))["n"])
    uit["epss_cache"] = int(db.execute(
        """WITH gebruikt AS (
               SELECT j.v->>'id' AS id FROM cve_cache c, jsonb_array_elements(c.cves) AS j(v)
           ), weg AS (
               DELETE FROM epss_cache e WHERE e.opgehaald_at < now() - make_interval(days => %s)
                  AND NOT EXISTS (SELECT 1 FROM gebruikt g WHERE g.id = e.cve_id) RETURNING 1)
           SELECT count(*) AS n FROM weg""", (dagen,))["n"])
    return uit


def _ruim_vergelijk(dagen: int) -> dict:
    _onthoud_grens("vergelijk", dagen)
    # De waarnemingen van de laatste geslaagde run per doel en check blijven: daarmee
    # vergelijkt de volgende.
    houd = {"houd": _laatste("attack_runs", "target_id, exploit_id", "status = 'geslaagd'")}
    return {
        "run_waarnemingen": _in_blokken(
            "attack_runs", "created_at", dagen,
            "DELETE FROM run_waarnemingen WHERE run_id = ANY(%(ids)s) AND run_id <> ALL(%(houd)s)", houd),
        "run_diffs": _in_blokken(
            "run_diffs", "created_at", dagen,
            "DELETE FROM run_diffs WHERE id = ANY(%(ids)s) AND run_id <> ALL(%(houd)s)", houd),
    }


def _ruim_runs(dagen: int) -> dict:
    _onthoud_grens("runs", dagen)
    uit = {"attack_runs": _in_blokken(
        "attack_runs", "created_at", dagen,
        "DELETE FROM attack_runs r WHERE r.id = ANY(%(ids)s) AND r.id <> ALL(%(houd)s) "
        f"AND r.status::text <> ALL(%(bezig)s) AND NOT {_RUN_NODIG}",
        {"houd": _laatste("attack_runs", "target_id, exploit_id", "status = 'geslaagd'"),
         "bezig": list(_BEZIG)})}
    for tabel, (datum, sleutel, geslaagd) in _RUNTABELLEN.items():
        uit[tabel] = _in_blokken(
            tabel, datum, dagen,
            f"DELETE FROM {tabel} WHERE id = ANY(%(ids)s) AND id <> ALL(%(houd)s) "  # noqa: S608
            "AND status <> ALL(%(bezig)s)",
            {"houd": _laatste(tabel, sleutel, geslaagd)
             + _laatste(tabel, sleutel, "status IN ('klaar', 'gestopt')"),   # wat de overzichten tonen
             "bezig": list(_BEZIG)})
    return uit


def aan() -> bool:
    """Is er minstens één termijn ingesteld?"""
    return any(_dagen(d) for d in (config.BEWAAR_LOGS_DAGEN, config.BEWAAR_VERGELIJK_DAGEN,
                                   config.BEWAAR_RUNS_DAGEN))


def ruim_historiek() -> dict:
    """Eén opruimronde. Geeft {tabel: aantal gewiste rijen} terug, enkel wat er wegging.
    Een groep die mislukt, houdt de andere niet tegen. Met twee nodes doet één van beide
    het werk."""
    slot = clusterslot.neem("bewaren")
    if slot is None:
        return {}
    try:
        return _ruim_historiek()
    finally:
        slot.geef_vrij()


def _ruim_historiek() -> dict:
    uit: dict[str, int] = {}
    for naam, dagen, functie in (("logs", _dagen(config.BEWAAR_LOGS_DAGEN), _ruim_logs),
                                 ("vergelijk", _dagen(config.BEWAAR_VERGELIJK_DAGEN), _ruim_vergelijk),
                                 ("runs", _dagen(config.BEWAAR_RUNS_DAGEN), _ruim_runs)):
        if not dagen:
            continue
        try:
            uit.update(functie(dagen))
        except Exception as e:
            _log.warning("historiek (%s) niet volledig opgeruimd: %s", naam, e)
    uit = {t: n for t, n in uit.items() if n}
    if uit:
        try:
            from . import actielog
            actielog.log_actie("opruimen.database", actor="systeem",
                               resultaat=f"{sum(uit.values())} oude rij(en) gewist", details=uit)
        except Exception as e:
            _log.warning("opruimen niet gelogd: %s", e)
        _log.info("oude historiek opgeruimd: %s", uit)
    return uit
