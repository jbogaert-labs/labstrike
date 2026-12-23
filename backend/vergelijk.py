# =============================================================================
# backend/vergelijk.py  -  Twee runs, of een doel op twee data, vergelijken
# =============================================================================
# WAT:   (1) waarnemingen_opslaan(): na elke run bewaren welke bevindingen die run
#            aantoonde en of het doel bereikbaar was (tabel run_waarnemingen).
#        (2) vergelijk_runs(a, b): nieuw / opgelost / ongewijzigd / erger tussen
#            twee willekeurige runs van hetzelfde doel.
#        (3) vergelijk_doel(target, van, tot): de toestand van een doel op twee
#            data naast elkaar. Toestand op datum D = per aanvalsmodule de laatste
#            geslaagde run tot en met D.
# WAAROM: run_diffs (#32) toont enkel het verschil met
#        de run ervoor; de beheerder wil ook "wat is er sinds vorige maand veranderd".
# EERLIJK: "opgelost" telt enkel als de latere run het doel echt kon bereiken
#        (doel_bereikbaar). Anders heet het "niet meer gezien (onzeker)". Runs van
#        vóór deze functie hebben geen volledige waarnemingen: dan vallen we terug
#        op first_run_id/last_seen_run en zeggen we dat erbij.
# Puur lezen (behalve de waarnemingen zelf): raakt geen poort, status of finding.
# =============================================================================
from __future__ import annotations

from datetime import date, datetime, time, timedelta

from . import bewaren, db, tijdzone
from .logging_setup import log
from .rundiff import _rang

_log = log("vergelijk")
_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)


# -----------------------------------------------------------------------------
# 1. Waarnemingen per run bewaren (vanuit de runner, nooit-fataal)
# -----------------------------------------------------------------------------
def waarnemingen_opslaan(run_id: int, gezien: list[dict], doel_bereikbaar: bool) -> None:
    """gezien: [{id, severity}] zoals de runner ze voor de run-diff opbouwt."""
    try:
        db.execute("UPDATE attack_runs SET doel_bereikbaar = %s WHERE id = %s",
                   (bool(doel_bereikbaar), run_id))
        for g in gezien:
            db.execute(
                """INSERT INTO run_waarnemingen (run_id, finding_id, severity)
                   SELECT %s, %s, %s WHERE EXISTS (SELECT 1 FROM findings WHERE id = %s)
                   ON CONFLICT (run_id, finding_id) DO UPDATE SET severity = EXCLUDED.severity""",
                (run_id, g["id"], str(g.get("severity") or "INFO").upper(), g["id"]))
    except Exception as e:
        _log.warning("waarnemingen van run %s niet bewaard: %s", run_id, e)


# -----------------------------------------------------------------------------
# 2. Bouwstenen
# -----------------------------------------------------------------------------
def _run(run_id: int) -> dict | None:
    r = db.query("""SELECT r.id, r.target_id, r.exploit_id, r.status, r.created_at,
                           r.doel_bereikbaar, e.naam AS exploit_naam,
                           EXISTS (SELECT 1 FROM run_waarnemingen w WHERE w.run_id = r.id) AS heeft_w
                    FROM attack_runs r JOIN exploit_catalog e ON e.id = r.exploit_id
                    WHERE r.id = %s""", (run_id,))
    return r[0] if r else None


def _gezien_in(run: dict) -> tuple[dict[str, str], bool]:
    """{finding_id: severity} voor één run + of dat volledig is. Zonder waarnemingen
    (oude run, of intussen opgeruimd door bewaren.py) = enkel de bevindingen die in die run
    eerst of laatst gezien zijn."""
    rijen = db.query("SELECT finding_id, severity::text AS sev FROM run_waarnemingen WHERE run_id = %s",
                     (run["id"],))
    grens = None if rijen else bewaren.gewist_tot("vergelijk")
    opgeruimd = grens is not None and run["created_at"] < grens
    if rijen or (run.get("doel_bereikbaar") is not None and not opgeruimd):
        return {r["finding_id"]: r["sev"] for r in rijen}, True
    rijen = db.query("""SELECT id, severity::text AS sev FROM findings
                        WHERE first_run_id = %s OR last_seen_run = %s""", (run["id"], run["id"]))
    return {r["id"]: r["sev"] for r in rijen}, False


def _details(ids) -> dict[str, dict]:
    ids = list(ids)
    if not ids:
        return {}
    rijen = db.query("""SELECT id, title, port, proto, severity::text AS severity, status::text AS status
                        FROM findings WHERE id = ANY(%s)""", (ids,))
    return {r["id"]: r for r in rijen}


def _sorteer(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda i: (-_rang(i.get("severity")), i.get("title") or ""))


def verschil(oud: dict[str, str], nieuw: dict[str, str], zeker_opgelost) -> dict:
    """Pure setvergelijking. zeker_opgelost(fid) -> bool: mocht de latere kant dat
    doel echt zien? Geeft lijsten met {id, severity, was?, zeker?}."""
    uit = {"nieuw": [], "opgelost": [], "ongewijzigd": [], "erger": [], "beter": []}
    for fid, sev in nieuw.items():
        if fid not in oud:
            uit["nieuw"].append({"id": fid, "severity": sev})
        elif _rang(sev) > _rang(oud[fid]):
            uit["erger"].append({"id": fid, "severity": sev, "was": oud[fid]})
        elif _rang(sev) < _rang(oud[fid]):
            uit["beter"].append({"id": fid, "severity": sev, "was": oud[fid]})
        else:
            uit["ongewijzigd"].append({"id": fid, "severity": sev})
    for fid, sev in oud.items():
        if fid not in nieuw:
            uit["opgelost"].append({"id": fid, "severity": sev, "zeker": bool(zeker_opgelost(fid))})
    return uit


def _verrijk(v: dict) -> dict:
    det = _details({i["id"] for lijst in v.values() for i in lijst})
    for k, lijst in v.items():
        v[k] = _sorteer([{**det.get(i["id"], {"title": i["id"]}), **i} for i in lijst])
    v["telling"] = {k: len(v[k]) for k in ("nieuw", "opgelost", "ongewijzigd", "erger", "beter")}
    return v


# -----------------------------------------------------------------------------
# 3. Twee runs
# -----------------------------------------------------------------------------
def vergelijk_runs(a_id: int, b_id: int) -> dict:
    """Run a (oud) tegen run b (nieuw). Werpt ValueError met een leesbare reden."""
    # P2: dezelfde run met zichzelf vergelijken gaf "alles ongewijzigd". Dat ziet
    # eruit als een echte vergelijking, maar zegt niets.
    if a_id == b_id:
        raise ValueError("kies twee verschillende runs")
    a, b = _run(a_id), _run(b_id)
    if not a or not b:
        raise ValueError("run bestaat niet")
    if a["target_id"] != b["target_id"]:
        raise ValueError("de twee runs horen bij een ander doel")
    if a["created_at"] > b["created_at"]:
        a, b = b, a   # altijd oud -> nieuw
    oud, a_vol = _gezien_in(a)
    nieuw, b_vol = _gezien_in(b)
    v = verschil(oud, nieuw, lambda fid: bool(b.get("doel_bereikbaar")))
    waarschuwingen = []
    if a["exploit_id"] != b["exploit_id"]:
        waarschuwingen.append("De runs gebruiken een andere aanvalsmodule: wat de ene niet "
                              "test, lijkt bij de andere 'nieuw' of 'opgelost'.")
    if not (a_vol and b_vol):
        waarschuwingen.append("Van minstens één run is niet (meer) bewaard wat hij zag: enkel de "
                              "bevindingen die in die run eerst of laatst gezien zijn, tellen mee.")
    return {"a": a, "b": b, "verschil": _verrijk(v), "waarschuwingen": waarschuwingen}


# -----------------------------------------------------------------------------
# 4. Een doel op twee data
# -----------------------------------------------------------------------------
def _einde_dag(d: date) -> datetime:
    # P2: 9999-12-31 + 1 dag gaf een OverflowError (500 op de doelvergelijking met
    # ?tot=9999-12-31). De laatste dag telt dan gewoon tot het einde van die dag.
    if d >= date.max:
        return datetime.combine(date.max, time.max, tzinfo=_TZ)
    return datetime.combine(d + timedelta(days=1), time(0, 0), tzinfo=_TZ)


def toestand_op(target_id: int, d: date) -> tuple[dict[str, str], dict[str, dict], bool]:
    """Toestand van een doel op het einde van dag d: per aanvalsmodule de laatste
    geslaagde run. Geeft ({fid: sev}, {exploit_id: run}, volledig)."""
    runs = db.query(
        """SELECT DISTINCT ON (r.exploit_id) r.id, r.exploit_id, r.created_at, r.doel_bereikbaar,
                  r.status
           FROM attack_runs r
           WHERE r.target_id = %s AND r.status = 'geslaagd' AND r.created_at < %s
           ORDER BY r.exploit_id, r.created_at DESC""", (target_id, _einde_dag(d)))
    stand: dict[str, str] = {}
    volledig = True
    for r in runs:
        gezien, vol = _gezien_in(r)
        volledig = volledig and vol
        for fid, sev in gezien.items():
            if _rang(sev) >= _rang(stand.get(fid, "INFO")) or fid not in stand:
                stand[fid] = sev
    return stand, {r["exploit_id"]: r for r in runs}, volledig


def vergelijk_doel(target_id: int, van: date, tot: date) -> dict:
    if tot < van:
        van, tot = tot, van
    oud, _, a_vol = toestand_op(target_id, van)
    nieuw, runs_tot, b_vol = toestand_op(target_id, tot)
    # Welke module toonde een bevinding aan? Enkel 'zeker opgelost' als de laatste
    # run van die module op 'tot' het doel kon bereiken.
    module = {r["id"]: r["exploit_id"] for r in db.query(
        "SELECT id, exploit_id FROM findings WHERE id = ANY(%s)", (list(oud),))} if oud else {}

    def zeker(fid):
        r = runs_tot.get(module.get(fid))
        return bool(r and r.get("doel_bereikbaar"))

    waarschuwingen = []
    if not (a_vol and b_vol):
        waarschuwingen.append("Van een deel van de runs is niet (meer) bewaard wat ze zagen: de "
                              "toestand is benaderd uit eerst/laatst gezien.")
    grens = bewaren.gewist_tot("runs")
    if grens is not None and _einde_dag(van) < grens:
        waarschuwingen.append("Oude runs zijn opgeruimd: de toestand op de eerste datum is mogelijk "
                              "onvolledig, en 'nieuw' kan ook ouder zijn.")
    if not runs_tot:
        waarschuwingen.append("Geen geslaagde runs tot de einddatum.")
    return {"van": van, "tot": tot, "verschil": _verrijk(verschil(oud, nieuw, zeker)),
            "waarschuwingen": waarschuwingen, "modules_tot": len(runs_tot)}
