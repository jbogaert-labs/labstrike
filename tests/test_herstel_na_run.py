# =============================================================================
# tests/test_herstel_na_run.py  -  Een aangevallen doel wordt altijd hersteld
# =============================================================================
# WAT:   (1) elke onverwachte fout na de snapshot leidt toch tot een rollback, met de
#            snapshotnaam uit het geheugen, en de run wordt als mislukt geboekt;
#        (2) een fout vóór de aanval haalt enkel de nutteloze snapshot weg;
#        (3) even geen database: de rollback wacht erop; blijft hij weg, dan crasht niets;
#        (4) de rollback komt vóór de AI-beoordeling;
#        (5) de cyclus sluit zijn logregel af, ook na een onverwachte fout;
#        (6) de hertest-lus van de cyclus blijft binnen de grenzen van de gewone lus;
#        (7) met test-DB: toestemming intrekken tijdens een run laat het afronden toe,
#            maar geen nieuwe start; de watchdog zet een doel zonder rollback op slot en
#            een late geslaagde rollback haalt dat slot weg.
# WAAROM: de rollback was de laatste stap van de run; elke fout ervoor liet een
#        aangevallen doel achter, waarna de opruimronde het terugrolpunt wiste.
# =============================================================================
import os

import psycopg
import pytest

from backend import db, hertest, runner, scheduler, watchdog
from backend.config import config
from tests.test_runner_poorten import DESTRUCTIEF, _doel, nep  # noqa: F401
from tests.test_scheduler_poort import EXPLOITS, WEGWERP, cyclus  # noqa: F401

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
UITKOMST = {"exit_code": 0, "commando": "x", "logpad": "/tmp/l", "xml_pad": None, "stdout": ""}


# ---------------------------------------------------------------- (1) en (2)
@pytest.mark.parametrize("fout", [KeyError("sjabloon"), OSError("schijf vol"), RuntimeError("db weg")])
def test_onverwachte_fout_rolt_terug(nep, monkeypatch, fout):  # noqa: F811
    def boem(*a, **k):
        raise fout
    monkeypatch.setattr(runner, "run_attack", boem)
    res = runner.execute_run(_doel(), DESTRUCTIEF)
    assert res["status"] == "mislukt" and res["run_id"] and res["opgeloste_findings"] == []
    assert len(nep.rollbacks) == 1 and nep.rollbacks[0][3] == nep.snapshots[0][3]
    assert len(nep.gestart) == 1
    assert any(q.startswith("UPDATE attack_runs SET status = 'mislukt'") for q in nep.sql)


def test_fout_bij_het_boeken_na_de_aanval_rolt_terug(nep, monkeypatch):  # noqa: F811
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: dict(UITKOMST))
    echt = runner.db.execute

    def execute(sql, params=()):
        if "SET status = %s" in sql:
            raise RuntimeError("Destructieve run zonder pentest_allowed geweigerd")
        return echt(sql, params)
    monkeypatch.setattr(runner.db, "execute", execute)
    assert runner.execute_run(_doel(), DESTRUCTIEF)["status"] == "mislukt"
    assert len(nep.rollbacks) == 1


def test_fout_voor_de_aanval_haalt_enkel_de_snapshot_weg(nep, monkeypatch):  # noqa: F811
    echt = runner.db.execute

    def execute(sql, params=()):
        if "INSERT INTO attack_runs" in sql:
            raise RuntimeError("db weg")
        return echt(sql, params)
    monkeypatch.setattr(runner.db, "execute", execute)
    with pytest.raises(RuntimeError):
        runner.execute_run(_doel(), DESTRUCTIEF)
    assert nep.rollbacks == [] and nep.gestart == []
    assert [g[3] for g in nep.gewist] == [nep.snapshots[0][3]]


def test_mislukte_rollback_zet_het_doel_op_slot(nep, monkeypatch):  # noqa: F811
    def boem(*a, **k):
        raise TypeError("onverwacht antwoord")
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: dict(UITKOMST))
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", boem)
    assert runner.execute_run(_doel(), DESTRUCTIEF)["status"] == "geslaagd"
    assert any(q.startswith("UPDATE targets SET rollback_fout = %s") for q in nep.sql)
    assert nep.gewist == []


# ---------------------------------------------------------------- (3) database weg
@pytest.mark.parametrize("terug_na, wachttijd", [(3, 60), (10**9, 0)])
def test_rollback_wacht_op_de_database(nep, monkeypatch, terug_na, wachttijd):  # noqa: F811
    pogingen, geslapen = [], []

    def query(sql, params=()):
        pogingen.append(sql)
        if len(pogingen) < terug_na:
            raise RuntimeError("db weg")
        return []
    monkeypatch.setattr(runner.db, "query", query)
    monkeypatch.setattr(runner, "_DB_WACHT_SEC", wachttijd)
    monkeypatch.setattr(runner.time, "sleep", geslapen.append)
    runner._rollback(_doel(), 5, "preattack-1")
    assert [r[3] for r in nep.rollbacks] == ["preattack-1"]
    assert len(geslapen) == (2 if wachttijd else 0)


# ---------------------------------------------------------------- (4) volgorde
def test_rollback_voor_de_ai(nep, monkeypatch):  # noqa: F811
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: dict(UITKOMST))
    bij_ai = []
    monkeypatch.setattr(runner.ai, "werk_run_oordelen_bij", lambda: bij_ai.append(len(nep.rollbacks)))
    runner.execute_run(_doel(), DESTRUCTIEF)
    assert bij_ai == [1] and len(nep.rollbacks) == 1


@pytest.mark.parametrize("uitkomst", [
    dict(UITKOMST), {**UITKOMST, "exit_code": 1}, {**UITKOMST, "gestopt": True, "stopreden": "x"},
    runner.engine.EngineError("container weg")])
def test_rollback_voor_de_eindstatus(nep, monkeypatch, uitkomst):  # noqa: F811
    """Valt de app tijdens het terugrollen weg, dan staat de run nog op 'bezig': enkel zo
    zet de watchdog het doel op slot en houdt de cleanup het terugrolpunt."""
    def aanval(*a, **k):
        if isinstance(uitkomst, Exception):
            raise uitkomst
        return dict(uitkomst)
    monkeypatch.setattr(runner, "run_attack", aanval)
    bij_rollback = []
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", lambda *a: bij_rollback.append(list(nep.sql)))
    runner.execute_run(_doel(), DESTRUCTIEF)
    assert len(bij_rollback) == 1
    assert not any("finished_at" in q for q in bij_rollback[0])
    assert any("finished_at" in q for q in nep.sql)


# ---------------------------------------------------------------- (5) cycluslog
def test_cyclus_sluit_logregel_na_een_fout(cyclus, monkeypatch):  # noqa: F811
    sql = []
    monkeypatch.setattr(scheduler.db, "execute", lambda q, p=(): sql.append((q, p)) or {"id": 9})

    def boem(*a, **k):
        raise RuntimeError("db weg")
    monkeypatch.setattr(scheduler.runner, "execute_run", boem)
    with pytest.raises(RuntimeError):
        scheduler._run_cycle("auto")
    q, p = sql[-1]
    assert "finished_at = now()" in q and p[1] == 9 and "onverwachte fout" in p[0]


# ---------------------------------------------------------------- (6) hertest-lus
# Bereikbaar: alles draaide al. Onbereikbaar: ook een hertest kan er niets zien.
@pytest.mark.parametrize("onbereikbaar", [True, False])
@pytest.mark.parametrize("destructief, subnet, rollback_fout", [
    (False, "10.0.250.0/24", None), (True, "10.0.250.0/24", None),
    (True, "10.0.99.0/24", None), (True, "10.0.250.0/24", "mislukt")])
def test_hertest_in_de_cyclus_blijft_binnen_de_grenzen(cyclus, monkeypatch, destructief,  # noqa: F811
                                                       subnet, rollback_fout, onbereikbaar):
    checks = [EXPLOITS[0], {"id": "EXP-ro2", "destructiveness": "read-only"}, *EXPLOITS[1:]]
    cyclus.doelen = [{**WEGWERP, "rollback_fout": rollback_fout}]

    def query(sql, p=None):
        if "exploit_catalog" in sql:
            return [e for e in checks if "read-only'" not in sql or e["destructiveness"] == "read-only"]
        return [dict(d) for d in cyclus.doelen] if "FROM targets" in sql else []
    monkeypatch.setattr(scheduler.db, "query", query)
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", True)
    monkeypatch.setattr(config, "SCHEDULER_INCLUDE_DESTRUCTIVE", destructief)
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", [subnet])
    monkeypatch.setattr(scheduler.runner, "execute_run",
                        lambda t, e, **k: {"finding_ids": [], "onbereikbaar": onbereikbaar})
    gezien = []
    monkeypatch.setattr(scheduler.hertest, "hertest_target",
                        lambda tid, enkel, max_sec: gezien.append((enkel, max_sec())) or {})
    scheduler._run_cycle("auto")
    assert gezien == [(set(), 600)]


def test_hertest_target_volgt_enkel_en_max_sec(monkeypatch):
    monkeypatch.setattr(hertest, "open_findings_exploits", lambda t: ["EXP-a", "EXP-b"])
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): [
        {"id": 1, "enabled": True, "destructiveness": "read-only"} | ({"id": p[0]} if "catalog" in sql else {})])
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    gedraaid = []
    monkeypatch.setattr(hertest.runner, "execute_run", lambda t, e, **k: gedraaid.append((e["id"], k)) or {
        "status": "geslaagd", "run_id": 1, "opgeloste_findings": []})
    hertest.hertest_target(1, lees_cf=False, enkel={"EXP-b"}, max_sec=lambda: 300)
    assert gedraaid == [("EXP-b", {"is_hertest": True, "max_sec": 300})]
    gedraaid.clear()
    hertest.hertest_target(1, lees_cf=False)        # de knop: alles, zonder tijdslimiet
    assert gedraaid == [("EXP-a", {"is_hertest": True}), ("EXP-b", {"is_hertest": True})]


def test_autonome_hertest_stopt_als_het_venster_sluit(monkeypatch):
    """De tijd wordt vóór elke check opnieuw bekeken, ook bij read-only checks: een doel met
    veel open bevindingen startte anders nog checks na het einde van het venster."""
    monkeypatch.setattr(hertest, "open_findings_exploits", lambda t: ["EXP-a", "EXP-b", "EXP-c"])
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): [
        {"id": 1, "enabled": True, "destructiveness": "read-only"} | ({"id": p[0]} if "catalog" in sql else {})])
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(config, "SCHEDULER_MIN_REST_MIN", 3)
    rest = {"nu": 400}
    gedraaid = []

    def run(t, e, **k):
        gedraaid.append((e["id"], k["max_sec"]))
        rest["nu"] = max(0, rest["nu"] - 230)
        return {"status": "geslaagd", "run_id": 1, "opgeloste_findings": []}
    monkeypatch.setattr(hertest.runner, "execute_run", run)
    uit = hertest.hertest_target(1, lees_cf=False, max_sec=lambda: rest["nu"])
    assert gedraaid == [("EXP-a", 400)]             # 170 s over: minder dan 3 minuten
    assert [(r["exploit_id"], r["status"], r.get("reden_code")) for r in uit["hertest_runs"][1:]] == [
        ("EXP-b", "overgeslagen", "venster"), ("EXP-c", "overgeslagen", "venster")]


# ---------------------------------------------------------------- (7) met DB
@pytest.fixture
def lopend():
    """Wegwerpdoel met een lopende destructieve run en zijn snapshot."""
    eng = db.execute("INSERT INTO engagements (naam, max_destructiveness) VALUES ('herstel', 'exploit') RETURNING id")
    db.execute("INSERT INTO exploit_catalog (id, naam, categorie, tool_template, destructiveness) "
               "VALUES ('EXP-herstel', 'h', 'test', 'nmap {ip}', 'exploit')")
    tid = db.execute("""INSERT INTO targets (ip, hostname, in_scope, doeltype, pentest_allowed, engagement_id)
                        VALUES ('10.0.250.213', 'herstel', TRUE, 'wegwerp', TRUE, %s) RETURNING id""",
                     (eng["id"],))["id"]
    sid = db.execute("INSERT INTO snapshots (target_id, proxmox_snapname) VALUES (%s, 'preattack-h') RETURNING id",
                     (tid,))["id"]
    actief = db.query("SELECT id FROM engagements WHERE actief")
    db.execute("UPDATE engagements SET actief = FALSE")
    db.execute("UPDATE engagements SET actief = TRUE WHERE id = %s", (eng["id"],))
    rid = db.execute("""INSERT INTO attack_runs (target_id, exploit_id, status, started_at, snapshot_id, engagement_id)
                        VALUES (%s, 'EXP-herstel', 'bezig', now() - interval '3 days', %s, %s) RETURNING id""",
                     (tid, sid, eng["id"]))["id"]
    yield {"doel": tid, "snap": sid, "run": rid}
    db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM snapshots WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM targets WHERE id = %s", (tid,))
    db.execute("DELETE FROM exploit_catalog WHERE id = 'EXP-herstel'")
    db.execute("DELETE FROM engagements WHERE id = %s", (eng["id"],))
    for r in actief:
        db.execute("UPDATE engagements SET actief = TRUE WHERE id = %s", (r["id"],))


@db_nodig
@pytest.mark.parametrize("wijziging", ["pentest_allowed = FALSE", "doeltype = 'productie'"])
def test_afronden_mag_nadat_de_toestemming_wegviel(lopend, wijziging):
    db.execute(f"UPDATE targets SET {wijziging} WHERE id = %s", (lopend["doel"],))
    db.execute("UPDATE attack_runs SET status = 'geslaagd' WHERE id = %s", (lopend["run"],))
    # De poort blijft hard: niet opnieuw starten, geen nieuwe run, geen ander doel of andere
    # snapshot meeschuiven bij het afronden.
    with pytest.raises(psycopg.errors.RaiseException):
        db.execute("UPDATE attack_runs SET status = 'bezig' WHERE id = %s", (lopend["run"],))
    with pytest.raises(psycopg.errors.RaiseException):
        db.execute("""INSERT INTO attack_runs (target_id, exploit_id, status, snapshot_id)
                      VALUES (%s, 'EXP-herstel', 'geslaagd', %s)""", (lopend["doel"], lopend["snap"]))


@db_nodig
def test_afronden_zonder_snapshot_blijft_geweigerd(lopend):
    with pytest.raises(psycopg.errors.RaiseException):
        db.execute("UPDATE attack_runs SET status = 'geslaagd', snapshot_id = NULL WHERE id = %s",
                   (lopend["run"],))


@db_nodig
def test_watchdog_zet_op_slot_en_late_rollback_haalt_het_weg(lopend, monkeypatch):
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 60)
    monkeypatch.setattr("backend.rundiff.run_resultaat", lambda *a, **k: None)

    def slot():
        return db.query("SELECT rollback_fout, rollback_fout_snap FROM targets WHERE id = %s", (lopend["doel"],))[0]
    assert lopend["run"] in [r["id"] for r in watchdog.controleer()]
    assert slot()["rollback_fout_snap"] == "preattack-h"
    assert slot()["rollback_fout"] == f"run {lopend['run']} afgebroken vóór de rollback naar preattack-h"
    for naam in ("rollback_snapshot", "start_vm", "delete_snapshot"):
        monkeypatch.setattr(runner.proxmox, naam, lambda *a: None)
    runner._rollback({"id": lopend["doel"], "vm_id": 9103, "proxmox_node": "n", "vm_type": "lxc"},
                     lopend["snap"], "preattack-h")
    assert slot() == {"rollback_fout": None, "rollback_fout_snap": None}
