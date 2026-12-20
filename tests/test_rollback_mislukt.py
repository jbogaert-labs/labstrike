# =============================================================================
# tests/test_rollback_mislukt.py  -  Mislukte rollback blokkeert tot "Nagekeken" (U2)
# =============================================================================
# WAT:   (1) runner._rollback zet bij een ProxmoxError rollback_fout(+_snap) op het
#            doel, zonder het token of een crash;
#        (2) rollback-poort: zolang rollback_fout gezet is, wordt een destructieve
#            run geweigerd vóór de snapshot; read-only mag gewoon;
#        (3) Q4: mislukt intussen (tijdens de snapshot) een rollback, dan weigert de
#            herhaalde controle ook;
#        (4) de scheduler plant op zo'n doel geen destructieve run meer (wel read-only);
#        (5) de snapshot-cleanup laat het terugrolpunt staan, andere oude wel weg;
#        (6) dashboard/doelpagina tonen "enkel scans" met de reden;
#        (7) met test-DB: de knop "Nagekeken" wist de fout, logt de oude reden in het
#            actielogboek, en een tweede klik meldt netjes dat er niets meer is.
# WAAROM: een mislukte rollback gaf enkel een logregel. Het doel bleef aanvalbaar
#        (nieuwe aanvallen op een half kapotte kloon) en de cleanup wiste na 24 uur
#        het enige schone terugrolpunt.
# =============================================================================
import os
from types import SimpleNamespace

import pytest

from backend import cleanup, main, runner
from backend.config import config
from tests import test_scheduler_veel_doelen as tsv
from tests.test_runner_poorten import DESTRUCTIEF, READONLY, _doel, nep  # noqa: F401
from tests.test_scheduler_veel_doelen import klok  # noqa: F401

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
FOUT = "rollback naar preattack-1 mislukt: lock"


def test_rollback_fout_komt_op_het_doel(nep, monkeypatch):  # noqa: F811
    bewaard = []
    monkeypatch.setattr(runner.db, "execute", lambda sql, p=(): bewaard.append((" ".join(sql.split()), p)))

    def faalt(*a):
        raise runner.proxmox.ProxmoxError("lock")
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", faalt)
    runner._rollback(_doel(), 5)
    assert len(bewaard) == 1
    sql, p = bewaard[0]
    assert sql.startswith("UPDATE targets SET rollback_fout = %s, rollback_fout_snap = %s")
    assert p == ("rollback naar preattack-test mislukt: lock", "preattack-test", 7)
    assert nep.gewist == [] and nep.gestart == []


def test_db_fout_bij_vastleggen_crasht_niet(nep, monkeypatch):  # noqa: F811
    def faalt(*a):
        raise runner.proxmox.ProxmoxError("lock")

    def db_weg(*a, **k):
        raise RuntimeError("db weg")
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", faalt)
    monkeypatch.setattr(runner.db, "execute", db_weg)
    runner._rollback(_doel(), 5)   # mag niet gooien: de run is al afgelopen


def test_poort_weigert_destructief_voor_de_snapshot(nep):  # noqa: F811
    res = runner.execute_run(_doel(rollback_fout=FOUT), DESTRUCTIEF)
    assert res["status"] == "geblokkeerd" and "vorige rollback" in res["reden"]
    assert "Nagekeken" in res["reden"]
    assert nep.snapshots == [] and nep.sql == []


def test_read_only_mag_wel(nep, monkeypatch):  # noqa: F811
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: (_ for _ in ()).throw(
        runner.engine.EngineError("gestart")))
    res = runner.execute_run(_doel(rollback_fout=FOUT), READONLY)
    assert res["status"] == "mislukt" and "gestart" in res["fout"]


def test_q4_ziet_een_rollbackfout_van_tijdens_de_snapshot(nep, monkeypatch):  # noqa: F811
    echt = runner.db.query

    def query(sql, p=()):
        if "FROM targets WHERE id" in sql:
            assert "rollback_fout" in sql
            return [{"in_scope": True, "doeltype": "wegwerp", "pentest_allowed": True, "rollback_fout": FOUT}]
        return echt(sql, p)
    monkeypatch.setattr(runner.db, "query", query)
    res = runner.execute_run(_doel(), DESTRUCTIEF)
    assert res["status"] == "geblokkeerd" and "vorige rollback" in res["reden"]
    assert len(nep.snapshots) == 1 and len(nep.gewist) == 1   # nutteloze snapshot weer weg


def test_scheduler_plant_geen_destructieve_run(klok, monkeypatch):  # noqa: F811
    doelen = [{"id": 1, "ip": "10.0.250.11", "doeltype": "wegwerp", "in_scope": True,
               "pentest_allowed": True, "rollback_fout": FOUT},
              {"id": 2, "ip": "10.0.250.12", "doeltype": "wegwerp", "in_scope": True,
               "pentest_allowed": True}]
    monkeypatch.setattr(tsv, "DOELEN", doelen)
    monkeypatch.setattr(tsv, "CHECKS", [{"id": "EXP-ro", "destructiveness": "read-only"},
                                         {"id": "EXP-ex", "destructiveness": "exploit"}])
    monkeypatch.setattr(config, "SCHEDULER_INCLUDE_DESTRUCTIVE", True)
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", False)
    monkeypatch.setattr(tsv.scheduler.engagements, "actief", lambda: {
        "id": 1, "naam": "t", "autonoom_toegestaan": True, "max_destructiveness": "exploit"})
    monkeypatch.setattr(tsv.scheduler, "_in_destructief_subnet", lambda ip: True)
    gedraaid = []
    monkeypatch.setattr(tsv.scheduler.runner, "execute_run",
                        lambda t, e, **k: gedraaid.append((t["id"], e["id"])) or {"finding_ids": [],
                                                                                 "opgeloste_findings": []})
    tsv.scheduler._run_cycle("test")
    assert (1, "EXP-ex") not in gedraaid and (1, "EXP-ro") in gedraaid
    assert (2, "EXP-ex") in gedraaid


def test_cleanup_laat_het_terugrolpunt_staan(monkeypatch):
    monkeypatch.setattr(config, "SNAPSHOT_CLEANUP_ENABLED", True)
    monkeypatch.setattr(config, "SNAPSHOT_MAX_AGE_HOURS", 24)
    monkeypatch.setattr(config, "SNAPSHOT_PREFIX", "preattack-")
    doel = {"id": 7, "ip": "10.0.250.20", "proxmox_node": "I9", "vm_id": 9103, "vm_type": "lxc",
            "rollback_fout": FOUT, "rollback_fout_snap": "preattack-1"}

    def query(sql, p=()):
        if "FROM targets" in sql:
            assert "rollback_fout_snap" in sql
            return [dict(doel)]
        return []
    gewist = []
    monkeypatch.setattr(cleanup.db, "query", query)
    monkeypatch.setattr(cleanup.db, "execute", lambda *a, **k: None)
    monkeypatch.setattr(cleanup.proxmox, "list_snapshots", lambda *a: [
        {"name": "preattack-1", "snaptime": 1}, {"name": "preattack-2", "snaptime": 1}])
    monkeypatch.setattr(cleanup.proxmox, "delete_snapshot", lambda n, v, t, naam: gewist.append(naam))
    uit = cleanup.ruim_verlaten_snapshots()
    assert gewist == ["preattack-2"] and uit["beschermd"] == 1
    # Na "Nagekeken" (fout gewist) mag de cleanup hem wel opruimen.
    doel.update(rollback_fout=None, rollback_fout_snap=None)
    gewist.clear()
    cleanup.ruim_verlaten_snapshots()
    assert gewist == ["preattack-1", "preattack-2"]


def test_poortstatus_toont_enkel_scans(monkeypatch):
    monkeypatch.setattr(main.scope, "waarom_geblokkeerd", lambda ip: None)
    monkeypatch.setattr(main.engagements, "waarom_niet", lambda o, t, d: None)
    opdracht = {"naam": "x", "max_destructiveness": "exploit"}
    st = main._poort_status(_doel(rollback_fout=FOUT), opdracht)
    assert st["niveau"] == "scans" and "rollback" in st["uitleg"]
    assert ("Vorige rollback", False, "mislukt: eerst nakijken") in st["stappen"]
    assert main._poort_status(_doel(), opdracht)["niveau"] == "aanvalbaar"


def test_melding_na_de_knop():
    assert main._dashboard_melding(SimpleNamespace(query_params={"rollbacknagekeken": "ok"}))["soort"] == "ok"
    m = main._dashboard_melding(SimpleNamespace(
        query_params={"rollbacknagekeken": "fout:geen mislukte rollback op dit doel"}))
    assert m["soort"] == "fout" and "geen mislukte rollback" in m["tekst"]


@db_nodig
def test_knop_nagekeken_met_db(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    ip = "10.0.250.146"
    tid = db.execute(
        """INSERT INTO targets (ip, hostname, in_scope, doeltype, pentest_allowed)
           VALUES (%s, 'u2', FALSE, 'productie', FALSE)
           ON CONFLICT (ip) DO UPDATE SET hostname = 'u2' RETURNING id""", (ip,))["id"]
    db.execute("""UPDATE targets SET rollback_fout = %s, rollback_fout_snap = 'preattack-1',
                  rollback_fout_at = now() WHERE id = %s""", (FOUT, tid))
    c = TestClient(main.app, follow_redirects=False)
    pagina = c.get(f"/targets/{tid}")
    assert pagina.status_code == 200 and "Rollback mislukt" in pagina.text and "preattack-1" in pagina.text
    r = c.post(f"/targets/{tid}/rollback_nagekeken", data={"terug": f"/targets/{tid}"})
    assert r.status_code == 303 and r.headers["location"] == f"/targets/{tid}?rollbacknagekeken=ok"
    rij = db.query("SELECT rollback_fout, rollback_fout_snap, rollback_fout_at FROM targets WHERE id = %s",
                   (tid,))[0]
    assert rij == {"rollback_fout": None, "rollback_fout_snap": None, "rollback_fout_at": None}
    log = db.query("""SELECT resultaat FROM action_log WHERE actie = 'doel.rollback_nagekeken'
                      AND target_id = %s ORDER BY id DESC LIMIT 1""", (tid,))
    assert log and log[0]["resultaat"] == FOUT
    nog = c.post(f"/targets/{tid}/rollback_nagekeken", data={"terug": f"/targets/{tid}"})
    assert "rollbacknagekeken=fout" in nog.headers["location"]
    assert "Rollback mislukt" not in c.get(f"/targets/{tid}").text
