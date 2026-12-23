# =============================================================================
# tests/test_runner_poorten.py  -  Runner-poorten 1c/1d/2 en het DB-vangnet (F4)
# =============================================================================
# WAT:   (1) zonder DB: de VOLGORDE van de poorten (de eerste die faalt geeft de
#            reden), read-only slaat doeltype/toestemming/snapshot over, een engine-
#            fout wordt 'mislukt' en rolt terug enkel met rollback_allowed, een run
#            die de watchdog intussen afbrak wordt niet verwerkt, en _rollback()
#            laat bij een fout de snapshot staan;
#        (2) met test-DB: een geblokkeerde run staat in attack_runs én in het
#            actielogboek, en de DB-triggers weigeren ZELF een destructieve run
#            zonder wegwerp, zonder toestemming, zonder snapshot of zonder actieve
#            opdracht (architectuur §3, kolom "vangnet in DB");
#        (3) G1: het VLAN van een doel wordt nooit als poort aan de engine gegeven.
# WAAROM: test_poorten.py dekte elke poort los; niet de volgorde, de foutpaden na
#        de poorten, en de triggers waren helemaal niet getest. Net die triggers
#        zijn de laatste verdedigingslijn als de Python-code ooit faalt.
# =============================================================================
import os
import uuid

import pytest

from backend import runner, scope
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

DESTRUCTIEF = {"id": "EXP-x", "destructiveness": "exploit", "tool_template": "x {ip}", "categorie": "test"}
READONLY = {"id": "EXP-r", "destructiveness": "read-only", "tool_template": "nmap {ip}", "categorie": "test"}


def _doel(**kw):
    d = {"id": 7, "ip": "10.0.250.20", "in_scope": True, "doeltype": "wegwerp",
         "pentest_allowed": True, "rollback_allowed": True, "vm_id": 9103,
         "proxmox_node": "I9", "vm_type": "lxc", "vlan": 250}
    d.update(kw)
    return d


class Nep:
    """Houdt bij wat de runner deed: snapshots, rollbacks, DB-schrijfacties."""
    def __init__(self):
        self.snapshots, self.rollbacks, self.gestart, self.gewist, self.sql = [], [], [], [], []
        self.afgebroken = False


@pytest.fixture
def nep(monkeypatch):
    n = Nep()
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151"])
    monkeypatch.setattr(config, "ROLLBACK_POLICY", "always")
    monkeypatch.setattr(runner, "_blokkeer", lambda tid, eid, reden: {"status": "geblokkeerd", "reden": reden})
    monkeypatch.setattr(runner.engagements, "check_run", lambda t, d: {"id": 1})
    monkeypatch.setattr(runner.proxmox, "create_snapshot", lambda *a, **k: n.snapshots.append(a))
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", lambda *a: n.rollbacks.append(a))
    monkeypatch.setattr(runner.proxmox, "start_vm", lambda *a: n.gestart.append(a))
    monkeypatch.setattr(runner.proxmox, "delete_snapshot", lambda *a: n.gewist.append(a))
    teller = iter(range(100, 200))

    def execute(sql, params=()):
        n.sql.append(" ".join(sql.split())[:60])
        return {"id": next(teller)}

    def query(sql, params=()):
        if "proxmox_snapname" in sql:
            return [{"proxmox_snapname": "preattack-test"}]
        if "FROM targets WHERE id" in sql:   # Q4: poorten opnieuw vóór de aanval
            return [{"in_scope": True, "doeltype": "wegwerp", "pentest_allowed": True}]
        if "SELECT status FROM attack_runs" in sql:
            return [{"status": "afgebroken" if n.afgebroken else "bezig"}]
        return []
    monkeypatch.setattr(runner.db, "execute", execute)
    monkeypatch.setattr(runner.db, "query", query)
    return n


# ---------------------------------------------------------------- volgorde
@pytest.mark.parametrize("doel, opdracht_ok, verwacht", [
    # Buiten scope EN productie EN zonder toestemming: scope komt eerst.
    (_doel(in_scope=False, doeltype="productie", pentest_allowed=False), False, "(scope)"),
    # In scope maar geen opdracht, productie: opdracht komt vóór doeltype.
    (_doel(doeltype="productie", pentest_allowed=False), False, "(opdracht)"),
    # Productie zonder toestemming: doeltype komt vóór toestemming.
    (_doel(doeltype="productie", pentest_allowed=False), True, "productie-doel"),
    # Wegwerp zonder toestemming en zonder vm_id: toestemming komt vóór snapshot.
    (_doel(pentest_allowed=False, vm_id=None), True, "pentest_allowed"),
    # Alles in orde behalve de Proxmox-gegevens: geen snapshot mogelijk = geblokkeerd.
    (_doel(vm_id=None), True, "vm_id/node"),
])
def test_eerste_falende_poort_geeft_de_reden(nep, monkeypatch, doel, opdracht_ok, verwacht):
    if not opdracht_ok:
        def geen(t, d):
            raise scope.ScopeError("geen actieve opdracht")
        monkeypatch.setattr(runner.engagements, "check_run", geen)
    res = runner.execute_run(doel, DESTRUCTIEF)
    assert res["status"] == "geblokkeerd" and verwacht in res["reden"], res
    assert nep.snapshots == [] and nep.sql == []


def test_read_only_op_productie_zonder_snapshot(nep, monkeypatch):
    # Read-only: geen doeltype/toestemming/snapshot nodig, wel scope en opdracht.
    def engine_weg(*a, **k):
        raise runner.engine.EngineError("container weg")
    monkeypatch.setattr(runner, "run_attack", engine_weg)
    res = runner.execute_run(_doel(doeltype="productie", pentest_allowed=False, vm_id=None), READONLY)
    assert res["status"] == "mislukt" and "container weg" in res["fout"]
    assert nep.snapshots == [] and nep.rollbacks == []
    assert not any("INSERT INTO snapshots" in s for s in nep.sql)


def test_scope_poort_weigert_ook_read_only(nep):
    res = runner.execute_run(_doel(ip="10.0.10.151"), READONLY)
    assert res["status"] == "geblokkeerd" and "(scope)" in res["reden"]


# ---------------------------------------------------------------- na de poorten
@pytest.mark.parametrize("rollback_allowed, policy, teruggerold", [
    (True, "always", True), (False, "always", False), (True, "never", False)])
def test_engine_fout_na_snapshot(nep, monkeypatch, rollback_allowed, policy, teruggerold):
    monkeypatch.setattr(config, "ROLLBACK_POLICY", policy)

    def engine_weg(*a, **k):
        raise runner.engine.EngineError("socket onbereikbaar")
    monkeypatch.setattr(runner, "run_attack", engine_weg)
    res = runner.execute_run(_doel(rollback_allowed=rollback_allowed), DESTRUCTIEF)
    assert res["status"] == "mislukt" and len(nep.snapshots) == 1
    assert bool(nep.rollbacks) is teruggerold
    # De snapshot staat vóór de run in de DB: zo weet de cleanup ervan.
    assert nep.sql[0].startswith("INSERT INTO snapshots") and nep.sql[1].startswith("INSERT INTO attack_runs")


def test_afgebroken_door_watchdog_wordt_niet_verwerkt(nep, monkeypatch):
    nep.afgebroken = True
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: {
        "exit_code": 0, "commando": "x", "logpad": "/tmp/l", "xml_pad": None, "stdout": ""})
    verwerkt = []
    monkeypatch.setattr(runner.findings_mod, "opslaan", lambda *a: verwerkt.append(a) or [])
    res = runner.execute_run(_doel(), DESTRUCTIEF)
    assert res["status"] == "afgebroken" and verwerkt == []
    # De status 'afgebroken' wordt niet overschreven, maar de rollback draait wel.
    assert not any("SET status" in s for s in nep.sql[2:])
    assert len(nep.rollbacks) == 1


def test_rollback_fout_laat_snapshot_staan(nep, monkeypatch):
    def faalt(*a):
        raise runner.proxmox.ProxmoxError("lock")
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", faalt)
    runner._rollback(_doel(), 5)
    # U2: de enige schrijfactie is de rollback-fout op het doel (niet rolled_back).
    assert nep.gewist == [] and nep.gestart == []
    assert [q for q in nep.sql if not q.startswith("UPDATE targets SET rollback_fout")] == []


def test_herstart_fout_ruimt_toch_op(nep, monkeypatch):
    def faalt(*a):
        raise runner.proxmox.ProxmoxError("start mislukt")
    monkeypatch.setattr(runner.proxmox, "start_vm", faalt)
    runner._rollback(_doel(), 5)
    assert len(nep.rollbacks) == 1 and len(nep.gewist) == 1
    assert nep.sql[0].startswith("UPDATE snapshots SET rolled_back = TRUE")
    # Teruggerold maar niet gestart: zichtbaar op het doel.
    assert len(nep.sql) == 2 and nep.sql[1].startswith("UPDATE targets SET rollback_fout")


def test_rollback_onbekende_snapshot_doet_niets(nep, monkeypatch):
    monkeypatch.setattr(runner.db, "query", lambda *a, **k: [])
    runner._rollback(_doel(), 5)
    assert nep.rollbacks == []


# ---------------------------------------------------------------- met DB
@pytest.fixture
def dbdoel():
    """Een eigen doel + exploits in de test-DB; geeft (target_id, destructief_id, ro_id)."""
    from backend import db
    ip = "10.0.250.145"
    tid = db.execute(
        "INSERT INTO targets (ip, hostname, in_scope, doeltype, pentest_allowed) "
        "VALUES (%s, 'f4', FALSE, 'productie', FALSE) ON CONFLICT (ip) DO UPDATE SET "
        "in_scope = FALSE, doeltype = 'productie', pentest_allowed = FALSE RETURNING id", (ip,))["id"]
    for eid, d in (("EXP-f4-ex", "exploit"), ("EXP-f4-ro", "read-only")):
        db.execute("""INSERT INTO exploit_catalog (id, naam, categorie, beschrijving, tool_template,
                          destructiveness, default_score)
                      VALUES (%s, %s, 'test', 'F4', 'true {ip}', %s, 1) ON CONFLICT (id) DO NOTHING""",
                   (eid, eid, d))
    return tid, "EXP-f4-ex", "EXP-f4-ro", ip


@db_nodig
def test_geblokkeerde_run_staat_in_db_en_logboek(dbdoel):
    from backend import db
    tid, _, ro, ip = dbdoel
    doel = db.query("SELECT * FROM targets WHERE id = %s", (tid,))[0]
    exploit = db.query("SELECT * FROM exploit_catalog WHERE id = %s", (ro,))[0]
    res = runner.execute_run(doel, exploit)
    assert res["status"] == "geblokkeerd" and "(scope)" in res["reden"]
    run = db.query("SELECT * FROM attack_runs WHERE target_id = %s ORDER BY id DESC LIMIT 1", (tid,))[0]
    assert run["status"] == "geblokkeerd" and "(scope)" in run["command"]
    log = db.query("SELECT * FROM action_log WHERE actie = 'run.geblokkeerd' AND run_id = %s", (run["id"],))
    assert log and log[0]["doel"] == ip and "(scope)" in log[0]["resultaat"]


@db_nodig
def test_run_by_ids_onbekend():
    assert runner.run_by_ids(999999, "EXP-bestaat-niet")["status"] == "fout"


def _insert_run(tid, exploit_id, status="bezig", snapshot_id=None, engagement_id=None):
    from backend import db
    return db.execute(
        "INSERT INTO attack_runs (target_id, exploit_id, status, snapshot_id, engagement_id) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING id", (tid, exploit_id, status, snapshot_id, engagement_id))


@db_nodig
def test_db_weigert_destructief_buiten_de_code_om(dbdoel):
    """Rechtstreekse inserts (zoals een fout in de code of een ander project zou
    doen): de triggers weigeren elke destructieve run waar één voorwaarde ontbreekt.
    Volgorde zoals Postgres ze draait (alfabetisch): eerst trg_runs_engagement
    (actieve opdracht, maximum), dan trg_snapshot_required (wegwerp, toestemming,
    snapshot)."""
    import psycopg
    from backend import db, engagements
    tid, ex, ro, _ = dbdoel
    snap = db.execute("INSERT INTO snapshots (target_id, proxmox_snapname) VALUES (%s, %s) RETURNING id",
                      (tid, f"preattack-f4-{uuid.uuid4().hex[:6]}"))["id"]
    eng = db.execute("INSERT INTO engagements (naam, scope_subnets, max_destructiveness) "
                     "VALUES (%s, ARRAY['10.0.250.0/24'], 'intrusive') RETURNING id",
                     (f"F4 {uuid.uuid4().hex[:8]}",))["id"]
    db.execute("UPDATE targets SET engagement_id = %s WHERE id = %s RETURNING id", (eng, tid))
    voor = engagements.actief()

    def zet_actief(eid):
        with db.connect() as conn, conn.cursor() as cur:
            cur.execute("UPDATE engagements SET actief = (id = %s)", (eid,))
            conn.commit()
    try:
        # (1) Opdracht niet actief: geweigerd.
        with pytest.raises(psycopg.errors.RaiseException, match="zonder actieve opdracht"):
            _insert_run(tid, ex, snapshot_id=snap)
        # Ook een UPDATE naar 'bezig' kan de trigger niet omzeilen.
        rid = _insert_run(tid, ex, status="gepland", snapshot_id=snap)["id"]
        with pytest.raises(psycopg.errors.RaiseException, match="zonder actieve opdracht"):
            db.execute("UPDATE attack_runs SET status = 'bezig' WHERE id = %s RETURNING id", (rid,))

        zet_actief(eng)
        # (2) Destructiever dan de opdracht toelaat (max intrusive): geweigerd.
        with pytest.raises(psycopg.errors.RaiseException, match="overschrijdt de opdracht"):
            _insert_run(tid, ex, snapshot_id=snap)
        db.execute("UPDATE engagements SET max_destructiveness = 'exploit' WHERE id = %s RETURNING id", (eng,))
        # (3) Productie-doel: geweigerd, ook mét snapshot en actieve opdracht.
        with pytest.raises(psycopg.errors.RaiseException, match="niet-wegwerp"):
            _insert_run(tid, ex, snapshot_id=snap)
        # (4) Wegwerp zonder toestemming: geweigerd.
        db.execute("UPDATE targets SET doeltype = 'wegwerp' WHERE id = %s RETURNING id", (tid,))
        with pytest.raises(psycopg.errors.RaiseException, match="zonder pentest_allowed"):
            _insert_run(tid, ex, snapshot_id=snap)
        # (5) Wegwerp + toestemming, geen snapshot: geweigerd.
        db.execute("UPDATE targets SET pentest_allowed = TRUE WHERE id = %s RETURNING id", (tid,))
        with pytest.raises(psycopg.errors.RaiseException, match="zonder snapshot"):
            _insert_run(tid, ex)
        # Alles in orde: nu pas mag de DB het aanvaarden (controle dat de test zelf klopt).
        assert _insert_run(tid, ex, snapshot_id=snap)["id"]
    finally:
        zet_actief(voor["id"] if voor else -1)
        db.execute("UPDATE targets SET doeltype = 'productie', pentest_allowed = FALSE, "
                   "engagement_id = NULL WHERE id = %s RETURNING id", (tid,))
        db.execute("UPDATE attack_runs SET status = 'afgebroken' WHERE target_id = %s "
                   "AND status IN ('bezig', 'gepland') RETURNING id", (tid,))

    # Read-only en geblokkeerde runs blijven altijd mogelijk (scans en audit).
    assert _insert_run(tid, ro)["id"]
    assert _insert_run(tid, ex, status="geblokkeerd")["id"]


def test_vlan_wordt_nooit_de_poort(nep, monkeypatch):
    """Backlog G1: de runner gaf target.vlan door als poort, zodat {port} in een
    sjabloon '250' werd. Nu nooit meer: de poort staat vast in het sjabloon."""
    gezien = {}

    def vang(ip, port, template, **k):
        gezien.update(ip=ip, port=port)
        raise runner.engine.EngineError("stop hier")
    monkeypatch.setattr(runner, "run_attack", vang)
    runner.execute_run(_doel(vlan=250), READONLY)
    assert gezien == {"ip": "10.0.250.20", "port": None}
    from backend import engine
    assert engine._vul_template("nmap -p{port} {ip}", "1.2.3.4", None) == "nmap -p 1.2.3.4"
