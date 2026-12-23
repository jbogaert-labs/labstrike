# =============================================================================
# tests/test_clusterslot.py  -  Sloten tussen twee nodes (backend/clusterslot.py)
# =============================================================================
# WAT:   een tweede node is hier een echt tweede proces op dezelfde testdatabase.
#        (1) een slot geldt over processen heen en valt vrij als dat proces sterft;
#        (2) geen tweede cyclus, lichte ronde of destructieve run op hetzelfde doel;
#        (3) de cyclus van een uur draait maar op één node;
#        (4) verbinding weg (databaseovername): opnieuw nemen, of stoppen als een ander
#            het slot heeft;
#        (5) houdt een andere node het slot, dan wacht de autonome cyclus: één gemist venster
#            telt één keer, en de cyclus van de andere node telt niet als gemist.
# =============================================================================
import subprocess
import sys
import textwrap
import time

import pytest

from backend import bewaren, clusterslot, db, runner, scheduler
from backend import lichtescans as ls
from backend.config import config


class Node:
    """Een ander proces dat 'naam' vasthoudt tot we het stoppen."""
    def __init__(self, naam):
        code = textwrap.dedent(f"""
            import sys
            from backend import clusterslot
            s = clusterslot.neem({naam!r})
            print("vast" if s else "bezet", flush=True)
            sys.stdin.read()""")
        self.p = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.stand = self.p.stdout.readline().strip()

    def stop(self):
        self.p.kill()
        self.p.wait(10)
        self.p.stdin.close()
        self.p.stdout.close()


@pytest.fixture
def node():
    nodes = []

    def maak(naam):
        nodes.append(Node(naam))
        return nodes[-1]
    yield maak
    for n in nodes:
        n.stop()


def _verbreek(slot):
    """Zoals bij een overname: PostgreSQL beëindigt de sessie."""
    db.query("SELECT pg_terminate_backend(%s)", (slot._conn.info.backend_pid,))


def _neem_zodra_vrij(naam):
    for _ in range(100):
        if s := clusterslot.neem(naam):
            return s
        db.query("SELECT pg_sleep(0.05)")
    pytest.fail(f"slot {naam} kwam niet vrij")


def test_slot_tussen_processen(node):
    n = node("proef")
    assert n.stand == "vast"
    assert clusterslot.neem("proef") is None
    ander = clusterslot.neem("proef-2")          # een andere naam staat er los van
    assert ander
    ander.geef_vrij()
    n.stop()                                     # proces dood: het slot valt vanzelf vrij
    s = _neem_zodra_vrij("proef")
    assert node("proef").stand == "bezet"
    s.geef_vrij()


def test_geen_cyclus_of_lichte_ronde_naast_een_andere_node(node, monkeypatch):
    monkeypatch.setattr(scheduler.actielog, "log_actie", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "_run_cycle_gebundeld", lambda t: {"runs": 1})
    monkeypatch.setattr(ls, "doelen", lambda s: [])
    geruimd = []
    monkeypatch.setattr(ls, "_ruim_wezen_op", lambda: geruimd.append(1))
    n = node(scheduler.CLUSTER_NAAM)
    assert scheduler.run_cycle("handmatig")["reden"] == scheduler.CYCLUS_BEZIG
    with pytest.raises(ls.LichteScanFout, match="er loopt al"):
        ls.ronde("cli")
    assert not geruimd                           # de scans van de andere node blijven staan
    assert not scheduler._cyclus_slot.locked()
    n.stop()
    _neem_zodra_vrij(scheduler.CLUSTER_NAAM).geef_vrij()
    assert scheduler.run_cycle("handmatig") == {"runs": 1}
    assert ls.ronde("cli") == [] and geruimd


def test_een_cyclus_per_uur(monkeypatch):
    """De andere node draaide de cyclus net vóór wij het slot kregen."""
    monkeypatch.setattr(scheduler.actielog, "log_actie", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "_run_cycle_gebundeld", lambda t: {"runs": 1})
    db.execute("DELETE FROM scheduler_log WHERE trigger = 'auto' AND started_at > now() - interval '2 hours'")
    assert scheduler.run_cycle("auto", eenmaal_per_uur=True) == {"runs": 1}
    rij = db.execute("INSERT INTO scheduler_log (trigger) VALUES ('auto') RETURNING id")
    try:
        assert scheduler.run_cycle("auto", eenmaal_per_uur=True)["reden"] == scheduler.UUR_GEDAAN
        assert scheduler.run_cycle("handmatig") == {"runs": 1}       # je eigen klik mag altijd
    finally:
        db.execute("DELETE FROM scheduler_log WHERE id = %s", (rij["id"],))


def test_een_destructieve_run_per_doel(node, monkeypatch):
    gedraaid = []
    monkeypatch.setattr(runner, "_met_herstel", lambda t, e, **k: gedraaid.append(t["id"]) or {"status": "geslaagd"})
    monkeypatch.setattr(runner, "_blokkeer", lambda tid, eid, reden: {"status": "geblokkeerd", "reden": reden})
    zwaar, lezen = {"id": "X", "destructiveness": "exploit"}, {"id": "R", "destructiveness": "read-only"}
    node("doel-9001")
    res = runner.execute_run({"id": 9001}, zwaar)
    assert res["status"] == "geblokkeerd" and runner.BEZIG_REDEN in res["reden"] and not gedraaid
    assert not runner._doel_slot(9001).locked()
    assert runner.execute_run({"id": 9001}, lezen)["status"] == "geslaagd"
    assert runner.execute_run({"id": 9002}, zwaar)["status"] == "geslaagd"
    assert runner.execute_run({"id": 9002}, zwaar)["status"] == "geslaagd"      # weer vrij


def test_verbinding_weg_opnieuw_nemen():
    s = clusterslot.neem("overname")
    assert s.nog_van_ons()
    _verbreek(s)
    assert s.nog_van_ons()                       # niemand anders: gewoon terug van ons
    assert clusterslot.neem("overname") is None
    s.geef_vrij()
    _neem_zodra_vrij("overname").geef_vrij()


def test_verbinding_weg_en_een_ander_heeft_het(node):
    with scheduler.werkslot() as vrij:
        assert vrij and not scheduler.werkslot_kwijt()
        _verbreek(scheduler._cluster)
        ander = _neem_zodra_vrij(scheduler.CLUSTER_NAAM)
        assert scheduler.werkslot_kwijt()
        ander.geef_vrij()
    assert not scheduler.werkslot_kwijt() and not scheduler._cyclus_slot.locked()


def test_database_onbereikbaar(monkeypatch):
    s = clusterslot.neem("weg")
    _verbreek(s)
    monkeypatch.setattr(type(config), "dsn", staticmethod(lambda: "host=127.0.0.1 port=1 connect_timeout=1"))
    assert not s.nog_van_ons()
    monkeypatch.setattr(scheduler, "_run_cycle_met_log", lambda t: pytest.fail("mag niet starten"))
    with pytest.raises(Exception):
        scheduler.run_cycle("auto")
    assert not scheduler._cyclus_slot.locked()


def test_opruimen_op_een_node(node, monkeypatch):
    monkeypatch.setattr(bewaren, "_ruim_historiek", lambda: {"x": 1})
    n = node("bewaren")
    assert bewaren.ruim_historiek() == {}
    n.stop()
    _neem_zodra_vrij("bewaren").geef_vrij()
    assert bewaren.ruim_historiek() == {"x": 1}


@pytest.fixture
def teller(monkeypatch):
    """De autonome lus met een startvenster van een halve seconde; geeft (gemist, logregels)."""
    regels, wis = [], "UPDATE scheduler_control SET overgeslagen = 0, overgeslagen_sinds = NULL, overgeslagen_op = NULL"
    eind = time.monotonic() + 0.5
    monkeypatch.setattr(scheduler, "mag_cyclus_starten", lambda nu=None: time.monotonic() < eind)
    monkeypatch.setattr(scheduler, "_WACHT_STAP_SEC", 0.05)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler, "licht_beurt", lambda nu=None: False)
    monkeypatch.setattr(scheduler, "_run_cycle_met_log", lambda t: pytest.fail("mag niet starten"))
    monkeypatch.setattr(scheduler.actielog, "log_actie", lambda actie, **k: regels.append(actie))
    scheduler._stop.clear()
    db.execute(wis)
    db.execute("DELETE FROM scheduler_log WHERE trigger = 'auto' AND started_at > now() - interval '2 hours'")
    yield lambda: (db.query("SELECT overgeslagen FROM scheduler_control")[0]["overgeslagen"], regels)
    db.execute(wis)


def test_gemist_venster_door_een_ander_proces(node, teller):
    assert not clusterslot.bezet(scheduler.CLUSTER_NAAM)
    node(scheduler.CLUSTER_NAAM)
    assert clusterslot.bezet(scheduler.CLUSTER_NAAM) and not clusterslot.bezet("iets anders")
    scheduler._autonome_cyclus()
    assert teller() == (1, ["scheduler.cyclus_overgeslagen"])


def test_cyclus_van_de_andere_node_is_niet_gemist(node, teller):
    node(scheduler.CLUSTER_NAAM)
    rij = db.execute("INSERT INTO scheduler_log (trigger) VALUES ('auto') RETURNING id")
    try:
        scheduler._autonome_cyclus()
        assert teller() == (0, [])
    finally:
        db.execute("DELETE FROM scheduler_log WHERE id = %s", (rij["id"],))


def test_hertest_stopt_als_een_ander_het_slot_heeft(monkeypatch):
    doel = {"id": 1, "ip": "10.0.0.1", "doeltype": "productie"}
    monkeypatch.setattr(scheduler.engagements, "actief", lambda: {"id": 1, "naam": "x"})
    monkeypatch.setattr(scheduler.db, "query", lambda sql, p=(): [doel] if "FROM targets" in sql else [])
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler, "werkslot_kwijt", lambda: True)
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", True)
    monkeypatch.setattr(scheduler.hertest, "hertest_target", lambda *a, **k: pytest.fail("mag niet"))
    monkeypatch.setattr(scheduler, "_ai_sweep_op_achtergrond", lambda: None)
    monkeypatch.setattr(scheduler.cleanup, "ruim_verlaten_snapshots", lambda: None)
    monkeypatch.setattr(scheduler, "_sluit_log", lambda *a, **k: None)
    assert scheduler._doe_cyclus("handmatig", 1)["runs"] == 0
