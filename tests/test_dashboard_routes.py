# =============================================================================
# tests/test_dashboard_routes.py  -  De knoppen van het dashboard via de app (G10)
# =============================================================================
# WAT:   (1) zonder DB, met nagebootste modules: STOP zet de kill-switch altijd AAN
#            en nooit uit; vrijgeven via /scheduler/killswitch enkel door een
#            beheerder; "Cyclus nu draaien" draait niets als de kill-switch aan ligt;
#            een geweigerde /run gaat terug met de reden en nooit naar een andere
#            site; AI-sweep hervatten, snapshots opruimen en de CF-sync (uit / fout /
#            gelukt) sturen terug met de juiste melding; zonder in-scope
#            wegwerp-doel in VLAN 250 weigert ook de route zelf (H1);
#        (2) met test-DB: de knop "Cyclus nu draaien" staat uit zonder in-scope
#            wegwerp-doel in VLAN 250 en aan met zo'n doel; het filter mijn=1 laadt.
# WAAROM: dit zijn de knoppen waarmee Jonas aanvallen start of stillegt. Een STOP
#        die per ongeluk vrijgeeft of een cyclus die door de kill-switch heen draait,
#        mag nooit ongemerkt in een release komen. main.py stond op 62 %.
# =============================================================================
import os
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from backend import actielog, ai, auth, cleanup, clusterforge, runner, scheduler
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture(autouse=True)
def _wegwerp_vlan(monkeypatch):
    """Deze tests gaan uit van een wegwerp-VLAN 10.0.250.0/24. Sinds de publieke
    release is de standaard leeg (nooit autonoom destructief), dus expliciet zetten."""
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", ["10.0.250.0/24"])


@pytest.fixture
def c(monkeypatch):
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    gelogd = []
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: gelogd.append(a[0]))
    cl = TestClient(app, follow_redirects=False)
    cl.gelogd = gelogd
    return cl


@pytest.fixture
def ks(monkeypatch):
    """Nagebootste kill-switch: houdt bij wat er gezet werd en door wie."""
    gezet, cyclus = [], []
    stand = {"aan": False}
    monkeypatch.setattr(scheduler, "set_killswitch", lambda aan, door=None: gezet.append((aan, door)))
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: stand["aan"])
    monkeypatch.setattr(scheduler, "run_cycle", lambda bron: cyclus.append(bron))
    return gezet, cyclus, stand


# ---------------------------------------------------------------- (1) zonder DB
def test_stop_zet_enkel_aan(c, ks):
    gezet, _, _ = ks
    r = c.post("/scheduler/stop", data={"aan": "0"})   # een veld 'aan=0' verandert niets
    assert r.status_code == 303 and r.headers["location"] == "/?killswitch=aan"
    assert gezet == [(True, gezet[0][1])] and gezet[0][1]
    assert "http.POST" in c.gelogd                     # de middleware logt de klik


def test_vrijgeven_enkel_door_beheerder(c, ks, monkeypatch):
    gezet, _, _ = ks
    monkeypatch.setattr(auth, "mag_beheren_request", lambda req: False)
    r = c.post("/scheduler/killswitch", data={"aan": "uit"})
    assert "alleen een beheerder" in unquote(r.headers["location"]) and gezet == []
    # Stilleggen mag wel zonder beheerrecht.
    r = c.post("/scheduler/killswitch", data={"aan": "ja"})
    assert r.headers["location"] == "/?killswitch=aan" and gezet[-1][0] is True

    monkeypatch.setattr(auth, "mag_beheren_request", lambda req: True)
    r = c.post("/scheduler/killswitch", data={"aan": "0"})
    assert r.headers["location"] == "/?killswitch=uit" and gezet[-1][0] is False


def test_cyclus_nu_respecteert_killswitch(c, ks, monkeypatch):
    from backend import main
    _, cyclus, stand = ks
    monkeypatch.setattr(main.db, "query", lambda sql, p=(): [])
    monkeypatch.setattr(main, "_heeft_vlan250_doel", lambda doelen: True)
    stand["aan"] = True
    r = c.post("/scheduler/run-now")
    assert r.headers["location"] == "/?cyclus=killswitch" and cyclus == []
    stand["aan"] = False
    r = c.post("/scheduler/run-now")
    assert r.headers["location"] == "/?cyclus=klaar" and cyclus == ["handmatig"]


def test_cyclus_nu_weigert_zonder_vlan250_doel(c, ks, monkeypatch):
    """Backlog H1: de route weigert zoals de knop. Gearchiveerde doelen vraagt de
    query niet op; een productie- of buiten-scope-doel in VLAN 250 telt niet."""
    from backend import main
    _, cyclus, _ = ks
    gevraagd = []
    doelen = [{"ip": "10.0.250.20", "doeltype": "productie", "in_scope": True},
              {"ip": "10.0.250.21", "doeltype": "wegwerp", "in_scope": False},
              {"ip": "10.0.10.22", "doeltype": "wegwerp", "in_scope": True}]
    monkeypatch.setattr(main.db, "query", lambda sql, p=(): gevraagd.append(sql) or doelen)
    r = c.post("/scheduler/run-now")
    assert r.headers["location"] == "/?cyclus=geen-vlan250" and cyclus == []
    assert "gearchiveerd IS NOT TRUE" in gevraagd[0]
    doelen.append({"ip": "10.0.250.23", "doeltype": "wegwerp", "in_scope": True})
    assert c.post("/scheduler/run-now").headers["location"] == "/?cyclus=klaar" and cyclus == ["handmatig"]


def test_geweigerde_run_gaat_terug_met_reden(c, monkeypatch):
    monkeypatch.setattr(runner, "run_by_ids",
                        lambda tid, eid: {"reden": "GEBLOKKEERD: productie, enkel scans"})
    r = c.post("/run", data={"target_id": "4", "exploit_id": "EXP-x", "terug": "/targets/4"})
    assert r.status_code == 303 and r.headers["location"].startswith("/targets/4?fout=GEBLOKKEERD")
    # 'terug' naar een andere site wordt het dashboard.
    r = c.post("/run", data={"target_id": "4", "exploit_id": "EXP-x", "terug": "https://elders.example/x"})
    assert r.headers["location"].startswith("/?fout=")
    monkeypatch.setattr(runner, "run_by_ids", lambda tid, eid: {"run_id": 77})
    assert c.post("/run", data={"target_id": "4", "exploit_id": "EXP-x"}).headers["location"] == "/runs/77"
    monkeypatch.setattr(runner, "run_by_ids", lambda tid, eid: {})
    assert c.post("/run", data={"target_id": "4", "exploit_id": "EXP-x"}).headers["location"] == "/?fout=mislukt"


def test_sweep_hervat_en_snapshots_opruimen(c, monkeypatch):
    gedaan = []
    monkeypatch.setattr(ai, "hervat_sweep", lambda: gedaan.append("hervat"))
    monkeypatch.setattr(cleanup, "ruim_verlaten_snapshots", lambda: {"verwijderd": 3})
    assert c.post("/ai/sweep-hervat").headers["location"] == "/?ai=hervat" and gedaan == ["hervat"]
    assert c.post("/cleanup/snapshots").headers["location"] == "/?opgeruimd=3"


def test_cf_sync_uit_fout_en_gelukt(c, monkeypatch):
    monkeypatch.setattr(clusterforge, "inventory_enabled", lambda: False)
    assert c.post("/clusterforge/sync").headers["location"] == "/?cf_sync=uit"
    monkeypatch.setattr(clusterforge, "inventory_enabled", lambda: True)
    monkeypatch.setattr(clusterforge, "sync_targets_vanuit_cf", lambda: {"ok": False, "fout": "401"})
    assert c.post("/clusterforge/sync").headers["location"] == "/?cf_sync=fout:401"
    monkeypatch.setattr(clusterforge, "sync_targets_vanuit_cf", lambda: {
        "ok": True, "opgehaald": 5, "nieuw": 1, "bijgewerkt": 2, "wegwerp": 1, "productie": 4})
    loc = unquote(c.post("/clusterforge/sync").headers["location"])
    assert loc.startswith("/?cf_sync=5 opgehaald") and "(1 wegwerp / 4 productie)" in loc


# ---------------------------------------------------------------- (2) met DB
@pytest.fixture
def wegwerpdoel():
    """Eigen in-scope wegwerp-doel in VLAN 250; wordt na de test gearchiveerd."""
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname, doeltype, in_scope) "
                     "VALUES ('10.0.250.149', 'g10', 'wegwerp', TRUE) "
                     "ON CONFLICT (ip) DO UPDATE SET doeltype = 'wegwerp', in_scope = TRUE, gearchiveerd = FALSE "
                     "RETURNING id")["id"]
    yield tid
    db.execute("UPDATE targets SET in_scope = FALSE, gearchiveerd = TRUE WHERE id = %s RETURNING id", (tid,))


def _knop(html: str) -> str:
    i = html.index(">Cyclus nu draaien</button>")
    return html[html.rindex("<button", 0, i):i]


@db_nodig
def test_cyclus_knop_volgt_vlan250(c, wegwerpdoel, monkeypatch):
    # Met ons wegwerp-doel in VLAN 250: knop aan.
    assert "disabled" not in _knop(c.get("/").text)
    # Valt niets in het destructieve subnet (zoals op een verse box): knop uit.
    monkeypatch.setattr(scheduler, "_in_destructief_subnet", lambda ip: False)
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", ["10.0.99.0/24"])
    monkeypatch.setattr(config, "SCHEDULER_WINDOW_START_MIN", 30)
    knop = _knop(c.get("/").text)
    assert "disabled" in knop and "10.0.99.0/24" in knop
    # De melding na een geweigerde route (H1) staat bovenaan.
    pagina = c.get("/?cyclus=geen-vlan250").text
    assert "geen in-scope wegwerp-doel in 10.0.99.0/24" in pagina
    # Het ingestelde venster, niet het standaardvenster.
    assert ":30–:00" in pagina and ":45–:00" not in pagina and "VLAN 250" not in pagina


@db_nodig
def test_filter_mijn_laadt(c):
    assert c.get("/?mijn=1").status_code == 200
