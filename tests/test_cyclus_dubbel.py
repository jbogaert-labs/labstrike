# =============================================================================
# tests/test_cyclus_dubbel.py  -  Twee keer snel "Cyclus nu draaien" (U5)
# =============================================================================
# WAT:   (1) loopt er al een cyclus, dan start run_cycle geen tweede: ze geeft
#            {afgebroken, reden: "er loopt al een cyclus"} terug en logt dat;
#        (2) twee gelijktijdige POSTs op /scheduler/run-now: één cyclus, de andere
#            klik krijgt ?cyclus=bezig met een leesbare melding;
#        (3) na de cyclus (ook na een fout) mag de volgende weer;
#        (4) per doel één destructieve run tegelijk (hertestknop of handmatige run
#            tijdens een cyclus): de tweede wordt geblokkeerd met de reden; een ander
#            doel of een read-only run op hetzelfde doel gaat gewoon.
# WAAROM: er was geen enkel slot. Twee klikken gaven twee volledige cycli naast
#        elkaar, met twee snapshots en twee rollbacks door elkaar op hetzelfde doel.
# =============================================================================
import threading
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend import main, runner, scheduler
from backend.config import config


@pytest.fixture
def trage_cyclus(monkeypatch):
    """_run_cycle_gebundeld die wacht tot de test hem loslaat."""
    st = SimpleNamespace(binnen=threading.Event(), los=threading.Event(), aantal=0, log=[])

    def cyclus(trigger):
        st.aantal += 1
        st.binnen.set()
        assert st.los.wait(5)
        return {"afgebroken": False, "runs": 1}
    monkeypatch.setattr(scheduler, "_run_cycle_gebundeld", cyclus)
    monkeypatch.setattr(scheduler.actielog, "log_actie", lambda actie, **k: st.log.append((actie, k)))
    return st


def test_tweede_cyclus_start_niet(trage_cyclus):
    st = trage_cyclus
    t = threading.Thread(target=scheduler.run_cycle, args=("auto",))
    t.start()
    assert st.binnen.wait(5)
    tweede = scheduler.run_cycle("handmatig")
    assert tweede == {"afgebroken": True, "runs": 0, "reden": scheduler.CYCLUS_BEZIG}
    assert ("scheduler.cyclus_geweigerd" in [a for a, _ in st.log]) and st.aantal == 1
    st.los.set()
    t.join(5)
    # Daarna mag het weer.
    assert scheduler.run_cycle("handmatig")["runs"] == 1 and st.aantal == 2


def test_slot_vrij_na_een_fout(monkeypatch):
    monkeypatch.setattr(scheduler.actielog, "log_actie", lambda *a, **k: None)

    def boem(trigger):
        raise RuntimeError("db weg")
    monkeypatch.setattr(scheduler, "_run_cycle_gebundeld", boem)
    with pytest.raises(RuntimeError):
        scheduler.run_cycle("auto")
    assert not scheduler._cyclus_slot.locked()


def test_twee_klikken_op_de_knop(trage_cyclus, monkeypatch):
    st = trage_cyclus
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(main, "_heeft_vlan250_doel", lambda d: True)
    monkeypatch.setattr(main.db, "query", lambda *a, **k: [])
    c = TestClient(main.app, follow_redirects=False)
    eerste = {}
    t = threading.Thread(target=lambda: eerste.setdefault("r", c.post("/scheduler/run-now")))
    t.start()
    assert st.binnen.wait(5)
    tweede = c.post("/scheduler/run-now")
    assert tweede.status_code == 303 and tweede.headers["location"] == "/?cyclus=bezig"
    st.los.set()
    t.join(5)
    assert eerste["r"].headers["location"] == "/?cyclus=klaar" and st.aantal == 1
    m = main._dashboard_melding(SimpleNamespace(query_params={"cyclus": "bezig"}))
    assert "er loopt al een cyclus" in m["tekst"]


# ------------------------------------------------------------ per doel
DESTR = {"id": "EXP-x", "destructiveness": "exploit"}
RO = {"id": "EXP-r", "destructiveness": "read-only"}


@pytest.fixture
def trage_run(monkeypatch):
    st = SimpleNamespace(binnen=threading.Event(), los=threading.Event(), gedraaid=[], blok=[])

    def run(target, exploit, **k):
        st.gedraaid.append((target["id"], exploit["id"]))
        if target["id"] == 1 and exploit["id"] == "EXP-x" and not st.binnen.is_set():
            st.binnen.set()
            assert st.los.wait(5)
        return {"status": "geslaagd"}
    monkeypatch.setattr(runner, "_execute_run", run)
    monkeypatch.setattr(runner, "_blokkeer",
                        lambda tid, eid, reden: st.blok.append((tid, eid, reden)) or {"status": "geblokkeerd"})
    return st


def test_een_destructieve_run_per_doel(trage_run):
    st = trage_run
    t = threading.Thread(target=runner.execute_run, args=({"id": 1}, DESTR))
    t.start()
    assert st.binnen.wait(5)
    assert runner.execute_run({"id": 1}, DESTR)["status"] == "geblokkeerd"
    assert st.blok == [(1, "EXP-x", f"GEBLOKKEERD: {runner.BEZIG_REDEN}")]
    assert runner.execute_run({"id": 2}, DESTR)["status"] == "geslaagd"     # ander doel
    assert runner.execute_run({"id": 1}, RO)["status"] == "geslaagd"        # read-only mag
    st.los.set()
    t.join(5)
    assert runner.execute_run({"id": 1}, DESTR)["status"] == "geslaagd"     # slot weer vrij


def test_doelslot_vrij_na_een_fout(monkeypatch):
    def boem(*a, **k):
        raise RuntimeError("crash")
    monkeypatch.setattr(runner, "_execute_run", boem)
    with pytest.raises(RuntimeError):
        runner.execute_run({"id": 77}, DESTR)
    assert not runner._doel_slot(77).locked()
