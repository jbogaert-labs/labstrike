# =============================================================================
# tests/test_scheduler_stilval.py  -  The scheduler never stalls silently (webcheck 20-12)
# =============================================================================
# WHAT:  (1) a slow AI sweep no longer holds the cycle: _run_cycle returns while
#            the sweep is still running on its own thread;
#        (2) scheduler.stilval() names the reason the scheduler is idle: a cycle
#            that has been running for over an hour, every in-scope target
#            unreachable, or no cycle for 2 hours; None when all is well, when the
#            scheduler is off or the kill switch is on, and on a DB error;
#        (3) the dashboard shows the banner with the targets, in NL and EN.
# WHY:   live check 20-12: scheduler "active", but the last cycle was at 07:45 and
#        the disposable target was unreachable. The sweep after each cycle could
#        take up to 100 x 120 s, during which no new cycle could start.
# =============================================================================
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from backend import scheduler
from backend.config import config
from tests.test_scheduler_poort import cyclus  # noqa: F401 (fixture)

NU = datetime(2026, 12, 20, 16, 0, tzinfo=timezone.utc)


def test_trage_ai_sweep_houdt_de_cyclus_niet_vast(cyclus, monkeypatch):  # noqa: F811
    los = threading.Event()
    gestart = threading.Event()

    def traag():
        gestart.set()
        los.wait(10)
    monkeypatch.setattr(scheduler.ai, "beoordeel_onbeoordeeld", traag)
    t0 = time.monotonic()
    res = scheduler._run_cycle("auto")
    try:
        assert res["afgebroken"] is False
        assert gestart.wait(2)
        assert time.monotonic() - t0 < 5          # the cycle did not wait for the sweep
    finally:
        los.set()


def test_falende_ai_sweep_op_achtergrond_is_onschuldig(monkeypatch):
    def boem():
        raise RuntimeError("stuk")
    monkeypatch.setattr(scheduler.ai, "beoordeel_onbeoordeeld", boem)
    t = scheduler._ai_sweep_op_achtergrond()
    t.join(2)
    assert not t.is_alive()


@pytest.fixture
def stil(monkeypatch):
    """stilval() without a DB: set s.cyclus (latest scheduler_log row) and s.doelen."""
    class S:
        cyclus = None
        doelen: list = []
    s = S()
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", True)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler.engagements, "actief", lambda: {"id": 7})

    def query(sql, params=None):
        if "scheduler_log" in sql:
            return [s.cyclus] if s.cyclus else []
        if "FROM targets" in sql:
            return [dict(d) for d in s.doelen]
        return []
    monkeypatch.setattr(scheduler.db, "query", query)
    return s


def _cyclus(minuten_geleden, klaar=True):
    start = NU - timedelta(minutes=minuten_geleden)
    return {"id": 42, "started_at": start, "finished_at": start + timedelta(minutes=5) if klaar else None}


ONBEREIKBAAR = "doel onbereikbaar: geen enkele poort antwoordde (doel uit of gefilterd?)"


def test_alles_goed_geeft_none(stil):
    stil.cyclus = _cyclus(20)
    stil.doelen = [{"id": 1, "ip": "10.0.250.10", "afbreek_reden": None, "started_at": NU}]
    assert scheduler.stilval(NU) is None


def test_hangende_cyclus(stil):
    stil.cyclus = _cyclus(90, klaar=False)
    assert scheduler.stilval(NU) == {"reden": "cyclus_hangt", "sinds": stil.cyclus["started_at"], "cyclus": 42}


def test_lopende_cyclus_is_nog_geen_stilval(stil):
    stil.cyclus = _cyclus(10, klaar=False)
    assert scheduler.stilval(NU) is None


def test_elk_doel_onbereikbaar(stil):
    stil.cyclus = _cyclus(20)
    stil.doelen = [{"id": 1, "ip": "10.0.250.10", "hostname": "lab", "afbreek_reden": ONBEREIKBAAR,
                    "started_at": NU - timedelta(minutes=15)}]
    st = scheduler.stilval(NU)
    assert st["reden"] == "onbereikbaar" and [d["ip"] for d in st["doelen"]] == ["10.0.250.10"]


def test_een_bereikbaar_doel_is_genoeg(stil):
    stil.cyclus = _cyclus(20)
    stil.doelen = [{"id": 1, "ip": "10.0.250.10", "afbreek_reden": ONBEREIKBAAR, "started_at": NU},
                   {"id": 2, "ip": "10.0.250.11", "afbreek_reden": None, "started_at": NU}]
    assert scheduler.stilval(NU) is None


@pytest.mark.parametrize("cyc", [None, "oud"])
def test_geen_cyclus(stil, cyc):
    stil.cyclus = _cyclus(3 * 60) if cyc else None
    st = scheduler.stilval(NU)
    assert st["reden"] == "geen_cyclus"
    assert st["sinds"] == (stil.cyclus["started_at"] if cyc else None)


def test_uit_of_noodrem_geeft_none(stil, monkeypatch):
    stil.cyclus = None
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)
    assert scheduler.stilval(NU) is None
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", False)
    assert scheduler.stilval(NU) is None


def test_db_fout_breekt_het_dashboard_niet(stil, monkeypatch):
    def boem(*a, **k):
        raise RuntimeError("db weg")
    monkeypatch.setattr(scheduler.db, "query", boem)
    assert scheduler.stilval(NU) is None


@pytest.mark.parametrize("taal,tekst", [("nl", "Scheduler valt stil"), ("en", "Scheduler is idle")])
def test_dashboard_toont_de_reden(monkeypatch, taal, tekst):
    import os
    if os.environ.get("ORCH_TEST_DB") != "1":
        pytest.skip("test-DB nodig")
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(scheduler, "stilval", lambda nu=None: {
        "reden": "onbereikbaar", "sinds": NU,
        "doelen": [{"ip": "10.0.250.10", "hostname": "<b>lab</b>"}]})
    c = TestClient(app)
    c.cookies.set("taal", taal)
    html = c.get("/").text
    assert 'id="scheduler-stil"' in html and tekst in html and "10.0.250.10" in html
    assert "<b>lab</b>" not in html
