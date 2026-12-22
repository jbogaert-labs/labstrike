# =============================================================================
# tests/test_scheduler_veel_doelen.py  -  Scheduler met 50 doelen (backlog T4)
# =============================================================================
# WAT:   een autonome cyclus over 50 doelen x 2 read-only checks, met een nepklok
#        die per run vooruit loopt (de echte venster-functies rekenen mee):
#        (1) geen run start buiten het venster of met minder dan
#            SCHEDULER_MIN_REST_MIN over; elke run krijgt max_sec <= wat er nog rest,
#            dus geen enkele run loopt tot na :00;
#        (2) de cyclus stopt netjes (afgebroken, met samenvatting) i.p.v. door te gaan;
#        (3) ook de hertest-lus erna start niets meer na de grens;
#        (4) mag_cyclus_starten: na SCHEDULER_LAATSTE_START_MIN start er geen cyclus;
#        (5) korte runs: alle 100 runs passen en de cyclus eindigt gewoon.
# WAAROM: met een handvol doelen past alles in het venster; met 50 niet meer. Dan
#        moet de cyclus zelf stoppen vóór het media-blok (:00), zonder te rekenen op
#        de watchdog.
# =============================================================================
from datetime import datetime, timedelta, timezone

import pytest

from backend import scheduler
from backend.config import config

START = datetime(2026, 12, 1, 13, 45, 0, tzinfo=timezone.utc)
UUR_EINDE = START.replace(minute=0) + timedelta(hours=1)
DOELEN = [{"id": i, "ip": f"10.0.10.{i}", "doeltype": "productie", "in_scope": True}
          for i in range(1, 51)]
CHECKS = [{"id": "EXP-a", "destructiveness": "read-only"}, {"id": "EXP-b", "destructiveness": "read-only"}]


@pytest.fixture
def klok(monkeypatch):
    k = {"nu": START, "runs": [], "hertests": [], "gesloten": []}

    class NepDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return k["nu"]
    monkeypatch.setattr(scheduler, "datetime", NepDatetime)
    monkeypatch.setattr(config, "SCHEDULER_WINDOW_START_MIN", 45)
    monkeypatch.setattr(config, "SCHEDULER_WINDOW_END_MIN", 60)
    monkeypatch.setattr(config, "SCHEDULER_MIN_REST_MIN", 3)
    monkeypatch.setattr(config, "SCHEDULER_LAATSTE_START_MIN", 50)
    monkeypatch.setattr(config, "SCHEDULER_INCLUDE_DESTRUCTIVE", False)
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", True)

    def query(sql, params=None):
        if "exploit_catalog" in sql:
            return [dict(c) for c in CHECKS]
        if "FROM targets" in sql:
            return [dict(d) for d in DOELEN]
        return []
    monkeypatch.setattr(scheduler.db, "query", query)
    monkeypatch.setattr(scheduler.db, "execute", lambda *a, **k: {"id": 1})
    monkeypatch.setattr(scheduler, "_sluit_log", lambda *a, **kw: k["gesloten"].append((a, kw)))
    monkeypatch.setattr(scheduler.engagements, "actief", lambda: {
        "id": 1, "naam": "t", "autonoom_toegestaan": True, "max_destructiveness": "read-only"})
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler.ai, "beoordeel_onbeoordeeld", lambda: None)
    monkeypatch.setattr(scheduler.cleanup, "ruim_verlaten_snapshots", lambda: None)

    def hertest_target(tid, **_):
        k["hertests"].append((tid, k["nu"]))
        k["nu"] += timedelta(seconds=5)
        return {"opgeloste_findings": []}
    monkeypatch.setattr(scheduler.hertest, "hertest_target", hertest_target)

    def run(target, exploit, max_sec=None, **kw):
        k["runs"].append({"start": k["nu"], "max_sec": max_sec, "doel": target["id"]})
        # Een run duurt k["duur"] s, maar nooit langer dan zijn max_sec (runner-timeout).
        k["nu"] += timedelta(seconds=min(k.get("duur", 40), max_sec if max_sec is not None else 10**6))
        return {"finding_ids": [], "opgeloste_findings": []}
    monkeypatch.setattr(scheduler.runner, "execute_run", run)
    return k


def test_cyclus_stopt_voor_het_einde(klok):
    uit = scheduler._run_cycle("auto")
    assert uit["afgebroken"] is True and 0 < uit["runs"] < 100
    grens = UUR_EINDE - timedelta(minutes=config.SCHEDULER_MIN_REST_MIN)
    for r in klok["runs"]:
        assert START <= r["start"] <= grens, r  # precies 3 min over mag nog ("minder dan" = stop)
        assert r["max_sec"] is not None and r["start"] + timedelta(seconds=r["max_sec"]) <= UUR_EINDE, r
    # Laatste run start in de laatste 40 s vóór de grens: er is geen tijd verspild.
    assert grens - klok["runs"][-1]["start"] <= timedelta(seconds=40)
    assert len(klok["gesloten"]) == 1 and klok["gesloten"][0][1].get("afgebroken") is True
    assert klok["hertests"] == []  # de hertest-lus begint niet na de grens


def test_lange_runs_worden_afgekapt_op_het_venster(klok):
    klok["duur"] = 10_000  # elke run zou uren duren: de timeout (max_sec) kapt af
    uit = scheduler._run_cycle("auto")
    assert uit["runs"] == 1 and klok["runs"][0]["max_sec"] == 15 * 60
    assert klok["nu"] <= UUR_EINDE


def test_korte_runs_passen_allemaal(klok):
    klok["duur"] = 1
    uit = scheduler._run_cycle("auto")
    assert uit["afgebroken"] is False and uit["runs"] == 100
    assert [t for t, _ in klok["hertests"]][:3] == [1, 2, 3]
    assert all(nu < UUR_EINDE for _, nu in klok["hertests"])


@pytest.mark.parametrize("minuut, seconde, mag", [
    (45, 0, True), (49, 59, True), (50, 0, False), (59, 59, False), (44, 59, False), (0, 0, False),
])
def test_geen_cyclus_na_laatste_start(klok, minuut, seconde, mag):
    nu = START.replace(minute=minuut, second=seconde)
    assert scheduler.mag_cyclus_starten(nu) is mag
