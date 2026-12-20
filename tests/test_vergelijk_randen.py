# =============================================================================
# tests/test_vergelijk_randen.py  -  Vergelijking tussen runs met rare invoer (P2)
# =============================================================================
# WAT:   (1) dezelfde run twee keer = leesbare weigering, geen nep-vergelijking;
#        (2) ?tot=9999-12-31 of ?van=9999-12-31 geeft geen 500 (OverflowError);
#        (3) ontbrekende, negatieve of niet-numerieke run-nummers = 400 met melding;
#        (4) een rare datum (maand 13, NUL) valt terug op de standaard.
# WAAROM: de vergelijkpagina's krijgen id's en datums rechtstreeks uit de URL.
# =============================================================================
import os
from datetime import date, datetime, time

import pytest

from backend import vergelijk
from backend.config import config


# ---------------------------------------------------------------- zonder DB
def test_zelfde_run_wordt_geweigerd_zonder_db(monkeypatch):
    # _run mag niet eens opgevraagd worden.
    monkeypatch.setattr(vergelijk, "_run", lambda rid: pytest.fail("geen DB-vraag verwacht"))
    with pytest.raises(ValueError, match="verschillende runs"):
        vergelijk.vergelijk_runs(7, 7)


def test_einde_dag_op_de_laatste_datum():
    e = vergelijk._einde_dag(date.max)
    assert e.date() == date.max and e.time() == time.max
    # gewone dag: middernacht van de volgende dag, Brusselse tijd
    e = vergelijk._einde_dag(date(2026, 12, 1))
    assert e == datetime(2026, 12, 2, 0, 0, tzinfo=vergelijk._BE_TZ)


# ---------------------------------------------------------------- met DB
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.179"


@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


@pytest.fixture
def doel_run():
    from backend import db
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'p2') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'p2' RETURNING id", (IP,))["id"]
    rid = db.execute("INSERT INTO attack_runs (target_id, exploit_id, status) "
                     "VALUES (%s, %s, 'geslaagd') RETURNING id", (tid, exp))["id"]
    return tid, rid


@db_nodig
def test_zelfde_run_op_de_pagina(c, doel_run):
    _, rid = doel_run
    r = c.get(f"/vergelijk?a={rid}&b={rid}")
    assert r.status_code == 400 and "verschillende runs" in r.text


@db_nodig
@pytest.mark.parametrize("q", ["", "a=1", "b=1", "a=-1&b=2", "a=1.5&b=2", "a=%D9%A3&b=1",
                               "a=1234567890123456789&b=1", "a=%00&b=1"])
def test_foute_runnummers_geven_melding(c, q):
    r = c.get("/vergelijk?" + q)
    assert r.status_code == 400 and "Vergelijken lukt niet" in r.text


@db_nodig
@pytest.mark.parametrize("q", ["tot=9999-12-31", "van=9999-12-31", "van=9999-12-31&tot=9999-12-31",
                               "van=0001-01-01", "van=2026-13-01", "tot=x%00"])
def test_rare_datums_geen_500(c, doel_run, q):
    tid, _ = doel_run
    r = c.get(f"/targets/{tid}/vergelijk?{q}")
    assert r.status_code == 200
