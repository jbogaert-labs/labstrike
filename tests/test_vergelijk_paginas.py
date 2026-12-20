# =============================================================================
# tests/test_vergelijk_paginas.py  -  Vergelijk- en samenvattingspagina's (H9)
# =============================================================================
# WAT:   via de echte app, met test-DB:
#        (1) /vergelijk: een onbekende run of runs van een ander doel geven 400 met
#            een ge-escapete melding, nooit een 500; geen getal = 400 (P2);
#        (2) /targets/{id}/vergelijk: onbekend doel = terug naar het dashboard; een
#            onzin-datum valt terug op de laatste 30 dagen; van en tot omgewisseld
#            mag;
#        (3) /samenvatting: een onzin-week valt terug op de laatste, een onbekende
#            week geeft geen fout;
#            "nu berekenen" maakt een overzicht zonder melding.
# WAAROM: test_vergelijk.py dekt de vergelijkingslogica; deze pagina's krijgen
#        datums en id's rechtstreeks uit de URL. Elke foute invoer moet een
#        melding geven, geen stacktrace.
# =============================================================================
import os
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from backend.config import config

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IPS = ("10.0.250.152", "10.0.250.153")


@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


@pytest.fixture
def twee_doelen():
    from backend import db
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    uit = []
    for ip in IPS:
        tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'h9') "
                         "ON CONFLICT (ip) DO UPDATE SET hostname = 'h9' RETURNING id", (ip,))["id"]
        rid = db.execute("INSERT INTO attack_runs (target_id, exploit_id, status) "
                         "VALUES (%s, %s, 'geslaagd') RETURNING id", (tid, exp))["id"]
        uit.append((tid, rid))
    return uit


# ---------------------------------------------------------------- (1) runs
def test_vergelijk_runs_foute_invoer(c, twee_doelen):
    (_, ra), (_, rb) = twee_doelen
    r = c.get("/vergelijk?a=999999999&b=999999998")
    assert r.status_code == 400 and "run bestaat niet" in r.text
    r = c.get(f"/vergelijk?a={ra}&b={rb}")
    assert r.status_code == 400 and "ander doel" in r.text
    # P2: geen getal = leesbare melding (400) i.p.v. een kale JSON-fout (422).
    r = c.get("/vergelijk?a=x&b=1")
    assert r.status_code == 400 and "twee nummers" in r.text


# ---------------------------------------------------------------- (2) doel
def test_vergelijk_doel_datums(c, twee_doelen):
    (tid, _), _ = twee_doelen
    assert c.get("/targets/999999999/vergelijk").headers["location"] == "/"
    vandaag = datetime.now(ZoneInfo("Europe/Brussels")).date()
    r = c.get(f"/targets/{tid}/vergelijk?van=gisteren&tot=2026-13-45")
    assert r.status_code == 200
    assert f'value="{(vandaag - timedelta(days=30)).isoformat()}"' in r.text
    assert f'value="{vandaag.isoformat()}"' in r.text
    # Omgewisseld: van na tot wordt rechtgezet, geen fout.
    r = c.get(f"/targets/{tid}/vergelijk?van=2026-11-30&tot=2026-11-01")
    assert r.status_code == 200
    assert 'value="2026-11-01"' in r.text and 'value="2026-11-30"' in r.text


# ---------------------------------------------------------------- (3) samenvatting
def test_samenvatting_valt_terug_en_nu_berekenen(c, monkeypatch):
    from backend import weekoverzicht
    gemaakt = []
    echt = weekoverzicht.maak

    def maak(melden=True, **k):
        gemaakt.append(melden)
        return echt(melden=False, **k)
    monkeypatch.setattr(weekoverzicht, "maak", maak)
    r = c.post("/samenvatting/nu")
    assert r.status_code == 303 and r.headers["location"] == "/samenvatting"
    assert gemaakt == [False]                       # nooit een melding vanuit de knop
    for q in ("", "?week=onzin", "?week=1999-01-04", f"?week={date.today().isoformat()}"):
        r = c.get("/samenvatting" + q)
        assert r.status_code == 200, q
        assert "week van" in r.text
