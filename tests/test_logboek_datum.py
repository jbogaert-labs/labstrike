# =============================================================================
# tests/test_logboek_datum.py  -  Logboek filteren op datum (backlog T6)
# =============================================================================
# WAT:   (1) _logboek_dag: 'JJJJ-MM-DD' -> begin van die Brusselse dag (of van de
#            dag erna voor 'tot'); rommel, andere cijfers, te lang of jaar 0 -> None;
#            ook rond zomer-/wintertijd klopt de grens;
#        (2) recent() zet van/tot als ts >= / ts < in de query, met parameters;
#        (3) met test-DB: vandaag als 'van' toont een nieuwe regel, gisteren als
#            'tot' niet; een ongeldige datum filtert niet en het veld wordt leeg;
#            'Oudere regels' houdt de datumfilter vast.
# WAAROM: "wat gebeurde er op 23-11?" was enkel te beantwoorden door te bladeren.
# =============================================================================
import os
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from backend import actielog, main

BE = ZoneInfo("Europe/Brussels")


@pytest.mark.parametrize("tekst, einde, verwacht_utc", [
    ("2026-11-23", False, datetime(2026, 11, 22, 23, 0, tzinfo=timezone.utc)),   # winter: UTC+1
    ("2026-11-23", True, datetime(2026, 11, 23, 23, 0, tzinfo=timezone.utc)),
    ("2026-07-01", False, datetime(2026, 6, 30, 22, 0, tzinfo=timezone.utc)),    # zomer: UTC+2
    ("2026-10-25", True, datetime(2026, 10, 25, 23, 0, tzinfo=timezone.utc)),    # dag van 25 uur
    ("2026-12-31", True, datetime(2026, 12, 31, 23, 0, tzinfo=timezone.utc)),    # jaarovergang
])
def test_dag_grens(tekst, einde, verwacht_utc):
    assert main._logboek_dag(tekst, einde=einde).astimezone(timezone.utc) == verwacht_utc


@pytest.mark.parametrize("tekst", ["", "rommel", "2026-13-01", "2026-02-30", "٢٠٢٦-١١-٢٣", "2026-11-23T10",
                                   "0000-01-01", "20261123", " 2026-11-2 ", None])
def test_ongeldige_dag(tekst):
    assert main._logboek_dag(tekst) is None


def test_laatste_dag_van_het_jaar_9999_geeft_none():
    assert main._logboek_dag("9999-12-31") is not None
    assert main._logboek_dag("9999-12-31", einde=True) is None


def test_recent_zet_datum_in_de_query(monkeypatch):
    gezien = {}
    monkeypatch.setattr(actielog.db, "query", lambda sql, p: gezien.update(sql=sql, p=p) or [])
    van, tot = datetime(2026, 11, 23, tzinfo=BE), datetime(2026, 11, 24, tzinfo=BE)
    actielog.recent(50, van_ts=van, tot_ts=tot)
    assert "ts >= %s" in gezien["sql"] and "ts < %s" in gezien["sql"]
    assert gezien["p"] == (van, tot, 50)


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")
def test_pagina_met_datum(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.config import config
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    actielog.log_actie("t6.datumtest", doel="t6")
    c = TestClient(main.app)
    vandaag = datetime.now(BE).date()
    gisteren = vandaag - timedelta(days=1)
    assert "t6.datumtest" in c.get(f"/logboek?van={vandaag}&actie=t6.").text
    leeg = c.get(f"/logboek?tot={gisteren}&actie=t6.").text
    assert "t6.datumtest" not in leeg and "voor deze filter" in leeg
    rommel = c.get("/logboek?van=rommel&actie=t6.").text
    assert "t6.datumtest" in rommel and 'name="van" value=""' in rommel
    ouder = c.get(f"/logboek?van={vandaag}&limiet=1").text
    m = re.search(r'href="(/logboek\?voor=[^"]+)"', ouder)
    assert m and f"van={vandaag}" in m.group(1).replace("&amp;", "&")
