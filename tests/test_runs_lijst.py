# =============================================================================
# tests/test_runs_lijst.py  -  /runs: gepagineerde runlijst + indexen (backlog B9)
# =============================================================================
# WAT:   paginering (50 per pagina, stabiele volgorde, geen dubbels over pagina's),
#        filters op status/doel, ongeldige invoer valt terug op "alles", en de
#        nieuwe indexen bestaan na het laden van schema.sql.
# WAAROM: oudere runs waren enkel bereikbaar via hun nummer; een paginering die
#        runs overslaat of dubbel toont is erger dan geen paginering.
# =============================================================================
import os
import re

import pytest

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.95"


@pytest.fixture(autouse=True)
def _login_uit(monkeypatch):
    # PT-01: zonder login is er niets te lezen; deze tests gaan over de runlijst zelf.
    from backend.config import config
    monkeypatch.setattr(config, "AUTH_ENABLED", False)


@pytest.fixture(scope="module")
def client_en_doel():
    from fastapi.testclient import TestClient
    from backend import db
    from backend.main import app
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'runlijst-test') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id",
                     (IP,))["id"]
    # Read-only module: de DB-poort weigert terecht destructieve runs op productie.
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))
    # 120 runs met DEZELFDE created_at: test dat de id-tiebreak de volgorde stabiel houdt.
    db.execute("""INSERT INTO attack_runs (target_id, exploit_id, status, created_at)
                  SELECT %s, %s, CASE WHEN g %% 10 = 0 THEN 'mislukt' ELSE 'geslaagd' END::run_status_t,
                         '2026-01-01T10:00:00Z'
                  FROM generate_series(1, 120) g""", (tid, exp))
    return TestClient(app), tid


def _ids(html):
    return [int(x) for x in re.findall(r'href="/runs/(\d+)"', html)]


@db_nodig
def test_paginas_volledig_en_zonder_dubbels(client_en_doel):
    c, tid = client_en_doel
    gezien = []
    for p in (1, 2, 3):
        r = c.get(f"/runs?doel={tid}&pagina={p}")
        assert r.status_code == 200
        gezien += _ids(r.text)
    assert len(gezien) == 120 and len(set(gezien)) == 120
    assert gezien == sorted(gezien, reverse=True)
    assert "pagina 3 van 3" in c.get(f"/runs?doel={tid}&pagina=3").text


@db_nodig
def test_filter_status(client_en_doel):
    c, tid = client_en_doel
    r = c.get(f"/runs?doel={tid}&status=mislukt")
    assert len(_ids(r.text)) == 12 and "12 run(s)" in r.text


@db_nodig
def test_ongeldige_invoer_geeft_geen_fout(client_en_doel):
    c, _ = client_en_doel
    for q in ("status=DROP%20TABLE", "doel=", "doel=abc", "pagina=-3", "pagina=999999999", "pagina=x"):
        assert c.get(f"/runs?{q}").status_code == 200, q


@db_nodig
def test_indexen_bestaan():
    from backend import db
    namen = {r["indexname"] for r in db.query("SELECT indexname FROM pg_indexes WHERE schemaname='public'")}
    assert {"idx_runs_tijd", "idx_runs_status_tijd", "idx_runs_afgebroken", "idx_findings_tgt_stat"} <= namen
