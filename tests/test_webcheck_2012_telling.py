# =============================================================================
# tests/test_webcheck_2012_telling.py  -  Dashboard, report and /metrics count the same
# =============================================================================
# WHAT:  (1) scope.telt_in_kerncijfers: only findings on a linked, in-scope target
#            that finding_telt_mee accepts;
#        (2) the report leaves out findings without a target and findings (and
#            targets) that are out of scope, like the dashboard;
#        (3) end to end with the test DB: dashboard tab count == report count, for
#            a mix of in-scope, out-of-scope and target-less open findings.
# WHY:   webcheck 20-12 point 2: the dashboard said "Findings 0" while the
#        Homelab report said "5 open (medium)". The report counted findings on
#        targets taken out of scope and findings without a target.
# =============================================================================
import os
import re
import uuid

import pytest

from backend import rapport, scope

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.mark.parametrize("f,verwacht", [
    ({"target_id": 1, "tgt_in_scope": True, "tgt_ip": "10.0.0.5"}, True),
    ({"target_id": 1, "tgt_in_scope": False, "tgt_ip": "10.0.0.5"}, False),
    ({"target_id": None, "tgt_in_scope": None}, False),
    ({"target_id": 1, "tgt_in_scope": True, "tgt_gearchiveerd": True}, False),
    ({}, False),
])
def test_telt_in_kerncijfers(f, verwacht):
    assert scope.telt_in_kerncijfers(f) is verwacht


def test_rapport_laat_buiten_scope_en_zonder_doel_weg(monkeypatch):
    doelen = [{"id": 1, "ip": "10.0.0.10", "hostname": "a", "rol": None, "doeltype": "productie",
               "gearchiveerd": False, "in_scope": True},
              {"id": 2, "ip": "10.0.0.11", "hostname": "b", "rol": None, "doeltype": "productie",
               "gearchiveerd": False, "in_scope": False}]
    bev = [{"id": 10, "target_id": 1, "tgt_ip": "10.0.0.10", "tgt_in_scope": True},
           {"id": 11, "target_id": 2, "tgt_ip": "10.0.0.11", "tgt_in_scope": False},
           {"id": 12, "target_id": None, "tgt_ip": None, "tgt_in_scope": None}]

    def q(sql, params=None):
        if "FROM targets WHERE" in sql:
            return [dict(d) for d in doelen]
        if "FROM findings f" in sql:
            return [dict(b) for b in bev]
        return []
    monkeypatch.setattr(rapport, "_kolom_bestaat", lambda t, k: True)
    monkeypatch.setattr(rapport.db, "query", q)
    from backend import cve
    monkeypatch.setattr(cve, "voor_bevindingen", lambda b: {})
    g = rapport.laad_gegevens({"id": 1})
    assert [d["id"] for d in g["doelen"]] == [1]
    assert [b["id"] for b in g["bevindingen"]] == [10]


@db_nodig
def test_dashboard_en_rapport_tellen_hetzelfde(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import actielog, db
    from backend.main import app
    # PT-01: zonder login is er niets te lezen. Op het config-object dat de
    # middleware gebruikt (een andere test kan backend.config herladen).
    from backend import auth as _auth
    monkeypatch.setattr(_auth.config, "AUTH_ENABLED", False)
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)
    naam = "telling-" + uuid.uuid4().hex[:8]
    eid = db.execute("INSERT INTO engagements (naam, klant) VALUES (%s, 'test') RETURNING id", (naam,))["id"]
    ips = ["10.20.30.241", "10.20.30.242"]
    c = TestClient(app)

    def tab():
        m = re.search(r'data-tab="bevindingen">[^<]*<span class="pill">(\d+)</span>', c.get("/").text)
        assert m
        return int(m.group(1))
    try:
        voor = tab()
        binnen = db.execute("INSERT INTO targets (ip, hostname, in_scope, engagement_id) VALUES (%s, 'in', TRUE, %s) "
                            "RETURNING id", (ips[0], eid))["id"]
        buiten = db.execute("INSERT INTO targets (ip, hostname, in_scope, engagement_id) VALUES (%s, 'uit', FALSE, %s) "
                            "RETURNING id", (ips[1], eid))["id"]
        for fid, tid, host in ((f"F-{naam}-1", binnen, ips[0]), (f"F-{naam}-2", buiten, ips[1]),
                               (f"F-{naam}-3", None, ips[1])):
            db.execute("""INSERT INTO findings (id, target_id, host, port, title, severity, status, engagement_id)
                          VALUES (%s, %s, %s, 80, 'telling', 'MIDDEL', 'Bevestigd', %s) RETURNING id""",
                       (fid, tid, host, eid))
        g = rapport.laad_gegevens({"id": eid})
        # Three open findings in this engagement; one counts, on the dashboard and in the report.
        assert tab() - voor == len(g["bevindingen"]) == 1
    finally:
        db.execute("DELETE FROM findings WHERE engagement_id = %s RETURNING id", (eid,))
        db.execute("DELETE FROM targets WHERE engagement_id = %s RETURNING id", (eid,))
        db.execute("DELETE FROM engagements WHERE id = %s RETURNING id", (eid,))
