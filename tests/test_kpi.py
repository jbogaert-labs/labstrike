# =============================================================================
# tests/test_kpi.py  -  KPI-kop van het dashboard (backlog D3)
# =============================================================================
# WAT:   tellingen per ernst, nieuw in 7 dagen, gemiddelde score enkel over doelen
#        in de lijst met voldoende dekking, laatste cyclus; en de kop op het
#        dashboard (DB-test).
# WAAROM: een gemiddelde dat amper geteste doelen (score 100) meetelt, oogt
#        misleidend veilig; dat is precies wat review-punt 6 wilde vermijden.
# =============================================================================
import os
from datetime import datetime, timedelta, timezone

import pytest

from backend import kpi

NU = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)


def test_bereken():
    open_f = [{"severity": "KRITIEK", "created_at": NU - timedelta(days=1)},
              {"severity": "HOOG", "created_at": NU - timedelta(days=30)},
              {"severity": "HOOG", "created_at": NU - timedelta(days=2)}]
    scores = [{"target_id": 1, "score": 60}, {"target_id": 2, "score": 80},
              {"target_id": 3, "score": 100},   # te weinig getest -> telt niet
              {"target_id": 4, "score": 10}]    # niet in de lijst -> telt niet
    k = kpi.bereken(open_f, [open_f[1]], scores, dekking={1: 5, 2: 3, 3: 1, 4: 9},
                    noemer={}, totaal_exploits=17, cycli=[{"id": 9}], in_lijst={1, 2, 3}, nu=NU)
    assert (k["kritiek"], k["hoog"], k["over_termijn"], k["nieuw_week"]) == (1, 2, 1, 2)
    assert k["gem_score"] == 70 and k["score_doelen"] == 2
    assert k["laatste_cyclus"] == {"id": 9}


def test_lege_toestand():
    k = kpi.bereken([], [], [], {}, {}, 0, [], set(), nu=NU)
    assert k["gem_score"] is None and k["laatste_cyclus"] is None and k["kritiek"] == 0


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="DB-test")
def test_dashboard_toont_kop(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.config import config
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    r = TestClient(app).get("/")
    assert r.status_code == 200 and 'class="tegels kpi"' in r.text and "gem. hardening-score" in r.text
