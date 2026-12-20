# =============================================================================
# tests/test_sla.py  -  termijn per bevinding: deadline of SLA per ernst (D1)
# =============================================================================
# WAT:   beleid uit SLA_DAGEN (ook met typfouten), deadline gaat voor SLA, ok /
#        bijna / over, INFO zonder termijn, gesloten bevindingen zonder termijn,
#        lijst "over termijn" langst over eerst. Plus: dashboard en doelpagina tonen
#        het (DB-test).
# WAAROM: een termijn die stil verkeerd rekent (bv. de deadline negeert) zet de
#        verkeerde bevinding bovenaan; dit pint de regels vast.
# =============================================================================
import os
from datetime import date, datetime, timezone

import pytest

from backend import sla
from backend.config import config

VANDAAG = date(2026, 11, 30)
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def _f(sev, gezien, deadline=None, status="Bevestigd"):
    return {"severity": sev, "status": status, "deadline": deadline,
            "created_at": datetime.combine(gezien, datetime.min.time(), tzinfo=timezone.utc)}


def test_beleid_parsen(monkeypatch):
    monkeypatch.setattr(config, "SLA_DAGEN", "kritiek=7, HOOG=30,MIDDEL=x,=5,LAAG=0,INFO")
    assert sla.sla_dagen() == {"KRITIEK": 7, "HOOG": 30}
    monkeypatch.setattr(config, "SLA_DAGEN", "")
    assert sla.sla_dagen() == {}


def test_sla_ok_bijna_over():
    b = {"KRITIEK": 7, "HOOG": 30}
    assert sla.termijn(_f("HOOG", date(2026, 11, 20)), VANDAAG, b)["staat"] == "ok"      # nog 20 d
    assert sla.termijn(_f("HOOG", date(2026, 11, 5)), VANDAAG, b)["staat"] == "bijna"    # nog 5 d
    t = sla.termijn(_f("KRITIEK", date(2026, 11, 20)), VANDAAG, b)
    assert t == {"vervalt": date(2026, 11, 27), "bron": "sla", "rest": -3, "staat": "over"}


def test_deadline_gaat_voor_en_info_zonder_termijn():
    b = {"KRITIEK": 7}
    t = sla.termijn(_f("KRITIEK", date(2026, 1, 1), deadline=date(2026, 12, 31)), VANDAAG, b)
    assert t["bron"] == "deadline" and t["staat"] == "ok"
    assert sla.termijn(_f("INFO", date(2020, 1, 1)), VANDAAG, b) is None
    # Deadline werkt ook voor INFO (een mens heeft ze bewust gezet).
    assert sla.termijn(_f("INFO", date(2020, 1, 1), deadline=date(2026, 11, 1)), VANDAAG, b)["staat"] == "over"


def test_verrijk_gesloten_en_volgorde(monkeypatch):
    monkeypatch.setattr(config, "SLA_DAGEN", "KRITIEK=7,HOOG=30")
    a = _f("HOOG", date(2026, 10, 1))                       # 30 d over
    b = _f("KRITIEK", date(2026, 11, 20))                   # 3 d over
    c = _f("KRITIEK", date(2026, 1, 1), status="Opgelost")  # gesloten
    over = sla.verrijk([b, a, c], VANDAAG, gesloten=("Opgelost",))
    assert over == [a, b] and c["termijn"] is None


@db_nodig
def test_dashboard_en_doelpagina_tonen_termijn(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    ip = "10.0.250.96"
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, 'sla-test', TRUE) "
                     "ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE RETURNING id", (ip,))["id"]
    db.execute("""INSERT INTO findings (id, target_id, host, title, severity, status, created_at)
                  VALUES ('F-sla00001', %s, %s, 'SLA-testbevinding', 'KRITIEK', 'Bevestigd',
                          now() - interval '40 days')
                  ON CONFLICT (id) DO UPDATE SET status = 'Bevestigd', deadline = NULL,
                          created_at = now() - interval '40 days'""", (tid, ip))
    c = TestClient(app)
    r = c.get("/")
    assert r.status_code == 200 and "over termijn" in r.text and "Over termijn (" in r.text
    assert "SLA-testbevinding" in r.text
    r = c.get(f"/targets/{tid}")
    assert r.status_code == 200 and "d over" in r.text
