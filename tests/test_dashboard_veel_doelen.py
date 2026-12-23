# =============================================================================
# tests/test_dashboard_veel_doelen.py  -  Dashboard met veel doelen
# =============================================================================
# WAT:   het dashboard ("/") doet evenveel DB-verbindingen met 1 extra doel als met
#        31 extra doelen (elk met bevindingen). We tellen db.connect-aanroepen.
# WAAROM: _poort_status haalde per doel de actieve opdracht opnieuw op: één query
#        per doel (N+1). Bij 80 doelen waren dat 107 queries per paginalading i.p.v.
#        21. Zo'n lek groeit stil mee met de klant; deze test vangt het meteen.
# =============================================================================
import os

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")

PREFIX = "10.0.249."  # eigen blok zodat opruimen enkel onze rijen raakt


def _vul(db, van, tot):
    for i in range(van, tot):
        ip = f"{PREFIX}{i + 1}"
        tid = db.execute("INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, %s, TRUE) "
                         "ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE RETURNING id", (ip, f"s2-{i}"))["id"]
        for j in range(3):
            db.execute("INSERT INTO findings (id, target_id, host, port, title, severity, status) "
                       "VALUES (%s, %s, %s, %s, 'S2-test', 'HOOG', 'Bevestigd') ON CONFLICT (id) DO NOTHING",
                       (f"F-s2t-{i}-{j}", tid, ip, 2000 + j))


def test_aantal_queries_groeit_niet_mee(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db
    from backend.config import config
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    teller = {"n": 0}
    echt = db.connect

    def tel(*a, **k):
        teller["n"] += 1
        return echt(*a, **k)

    from backend import main, uiterlijk
    c = TestClient(app)

    def meet():
        # Korte caches vóór elke meting leeg: anders telt hun query enkel mee als de
        # bewaartijd net tussen twee metingen afloopt (trage CI).
        uiterlijk.wis_cache()
        main._fase_cache.clear()
        teller["n"] = 0
        with monkeypatch.context() as m:
            m.setattr(db, "connect", tel)
            r = c.get("/")
        assert r.status_code == 200
        return teller["n"]

    try:
        _vul(db, 0, 1)
        meet()  # opwarmen: eenmalige caches buiten de meting houden
        weinig = meet()
        _vul(db, 1, 31)
        veel = meet()
        assert veel == weinig, f"1 doel: {weinig} verbindingen, 31 doelen: {veel} (N+1?)"
    finally:
        db.execute("DELETE FROM findings WHERE id LIKE 'F-s2t-%%'")
        db.execute("DELETE FROM targets WHERE host(ip) LIKE %s", (PREFIX + "%",))
