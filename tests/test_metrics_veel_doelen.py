# =============================================================================
# tests/test_metrics_veel_doelen.py  -  /metrics met veel doelen (backlog T5)
# =============================================================================
# WAT:   /metrics doet evenveel DB-verbindingen met 1 extra doel als met 200
#        extra doelen (elk met bevindingen), en de tellers kloppen: de open
#        bevindingen per ernst stijgen precies met wat we toevoegden.
# WAAROM: Prometheus scrapet elke 15-60 s. Een query per doel (zoals het dashboard
#        had, S2) zou bij een grote klant de DB voortdurend bezighouden.
#        Gemeten: zie de PR.
# =============================================================================
import os
import re

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")

PREFIX = "10.0.248."


def _vul(db, van, tot):
    for i in range(van, tot):
        ip = f"{PREFIX}{i + 1}"
        tid = db.execute("INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, %s, TRUE) "
                         "ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE RETURNING id", (ip, f"t5-{i}"))["id"]
        for j, ernst in enumerate(("HOOG", "LAAG")):
            db.execute("INSERT INTO findings (id, target_id, host, port, title, severity, status) "
                       "VALUES (%s, %s, %s, %s, 'T5', %s, 'Bevestigd') ON CONFLICT (id) DO NOTHING",
                       (f"F-t5-{i}-{j}", tid, ip, 3000 + j, ernst))


def _waarde(tekst, regel):
    m = re.search(r"^" + re.escape(regel) + r" (\d+)$", tekst, re.M)
    return int(m.group(1)) if m else None


def test_queries_vast_en_tellers_kloppen(monkeypatch):
    from backend import db, metrics
    teller = {"n": 0}
    echt = db.connect

    def tel(*a, **k):
        teller["n"] += 1
        return echt(*a, **k)

    def meet():
        teller["n"] = 0
        with monkeypatch.context() as m:
            m.setattr(db, "connect", tel)
            tekst = metrics.tekst()
        return teller["n"], tekst

    try:
        _vul(db, 0, 1)
        weinig, voor = meet()
        _vul(db, 1, 201)
        veel, na = meet()
        assert veel == weinig, f"1 doel: {weinig} verbindingen, 201 doelen: {veel} (N+1?)"
        for ernst in ("HOOG", "LAAG"):
            regel = f'orch_open_bevindingen{{ernst="{ernst}"}}'
            assert _waarde(na, regel) - _waarde(voor, regel) == 200
    finally:
        db.execute("DELETE FROM findings WHERE id LIKE 'F-t5-%%'")
        db.execute("DELETE FROM targets WHERE host(ip) LIKE %s", (PREFIX + "%",))
