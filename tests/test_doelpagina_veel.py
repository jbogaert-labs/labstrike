# =============================================================================
# tests/test_doelpagina_veel.py  -  Doelpagina met 1000 runs en 500 bevindingen (U9)
# =============================================================================
# WAT:   met test-DB: de doelpagina /targets/{id} met 5 runs en 5 bevindingen, en
#        daarna met 1000 runs en 500 bevindingen. Gemeten:
#        (1) het aantal DB-verbindingen blijft gelijk (geen query per rij);
#        (2) de pagina toont hooguit de laatste 30 runs, maar wel alle bevindingen;
#        (3) de pagina blijft onder 3 seconden (ruime grens voor een trage CI).
# WAAROM: een wegwerp-kloon die maanden elk uur een cyclus krijgt, haalt makkelijk
#        1000 runs. Een query per bevinding of per run maakt de pagina dan traag op
#        het moment dat je ze nodig hebt (na een incident).
# =============================================================================
import os
import time

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")

IP = "10.0.248.9"


def _vul(db, tid, runs, bevindingen):
    db.execute("""INSERT INTO exploit_catalog (id, naam, categorie, beschrijving, tool_template,
                      destructiveness, default_score)
                  VALUES ('EXP-u9', 'EXP-u9', 'test', 'U9', 'true {ip}', 'read-only', 1)
                  ON CONFLICT (id) DO NOTHING""")
    db.execute("""INSERT INTO attack_runs (target_id, exploit_id, status, command)
                  SELECT %s, 'EXP-u9', 'geslaagd', 'u9' FROM generate_series(1, %s)""", (tid, runs))
    db.execute("""INSERT INTO findings (id, target_id, host, port, title, severity, status)
                  SELECT 'F-u9-' || g, %s, %s, 1000 + g, 'U9 bevinding ' || g,
                         (ARRAY['KRITIEK','HOOG','MIDDEL','LAAG']::text[])[1 + g %% 4]::severity_t,
                         (ARRAY['Bevestigd','Te verifiëren','Gefixt']::text[])[1 + g %% 3]::finding_status_t
                  FROM generate_series(1, %s) g
                  ON CONFLICT (id) DO NOTHING""", (tid, IP, bevindingen))


def _opruimen(db, tid):
    db.execute("DELETE FROM findings WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM targets WHERE id = %s", (tid,))


def test_vast_aantal_queries(monkeypatch):
    from backend import db, main, uiterlijk
    from backend.config import config
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope, doeltype) VALUES (%s, 'u9', TRUE, 'wegwerp') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'u9' RETURNING id", (IP,))["id"]
    teller = {"n": 0}
    echt = db.connect

    def tel(*a, **k):
        teller["n"] += 1
        return echt(*a, **k)
    c = TestClient(main.app)

    def meet():
        # Het uiterlijk staat kort in het geheugen: zonder wissen telt die ene query enkel mee
        # als de bewaartijd net tussen de twee metingen afloopt.
        uiterlijk.wis_cache()
        teller["n"] = 0
        with monkeypatch.context() as m:
            m.setattr(db, "connect", tel)
            t0 = time.perf_counter()
            r = c.get(f"/targets/{tid}")
            duur = time.perf_counter() - t0
        assert r.status_code == 200
        return teller["n"], duur, r.text

    try:
        _opruimen(db, tid)
        tid = db.execute("INSERT INTO targets (ip, hostname, in_scope, doeltype) "
                         "VALUES (%s, 'u9', TRUE, 'wegwerp') RETURNING id", (IP,))["id"]
        _vul(db, tid, 5, 5)
        meet()                 # één keer vooraf: wat de app eenmalig inleest, telt niet mee
        weinig, _, _ = meet()
        _vul(db, tid, 995, 500)
        veel, duur, html = meet()
        assert veel == weinig, f"5 rijen: {weinig} verbindingen, 1000 runs/500 bevindingen: {veel} (N+1?)"
        assert duur < 3.0, f"doelpagina duurde {duur:.2f} s"
        assert html.count("U9 bevinding ") >= 500
        import re
        assert len(set(re.findall(r'href="/runs/(\d+)"', html))) <= 30
    finally:
        _opruimen(db, tid)
