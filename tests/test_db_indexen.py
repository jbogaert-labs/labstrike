# =============================================================================
# tests/test_db_indexen.py  -  Indexes in db/schema.sql and the heaviest queries
# =============================================================================
# WHAT:  every foreign key has an index, no index is the start of another one, the run
#        verdict uses the indexes, and stilval/CVE pick the same rows as before.
# WHY:   the run verdict compared every open run with every finding: almost five seconds
#        with a year of history.
# =============================================================================
import os

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def test_elke_verwijzing_heeft_een_index():
    from backend import db
    zonder = db.query("""
        SELECT c.conrelid::regclass::text AS tabel, a.attname AS kolom FROM pg_constraint c
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
        WHERE c.contype = 'f' AND c.connamespace = 'public'::regnamespace AND NOT EXISTS (
            SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1]
              AND (i.indpred IS NULL OR pg_get_expr(i.indpred, i.indrelid) = '(' || a.attname || ' IS NOT NULL)'))""")
    assert zonder == []


def test_geen_index_is_het_begin_van_een_andere():
    from backend import db
    dubbel = db.query("""
        SELECT a.indexrelid::regclass::text AS dubbel, b.indexrelid::regclass::text AS gedekt_door
        FROM pg_index a JOIN pg_index b ON a.indrelid = b.indrelid AND a.indexrelid <> b.indexrelid
        JOIN pg_class k ON k.oid = a.indrelid AND k.relnamespace = 'public'::regnamespace
        WHERE NOT a.indisunique AND a.indpred IS NULL AND b.indpred IS NULL
          AND a.indexprs IS NULL AND b.indexprs IS NULL
          AND (b.indkey::text || ' ') LIKE (a.indkey::text || ' %%')""")
    assert dubbel == []


def test_run_oordeel_gebruikt_de_indexen():
    from backend import ai, db
    with db.connect() as conn:
        conn.execute("SET LOCAL enable_seqscan = off")
        plan = "\n".join(r["QUERY PLAN"] for r in conn.execute("EXPLAIN " + ai._SQL_RUN_OORDELEN))
        conn.rollback()
    assert "idx_findings_first_run" in plan and "idx_findings_last_run" in plan


def test_stilval_neemt_de_laatste_gestarte_run(monkeypatch):
    from backend import db, engagements, scheduler
    from backend.config import config
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", True)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    with db.connect() as conn:
        conn.execute("SET LOCAL session_replication_role = replica")
        eid = conn.execute("INSERT INTO engagements (naam) VALUES ('stilval') RETURNING id").fetchone()["id"]
        tid = conn.execute("INSERT INTO targets (ip, in_scope, engagement_id) VALUES ('10.0.77.77', TRUE, %s) "
                           "RETURNING id", (eid,)).fetchone()["id"]
        ex = conn.execute("SELECT id FROM exploit_catalog LIMIT 1").fetchone()["id"]
        for uren, reden in ((3, None), (2, "doel onbereikbaar: geen antwoord")):
            conn.execute("INSERT INTO attack_runs (target_id, exploit_id, status, started_at, created_at, afbreek_reden) "
                         "VALUES (%s, %s, 'mislukt', now() - make_interval(hours => %s), now() - make_interval(hours => %s), %s)",
                         (tid, ex, uren, uren, reden))
        conn.execute("INSERT INTO attack_runs (target_id, exploit_id, status) VALUES (%s, %s, 'geblokkeerd')", (tid, ex))
    try:
        monkeypatch.setattr(engagements, "actief", lambda: {"id": eid})
        db.execute("DELETE FROM scheduler_log WHERE finished_at IS NULL")
        db.execute("UPDATE scheduler_control SET overgeslagen = 0")
        r = scheduler.stilval()
        assert r["reden"] == "onbereikbaar" and [d["id"] for d in r["doelen"]] == [tid]
        assert r["sinds"] is not None
    finally:
        db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))
        db.execute("DELETE FROM targets WHERE id = %s", (tid,))
        db.execute("DELETE FROM engagements WHERE id = %s", (eid,))


def test_fasedekking_even_onthouden(monkeypatch):
    from backend import main
    vragen = []
    monkeypatch.setattr(main.db, "query", lambda *a: vragen.append(a) or [{"n": len(vragen)}])
    assert main._fase_dekking() == main._fase_dekking() == [{"n": 1}]
    main._fase_cache["ts"] -= main._FASE_CACHE_SEC + 1
    assert main._fase_dekking() == [{"n": 2}]
    main._fase_cache.clear()
