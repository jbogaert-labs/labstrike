# =============================================================================
# tests/test_ai_runoordeel.py  -  Run-oordeel afleiden uit bevindingen (zonder AI)
# =============================================================================
# WAT:   Test ai.werk_run_oordelen_bij() tegen een wegwerp-DB: een run zonder
#        bevindingen wordt 'niet-kwetsbaar', een run met een beoordeelde
#        bevinding neemt het zwaarste oordeel over, een run met enkel onbeoordeelde
#        bevindingen en een mislukte run blijven staan.
# WAAROM: testronde 30/11: alle runs stonden op 'nog-niet-beoordeeld' terwijl de
#        AI-sweep '0 van 0' meldde. Ollama wordt hier NIET aangesproken.
# =============================================================================
import os

import pytest

from backend import ai, db

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

IP = "10.0.250.91"


def _run(tid, status="geslaagd"):
    return db.execute("""INSERT INTO attack_runs (target_id, exploit_id, status)
                         VALUES (%s, (SELECT id FROM exploit_catalog LIMIT 1), %s)
                         RETURNING id""", (tid, status))["id"]


def _finding(fid, run_id, oordeel, score=None):
    db.execute("""INSERT INTO findings (id, host, port, title, first_run_id, last_seen_run,
                                        ai_oordeel, ai_score)
                  VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
               (fid, IP, hash(fid) % 60000 + 1, fid, run_id, run_id, oordeel, score))


def _oordeel(run_id):
    return db.query("SELECT ai_oordeel, score FROM attack_runs WHERE id = %s", (run_id,))[0]


def test_run_oordelen_bijwerken():
    db.execute("DELETE FROM findings WHERE host = %s", (IP,))
    tid = db.execute("""INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, 'ai-test', FALSE)
                        ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id""",
                     (IP,))["id"]
    leeg = _run(tid)
    kwetsbaar = _run(tid)
    open_ = _run(tid)
    mislukt = _run(tid, "mislukt")
    _finding("F-ait-1", kwetsbaar, "niet-kwetsbaar", 2)
    _finding("F-ait-2", kwetsbaar, "kwetsbaar", 8.5)
    _finding("F-ait-3", open_, "nog-niet-beoordeeld")

    assert ai.werk_run_oordelen_bij() >= 2
    assert _oordeel(leeg)["ai_oordeel"] == "niet-kwetsbaar"
    k = _oordeel(kwetsbaar)
    assert k["ai_oordeel"] == "kwetsbaar" and float(k["score"]) == 8.5
    assert _oordeel(open_)["ai_oordeel"] == "nog-niet-beoordeeld"   # wacht op de sweep
    assert _oordeel(mislukt)["ai_oordeel"] == "nog-niet-beoordeeld"  # niet beoordelen
    # Tweede keer: niets meer te doen voor deze runs (idempotent).
    db.execute("UPDATE findings SET ai_oordeel = 'onzeker' WHERE id = 'F-ait-3'")
    ai.werk_run_oordelen_bij()
    assert _oordeel(open_)["ai_oordeel"] == "onzeker"
    assert _oordeel(kwetsbaar)["ai_oordeel"] == "kwetsbaar"


def test_half_beoordeelde_run_is_nog_niet_veilig():
    tid = db.query("SELECT id FROM targets LIMIT 1")[0]["id"]
    db.execute("DELETE FROM findings WHERE host = %s", (IP,))
    half, zwaar = _run(tid), _run(tid)
    for run in (half, zwaar):
        _finding(f"F-ait-o{run}", run, "nog-niet-beoordeeld")
    _finding("F-ait-n", half, "niet-kwetsbaar", 1)
    _finding("F-ait-k", zwaar, "kwetsbaar", 9)
    ai.werk_run_oordelen_bij()
    assert _oordeel(half)["ai_oordeel"] == "nog-niet-beoordeeld" and _oordeel(zwaar)["ai_oordeel"] == "kwetsbaar"
    db.execute("DELETE FROM findings WHERE host = %s", (IP,))
    db.execute("DELETE FROM attack_runs WHERE id = ANY(%s)", ([half, zwaar],))
