# =============================================================================
# tests/test_vergelijk.py  -  Runs en doel-over-tijd vergelijken
# =============================================================================
# WAT:   (1) de pure setvergelijking (nieuw/opgelost/erger/beter/ongewijzigd) en
#        de "zeker opgelost"-regel; (2) tegen een wegwerp-DB: twee runs met
#        waarnemingen, een doel op twee data, en de terugval voor oude runs.
# WAAROM: "opgelost" mag nooit beweerd worden als de latere run het doel niet kon
#        bereiken; dat moet als "onzeker" in beeld komen.
# =============================================================================
import os
from datetime import datetime, timedelta, timezone

import pytest

from backend import db, vergelijk


def test_verschil_puur():
    oud = {"F1": "HOOG", "F2": "LAAG", "F3": "MIDDEL", "F4": "HOOG"}
    nieuw = {"F1": "HOOG", "F2": "MIDDEL", "F3": "LAAG", "F5": "KRITIEK"}
    v = vergelijk.verschil(oud, nieuw, lambda fid: fid == "F4")
    assert [i["id"] for i in v["nieuw"]] == ["F5"]
    assert [i["id"] for i in v["ongewijzigd"]] == ["F1"]
    assert v["erger"][0]["id"] == "F2" and v["erger"][0]["was"] == "LAAG"
    assert v["beter"][0]["id"] == "F3"
    assert v["opgelost"] == [{"id": "F4", "severity": "HOOG", "zeker": True}]


def test_onzeker_als_doel_onbereikbaar():
    v = vergelijk.verschil({"F1": "HOOG"}, {}, lambda fid: False)
    assert v["opgelost"][0]["zeker"] is False


db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.93"


def _check():
    # Read-only: a destructive check needs a disposable target and a snapshot.
    return db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' ORDER BY id LIMIT 1")[0]["id"]


def _run(tid, exploit, wanneer, bereikbaar=True):
    r = db.execute("""INSERT INTO attack_runs (target_id, exploit_id, status, created_at, doel_bereikbaar)
                      VALUES (%s, %s, 'geslaagd', %s, %s) RETURNING id""",
                   (tid, exploit, wanneer, bereikbaar))
    return r["id"]


def _f(fid, run_id, exploit, sev="HOOG"):
    db.execute("""INSERT INTO findings (id, host, port, title, first_run_id, last_seen_run, exploit_id, severity)
                  VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO NOTHING""",
               (fid, IP, abs(hash(fid)) % 60000 + 1, fid, run_id, run_id, exploit, sev))


@db_nodig
def test_runs_en_doel_over_tijd():
    db.execute("DELETE FROM findings WHERE host = %s", (IP,))
    tid = db.execute("""INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, 'verg', FALSE)
                        ON CONFLICT (ip) DO UPDATE SET hostname = 'verg' RETURNING id""", (IP,))["id"]
    db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))     # of an earlier test run
    ex = _check()
    t0 = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)
    r1 = _run(tid, ex, t0)
    _f("F-verg-1", r1, ex)
    _f("F-verg-2", r1, ex, "LAAG")
    vergelijk.waarnemingen_opslaan(r1, [{"id": "F-verg-1", "severity": "HOOG"},
                                        {"id": "F-verg-2", "severity": "LAAG"}], True)
    r2 = _run(tid, ex, t0 + timedelta(days=10))
    _f("F-verg-3", r2, ex, "MIDDEL")
    vergelijk.waarnemingen_opslaan(r2, [{"id": "F-verg-2", "severity": "MIDDEL"},
                                        {"id": "F-verg-3", "severity": "MIDDEL"}], True)

    res = vergelijk.vergelijk_runs(r2, r1)          # volgorde maakt niet uit
    v = res["verschil"]
    assert res["a"]["id"] == r1 and not res["waarschuwingen"]
    assert [i["id"] for i in v["nieuw"]] == ["F-verg-3"]
    assert [i["id"] for i in v["erger"]] == ["F-verg-2"]
    assert v["opgelost"][0]["id"] == "F-verg-1" and v["opgelost"][0]["zeker"]

    d = vergelijk.vergelijk_doel(tid, (t0 + timedelta(days=2)).date(), (t0 + timedelta(days=20)).date())
    assert d["verschil"]["telling"] == {"nieuw": 1, "opgelost": 1, "ongewijzigd": 0, "erger": 1, "beter": 0}

    # Oude run zonder waarnemingen: terugval + waarschuwing, geen fout.
    db.execute("UPDATE attack_runs SET doel_bereikbaar = NULL WHERE id = %s", (r1,))
    db.execute("DELETE FROM run_waarnemingen WHERE run_id = %s", (r1,))
    assert vergelijk.vergelijk_runs(r1, r2)["waarschuwingen"]


@db_nodig
def test_ander_doel_geweigerd():
    tid1 = db.execute("""INSERT INTO targets (ip, hostname, in_scope) VALUES ('10.0.250.87', 'y', FALSE)
                         ON CONFLICT (ip) DO UPDATE SET hostname = 'y' RETURNING id""")["id"]
    tid2 = db.execute("""INSERT INTO targets (ip, hostname, in_scope) VALUES ('10.0.250.94', 'x', FALSE)
                         ON CONFLICT (ip) DO UPDATE SET hostname = 'x' RETURNING id""")["id"]
    ex = _check()
    a, b = _run(tid1, ex, datetime.now(timezone.utc)), _run(tid2, ex, datetime.now(timezone.utc))
    with pytest.raises(ValueError, match="ander doel"):
        vergelijk.vergelijk_runs(a, b)


@db_nodig
def test_opgeruimde_waarnemingen_zijn_geen_lege_run(monkeypatch):
    """Retention removed what the old run saw. That run did not see 'nothing'."""
    from backend import bewaren
    config = bewaren.config          # another test reloads backend.config
    wis = "DELETE FROM app_instellingen WHERE sleutel LIKE 'gewist_tot_%%'"
    monkeypatch.setattr(config, "BEWAAR_LOGS_DAGEN", 0)
    monkeypatch.setattr(config, "BEWAAR_RUNS_DAGEN", 0)
    monkeypatch.setattr(config, "BEWAAR_VERGELIJK_DAGEN", 180)
    db.execute(wis)
    tid = db.execute("""INSERT INTO targets (ip, hostname, in_scope) VALUES ('10.0.250.95', 'opg', FALSE)
                        ON CONFLICT (ip) DO UPDATE SET hostname = 'opg' RETURNING id""")["id"]
    ex, nu = _check(), datetime.now(timezone.utc)
    try:
        oud, nieuw = _run(tid, ex, nu - timedelta(days=300)), _run(tid, ex, nu - timedelta(days=5))
        leeg = _run(tid, ex, nu - timedelta(days=4))
        _f("F-verg-opg", oud, ex)
        db.execute("UPDATE findings SET last_seen_run = %s WHERE id = 'F-verg-opg'", (nieuw,))
        for r in (oud, nieuw):
            vergelijk.waarnemingen_opslaan(r, [{"id": "F-verg-opg", "severity": "HOOG"}], True)
        assert not vergelijk.vergelijk_runs(oud, nieuw)["waarschuwingen"]
        bewaren.ruim_historiek()
        assert not db.query("SELECT 1 FROM run_waarnemingen WHERE run_id = %s", (oud,))
        res = vergelijk.vergelijk_runs(oud, nieuw)
        assert res["verschil"]["telling"]["nieuw"] == 0 and res["verschil"]["telling"]["ongewijzigd"] == 1
        assert res["waarschuwingen"]
        d = vergelijk.vergelijk_doel(tid, (nu - timedelta(days=290)).date(), (nu - timedelta(days=5)).date())
        assert d["verschil"]["telling"]["nieuw"] == 0 and len(d["waarschuwingen"]) == 1
        # A recent run that saw nothing stays a full comparison.
        res = vergelijk.vergelijk_runs(nieuw, leeg)
        assert res["verschil"]["telling"]["opgelost"] == 1 and not res["waarschuwingen"]
        monkeypatch.setattr(config, "BEWAAR_RUNS_DAGEN", 200)
        bewaren.ruim_historiek()
        d = vergelijk.vergelijk_doel(tid, (nu - timedelta(days=290)).date(), (nu - timedelta(days=5)).date())
        assert any("Oude runs zijn opgeruimd" in w for w in d["waarschuwingen"])
        # A longer term later does not move the limit back.
        grens = bewaren.gewist_tot("runs")
        monkeypatch.setattr(config, "BEWAAR_RUNS_DAGEN", 900)
        bewaren.ruim_historiek()
        assert bewaren.gewist_tot("runs") == grens
    finally:
        db.execute("DELETE FROM findings WHERE id = 'F-verg-opg'")
        db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))
        db.execute("DELETE FROM targets WHERE id = %s", (tid,))
        db.execute(wis)
