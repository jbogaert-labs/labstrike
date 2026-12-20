# =============================================================================
# tests/test_bevindingen_gelijktijdig.py  -  Bevindingen gelijktijdig (backlog Q5)
# =============================================================================
# WAT:   met test-DB:
#        (1) acht runs die tegelijk dezelfde bevinding (licht andere titel, dus een
#            ander id) wegschrijven, maken er samen precies één;
#        (2) een OUDERE run die later klaar is, overschrijft last_seen_run, severity
#            en bewijs van een nieuwere niet, en heropent geen bevinding die een
#            nieuwere run al als opgelost zag;
#        (3) de hertest-vergelijking zet een bevinding niet op 'Opgelost' als een
#            nieuwere run haar nog zag, of als een mens intussen de status wijzigde.
# WAAROM: de scheduler, een hertest en een handmatige run kunnen tegelijk lopen. Een
#        dubbel, een verloren severity of een vals 'Opgelost' vertekent rapport en score.
# =============================================================================
import os
import threading

import pytest

from backend import db, findings

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.184"


@pytest.fixture
def omgeving():
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'q5') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'q5' RETURNING id", (IP,))["id"]
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    db.execute("DELETE FROM fixes WHERE finding_id IN (SELECT id FROM findings WHERE host = %s)", (IP,))
    db.execute("DELETE FROM finding_events WHERE finding_id IN (SELECT id FROM findings WHERE host = %s)", (IP,))
    db.execute("UPDATE findings SET dubbel_van = NULL WHERE host = %s", (IP,))
    db.execute("DELETE FROM findings WHERE host = %s", (IP,))

    def run():
        return db.execute("INSERT INTO attack_runs (target_id, exploit_id, status) "
                          "VALUES (%s, %s, 'geslaagd') RETURNING id", (tid, exp))["id"]
    return tid, exp, run


def _f(titel="Redis zonder wachtwoord", sev="HOOG", bewijs="b", exp=None):
    return findings.Finding(host=IP, port=6379, proto="tcp", service="redis", severity=sev,
                            title=titel, why="w", evidence=bewijs, exploit_id=exp)


def test_tegelijk_een_bevinding(omgeving):
    tid, exp, run = omgeving
    runs = [run() for _ in range(8)]
    titels = ["Redis zonder wachtwoord", "redis zonder wachtwoord", "Redis  zonder wachtwoord.",
              "REDIS ZONDER WACHTWOORD", "Redis zonder wachtwoord:", " Redis zonder wachtwoord",
              "Redis zonder  wachtwoord", "redis ZONDER wachtwoord"]
    start, fouten = threading.Barrier(8), []

    def schrijf(i):
        try:
            start.wait()
            findings.opslaan([_f(titels[i], exp=exp)], tid, runs[i])
        except Exception as e:   # pragma: no cover - zichtbaar in de assert
            fouten.append(e)
    th = [threading.Thread(target=schrijf, args=(i,)) for i in range(8)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    assert not fouten
    rijen = db.query("SELECT id, last_seen_run FROM findings WHERE host = %s AND status <> 'Dubbel'", (IP,))
    assert len(rijen) == 1, rijen
    assert rijen[0]["last_seen_run"] == max(runs)


def test_oudere_run_overschrijft_niets(omgeving):
    tid, exp, run = omgeving
    oud, nieuw = run(), run()
    [fid] = findings.opslaan([_f(sev="HOOG", bewijs="nieuw", exp=exp)], tid, nieuw)
    findings.opslaan([_f(sev="LAAG", bewijs="oud", exp=exp)], tid, oud)   # komt later binnen
    r = db.query("SELECT severity::text AS s, evidence, last_seen_run FROM findings WHERE id = %s", (fid,))[0]
    assert (r["s"], r["evidence"], r["last_seen_run"]) == ("HOOG", "nieuw", nieuw)


def test_oudere_run_heropent_niet(omgeving):
    tid, exp, run = omgeving
    oud, nieuw, nog_nieuwer = run(), run(), run()
    [fid] = findings.opslaan([_f(exp=exp)], tid, nieuw)
    db.execute("UPDATE findings SET status = 'Opgelost' WHERE id = %s", (fid,))
    findings.opslaan([_f(exp=exp)], tid, oud)
    assert db.query("SELECT status::text AS s FROM findings WHERE id = %s", (fid,))[0]["s"] == "Opgelost"
    findings.opslaan([_f(exp=exp)], tid, nog_nieuwer)
    assert db.query("SELECT status::text AS s FROM findings WHERE id = %s", (fid,))[0]["s"] == "Te verifiëren"


def test_hertest_oud_maakt_niet_opgelost(omgeving):
    tid, exp, run = omgeving
    oud, nieuw = run(), run()
    [fid] = findings.opslaan([_f(exp=exp)], tid, nieuw)
    # de oudere run zag haar niet, maar de nieuwere wel: niet opgelost
    assert findings.markeer_opgelost_indien_verdwenen(tid, exp, [], oud) == []
    assert db.query("SELECT status::text AS s FROM findings WHERE id = %s", (fid,))[0]["s"] == "Te verifiëren"
    assert not db.query("SELECT 1 FROM fixes WHERE finding_id = %s", (fid,))


def test_hertest_overschrijft_mens_niet(omgeving, monkeypatch):
    tid, exp, run = omgeving
    r1, r2 = run(), run()
    [fid] = findings.opslaan([_f(exp=exp)], tid, r1)
    echt = findings.db.query

    def query_dan_mens(sql, p=()):
        rijen = echt(sql, p)
        db.execute("UPDATE findings SET status = 'Vals positief' WHERE id = %s", (fid,))
        return rijen
    monkeypatch.setattr(findings.db, "query", query_dan_mens)
    assert findings.markeer_opgelost_indien_verdwenen(tid, exp, [], r2) == []
    monkeypatch.undo()
    assert db.query("SELECT status::text AS s FROM findings WHERE id = %s", (fid,))[0]["s"] == "Vals positief"


def test_gewone_hertest_werkt_nog(omgeving):
    tid, exp, run = omgeving
    r1, r2 = run(), run()
    [fid] = findings.opslaan([_f(exp=exp)], tid, r1)
    assert findings.markeer_opgelost_indien_verdwenen(tid, exp, [], r2) == [fid]
    assert db.query("SELECT status::text AS s FROM findings WHERE id = %s", (fid,))[0]["s"] == "Opgelost"
