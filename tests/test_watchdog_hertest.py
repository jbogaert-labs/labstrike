# =============================================================================
# tests/test_watchdog_hertest.py  -  Watchdog en gerichte hertest (F5)
# =============================================================================
# WAT:   watchdog: drempel (0 = uit, nooit onder ATTACK_TIMEOUT + 5 min), de
#        leesbare reden, een run die net zelf afrondt wordt niet overschreven, een
#        logfout legt de watchdog niet stil, en (met test-DB) enkel een stille
#        'bezig'-run wordt afgebroken.
#        hertest: elke reden om NIETS te starten (onbekend, buiten scope, geen
#        check, uitgeschakeld, kill-switch, buiten venster, loopt al), het resultaat
#        per run-uitkomst, en de hertest per doel (CF-fout niet-fataal).
# WAAROM: de watchdog wijzigt zelf de status van runs en de hertest kan aanvallen
#        opnieuw starten; beide stonden rond 60 % dekking.
# =============================================================================
import os
from datetime import datetime, timedelta, timezone

import pytest

from backend import hertest, watchdog
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


# ---------------------------------------------------------------- watchdog
@pytest.mark.parametrize("instelling, timeout, verwacht", [
    (0, 900, 0), (-5, 900, 0),
    (30, 900, 30),    # 15 min + 5 = 20 < 30
    (10, 900, 20),    # te laag: opgetrokken tot ATTACK_TIMEOUT + 5
    (10, 3601, 66),   # naar boven afgerond: 61 + 5
])
def test_drempel(monkeypatch, instelling, timeout, verwacht):
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", instelling)
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", timeout)
    assert watchdog.drempel_min() == verwacht


@pytest.mark.parametrize("m, tekst", [(None, "?"), (45, "45 min"), (200, "3 u 20 min"),
                                      (7 * 1440 + 125, "7 d 2 u")])
def test_duur(m, tekst):
    assert watchdog._duur(m) == tekst


def test_reden_noemt_fase_en_snapshot():
    # Naïeve tijd (zonder tijdzone) mag niet crashen: telt als UTC.
    oud = (datetime.now(timezone.utc) - timedelta(minutes=95)).replace(tzinfo=None)
    r = watchdog._reden({"laatste_moment": oud, "voortgang_fase": "aanval-commando",
                         "snapshot_id": 4, "proxmox_snapname": "preattack-x"}, 30)
    assert "1 u 35 min" in r and "drempel 30 min" in r and "aanval-commando" in r
    assert "preattack-x is NIET aangeraakt" in r
    r = watchdog._reden({"laatste_moment": None, "snapshot_id": None}, 30)
    assert "sinds ?" in r and "run van vóór de watchdog" in r and "snapshot" not in r


def test_controleer_uit_raakt_de_db_niet(monkeypatch):
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 0)
    monkeypatch.setattr(watchdog.db, "query", lambda *a: pytest.fail("DB gelezen"))
    assert watchdog.controleer() == []


def test_controleer_race_en_logfout(monkeypatch):
    from backend import actielog
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 30)
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", 900)
    oud = datetime.now(timezone.utc) - timedelta(hours=2)
    monkeypatch.setattr(watchdog.db, "query", lambda sql, p: [
        {"id": 1, "snapshot_id": None, "voortgang_fase": "x", "proxmox_snapname": None, "laatste_moment": oud},
        {"id": 2, "snapshot_id": None, "voortgang_fase": "y", "proxmox_snapname": None, "laatste_moment": oud}])
    # Run 2 rondde intussen zelf af: de UPDATE raakt 0 rijen.
    monkeypatch.setattr(watchdog.db, "execute", lambda sql, p: {"id": 1} if p[1] == 1 else None)

    def boem(*a, **k):
        raise RuntimeError("logboek stuk")
    monkeypatch.setattr(actielog, "log_actie", boem)
    res = watchdog.controleer()
    assert [r["id"] for r in res] == [1]


def test_start_uit(monkeypatch):
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 0)
    monkeypatch.setattr(watchdog, "_thread", None)
    watchdog.start()
    assert watchdog._thread is None


@db_nodig
def test_enkel_stille_run_wordt_afgebroken(monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 30)
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", 900)
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES ('10.0.250.146', 'f5') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'f5' RETURNING id")["id"]
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' ORDER BY id LIMIT 1")[0]["id"]

    def run(minuten_stil):
        return db.execute(
            """INSERT INTO attack_runs (target_id, exploit_id, status, started_at, laatste_voortgang,
                                        voortgang_fase)
               VALUES (%s, %s, 'bezig', now() - interval '3 hours',
                       now() - make_interval(mins => %s), 'test-fase') RETURNING id""",
            (tid, exp, minuten_stil))["id"]
    stil, levend = run(45), run(5)
    try:
        ids = [r["id"] for r in watchdog.controleer()]
        assert stil in ids and levend not in ids
        rij = db.query("SELECT status, afbreek_reden FROM attack_runs WHERE id = %s", (stil,))[0]
        assert rij["status"] == "afgebroken" and "test-fase" in rij["afbreek_reden"]
        assert db.query("SELECT status FROM attack_runs WHERE id = %s", (levend,))[0]["status"] == "bezig"
        assert db.query("SELECT 1 FROM action_log WHERE actie = 'watchdog.afgebroken' AND run_id = %s", (stil,))
    finally:
        db.execute("UPDATE attack_runs SET status = 'afgebroken' WHERE id = %s RETURNING id", (levend,))


# ---------------------------------------------------------------- hertest
BEV = {"id": "F-1", "status": "Bevestigd", "target_id": 3, "exploit_id": "EXP-ro"}
DOEL = {"id": 3, "ip": "10.0.250.50"}
RO = {"id": "EXP-ro", "destructiveness": "read-only", "enabled": True}


@pytest.fixture
def ht(monkeypatch):
    """hertest zonder DB: per tabel een vaste rij die een test kan aanpassen."""
    class S:
        bev, doel, exploit, bezig = dict(BEV), dict(DOEL), dict(RO), []
        res = {"status": "geslaagd", "run_id": 9, "finding_ids": [], "opgeloste_findings": []}
        gestart, vastgelegd = [], []
    s = S()
    s.gestart, s.vastgelegd = [], []

    def query(sql, p=()):
        if "FROM findings" in sql:
            return [s.bev] if s.bev else []
        if "FROM targets" in sql:
            return [s.doel] if s.doel else []
        if "FROM exploit_catalog" in sql:
            return [s.exploit] if s.exploit else []
        if "status = 'bezig'" in sql:
            return s.bezig
        return []
    monkeypatch.setattr(hertest.db, "query", query)
    monkeypatch.setattr(hertest.runner, "execute_run",
                        lambda t, e, **k: s.gestart.append((t["id"], e["id"], k)) or s.res)
    monkeypatch.setattr(hertest.findings_mod, "leg_hertest_vast",
                        lambda fid, r, d, rid, door: s.vastgelegd.append((fid, r, rid, door)))
    return s


@pytest.mark.parametrize("zet, fout", [
    ({"bev": None}, "onbekende bevinding"),
    ({"bev": dict(BEV, status="Buiten scope")}, "Buiten scope"),
    ({"bev": dict(BEV, exploit_id=None)}, "geen gekoppeld doel of check"),
    ({"bev": dict(BEV, target_id=None)}, "geen gekoppeld doel of check"),
    ({"doel": None}, "bestaat niet meer"),
    ({"exploit": dict(RO, enabled=False)}, "staat uit"),
    ({"bezig": [{"id": 77}]}, "loopt al (run #77)"),
])
def test_hertest_start_niets(ht, zet, fout):
    for k, v in zet.items():
        setattr(ht, k, v)
    res = hertest.hertest_finding("F-1")
    assert res["ok"] is False and fout in res["fout"]
    assert ht.gestart == [] and ht.vastgelegd == []


def test_destructieve_hertest_volgt_noodrem_en_venster(ht, monkeypatch):
    from backend import scheduler
    ht.exploit = dict(RO, destructiveness="exploit")
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)
    monkeypatch.setattr(scheduler, "in_venster", lambda: True)
    assert "kill-switch" in hertest.hertest_finding("F-1")["fout"]
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler, "in_venster", lambda: False)
    assert "pentest-venster" in hertest.hertest_finding("F-1")["fout"]
    assert ht.gestart == []
    monkeypatch.setattr(scheduler, "in_venster", lambda: True)
    assert hertest.hertest_finding("F-1")["ok"] and len(ht.gestart) == 1


def test_read_only_hertest_negeert_venster(ht, monkeypatch):
    from backend import scheduler
    monkeypatch.setattr(scheduler, "in_venster", lambda: pytest.fail("venster bekeken"))
    assert hertest.hertest_finding("F-1", door="ui:alice")["ok"]
    assert ht.gestart[0][2] == {"is_hertest": True}
    assert ht.vastgelegd[0][3] == "ui:alice"


@pytest.mark.parametrize("res, resultaat", [
    ({"status": "geblokkeerd", "reden": "GEBLOKKEERD (opdracht): x"}, "geblokkeerd"),
    ({"status": "mislukt", "fout": "engine"}, "mislukt"),
    ({"status": "geslaagd", "finding_ids": ["F-1"]}, "nog aanwezig"),
    ({"status": "geslaagd", "opgeloste_findings": ["F-1"]}, "opgelost"),
    ({"status": "geslaagd", "doel_bereikbaar": True}, "opgelost"),
    # Niet gezien en doel niet bevestigd bereikbaar: NOOIT 'opgelost'.
    ({"status": "geslaagd", "doel_bereikbaar": False}, "onbeslist"),
])
def test_hertest_resultaat(ht, res, resultaat):
    ht.res = dict(res, run_id=12)
    uit = hertest.hertest_finding("F-1")
    assert uit["ok"] and uit["resultaat"] == resultaat
    assert ht.vastgelegd == [("F-1", resultaat, 12, "ui")]


def test_hertest_doel(ht, monkeypatch):
    # Onbekend doel.
    ht.doel = None
    assert hertest.hertest_target(3)["status"] == "fout"
    ht.doel = dict(DOEL)
    # Twee open exploits, waarvan één niet meer in de catalogus: die wordt overgeslagen.
    monkeypatch.setattr(hertest, "open_findings_exploits", lambda tid: ["EXP-ro", "EXP-weg"])
    catalogus = {"EXP-ro": RO}
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): (
        [DOEL] if "FROM targets" in sql else
        ([catalogus[p[0]]] if p[0] in catalogus else []) if "exploit_catalog" in sql else []))
    ht.res = {"status": "geslaagd", "run_id": 5, "opgeloste_findings": ["F-9"]}
    uit = hertest.hertest_target(3, lees_cf=False)
    # S8: de verdwenen check staat er nu expliciet in als "overgeslagen" (vroeger
    # viel hij stil weg uit de lijst).
    assert [(r["exploit_id"], r["status"]) for r in uit["hertest_runs"]] == [
        ("EXP-ro", "geslaagd"), ("EXP-weg", "overgeslagen")]
    assert uit["opgeloste_findings"] == ["F-9"] and uit["cf_status"]["ok"] is False


def test_cf_fout_is_niet_fataal(monkeypatch):
    from backend import clusterforge
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): [{"cf_run_id": "cf-1"}])

    def boem(rid):
        raise clusterforge.ClusterForgeError("HTTP 502")
    monkeypatch.setattr(clusterforge, "run_status", boem)
    assert hertest.lees_cf_patchstatus(3) == {"ok": False, "fout": "HTTP 502"}
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): [])
    assert hertest.lees_cf_patchstatus(3) is None
