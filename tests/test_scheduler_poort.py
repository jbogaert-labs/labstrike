# =============================================================================
# tests/test_scheduler_poort.py  -  Autonome poort (A) en kill-switch (K) (F3)
# =============================================================================
# WAT:   aanvulling op test_poorten.py, die de basis al dekt (read-only standaard,
#        destructief enkel wegwerp+toestemming+VLAN 250, kill-switch vooraf).
#        Hier: de kill-switch zelf (bestand, DB-vlag, DB-fout), het wegwerp-VLAN
#        met foute invoer, een opdracht die geen autonome runs toelaat, het
#        destructiviteitsmaximum van de opdracht, de kill-switch MIDDEN in een
#        cyclus en in de hertest-lus, de handmatige cyclus, en de lus die per uur
#        hooguit één keer start. Met test-DB: de UI-knop en het logboek.
# WAAROM: de scheduler is het enige onderdeel dat zonder mens aanvalt. Elke rem
#        hoort een test te hebben die faalt als hij lekt (scheduler.py stond op 61 %).
# =============================================================================
import os
from datetime import datetime, timezone

import pytest

from backend import scheduler
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

EXPLOITS = [
    {"id": "EXP-ro", "destructiveness": "read-only"},
    {"id": "EXP-in", "destructiveness": "intrusive"},
    {"id": "EXP-ex", "destructiveness": "exploit"},
]
WEGWERP = {"id": 4, "ip": "10.0.250.12", "doeltype": "wegwerp", "pentest_allowed": True}
PRODUCTIE = {"id": 1, "ip": "10.0.250.10", "doeltype": "productie", "pentest_allowed": True}


@pytest.fixture
def cyclus(monkeypatch):
    """Cyclus zonder DB. Geeft een object met de gestarte (doel, exploit)-paren, de
    hertests en een plek om de opdracht/doelen per test aan te passen."""
    class S:
        gestart: list = []
        hertest: list = []
        doelen = [dict(PRODUCTIE), dict(WEGWERP)]
        opdracht = {"id": 1, "naam": "t", "autonoom_toegestaan": True, "max_destructiveness": "exploit"}
        gesloten: list = []
    s = S()
    s.gestart, s.hertest, s.gesloten = [], [], []

    def query(sql, params=None):
        if "exploit_catalog" in sql:
            return [e for e in EXPLOITS if "read-only'" not in sql or e["destructiveness"] == "read-only"]
        if "FROM targets" in sql:
            return [dict(d) for d in s.doelen]
        return []
    monkeypatch.setattr(scheduler.db, "query", query)
    monkeypatch.setattr(scheduler.db, "execute", lambda *a, **k: {"id": 1})
    monkeypatch.setattr(scheduler, "_sluit_log", lambda *a, **k: s.gesloten.append(k.get("reden")))
    monkeypatch.setattr(scheduler.engagements, "actief", lambda: s.opdracht)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler, "in_venster", lambda nu=None: True)
    monkeypatch.setattr(scheduler, "rest_seconden", lambda nu=None: 600)
    monkeypatch.setattr(scheduler.ai, "beoordeel_onbeoordeeld", lambda: None)
    monkeypatch.setattr(scheduler.cleanup, "ruim_verlaten_snapshots", lambda: None)
    monkeypatch.setattr(scheduler.hertest, "hertest_target",
                        lambda tid, **k: s.hertest.append(tid) or {"opgeloste_findings": []})
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", False)
    monkeypatch.setattr(config, "SCHEDULER_INCLUDE_DESTRUCTIVE", True)
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", ["10.0.250.0/24"])
    monkeypatch.setattr(scheduler.runner, "execute_run",
                        lambda t, e, **k: s.gestart.append((t["id"], e["id"], k.get("max_sec")))
                        or {"finding_ids": ["F1"], "opgeloste_findings": []})
    return s


# ---------------------------------------------------------------- kill-switch
def test_killswitch_bestand(monkeypatch, tmp_path):
    sentinel = tmp_path / "SCHEDULER_STOP"
    monkeypatch.setattr(config, "SCHEDULER_KILLSWITCH_FILE", str(sentinel))
    monkeypatch.setattr(scheduler.db, "query", lambda *a, **k: [{"killswitch": False}])
    assert scheduler.killswitch_actief() is False
    sentinel.touch()
    assert scheduler.killswitch_actief() is True


def test_killswitch_db_vlag_en_db_fout(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "SCHEDULER_KILLSWITCH_FILE", str(tmp_path / "bestaat-niet"))
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(scheduler.db, "query", lambda *a, **k: [{"killswitch": True}])
    assert scheduler.killswitch_actief() is True

    # DB onbereikbaar: niet crashen. PT-04: fail-closed, onbekend telt als STOP.
    def boem(*a, **k):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(scheduler.db, "query", boem)
    assert scheduler.killswitch_actief() is True
    (tmp_path / "bestaat-niet").touch()
    assert scheduler.killswitch_actief() is True


def test_killswitch_midden_in_cyclus(cyclus, monkeypatch):
    # Na de eerste run gaat de noodrem aan: geen enkele run meer.
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: len(cyclus.gestart) >= 1)
    res = scheduler._run_cycle("auto")
    assert res == {"afgebroken": True, "runs": 1, "reden": "kill-switch"}
    assert len(cyclus.gestart) == 1 and cyclus.gesloten == ["kill-switch"]


def test_killswitch_stopt_ook_hertest(cyclus, monkeypatch):
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", True)
    cyclus.doelen = [dict(PRODUCTIE)]
    scheduler._run_cycle("auto")
    assert cyclus.hertest == [1]
    cyclus.hertest.clear()
    # Noodrem aan na de aanvalsronde (er zijn geen exploits): geen hertest.
    monkeypatch.setattr(scheduler.db, "query", lambda sql, p=None: [dict(PRODUCTIE)] if "targets" in sql else [])
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)
    scheduler._run_cycle("auto")
    assert cyclus.hertest == []


# ---------------------------------------------------------------- wegwerp-VLAN
@pytest.mark.parametrize("ip, ok", [
    ("10.0.250.1", True), ("10.0.250.255", True), ("10.0.251.1", False),
    ("10.0.10.151", False), ("", False), ("geen-ip", False), ("::1", False),
])
def test_wegwerp_vlan(monkeypatch, ip, ok):
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", ["rommel", "10.0.250.0/24"])
    assert scheduler._in_destructief_subnet(ip) is ok


def test_lege_vlan_lijst_is_nooit_destructief(cyclus, monkeypatch):
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", [])
    scheduler._run_cycle("auto")
    assert {e for _, e, _ in cyclus.gestart} == {"EXP-ro"}


# ---------------------------------------------------------------- opdracht
def test_opdracht_zonder_autonoom_start_niets(cyclus):
    cyclus.opdracht = dict(cyclus.opdracht, autonoom_toegestaan=False)
    res = scheduler._run_cycle("auto")
    assert res["afgebroken"] and res["reden"] == "opdracht niet autonoom" and cyclus.gestart == []


def test_handmatig_mag_zonder_autonoom_en_zonder_venster(cyclus, monkeypatch):
    # Een handmatige cyclus is je eigen klik: geen autonoom-vlag nodig, niet
    # aan het venster gebonden en geen max. duur. De doel-poorten blijven gelden.
    cyclus.opdracht = dict(cyclus.opdracht, autonoom_toegestaan=False)
    monkeypatch.setattr(scheduler, "in_venster", lambda nu=None: False)
    res = scheduler._run_cycle("handmatig")
    assert not res["afgebroken"] and res["runs"] == 4 and res["findings"] == 4
    assert {(t, e) for t, e, _ in cyclus.gestart} == {
        (1, "EXP-ro"), (4, "EXP-ro"), (4, "EXP-in"), (4, "EXP-ex")}
    assert {m for _, _, m in cyclus.gestart} == {None}


@pytest.mark.parametrize("maxd, verwacht", [
    ("read-only", {"EXP-ro"}),
    ("intrusive", {"EXP-ro", "EXP-in"}),
    (None, {"EXP-ro"}),  # niets ingevuld = read-only
])
def test_maximum_van_de_opdracht(cyclus, maxd, verwacht):
    cyclus.opdracht = dict(cyclus.opdracht, max_destructiveness=maxd)
    scheduler._run_cycle("auto")
    assert {e for _, e, _ in cyclus.gestart} == verwacht


def test_buiten_venster_tijdens_cyclus(cyclus, monkeypatch):
    monkeypatch.setattr(scheduler, "in_venster", lambda nu=None: len(cyclus.gestart) < 2)
    res = scheduler._run_cycle("auto")
    assert res == {"afgebroken": True, "runs": 2}


def test_ai_en_opruimen_mogen_falen(cyclus, monkeypatch):
    def boem():
        raise RuntimeError("stuk")
    monkeypatch.setattr(scheduler.ai, "beoordeel_onbeoordeeld", boem)
    monkeypatch.setattr(scheduler.cleanup, "ruim_verlaten_snapshots", boem)
    assert scheduler._run_cycle("auto")["afgebroken"] is False


# ---------------------------------------------------------------- lus
def test_lus_start_hooguit_een_keer_en_niet_met_noodrem(monkeypatch):
    gestart = []
    monkeypatch.setattr(scheduler, "run_cycle", lambda trigger, **_k: gestart.append(trigger))
    monkeypatch.setattr(scheduler, "mag_cyclus_starten", lambda nu: True)
    monkeypatch.setattr(config, "SCHEDULER_POLL_SECONDS", 0)

    def draai(rondes, **zet):
        for k, v in zet.items():
            monkeypatch.setattr(scheduler, k, v)
        teller = iter(range(rondes))
        monkeypatch.setattr(scheduler._stop, "is_set", lambda: next(teller, None) is None)
        monkeypatch.setattr(scheduler._stop, "wait", lambda s: None)
        scheduler._loop()

    draai(3, killswitch_actief=lambda: True, _al_gedraaid_dit_uur=lambda nu: False)
    assert gestart == []
    draai(3, killswitch_actief=lambda: False, _al_gedraaid_dit_uur=lambda nu: True)
    assert gestart == []
    draai(1, killswitch_actief=lambda: False, _al_gedraaid_dit_uur=lambda nu: False)
    assert gestart == ["auto"]

    # Een fout in een cyclus doodt de lus niet.
    def boem(trigger):
        raise RuntimeError("cyclus stuk")
    draai(2, run_cycle=boem)


def test_start_doet_niets_als_scheduler_uit(monkeypatch):
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", False)
    monkeypatch.setattr(scheduler, "_thread", None)
    scheduler.start()
    assert scheduler._thread is None


# ---------------------------------------------------------------- met DB
@db_nodig
def test_ui_noodrem_en_logboek(monkeypatch, tmp_path):
    from backend import db
    monkeypatch.setattr(config, "SCHEDULER_KILLSWITCH_FILE", str(tmp_path / "geen"))
    try:
        scheduler.set_killswitch(True, door="ui:test")
        assert scheduler.killswitch_actief() is True
        rij = db.query("SELECT changed_by FROM scheduler_control WHERE id = 1")[0]
        assert rij["changed_by"] == "ui:test"
        assert db.query("SELECT 1 FROM action_log WHERE actie = 'scheduler.killswitch' "
                        "AND resultaat = 'AAN' ORDER BY id DESC LIMIT 1")
    finally:
        scheduler.set_killswitch(False, door="ui:test")
    assert scheduler.killswitch_actief() is False


@db_nodig
def test_al_gedraaid_dit_uur(monkeypatch):
    from backend import db
    nu = datetime.now(timezone.utc)
    db.execute("DELETE FROM scheduler_log WHERE trigger = 'auto' AND started_at >= %s RETURNING id",
               (nu.replace(minute=0, second=0, microsecond=0),))
    assert scheduler._al_gedraaid_dit_uur(nu) is False
    db.execute("INSERT INTO scheduler_log (trigger) VALUES ('handmatig') RETURNING id")
    assert scheduler._al_gedraaid_dit_uur(nu) is False  # handmatig telt niet mee
    db.execute("INSERT INTO scheduler_log (trigger) VALUES ('auto') RETURNING id")
    assert scheduler._al_gedraaid_dit_uur(nu) is True
