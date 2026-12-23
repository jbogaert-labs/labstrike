# =============================================================================
# tests/test_cyclus_beurten.py  -  Aanvalscyclus en lichte scans om de beurt
# =============================================================================
# WAT:   (1) een lichte ronde die het slot heeft, stopt na de lopende scan zodra de cyclus
#            wacht; de cyclus start daarna in hetzelfde venster, nooit tegelijk;
#        (2) een scan die tot voorbij het startvenster loopt, kost hooguit één cyclus: het
#            volgende uur gaat de cyclus eerst;
#        (3) draaide de cyclus vorig uur en kwam er sindsdien geen lichte scan aan bod,
#            dan mogen de lichte scans eerst;
#        (4) vóór het startvenster van de cyclus loopt een lichte scan er niet in;
#        (5) overgeslagen cycli worden geteld, gemeld op het dashboard en gewist zodra er
#            weer een cyclus start.
# WAAROM: beide lussen kijken elke minuut naar hetzelfde slot; wie het eerst keek, hield
#        het voor het hele venster, elk uur opnieuw.
# VEILIG: geen scan of aanval; scan_doel en de cyclus zelf zijn nepfuncties.
# =============================================================================
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from backend import lichtescans as ls, scheduler

config = scheduler.config
NU = datetime(2026, 12, 20, 16, 45, 10, tzinfo=timezone.utc)
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


class _Leeft:
    @staticmethod
    def is_alive():
        return True


@pytest.fixture
def w(monkeypatch, tmp_path):
    """Nepwereld: w.db = laatste cyclus/lichte scan, w.volgorde = wat er liep."""
    class W:
        laatste_cyclus = None
        laatste_licht = None
        volgorde: list = []
        duur = 0.05
        doelen = 4
        overgeslagen = 0
        tegelijk = False
        bezig = threading.Lock()
    s = W()
    s.volgorde = []

    def query(sql, params=()):
        if "max(started_at)" in sql:
            return [{"t": s.laatste_cyclus}]
        if "FROM lichte_scans" in sql:
            return [{"x": 1}] if s.laatste_licht and s.laatste_licht >= params[0] else []
        if "FROM scheduler_log" in sql:
            return [{"x": 1}] if s.laatste_cyclus and s.laatste_cyclus >= params[0] else []
        return []

    def execute(sql, params=()):
        if "overgeslagen + 1" in sql:
            s.overgeslagen += 1
        elif "overgeslagen = 0" in sql:
            s.overgeslagen = 0

    def werk(naam, duur):
        s.tegelijk |= not s.bezig.acquire(blocking=False)
        s.volgorde.append(naam)
        time.sleep(duur)
        s.bezig.release()

    def scan(soort, doel, **k):
        s.laatste_licht = datetime.now(timezone.utc)
        werk(doel["naam"], s.duur)
        return {"status": "klaar", "bevindingen": []}

    def cyclus(trigger):
        werk("cyclus", 0.05)
        return {"afgebroken": False}
    monkeypatch.setattr(scheduler.db, "query", query)
    monkeypatch.setattr(scheduler.db, "execute", execute)
    monkeypatch.setattr(scheduler, "_run_cycle_met_log", cyclus)
    monkeypatch.setattr(scheduler.actielog, "log_actie", lambda *a, **k: None)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler, "mag_cyclus_starten", lambda nu=None: True)
    monkeypatch.setattr(scheduler, "_WACHT_STAP_SEC", 0.01)
    monkeypatch.setattr(scheduler, "_thread", _Leeft)
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", True)
    monkeypatch.setattr(config, "LICHTE_SCANS_ENABLED", True)
    monkeypatch.setattr(config, "LICHTE_SCANS_MODULES", ["web"])
    monkeypatch.setattr(config, "LICHTE_SCANS_VENSTERS", "45-60")
    monkeypatch.setattr(ls, "_thread", _Leeft)
    monkeypatch.setattr(ls, "_ruim_wezen_op", lambda: None)
    monkeypatch.setattr(ls, "_meld", lambda *a: None)
    monkeypatch.setattr(ls, "doelen", lambda soort: [
        {"sleutel": f"web:{i}", "naam": f"licht{i}"} for i in range(s.doelen)] if soort == "web" else [])
    monkeypatch.setattr(ls, "achterstallig", lambda *a: True)
    monkeypatch.setattr(ls, "scan_doel", scan)
    scheduler._stop.clear()
    scheduler._cyclus_wacht.clear()
    yield s
    assert not scheduler._cyclus_slot.locked() and not scheduler._cyclus_wacht.is_set()
    assert not s.tegelijk


def test_cyclus_wacht_en_start_in_hetzelfde_venster(w, monkeypatch):
    monkeypatch.setattr(ls, "mag_nu_starten", lambda nu=None: True)
    monkeypatch.setattr(ls, "rest_seconden", lambda nu=None: 900)
    # De lichte ronde is net iets eerder (tot de cyclus wacht is er geen grens).
    echt = scheduler.licht_ruimte
    monkeypatch.setattr(scheduler, "licht_ruimte", lambda nu=None: 0 if scheduler._cyclus_wacht.is_set() else None)
    w.duur = 0.2
    t = threading.Thread(target=ls.ronde)
    t.start()
    while not w.volgorde:
        time.sleep(0.005)
    scheduler._autonome_cyclus()
    t.join()
    assert w.volgorde == ["licht0", "cyclus"] and w.overgeslagen == 0
    scheduler._cyclus_wacht.set()
    assert echt(NU) == 0
    scheduler._cyclus_wacht.clear()


def test_te_lange_scan_telt_als_overgeslagen(w, monkeypatch):
    eind = time.monotonic() + 0.1
    monkeypatch.setattr(scheduler, "mag_cyclus_starten", lambda nu=None: time.monotonic() < eind)
    for _ in range(2):
        with scheduler._cyclus_slot:
            scheduler._autonome_cyclus()
        eind = time.monotonic() + 0.1
    assert w.overgeslagen == 2 and w.volgorde == []
    monkeypatch.setattr(scheduler, "mag_cyclus_starten", lambda nu=None: True)
    scheduler._autonome_cyclus()
    assert w.volgorde == ["cyclus"] and w.overgeslagen == 0


def test_stop_tijdens_wachten(w, monkeypatch):
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)
    with scheduler._cyclus_slot:
        scheduler._autonome_cyclus()
    assert w.volgorde == [] and w.overgeslagen == 0


@pytest.mark.parametrize("cyclus_uur_geleden, licht_na_cyclus, werk, verwacht", [
    (None, False, 4, False),     # nog nooit een cyclus: de cyclus eerst
    (2, False, 4, False),        # cyclus miste het vorige uur: hij gaat voor
    (1, False, 4, True),         # cyclus liep, lichte scans nog niet: zij eerst
    (1, True, 4, False),         # beide kwamen aan bod: de cyclus eerst
    (1, False, 0, False),        # niets te scannen
])
def test_wie_is_eerst(w, cyclus_uur_geleden, licht_na_cyclus, werk, verwacht):
    w.doelen = werk
    if cyclus_uur_geleden:
        w.laatste_cyclus = NU - timedelta(hours=cyclus_uur_geleden)
    if licht_na_cyclus:
        w.laatste_licht = NU - timedelta(minutes=50)
    assert scheduler.licht_beurt(NU) is verwacht
    assert scheduler.licht_ruimte(NU) == (None if verwacht else 0)


def test_lichte_scan_loopt_niet_in_het_startvenster(w, monkeypatch):
    assert scheduler.licht_ruimte(NU.replace(minute=30, second=0)) == 15 * 60
    assert scheduler.licht_ruimte(NU.replace(minute=52)) is None      # te laat voor een cyclus
    w.laatste_cyclus = NU
    assert scheduler.licht_ruimte(NU + timedelta(minutes=2)) is None  # al gedraaid dit uur
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", False)
    w.laatste_cyclus = None
    assert scheduler.licht_ruimte(NU) is None


def test_ronde_begrenst_de_scan(w, monkeypatch):
    max_sec = []
    monkeypatch.setattr(ls, "scan_doel", lambda s, d, **k: max_sec.append(k["max_sec"]) or
                        {"status": "klaar", "bevindingen": []})
    monkeypatch.setattr(ls, "mag_nu_starten", lambda nu=None: True)
    monkeypatch.setattr(ls, "rest_seconden", lambda nu=None: 900)
    ruimte = iter([None, 600, 100])
    monkeypatch.setattr(scheduler, "licht_ruimte", lambda nu=None: next(ruimte))
    ls.ronde("auto")
    assert max_sec == [900, 600]       # 100 s is te weinig om nog te starten


def test_uren_na_elkaar_komen_beide_aan_bod(w, monkeypatch):
    """Simulatie op de klok: elke lichte scan duurt het hele venster, en een cyclus ook."""
    wie = []
    for uur in range(6):
        nu = NU + timedelta(hours=uur)
        if scheduler.licht_ruimte(nu) == 0:
            wie.append("cyclus")
            w.laatste_cyclus = nu
        else:
            wie.append("licht")
            w.laatste_licht = nu
    assert wie == ["cyclus", "licht", "cyclus", "licht", "cyclus", "licht"]


def test_voorsprong_is_begrensd(w, monkeypatch):
    """Komt de lichte lus toch niet, dan start de cyclus zelf na een poll-tik."""
    monkeypatch.setattr(scheduler, "licht_beurt", lambda nu=None: True)
    monkeypatch.setattr(config, "SCHEDULER_POLL_SECONDS", 0)
    monkeypatch.setattr(scheduler, "_VOORSPRONG_SPELING_SEC", 0.1)
    t0 = time.monotonic()
    scheduler._autonome_cyclus()
    assert w.volgorde == ["cyclus"] and time.monotonic() - t0 >= 0.1


@db_nodig
def test_dashboard_meldt_overgeslagen(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db
    from backend.main import app
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    rij = db.execute("INSERT INTO scheduler_log (trigger, finished_at) VALUES ('auto', now()) RETURNING id")
    try:
        scheduler._noteer_overgeslagen()
        scheduler._noteer_overgeslagen()         # the other node, same hour: counts once
        assert (scheduler.stilval() or {}).get("reden") != "overgeslagen"
        db.execute("UPDATE scheduler_control SET overgeslagen_op = now() - interval '1 hour' WHERE id = 1")
        scheduler._noteer_overgeslagen()
        st = scheduler.stilval()
        assert st["reden"] == "overgeslagen" and st["aantal"] == 2 and st["sinds"]
        c = TestClient(app)
        assert "2 keer na elkaar overgeslagen" in c.get("/").text
        c.cookies.set("taal", "en")
        assert "skipped 2 times in a row" in c.get("/").text
    finally:
        db.execute("UPDATE scheduler_control SET overgeslagen = 0, overgeslagen_sinds = NULL, overgeslagen_op = NULL "
                   "WHERE id = 1")
        db.execute("DELETE FROM scheduler_log WHERE id = %s", (rij["id"],))
