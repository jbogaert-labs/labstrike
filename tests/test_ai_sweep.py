# =============================================================================
# tests/test_ai_sweep.py  -  AI-beoordeling per run en de periodieke sweep (H6)
# =============================================================================
# WAT:   aanvulling op test_ai_client.py (Ollama-client, backoff-teller), zonder
#        Ollama en zonder DB:
#        (1) beoordeel_run: AI uit of sweep gepauzeerd = Ollama niet aanspreken;
#            vroeg stoppen bij een connectie- of configfout of na N fouten op rij;
#            run-oordeel = zwaarste oordeel + hoogste score, en geen UPDATE als
#            niets lukte;
#        (2) werk_run_oordelen_bij is niet-fataal; de async-start weigert een
#            tweede sweep;
#        (3) de periodieke lus: wachttijd volgt de backoff, een crash in één ronde
#            telt als mislukte sweep en doodt de lus niet; start enkel met AI aan en
#            interval > 0, een te laag interval wordt opgehoogd, nooit twee threads.
# WAAROM: de AI-sweep overbelastte op 24-11 Ollama (CPU vol bij een stukke GPU).
#        Deze randen bepalen of dat terugkomt. ai.py stond op 76 %.
# =============================================================================
import threading
from datetime import timedelta

import pytest

from backend import ai
from backend.config import config


@pytest.fixture(autouse=True)
def schoon(monkeypatch):
    """Backoff-toestand per test vers, en daarna terug zoals ervoor."""
    oud = dict(ai._backoff)
    ai._backoff.update(fouten_op_rij=0, volgende_poging=None, gepauzeerd=False, pauze_reden=None)
    monkeypatch.setattr(config, "AI_ENABLED", True)
    monkeypatch.setattr(config, "OLLAMA_URL", "http://ollama.test:11434")
    yield
    ai._backoff.clear()
    ai._backoff.update(oud)


@pytest.fixture
def nep_db(monkeypatch):
    rijen = [{"id": f"F-{i}"} for i in range(6)]
    updates = []
    monkeypatch.setattr(ai.db, "query", lambda sql, p=(): rijen)
    monkeypatch.setattr(ai.db, "execute", lambda sql, p=(): updates.append(p))
    return rijen, updates


def _uitkomsten(monkeypatch, lijst):
    gevraagd = []
    it = iter(lijst)

    def beoordeel(f):
        gevraagd.append(f["id"])
        return next(it)
    monkeypatch.setattr(ai, "beoordeel_finding", beoordeel)
    return gevraagd


# ---------------------------------------------------------------- (1) per run
def test_ai_uit_of_gepauzeerd_spreekt_ollama_niet_aan(monkeypatch, nep_db):
    gevraagd = _uitkomsten(monkeypatch, [])
    monkeypatch.setattr(config, "AI_ENABLED", False)
    assert ai.beoordeel_run(1)["ok"] is False
    monkeypatch.setattr(config, "AI_ENABLED", True)
    ai._backoff["gepauzeerd"] = True
    assert "gepauzeerd" in ai.beoordeel_run(1)["reden"]
    assert gevraagd == []


def test_run_oordeel_is_het_zwaarste(monkeypatch, nep_db):
    _, updates = nep_db
    _uitkomsten(monkeypatch, [
        {"ok": True, "oordeel": "niet-kwetsbaar", "score": 1.0},
        {"ok": True, "oordeel": "kwetsbaar", "score": 6.5},
        {"ok": False, "fout": "onparseerbaar"},
        {"ok": True, "oordeel": "onzeker", "score": 8.0},
        {"ok": True, "oordeel": "niet-kwetsbaar", "score": None},
        {"ok": True, "oordeel": "niet-kwetsbaar", "score": 0.0},
    ])
    uit = ai.beoordeel_run(42)
    assert uit["run_oordeel"] == "kwetsbaar" and uit["run_score"] == 8.0 and uit["beoordeeld"] == 6
    assert updates == [("kwetsbaar", 8.0, 42)]


@pytest.mark.parametrize("fout", [{"connectie_fout": True}, {"config_fout": True}])
def test_stopt_meteen_bij_connectie_of_configfout(monkeypatch, nep_db, fout):
    _, updates = nep_db
    gevraagd = _uitkomsten(monkeypatch, [{"ok": False, "fout": "x", **fout}] * 6)
    uit = ai.beoordeel_run(7)
    assert gevraagd == ["F-0"] and uit["run_oordeel"] == "nog-niet-beoordeeld"
    assert updates == []                       # niets gelukt: run niet aanraken


def test_stopt_na_n_fouten_op_rij(monkeypatch, nep_db):
    monkeypatch.setattr(config, "AI_SWEEP_MAX_FOUTEN_PER_RONDE", 2)
    gevraagd = _uitkomsten(monkeypatch, [
        {"ok": False, "fout": "a"}, {"ok": True, "oordeel": "onzeker", "score": 3.0},
        {"ok": False, "fout": "b"}, {"ok": False, "fout": "c"}, {"ok": True, "oordeel": "kwetsbaar"}])
    uit = ai.beoordeel_run(7, finding_ids=["F-0"])
    # Na een geslaagde telt de teller opnieuw; stop bij 2 op rij (F-3).
    assert gevraagd == ["F-0", "F-1", "F-2", "F-3"]
    # Er is nog iets zonder oordeel: de run blijft staan tot de sweep de rest deed.
    assert uit["run_oordeel"] == "nog-niet-beoordeeld"


def test_enkel_nieuwe_en_gewijzigde_gaan_naar_het_taalmodel(monkeypatch, nep_db):
    rijen, updates = nep_db
    for f in rijen:
        f.update(ai_oordeel="niet-kwetsbaar", ai_score=1.0)
    rijen[1]["ai_oordeel"] = "nog-niet-beoordeeld"
    gevraagd = _uitkomsten(monkeypatch, [{"ok": True, "oordeel": "onzeker", "score": 4.0},
                                         {"ok": True, "oordeel": "niet-kwetsbaar", "score": 1.0}])
    uit = ai.beoordeel_run(8, ["x"], opnieuw={"F-3"})
    assert gevraagd == ["F-1", "F-3"] and uit["run_oordeel"] == "onzeker" and updates == [("onzeker", 4.0, 8)]
    # Niets te vragen: geen aanroep, ook niet met een gepauzeerde sweep, wel een run-oordeel.
    rijen[1]["ai_oordeel"] = "kwetsbaar"
    ai._backoff["gepauzeerd"] = True
    gevraagd = _uitkomsten(monkeypatch, [])
    assert ai.beoordeel_run(9, ["x"], opnieuw=set())["run_oordeel"] == "kwetsbaar" and gevraagd == []


# ---------------------------------------------------------------- (2) randen
def test_run_oordelen_bijwerken_niet_fataal(monkeypatch):
    def boem(*a):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(ai.db, "execute", boem)
    assert ai.werk_run_oordelen_bij() == 0
    monkeypatch.setattr(ai.db, "execute", lambda sql: {"n": 3})
    assert ai.werk_run_oordelen_bij() == 3


def test_async_weigert_tweede_sweep(monkeypatch):
    gestart = threading.Event()
    gezien = []

    def sweep(max_aantal, handmatig=False):
        gezien.append((max_aantal, handmatig))
        gestart.set()
    monkeypatch.setattr(ai, "beoordeel_onbeoordeeld", sweep)
    assert ai._sweep_bezig.acquire(blocking=False)
    try:
        assert ai.beoordeel_onbeoordeeld_async()["ok"] is False
    finally:
        ai._sweep_bezig.release()
    assert ai.beoordeel_onbeoordeeld_async(7) == {"ok": True, "gestart": True}
    assert gestart.wait(2) and gezien == [(7, True)]   # de UI-knop is handmatig


# ---------------------------------------------------------------- (3) lus
def test_wachttijd_volgt_backoff():
    assert ai._wacht_seconden(15) == 900
    ai._backoff["volgende_poging"] = ai._nu() + timedelta(minutes=60)
    assert 3500 < ai._wacht_seconden(15) <= 3600
    ai._backoff["volgende_poging"] = ai._nu() - timedelta(minutes=5)   # al voorbij
    assert ai._wacht_seconden(15) == 900


def test_crash_in_ronde_telt_als_fout_en_lus_leeft(monkeypatch):
    rondes = iter([RuntimeError("DB weg"), {"ok": True}])

    def sweep():
        u = next(rondes)
        if isinstance(u, Exception):
            raise u
        return u
    monkeypatch.setattr(ai, "beoordeel_onbeoordeeld", sweep)
    uitkomsten = []
    monkeypatch.setattr(ai, "_registreer_uitkomst", uitkomsten.append)
    teller = iter([False, False, True])               # twee rondes, dan stop
    monkeypatch.setattr(ai._periodiek_stop, "wait", lambda s: next(teller))
    ai._periodieke_sweep_loop(15)
    assert len(uitkomsten) == 1 and "DB weg" in uitkomsten[0]["reden"]


def test_start_enkel_als_aan_en_nooit_dubbel(monkeypatch):
    gestart = []

    class NepThread:
        def __init__(self, target, args, name, daemon):
            self.args = args
            gestart.append(self)

        def start(self):
            pass

        def is_alive(self):
            return True
    monkeypatch.setattr(ai.threading, "Thread", NepThread)
    monkeypatch.setattr(ai, "_periodiek_thread", None)
    monkeypatch.setattr(config, "AI_SWEEP_INTERVAL_MIN", 0)
    ai.start_periodieke_sweep()
    monkeypatch.setattr(config, "AI_SWEEP_INTERVAL_MIN", 15)
    monkeypatch.setattr(config, "AI_ENABLED", False)
    ai.start_periodieke_sweep()
    assert gestart == []
    monkeypatch.setattr(config, "AI_ENABLED", True)
    monkeypatch.setattr(config, "AI_SWEEP_INTERVAL_MIN", 2)     # te laag
    ai.start_periodieke_sweep()
    ai.start_periodieke_sweep()                                 # tweede keer: niets
    assert len(gestart) == 1 and gestart[0].args == (5,)
    ai.stop_periodieke_sweep()
    assert ai._periodiek_stop.is_set()
    ai._periodiek_stop.clear()
