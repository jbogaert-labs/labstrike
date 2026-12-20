# =============================================================================
# tests/test_scheduler_cyclus.py  -  De schillen rond één cyclus + start/stop (I5)
# =============================================================================
# WAT:   aanvulling op test_scheduler_poort.py (kill-switch, VLAN, max, lus):
#        (1) run_cycle logt begin en einde in het actielogboek; een autonome cyclus
#            heeft actor 'scheduler', een handmatige houdt de actor van de klik; een
#            afgebroken cyclus zegt waarom; een crash logt 'FOUT' en gaat door naar
#            de aanroeper (de lus vangt hem);
#        (2) de cyclus draait binnen één ntfy-bundel;
#        (3) de samenvatting in scheduler_log noemt de reden van afbreken;
#        (4) start: uit = geen thread, aan = één thread, ook bij twee keer starten.
# WAAROM: het logboek moet tonen welke aanvallen bij welke cyclus horen en wie ze
#        startte. scheduler.py stond op 83 %.
# =============================================================================
from contextlib import contextmanager

import pytest

from backend import actielog, rundiff, scheduler
from backend.config import config


@pytest.fixture
def log(monkeypatch):
    regels = []
    monkeypatch.setattr(actielog, "log_actie",
                        lambda actie, **k: regels.append((actie, actielog.huidige_actor(), k)))
    return regels


# ---------------------------------------------------------------- (1) logboek
def test_auto_cyclus_logt_als_scheduler(log, monkeypatch):
    monkeypatch.setattr(scheduler, "_run_cycle_gebundeld", lambda t: {"afgebroken": False, "runs": 2})
    with actielog.als_actor("ui:jonas"):
        assert scheduler.run_cycle("auto")["runs"] == 2
    assert [(a, wie) for a, wie, _ in log] == [("scheduler.cyclus_start", "scheduler"),
                                               ("scheduler.cyclus_einde", "scheduler")]
    assert log[0][2]["resultaat"] == "trigger=auto" and log[1][2]["resultaat"] == "klaar"


def test_handmatige_cyclus_houdt_de_klikker(log, monkeypatch):
    monkeypatch.setattr(scheduler, "_run_cycle_gebundeld",
                        lambda t: {"afgebroken": True, "reden": "kill-switch"})
    with actielog.als_actor("ui:jonas"):
        scheduler.run_cycle("handmatig")
    assert {wie for _, wie, _ in log} == {"ui:jonas"}
    assert log[1][2]["resultaat"] == "afgebroken (kill-switch)"


def test_crash_logt_fout_en_gaat_door(log, monkeypatch):
    def boem(t):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(scheduler, "_run_cycle_gebundeld", boem)
    with pytest.raises(RuntimeError):
        scheduler.run_cycle("auto")
    assert log[-1][0] == "scheduler.cyclus_einde" and log[-1][2]["resultaat"] == "FOUT: DB weg"


# ---------------------------------------------------------------- (2) bundel
def test_cyclus_binnen_een_bundel(monkeypatch):
    volgorde = []

    @contextmanager
    def bundel():
        volgorde.append("open")
        yield
        volgorde.append("dicht")
    monkeypatch.setattr(rundiff, "gebundeld", bundel)
    monkeypatch.setattr(scheduler, "_run_cycle", lambda t: volgorde.append(t) or {"runs": 0})
    scheduler._run_cycle_gebundeld("auto")
    assert volgorde == ["open", "auto", "dicht"]


# ---------------------------------------------------------------- (3) samenvatting
def test_samenvatting_noemt_reden(monkeypatch):
    gezet = []
    monkeypatch.setattr(scheduler.db, "execute", lambda sql, p: gezet.append(p))
    scheduler._sluit_log(7, 3, 5, 1, afgebroken=True, reden="venster dicht")
    scheduler._sluit_log(8, 0, 0, 0)
    assert gezet == [("3 runs, 5 bevindingen, 1 opgelost (afgebroken: venster dicht)", 7),
                     ("0 runs, 0 bevindingen, 0 opgelost", 8)]


# ---------------------------------------------------------------- (4) start
def test_start_uit_aan_en_nooit_dubbel(monkeypatch):
    gestart = []

    class NepThread:
        def __init__(self, target, name, daemon):
            gestart.append(name)

        def start(self):
            pass

        def is_alive(self):
            return True
    monkeypatch.setattr(scheduler.threading, "Thread", NepThread)
    monkeypatch.setattr(scheduler, "_thread", None)
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)   # waarschuwing-pad
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", False)
    scheduler.start()
    assert gestart == []
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", True)
    scheduler.start()
    scheduler.start()
    assert gestart == ["orchestrator-scheduler"]
    scheduler.stop()
    assert scheduler._stop.is_set()
    scheduler._stop.clear()
