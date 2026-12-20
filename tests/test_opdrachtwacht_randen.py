# =============================================================================
# tests/test_opdrachtwacht_randen.py  -  Opdrachtwacht op de randen (backlog R7)
# =============================================================================
# WAT:   (1) een venster_eind of 'nu' zonder tijdzone geldt als UTC (geen TypeError);
#        (2) een absurd grote waarschuwingstermijn crasht niet;
#        (3) hetzelfde einde in een andere tijdzone geeft dezelfde sleutel: geen
#            tweede melding;
#        (4) twee controles tegelijk (twee workers): wie het slot niet krijgt, meldt
#            niets. Met test-DB: het echte advisory lock.
# WAAROM: een naïeve tijd liet de melding nooit komen; twee controles in hetzelfde
#        uur stuurden elk een melding.
# =============================================================================
import os
import threading
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from backend import opdrachtwacht as W
from backend.config import config

NU = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("eind, nu, verwacht", [
    (datetime(2026, 12, 2, 13, 0), NU, "bijna-einde"),                       # eind naïef
    (NU + timedelta(hours=1), datetime(2026, 12, 2, 12, 0), "bijna-einde"),  # nu naïef
    (datetime(2026, 12, 2, 11, 0), datetime(2026, 12, 2, 12, 0), "verlopen"),
])
def test_naieve_tijden(monkeypatch, eind, nu, verwacht):
    monkeypatch.setattr(config, "OPDRACHT_WAARSCHUW_UUR", 24)
    assert W.soort({"actief": True, "venster_eind": eind}, nu) == verwacht


def test_enorme_waarschuwing(monkeypatch):
    monkeypatch.setattr(config, "OPDRACHT_WAARSCHUW_UUR", 10 ** 15)
    assert W.soort({"actief": True, "venster_eind": NU + timedelta(days=3000)}, NU) == "bijna-einde"


@pytest.fixture
def nep(monkeypatch):
    events, verstuurd = [], []
    e = {"id": 7, "actief": True, "venster_eind": NU + timedelta(hours=2)}
    monkeypatch.setattr(config, "OPDRACHT_WAARSCHUW_UUR", 24)
    monkeypatch.setattr(W.engagements, "actief", lambda: e)
    monkeypatch.setattr(W.engagements, "_event", lambda eid, actie, details, door: events.append((actie, details)))
    monkeypatch.setattr(W, "_al_gemeld", lambda eid, actie, sleutel: any(
        a == actie and sleutel in d for a, d in events))
    monkeypatch.setattr(W.ntfy, "enabled", lambda: True)
    monkeypatch.setattr(W.ntfy, "verstuur", lambda t, x, **k: verstuurd.append(t))
    monkeypatch.setattr(W, "_slot", lambda: nullcontext(True))
    return e, events, verstuurd


def test_zelfde_einde_andere_tijdzone(nep):
    e, events, verstuurd = nep
    assert W.controleer(NU) == "bijna-einde"
    e["venster_eind"] = e["venster_eind"].astimezone(ZoneInfo("Europe/Brussels"))
    assert W.controleer(NU) is None and len(verstuurd) == 1
    assert "einde=2026-12-02T14:00:00+00:00" in events[0][1]


def test_geen_slot_geen_melding(nep, monkeypatch):
    _, events, verstuurd = nep
    monkeypatch.setattr(W, "_slot", lambda: nullcontext(False))
    assert W.controleer(NU) is None and verstuurd == [] and events == []


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                    reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
def test_echt_slot_een_tegelijk():
    binnen, uit = threading.Event(), []

    def eerste():
        with W._slot() as mag:
            uit.append(("eerste", mag))
            binnen.set()
            threading.Event().wait(0.5)
    t = threading.Thread(target=eerste)
    t.start()
    binnen.wait(5)
    with W._slot() as mag:
        uit.append(("tweede", mag))
    t.join()
    with W._slot() as mag:
        uit.append(("derde", mag))
    assert uit == [("eerste", True), ("tweede", False), ("derde", True)]
