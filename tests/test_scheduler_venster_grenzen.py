# =============================================================================
# tests/test_scheduler_venster_grenzen.py  -  Scheduler-venster op de grenzen (Q8)
# =============================================================================
# WAT:   (1) :44:59 dicht, :45:00 open, :59:59 open met <1 s rest, :00:00 dicht;
#        (2) middernacht (UTC en Brussel) gedraagt zich als elk ander uur;
#        (3) de nacht van de wintertijd: 02:50 Brussel komt twee keer voor, maar zijn
#            twee verschillende UTC-uren, dus twee aparte "dit uur al gedraaid"-grenzen;
#        (4) tijd zonder tijdzone = UTC; een andere tijdzone wordt omgerekend;
#        (5) een onzinnig venster (einde > 60, begin >= einde, negatief) = dicht.
# WAAROM: einde=70 gaf 10 minuten te veel rest (run liep tot in het media-blok);
#        :59:59.5 gaf nog 1 s; een Brusselse tijd in het dubbele uur gaf het verkeerde
#        uurbegin.
# =============================================================================
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from backend import scheduler as S

BE = ZoneInfo("Europe/Brussels")
U = timezone.utc


@pytest.fixture(autouse=True)
def standaard(monkeypatch):
    monkeypatch.setattr(S.config, "SCHEDULER_WINDOW_START_MIN", 45)
    monkeypatch.setattr(S.config, "SCHEDULER_WINDOW_END_MIN", 60)
    monkeypatch.setattr(S.config, "SCHEDULER_LAATSTE_START_MIN", 50)


@pytest.mark.parametrize("t, open_, rest, start", [
    (datetime(2026, 12, 1, 9, 44, 59, tzinfo=U), False, 0, False),
    (datetime(2026, 12, 1, 9, 45, 0, tzinfo=U), True, 900, True),
    (datetime(2026, 12, 1, 9, 49, 59, tzinfo=U), True, 601, True),
    (datetime(2026, 12, 1, 9, 50, 0, tzinfo=U), True, 600, False),
    (datetime(2026, 12, 1, 9, 59, 59, tzinfo=U), True, 1, False),
    (datetime(2026, 12, 1, 9, 59, 59, 500_000, tzinfo=U), True, 0, False),
    (datetime(2026, 12, 1, 10, 0, 0, tzinfo=U), False, 0, False),
    (datetime(2026, 12, 1, 23, 59, 30, tzinfo=U), True, 30, False),     # middernacht UTC
    (datetime(2026, 12, 2, 0, 0, 0, tzinfo=U), False, 0, False),
    (datetime(2026, 12, 1, 23, 46, 0, tzinfo=BE), True, 840, True),     # middernacht Brussel
    (datetime(2026, 12, 1, 9, 46, 0), True, 840, True),                  # zonder tijdzone = UTC
    (datetime(2026, 12, 1, 9, 16, 0, tzinfo=ZoneInfo("Asia/Kolkata")), True, 840, True),  # +05:30
])
def test_grenzen(t, open_, rest, start):
    assert S.in_venster(t) is open_
    assert S.rest_seconden(t) == rest
    assert S.mag_cyclus_starten(t) is start


@pytest.mark.parametrize("b, e", [(45, 70), (50, 45), (45, 45), (-5, 10), (45, 61)])
def test_onzinnig_venster_is_dicht(monkeypatch, b, e):
    monkeypatch.setattr(S.config, "SCHEDULER_WINDOW_START_MIN", b)
    monkeypatch.setattr(S.config, "SCHEDULER_WINDOW_END_MIN", e)
    for m in range(0, 60, 5):
        t = datetime(2026, 12, 1, 9, m, 0, tzinfo=U)
        assert not S.in_venster(t) and S.rest_seconden(t) == 0 and not S.mag_cyclus_starten(t)


def test_wintertijd_twee_aparte_uren(monkeypatch):
    # 25-10-2026: 03:00 CEST -> 02:00 CET; 02:50 Brussel bestaat twee keer.
    eerste = datetime(2026, 10, 25, 2, 50, tzinfo=BE, fold=0)
    tweede = datetime(2026, 10, 25, 2, 50, tzinfo=BE, fold=1)
    assert tweede.astimezone(U) - eerste.astimezone(U) == timedelta(hours=1)
    gevraagd = []
    monkeypatch.setattr(S.db, "query", lambda sql, p=(): gevraagd.append(p[0]) or [])
    for t in (eerste, tweede):
        assert S.in_venster(t) and not S._al_gedraaid_dit_uur(t)
    assert gevraagd == [datetime(2026, 10, 25, 0, 0, tzinfo=U), datetime(2026, 10, 25, 1, 0, tzinfo=U)]
    assert all(g.tzinfo is U for g in gevraagd)


def test_zomertijd_overgang(monkeypatch):
    # 29-03-2026: 02:00 CET -> 03:00 CEST; het venster blijft gewoon in UTC-minuten.
    t = datetime(2026, 3, 29, 1, 50, tzinfo=U)
    assert S.in_venster(t) and S.rest_seconden(t) == 600
