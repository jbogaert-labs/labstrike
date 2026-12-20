# =============================================================================
# tests/test_opdrachtvenster_randen.py  -  Opdrachtvenster-randen (backlog P6)
# =============================================================================
# WAT:   zonder DB (opslaan stopt vóór de database bij foute invoer):
#        (1) dagvenster met begin = einde wordt geweigerd bij opslaan, en een oud
#            leeg venster toont "dagvenster is leeg" i.p.v. een opening die nooit komt;
#        (2) een tijd met tijdzone ('08:00+05:00') wordt geweigerd i.p.v. stil 08:00;
#        (3) venster over middernacht, einde vóór begin, einde = begin van het
#            tijdvenster, geen venster: de poort en nu_open zijn het eens.
# WAAROM: het venster is een harde poort (waarom_niet). Wat /opdrachten toont, moet
#        kloppen met wat de poort doet.
# =============================================================================
from datetime import datetime, time, timezone

import pytest

from backend import engagements

BE = engagements._BE_TZ
BASIS = {"naam": "p6", "scope_subnets": "10.0.250.0/24"}
OPEN = {"actief": True, "eigen_omgeving": True, "toestemming_notitie": "eigen homelab"}


def _utc(j, m, d, u, mi=0):
    """Brusselse tijd -> UTC (zoals de poort ermee rekent)."""
    return datetime(j, m, d, u, mi, tzinfo=BE).astimezone(timezone.utc)


@pytest.fixture
def geen_db(monkeypatch):
    from backend import db
    monkeypatch.setattr(db, "execute", lambda *a, **k: pytest.fail("geen DB-schrijf verwacht"))
    monkeypatch.setattr(db, "query", lambda *a, **k: pytest.fail("geen DB-vraag verwacht"))


@pytest.mark.parametrize("velden, melding", [
    ({"dag_start": "08:00", "dag_eind": "08:00"}, "gelijk"),
    ({"dag_start": "08:00:00", "dag_eind": "08:00"}, "gelijk"),
    ({"dag_start": "08:00+05:00", "dag_eind": "17:00"}, "tijdzone"),
    ({"dag_start": "08:00", "dag_eind": "17:00Z"}, "tijdzone"),
    ({"dag_start": "08:00"}, "volledig"),
    ({"venster_start": "2026-12-02T09:00", "venster_eind": "2026-12-01T09:00"}, "vóór het begin"),
    ({"venster_start": "2026-12-01T09:00", "venster_eind": "2026-12-01T09:00"}, "vóór het begin"),
])
def test_opslaan_weigert(geen_db, velden, melding):
    with pytest.raises(ValueError, match=melding):
        engagements.opslaan({**BASIS, **velden})


def test_oud_leeg_dagvenster_belooft_niets():
    e = {**OPEN, "dag_start": time(8), "dag_eind": time(8)}
    nu = _utc(2026, 12, 1, 7, 30)
    assert engagements.nu_open(e, nu) == {"open": False, "reden": "dagvenster is leeg (begin = einde)",
                                          "opent_om": None}
    # en de poort laat ook op het "openingsuur" niets door
    assert not engagements.in_dagvenster(e, _utc(2026, 12, 1, 8, 0))


@pytest.mark.parametrize("u, mi, open_", [(21, 59, False), (22, 0, True), (23, 59, True),
                                          (0, 0, True), (5, 59, True), (6, 0, False), (12, 0, False)])
def test_venster_over_middernacht(u, mi, open_):
    e = {**OPEN, "dag_start": time(22), "dag_eind": time(6)}
    nu = _utc(2026, 12, 1, u, mi)
    assert engagements.in_dagvenster(e, nu) is open_
    assert engagements.nu_open(e, nu)["open"] is open_


def test_nu_open_buiten_middernachtvenster_opent_om_22u():
    e = {**OPEN, "dag_start": time(22), "dag_eind": time(6)}
    r = engagements.nu_open(e, _utc(2026, 12, 1, 12, 0))
    assert r["opent_om"] == _utc(2026, 12, 1, 22, 0)


def test_geen_venster_altijd_open():
    e = dict(OPEN)
    assert engagements.in_dagvenster(e, _utc(2026, 12, 1, 3, 0))
    assert engagements.nu_open(e, _utc(2026, 12, 1, 3, 0))["open"]


def test_einde_tijdvenster_is_exclusief_voor_poort_en_weergave():
    eind = _utc(2026, 12, 1, 17, 0)
    e = {**OPEN, "venster_eind": eind, "id": 1, "naam": "p6"}
    assert engagements.nu_open(e, eind)["open"] is False
    assert "verlopen" in engagements.waarom_niet(e, {"engagement_id": 1, "ip": "10.0.250.1"},
                                                 "read-only", nu=eind)
