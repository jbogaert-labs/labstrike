# =============================================================================
# tests/test_opdrachtwacht.py  -  Melding als de actieve opdracht afloopt (F7)
# =============================================================================
# WAT:   soort(): grenzen (geen einde, niet actief, net binnen/buiten de
#        waarschuwing, verlopen, 0 = enkel verlopen). Met test-DB: controleer()
#        stuurt per soort en per einddatum precies één melding, bewaart een event
#        (ook zonder ntfy), meldt opnieuw na een verschoven einde, en zet NIETS stop.
# WAAROM: een melding die elk uur opnieuw komt, wordt genegeerd; een die nooit komt,
#        laat een opdracht stil verlopen.
# =============================================================================
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from backend import opdrachtwacht
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
NU = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("e, uur, verwacht", [
    (None, 24, None),
    ({"actief": True, "venster_eind": None}, 24, None),
    ({"actief": False, "venster_eind": NU - timedelta(days=1)}, 24, None),
    ({"actief": True, "venster_eind": NU + timedelta(hours=25)}, 24, None),
    ({"actief": True, "venster_eind": NU + timedelta(hours=24)}, 24, "bijna-einde"),
    ({"actief": True, "venster_eind": NU + timedelta(minutes=5)}, 24, "bijna-einde"),
    ({"actief": True, "venster_eind": NU}, 24, "verlopen"),
    ({"actief": True, "venster_eind": NU + timedelta(hours=2)}, 0, None),
    ({"actief": True, "venster_eind": NU - timedelta(hours=2)}, 0, "verlopen"),
])
def test_soort(monkeypatch, e, uur, verwacht):
    monkeypatch.setattr(config, "OPDRACHT_WAARSCHUW_UUR", uur)
    assert opdrachtwacht.soort(e, NU) == verwacht


@db_nodig
def test_een_melding_per_soort_en_einde(monkeypatch):
    from backend import db, engagements, ntfy
    monkeypatch.setattr(config, "OPDRACHT_WAARSCHUW_UUR", 24)
    meldingen = []
    monkeypatch.setattr(ntfy, "enabled", lambda: True)
    monkeypatch.setattr(ntfy, "verstuur", lambda t, x, **k: meldingen.append((t, k["prioriteit"])))
    nu = datetime.now(timezone.utc)
    eid = db.execute("INSERT INTO engagements (naam, scope_subnets, venster_eind) "
                     "VALUES (%s, ARRAY['10.0.250.0/24'], %s) RETURNING id",
                     (f"F7 {uuid.uuid4().hex[:8]}", nu + timedelta(hours=3)))["id"]
    voor = engagements.actief()

    def zet_actief(i):
        with db.connect() as conn, conn.cursor() as cur:
            cur.execute("UPDATE engagements SET actief = (id = %s)", (i,))
            conn.commit()
    try:
        zet_actief(eid)
        assert opdrachtwacht.controleer(nu) == "bijna-einde"
        assert opdrachtwacht.controleer(nu + timedelta(minutes=60)) is None   # geen herhaling
        assert len(meldingen) == 1 and "eindigt over ~3 u" in meldingen[0][0]

        # Verlopen maar nog actief: één (hogere) melding, en de opdracht blijft actief.
        assert opdrachtwacht.controleer(nu + timedelta(hours=4)) == "verlopen"
        assert opdrachtwacht.controleer(nu + timedelta(hours=5)) is None
        assert meldingen[-1] == (meldingen[-1][0], ntfy.PRIORITEIT_HOOG) and "verlopen" in meldingen[-1][0]
        assert engagements.get(eid)["actief"] is True

        # Einde verschoven: de waarschuwing mag opnieuw komen.
        nieuw_eind = nu + timedelta(days=2)
        db.execute("UPDATE engagements SET venster_eind = %s WHERE id = %s RETURNING id", (nieuw_eind, eid))
        assert opdrachtwacht.controleer(nieuw_eind - timedelta(hours=1)) == "bijna-einde"
        assert len(meldingen) == 3

        # Zonder ntfy: wel een event (geheugen + historiek), geen melding.
        monkeypatch.setattr(ntfy, "enabled", lambda: False)
        assert opdrachtwacht.controleer(nieuw_eind + timedelta(minutes=1)) == "verlopen"
        assert len(meldingen) == 3
        ev = [e for e in engagements.events(eid) if e["actie"].startswith("melding-")]
        assert len(ev) == 4 and ev[0]["door"] == "systeem" and "ntfy=nee" in ev[0]["details"]
    finally:
        zet_actief(voor["id"] if voor else -1)


@db_nodig
def test_geen_actieve_opdracht_geen_melding(monkeypatch):
    from backend import engagements
    monkeypatch.setattr(engagements, "actief", lambda: None)
    assert opdrachtwacht.controleer() is None
