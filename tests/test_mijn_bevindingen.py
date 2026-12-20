# =============================================================================
# tests/test_mijn_bevindingen.py  -  "Mijn bevindingen" (backlog E9)
# =============================================================================
# WAT:   welke namen tellen als "jij" (gebruikersnaam, e-mail, deel vóór de @, naam,
#        actor-vorm), hoofdletterongevoelig; en met test-DB dat /?mijn=1 enkel jouw
#        open bevindingen toont, terwijl tellers en KPI alles blijven tellen.
# WAAROM: eigenaar is vrije tekst; de koppeling moet ruim genoeg zijn om te werken
#        en streng genoeg om geen andermans bevinding te tonen.
# =============================================================================
import os

import pytest

from backend import auth
from backend.config import config

JONAS = {"gebruikersnaam": "jonas", "email": "Jonas.B@voorbeeld.test", "naam": "Jonas B", "sub": "abc"}


def test_eigen_namen():
    assert auth.eigen_namen(JONAS) == {"jonas", "jonas.b@voorbeeld.test", "jonas.b", "jonas b", "ui:jonas"}
    assert auth.eigen_namen(None) == set()
    namen = auth.eigen_namen(JONAS)
    assert auth.is_van(" JONAS ", namen) and auth.is_van("Jonas B", namen) and auth.is_van("ui:jonas", namen)
    assert not auth.is_van("jonas2", namen) and not auth.is_van("", namen) and not auth.is_van(None, namen)


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")
def test_dashboard_filter(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db
    from backend.main import app
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope) VALUES ('10.0.250.144', 'mijn-test', TRUE) "
                     "ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE RETURNING id")["id"]
    for fid, eigenaar, titel in (("F-mijn01", "Jonas", "MIJN-EERSTE"), ("F-mijn02", "piet", "ANDERS-TWEEDE"),
                                 ("F-mijn03", "jonas.b@voorbeeld.test", "MIJN-DERDE")):
        db.execute("INSERT INTO findings (id, target_id, host, title, status, eigenaar) "
                   "VALUES (%s, %s, '10.0.250.144', %s, 'Bevestigd', %s) "
                   "ON CONFLICT (id) DO UPDATE SET eigenaar = EXCLUDED.eigenaar, status = 'Bevestigd' "
                   "RETURNING id", (fid, tid, titel, eigenaar))
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c = TestClient(app)

    # Zonder login: geen link, ?mijn=1 toont alles met een uitleg.
    zonder = c.get("/?mijn=1").text
    assert "ANDERS-TWEEDE" in zonder and "werkt enkel met login" in zonder

    monkeypatch.setattr(auth, "huidige_gebruiker", lambda request: JONAS)
    alles = c.get("/").text
    assert "Mijn bevindingen (2)" in alles and "ANDERS-TWEEDE" in alles
    mijn = c.get("/?mijn=1").text
    assert "MIJN-EERSTE" in mijn and "MIJN-DERDE" in mijn and "ANDERS-TWEEDE" not in mijn
    assert "Enkel jouw bevindingen" in mijn
