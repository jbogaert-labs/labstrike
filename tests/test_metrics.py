# =============================================================================
# tests/test_metrics.py  -  /metrics voor Prometheus (backlog D4)
# =============================================================================
# WAT:   zonder tokenbestand 404, fout/geen token 401, juist token 200 met geldige
#        Prometheus-regels; geen IP's of hostnamen in de uitvoer; buiten de login
#        bereikbaar maar nooit zonder token.
# WAAROM: /metrics staat buiten Authentik (een scraper kan niet inloggen). Dan moet
#        vastliggen dat het token echt gecontroleerd wordt en dat er geen gevoelige
#        data in lekt.
# =============================================================================
import os
import re

import pytest

from backend import metrics
from backend.config import config

TOKEN = "test-metrics-token-1234567890"
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def test_toegang(tmp_path, monkeypatch):
    pad = tmp_path / "metrics_token"
    monkeypatch.setattr(config, "METRICS_TOKEN_FILE", str(pad))
    assert metrics.toegelaten("Bearer x") is None          # geen bestand = uit
    pad.write_text("kort")
    assert metrics.toegelaten("Bearer kort") is None       # te kort = uit
    pad.write_text(TOKEN + "\n")
    assert metrics.toegelaten(f"Bearer {TOKEN}") is True
    assert metrics.toegelaten("Bearer fout") is False
    assert metrics.toegelaten(None) is False
    assert metrics.toegelaten("Bearer ") is False


@db_nodig
def test_route(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db
    from backend.main import app
    # Login AAN en vergrendeld: /metrics moet toch (enkel) met token werken.
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_MODUS", "auto")
    pad = tmp_path / "metrics_token"
    monkeypatch.setattr(config, "METRICS_TOKEN_FILE", str(pad))
    c = TestClient(app)
    assert c.get("/metrics").status_code == 404
    pad.write_text(TOKEN)
    assert c.get("/metrics").status_code == 401
    assert c.get("/metrics", headers={"Authorization": "Bearer fout-token-xxxxxxxx"}).status_code == 401
    r = c.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    tekst = r.text
    for naam in ("orch_up 1", 'orch_open_bevindingen{ernst="KRITIEK"}', "orch_over_termijn",
                 'orch_runs{status="geslaagd"}', 'orch_doelen{doeltype="wegwerp"}', "orch_killswitch"):
        assert naam in tekst, naam
    # Elke niet-commentaarregel is "naam{labels} getal".
    for regel in tekst.strip().splitlines():
        if not regel.startswith("#"):
            assert re.fullmatch(r'[a-z_]+(\{[a-z]+="[^"]*"(,[a-z]+="[^"]*")*\})? -?\d+(\.\d+)?', regel), regel
    # Geen IP's of hostnamen.
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", tekst)
    for h in db.query("SELECT hostname FROM targets WHERE hostname IS NOT NULL AND length(hostname) > 3"):
        assert h["hostname"] not in tekst
