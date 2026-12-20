# =============================================================================
# tests/test_hertest_redenen.py  -  Hertestmelding met redenen (backlog T2)
# =============================================================================
# WAT:   (1) hertest_target geeft per overgeslagen check een vaste reden_code
#            (killswitch, venster, uit, weg);
#        (2) de knop zet 'code=n' in de redirect, enkel vaste codes; onbekende
#            codes tellen als 'anders';
#        (3) het dashboard toont per reden het aantal; rommel of een vervalste
#            reden in de URL komt nooit als tekst in de melding.
# WAAROM: de melding zei "2 check(s) overgeslagen (kill-switch, of niet read-only
#        buiten het venster)", ook als de echte reden een uitgezette check was.
# =============================================================================
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from backend import hertest, main, scheduler
from backend.config import config

DOEL = {"id": 3, "ip": "10.0.250.175", "hostname": "kloon"}
CAT = {"EXP-ro": {"id": "EXP-ro", "destructiveness": "read-only", "enabled": True},
       "EXP-nikto": {"id": "EXP-nikto", "destructiveness": "intrusive", "enabled": True},
       "EXP-uit": {"id": "EXP-uit", "destructiveness": "read-only", "enabled": False}}


@pytest.fixture
def ht(monkeypatch):
    staat = {"stop": False, "venster": False}
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): (
        [DOEL] if "FROM targets" in sql else ([CAT[p[0]]] if p[0] in CAT else [])
        if "exploit_catalog" in sql else []))
    monkeypatch.setattr(hertest, "open_findings_exploits", lambda tid: ["EXP-ro", "EXP-nikto", "EXP-uit", "EXP-weg"])
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: staat["stop"])
    monkeypatch.setattr(scheduler, "in_venster", lambda *a: staat["venster"])
    monkeypatch.setattr(hertest.runner, "execute_run", lambda t, e, is_hertest=False: {
        "status": "geslaagd", "run_id": 1, "opgeloste_findings": []})
    return staat


def test_reden_codes(ht):
    uit = hertest.hertest_target(3, lees_cf=False)
    codes = {r["exploit_id"]: r.get("reden_code") for r in uit["hertest_runs"]}
    assert codes == {"EXP-ro": None, "EXP-nikto": "venster", "EXP-uit": "uit", "EXP-weg": "weg"}
    ht["stop"] = True
    uit = hertest.hertest_target(3, lees_cf=False)
    assert {r["exploit_id"]: r.get("reden_code") for r in uit["hertest_runs"]}["EXP-ro"] == "killswitch"


def test_knop_en_melding(ht, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    r = TestClient(main.app, follow_redirects=False).post("/hertest", data={"target_id": 3})
    waarde = parse_qs(urlparse(r.headers["location"]).query)["hertest"][0]
    assert waarde == "klaar:1|3|0|uit=1,venster=1,weg=1"
    tekst = main._dashboard_melding(SimpleNamespace(query_params={"hertest": waarde}))["tekst"]
    assert "3 check(s) overgeslagen (" in tekst
    for stuk in ("check staat uit in de catalogus: 1", "buiten het pentest-venster: 1",
                 "niet meer in de catalogus: 1"):
        assert stuk in tekst


@pytest.mark.parametrize("waarde", [
    "klaar:0|1|0|<script>=1", "klaar:0|1|0|uit=x", "klaar:0|1|0|uit=-1", "klaar:0|1|0|=,,=",
    "klaar:0|1|0", "klaar:0|1|0|uit=0",
])
def test_rommel_in_de_url(waarde):
    tekst = main._dashboard_melding(SimpleNamespace(query_params={"hertest": waarde}))["tekst"]
    assert "<script>" not in tekst and "1 check(s) overgeslagen" in tekst
    assert "kill-switch, of niet read-only" in tekst  # terugval op de algemene uitleg


def test_onbekende_code_wordt_anders(monkeypatch):
    monkeypatch.setattr(hertest, "hertest_target", lambda tid: {
        "status": "klaar", "opgeloste_findings": [],
        "hertest_runs": [{"status": "overgeslagen", "reden_code": "<x>"}]})
    from fastapi.testclient import TestClient
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    r = TestClient(main.app, follow_redirects=False).post("/hertest", data={"target_id": 3})
    assert parse_qs(urlparse(r.headers["location"]).query)["hertest"] == ["klaar:0|1|0|anders=1"]
