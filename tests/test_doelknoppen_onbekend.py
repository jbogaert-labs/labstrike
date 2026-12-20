# =============================================================================
# tests/test_doelknoppen_onbekend.py  -  Doelknoppen met onbekend doel (O1)
# =============================================================================
# WAT:   elke POST onder /targets/{id}/… en /findings/{id}/… met een onbekend, 0,
#        negatief of te groot nummer, of een bevinding-id met een NUL-teken of
#        absurd lang: altijd een foutmelding in de redirect, nooit een 500, nooit
#        een "gelukt"-melding en nooit een wijziging in de DB. Plus de flash-tekst.
# WAAROM: drie bugs: doeltype/archiveren/herstellen op een onbekend doel meldden
#        succes; pentest_allowed "aan" op een productie-doel meldde "aan" terwijl
#        er niets veranderde; een NUL in een bevinding-id gaf een 500.
# =============================================================================
import os
from urllib.parse import parse_qs, urlparse

import pytest

from backend.config import config

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False, raise_server_exceptions=False)


def _q(r):
    assert r.status_code == 303, (r.status_code, r.text[:200])
    return {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}


@pytest.mark.parametrize("tid", ["999999", "99999999999", "-1", "0"])
@pytest.mark.parametrize("pad, data, sleutel", [
    ("doeltype", {"doeltype": "wegwerp"}, "doeltype"),
    ("archiveer", {}, "archief"), ("herstel", {}, "archief"),
    ("pentest_allowed", {"aan": "aan"}, "pentest"),
    ("rollback_allowed", {"aan": "aan"}, "rollback"),
    ("ontdubbel", {}, "dubbel"),
])
def test_onbekend_doel_geeft_fout(c, tid, pad, data, sleutel):
    from backend import db
    voor = db.query("SELECT count(*) AS n FROM targets")[0]["n"]
    q = _q(c.post(f"/targets/{tid}/{pad}", data=data))
    assert q[sleutel] == "fout:onbekend doel"
    assert db.query("SELECT count(*) AS n FROM targets")[0]["n"] == voor


@pytest.mark.parametrize("fid", ["F-1\x00", "x" * 500])
@pytest.mark.parametrize("pad, data, sleutel", [
    ("status", {"status": "Bevestigd"}, "triage"),
    ("opvolging", {"deadline": "2026-12-01"}, "opvolging"),
    ("dubbel", {"hoofd_id": "F-2"}, "dubbel"),
    ("hertest", {}, "hertest_f"),
])
def test_vreemde_finding_id(c, fid, pad, data, sleutel):
    from urllib.parse import quote
    q = _q(c.post(f"/findings/{quote(fid, safe='')}/{pad}", data=data))
    assert q[sleutel] == "fout:onbekende bevinding"


def test_dubbel_met_vreemde_hoofd_id(c):
    q = _q(c.post("/findings/F-1/dubbel", data={"hoofd_id": "F-2\x00"}))
    assert q["dubbel"] == "fout:onbekende bevinding"


def test_bulk_met_nul_in_id(c):
    from backend import db
    tid = db.query("SELECT id FROM targets ORDER BY id LIMIT 1")
    tid = tid[0]["id"] if tid else 1
    r = c.post(f"/targets/{tid}/bevindingen-bulk", data={"ids": ["F-1\x00"], "status": "Bevestigd"})
    assert r.status_code == 303 and "fout" in _q(r)["triage"]


@pytest.mark.parametrize("q, tekst", [
    ("pentest=fout:enkel op een wegwerp-doel", "Aanval-toestemming niet gewijzigd: enkel op een wegwerp-doel"),
    ("archief=fout:onbekend doel", "Archiveren niet gewijzigd: onbekend doel"),
    ("doeltype=fout:onbekend doel", "Doeltype niet gewijzigd"),
    ("rollback=fout:onbekend doel", "Rollback niet gewijzigd"),
])
def test_flash_toont_de_fout(c, q, tekst):
    html = c.get(f"/?{q}").text
    assert tekst in html
    assert "Aanval-toestemming AAN —" not in html
