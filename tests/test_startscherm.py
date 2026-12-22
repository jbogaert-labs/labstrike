# =============================================================================
# tests/test_startscherm.py  -  Dashboard per editie, eerste stappen, voorbeeldopdracht
# =============================================================================
# WAT:   (1) editie_licht: enkel zonder scheduler, zonder DOCKER_HOST en zonder socket;
#        (2) het dashboard van de lichte editie: één regel over wat ontbreekt, geen rode
#            lampjes of lege waarden, Start grijs met uitleg; de volledige stack onveranderd;
#        (3) de kaart met eerste stappen verdwijnt na de eerste scan;
#        (4) de voorbeeldopdracht volgt de scope tot iemand ze aanraakt.
# =============================================================================
import os

import pytest
from fastapi.testclient import TestClient

from backend import db, engagements, main, startscherm
from backend.config import config

pg = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="zet ORCH_TEST_DB=1 (wegwerp-DB)")


@pytest.mark.parametrize("scheduler, docker_host, socket, licht", [
    (False, "", False, True), (True, "", False, False),
    (False, "unix:///run/x.sock", False, False), (False, "", True, False)])
def test_editie(monkeypatch, tmp_path, scheduler, docker_host, socket, licht):
    pad = tmp_path / "docker.sock"
    if socket:
        pad.touch()
    monkeypatch.setattr(startscherm, "DOCKER_SOCKET", str(pad))
    monkeypatch.setattr(config, "SCHEDULER_ENABLED", scheduler)
    monkeypatch.setenv("DOCKER_HOST", docker_host)
    assert startscherm.editie_licht() is licht


def test_kaart_tot_de_eerste_scan(monkeypatch):
    leeg = [{"aantal": 0}]
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["app.example.com"])
    assert startscherm.aan_de_slag(leeg, False, None)["web_ok"] is True
    assert startscherm.aan_de_slag(leeg, True, None) is None
    assert startscherm.aan_de_slag([{"aantal": 2}], False, None) is None


def test_modules_zonder_tabel(monkeypatch):
    monkeypatch.setattr(db, "query", lambda *a: (_ for _ in ()).throw(RuntimeError("weg")))
    assert [m["aantal"] for m in startscherm.modules()] == [0, 0, 0]


def test_bevindingen_van_de_modules_ergste_eerst():
    def m(sleutel, *ernsten):
        return {"sleutel": sleutel, "url": f"/{sleutel}", "laatste": {
            "id": 7, "bevindingen": [{"ernst": e, "titel": e} for e in ernsten]}}
    uit = startscherm.laatste_bevindingen(
        [m("web", "laag", "hoog"), m("db", "info", "kritiek"), {"sleutel": "infra", "url": "/infra", "laatste": None}], 3)
    assert [b["ernst"] for b in uit["rijen"]] == ["kritiek", "hoog", "laag"] and uit["totaal"] == 4
    assert uit["rijen"][0]["run_url"] == "/db/runs/7"


@pytest.fixture
def pagina(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(main.proxmox, "health", lambda: {"ok": None, "info": "-"})

    def haal(licht, taal="en", pad="/"):
        monkeypatch.setattr(startscherm, "editie_licht", lambda: licht)
        monkeypatch.setitem(main.TEMPLATES.env.globals, "editie_licht", lambda: licht)
        r = TestClient(main.app).get(pad, cookies={"taal": taal})
        assert r.status_code == 200
        return r.text
    return haal


@pg
def test_dashboard_lichte_editie(pagina):
    doel = db.query("INSERT INTO targets (ip, hostname, in_scope) VALUES ('10.0.77.1', 'startscherm', TRUE) RETURNING id")[0]["id"]
    try:
        en = pagina(True)
        assert "Scheduler and attacker container are not part of this edition." in en
        for weg in ("● gone", "● unreachable", "No active engagement", "/scheduler/run-now", "/cleanup/snapshots",
                    'href="/codescan"', "/clusterforge/sync"):
            assert weg not in en, weg
        assert "/scheduler/stop" in en or "STOP active" in en       # STOP blijft
        assert '<button type="submit" disabled title="Scheduler and attacker' in en
        assert "Scheduler en aanvalscontainer zitten niet in deze editie." in pagina(True, "nl")
        detail = pagina(True, pad=f"/targets/{doel}")
        assert detail.count('disabled title="Scheduler and attacker') >= 2      # Start en hertest
        vol = pagina(False)
        assert "/scheduler/run-now" in vol and "not part of this edition" not in vol
    finally:
        db.execute("DELETE FROM targets WHERE id = %s", (doel,))


@pg
def test_diep_profiel_grijs_in_de_lichte_editie(pagina):
    assert 'value="diep" disabled' in pagina(True, pad="/webpentest")
    assert 'value="diep" disabled' not in pagina(False, pad="/webpentest")


@pg
def test_voorbeeld_volgt_de_scope_tot_iemand_het_aanraakt():
    db.execute("DELETE FROM engagements WHERE naam = %s", (engagements.VOORBEELD_NAAM,))
    eid = db.query("INSERT INTO engagements (naam, eigen_omgeving) VALUES (%s, TRUE) RETURNING id",
                   (engagements.VOORBEELD_NAAM,))[0]["id"]

    def scope():
        return db.query("SELECT scope_subnets FROM engagements WHERE id = %s", (eid,))[0]["scope_subnets"]
    try:
        engagements._voorbeeld_scope_bijwerken(["10.0.10.0/24"])
        assert scope() == ["10.0.10.0/24"]
        engagements._event(eid, "gewijzigd", "", "test")
        engagements._voorbeeld_scope_bijwerken(["10.0.20.0/24"])
        assert scope() == ["10.0.10.0/24"]
    finally:
        db.execute("DELETE FROM engagement_events WHERE engagement_id = %s", (eid,))
        db.execute("DELETE FROM engagements WHERE id = %s", (eid,))
