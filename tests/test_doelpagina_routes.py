# =============================================================================
# tests/test_doelpagina_routes.py  -  Knoppen per bevinding en doel via de app (I9)
# =============================================================================
# WAT:   (1) zonder DB, modules nagebootst: opvolging, dubbel markeren, gerichte
#            hertest, ontdubbelen, CF-patchstatus (ook bij een crash), AI-knoppen en
#            de CVE-routes sturen terug met de juiste melding, nooit naar een andere
#            site, en geven de ingelogde actor door; de CVE-API kapt 'top' af en
#            breekt niet op een DB-fout;
#        (2) met test-DB: onbekend doel = terug naar het dashboard; een bestaand doel
#            laadt.
# WAAROM: dit zijn de knoppen op de doelpagina. Een knop die een 500 geeft of de
#        verkeerde melding toont, laat de beheerder denken dat iets gelukt is.
#        main.py stond op 76 %.
# =============================================================================
import os
from urllib.parse import unquote, unquote_plus

import pytest
from fastapi.testclient import TestClient

from backend import ai, cfpatch, cve, findings as findings_mod, hertest, ontdubbel
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def c(monkeypatch):
    from backend import actielog
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)
    return TestClient(app, follow_redirects=False)


def _loc(r):
    assert r.status_code == 303
    return unquote(r.headers["location"])


# ---------------------------------------------------------------- (1) knoppen
def test_opvolging(c, monkeypatch):
    gezien = []
    uitkomst = {"ok": False, "fout": "deadline moet JJJJ-MM-DD zijn"}
    monkeypatch.setattr(findings_mod, "zet_opvolging",
                        lambda fid, eig, dl, door: gezien.append((fid, eig, dl, door)) or uitkomst)
    data = {"eigenaar": "piet", "deadline": "morgen", "terug": "/targets/3"}
    assert _loc(c.post("/findings/F-1/opvolging", data=data)) == \
        "/targets/3?opvolging=fout:deadline moet JJJJ-MM-DD zijn"
    assert gezien[0][:3] == ("F-1", "piet", "morgen") and gezien[0][3]
    uitkomst.update(ok=True, gewijzigd=False)
    assert _loc(c.post("/findings/F-1/opvolging", data=data)).endswith("opvolging=zelfde")
    uitkomst.update(gewijzigd=True)
    data["terug"] = "//elders.example"
    assert _loc(c.post("/findings/F-1/opvolging", data=data)) == "/?opvolging=ok"


def test_dubbel_en_ontdubbel(c, monkeypatch):
    gezien = []
    monkeypatch.setattr(ontdubbel, "markeer", lambda fid, hoofd, door, notitie:
                        gezien.append((fid, hoofd)) or ({"ok": True} if hoofd == "F-hoofd" else
                                                        {"ok": False, "fout": "zelfde bevinding"}))
    assert _loc(c.post("/findings/F-2/dubbel", data={"hoofd_id": "  F-hoofd ", "terug": "/targets/4"})) \
        == "/targets/4?dubbel=ok"
    assert gezien == [("F-2", "F-hoofd")]
    assert _loc(c.post("/findings/F-2/dubbel", data={"hoofd_id": "F-2"})) == "/?dubbel=fout:zelfde bevinding"
    monkeypatch.setattr(ontdubbel, "ontdubbel_identiek", lambda tid, door: 3)
    # Q5: doel 4 hoeft niet echt te bestaan (sinds O1 controleert de route dat);
    # anders hangt deze test af van hoeveel doelen eerdere tests aanmaakten.
    from backend import main
    monkeypatch.setattr(main, "_doel_bestaat", lambda tid: True)
    assert _loc(c.post("/targets/4/ontdubbel")) == "/targets/4?dubbel=ok:3"


def test_gerichte_hertest(c, monkeypatch):
    monkeypatch.setattr(hertest, "hertest_finding",
                        lambda fid, door: {"ok": True, "resultaat": "opgelost"} if fid == "F-ok"
                        else {"ok": False, "fout": "GEBLOKKEERD: productie"})
    assert _loc(c.post("/findings/F-ok/hertest", data={"terug": "/targets/5"})) == \
        "/targets/5?hertest_f=opgelost|F-ok"
    assert _loc(c.post("/findings/F-x/hertest")) == "/?hertest_f=fout:GEBLOKKEERD: productie"


def test_cf_patchstatus(c, monkeypatch):
    monkeypatch.setattr(cfpatch, "haal_op", lambda tid, door: {"ok": True, "aantal_gefixt": 2})
    assert _loc(c.post("/targets/6/cf-patchstatus")) == "/targets/6?cfpatch=2"
    monkeypatch.setattr(cfpatch, "haal_op", lambda tid, door: {"ok": False, "status": "CF 401 & meer"})
    # urlencode: '&' in de reden wordt %26, dus geen extra query-parameter.
    r = c.post("/targets/6/cf-patchstatus")
    assert "%26" in r.headers["location"]
    assert unquote_plus(r.headers["location"]) == "/targets/6?cfpatch=fout:CF 401 & meer"

    def boem(tid, door):
        raise RuntimeError("geheime stacktrace")
    monkeypatch.setattr(cfpatch, "haal_op", boem)
    loc = unquote_plus(c.post("/targets/6/cf-patchstatus").headers["location"])
    assert "interne fout" in loc and "stacktrace" not in loc


def test_ai_knoppen(c, monkeypatch):
    gezien = []
    monkeypatch.setattr(ai, "beoordeel_run", lambda rid: gezien.append(rid))
    assert _loc(c.post("/ai/beoordeel", data={"run_id": "12"})) == "/runs/12" and gezien == [12]
    monkeypatch.setattr(ai, "beoordeel_onbeoordeeld_async", lambda: {"ok": True, "gestart": True})
    assert _loc(c.post("/ai/beoordeel-open")) == "/?beoordeel=gestart"
    monkeypatch.setattr(ai, "beoordeel_onbeoordeeld_async", lambda: {"ok": False})
    assert _loc(c.post("/ai/beoordeel-open")) == "/?beoordeel=bezig"


def test_cve_routes(c, monkeypatch):
    gevraagd = []
    monkeypatch.setattr(cve, "voor_target", lambda tid, top: gevraagd.append(top) or [{"cpe": "x"}])
    monkeypatch.setattr(cve, "status", lambda: {"actief": False})
    for top, verwacht in (("0", 1), ("9999", 500), ("20", 20)):
        assert c.get(f"/api/targets/7/cves?top={top}").json()["software"] == [{"cpe": "x"}]
        assert gevraagd[-1] == verwacht

    def boem(tid, top):
        raise RuntimeError("tabel weg")
    monkeypatch.setattr(cve, "voor_target", boem)
    assert c.get("/api/targets/7/cves").json()["software"] == []
    monkeypatch.setattr(cve, "wek", lambda: True)
    assert _loc(c.post("/cve/verrijk", data={"terug": "/targets/7"})) == "/targets/7?cve=gestart"
    monkeypatch.setattr(cve, "wek", lambda: False)
    assert _loc(c.post("/cve/verrijk")) == "/?cve=uit"


# ---------------------------------------------------------------- (2) met DB
@db_nodig
def test_doelpagina_onbekend_en_bestaand(c):
    from backend import db
    assert _loc(c.get("/targets/999999999")) == "/"
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES ('10.0.250.155', 'i9') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'i9' RETURNING id")["id"]
    r = c.get(f"/targets/{tid}")
    assert r.status_code == 200 and "10.0.250.155" in r.text
