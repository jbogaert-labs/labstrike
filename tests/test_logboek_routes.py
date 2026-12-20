# =============================================================================
# tests/test_logboek_routes.py  -  Logboekpagina's en -export via de app (H2, H5)
# =============================================================================
# WAT:   (1) de export van het volledige actielogboek komt zelf in het logboek,
#            vóór het streamen (dus ook in de export), met de actor; een logfout
#            houdt de export niet tegen;
#        (2) met test-DB: de exportregel staat echt in de keten, als kop;
#        (3) de logboekpagina (H5): filters worden getallen of niets, een te grote
#            limiet laat de link "Oudere regels" niet verdwijnen, het opdrachtfilter
#            blijft op de volgende pagina, een onleesbaar logboek geeft een pagina
#            met de reden i.p.v. een 500.
# WAAROM: een GET logt de middleware niet. Wie een volledige kopie van het logboek
#        meenam (met alle doelen, commando's en actoren), moet herleidbaar zijn,
#        net als bij rapport, export en archief.
# =============================================================================
import json
import os
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from backend import actielog
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def c(monkeypatch):
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


# ---------------------------------------------------------------- (1) export
def test_export_logt_zichzelf_voor_het_streamen(c, monkeypatch):
    volgorde = []
    monkeypatch.setattr(actielog, "log_actie",
                        lambda soort, **k: volgorde.append(("log", soort, k)))

    def rijen():
        volgorde.append(("lees",))
        yield {"id": 1, "ts": datetime(2026, 11, 30, tzinfo=timezone.utc), "actie": "x"}
    monkeypatch.setattr(actielog, "alle_rijen", rijen)
    r = c.get("/logboek/export.jsonl")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-ndjson")
    assert [json.loads(x)["id"] for x in r.text.splitlines()] == [1]
    assert volgorde[0][0] == "log" and volgorde[1] == ("lees",)
    _, soort, k = volgorde[0]
    assert soort == "logboek.export" and k["actor"]
    # De bestandsnaam in het logboek is die van de download.
    assert k["details"]["bestand"] in r.headers["content-disposition"]


def test_logfout_houdt_export_niet_tegen(c, monkeypatch):
    def boem(*a, **k):
        raise RuntimeError("logboek stuk")
    monkeypatch.setattr(actielog, "log_actie", boem)
    monkeypatch.setattr(actielog, "alle_rijen", lambda: iter(()))
    r = c.get("/logboek/export.jsonl")
    assert r.status_code == 200 and r.text == ""


# ---------------------------------------------------------------- (2) met DB
@db_nodig
def test_exportregel_staat_in_de_keten(c):
    regels = [json.loads(x) for x in c.get("/logboek/export.jsonl").text.splitlines()]
    assert regels[-1]["actie"] == "logboek.export"
    # De exportregel hangt aan de keten (prev_hash = hash van de vorige regel), ze
    # staat er niet los naast. Niet op verifieer() leunen: test_actielog.py breekt de
    # keten bewust om te bewijzen dat dat opvalt.
    vorige = regels[-2]["hash"] if len(regels) > 1 else actielog.GENESIS   # lege DB: eerste regel
    assert regels[-1]["hash"] and regels[-1]["prev_hash"] == vorige


# ---------------------------------------------------------------- (3) pagina (H5)
def _nep_regels(n, start=500):
    ts = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
    return [{"id": start - i, "ts": ts, "actor": "ui:jonas", "actie": "http.POST", "doel": "/x",
             "target_id": None, "run_id": None, "commando": None, "resultaat": "HTTP 303",
             "details": {}, "prev_hash": "0" * 64, "hash": "a" * 64} for i in range(n)]


@pytest.fixture
def nep_logboek(monkeypatch):
    gevraagd = []

    def recent(limiet, **k):
        gevraagd.append((limiet, k))
        return _nep_regels(min(limiet, 1000))
    monkeypatch.setattr(actielog, "recent", recent)
    monkeypatch.setattr(actielog, "verifieer_keten", lambda: {
        "ok": True, "aantal": 500, "laatste_id": 500, "laatste_hash": "a" * 64, "breuk_id": None})
    return gevraagd


def test_filters_worden_getallen_of_niets(c, nep_logboek):
    c.get("/logboek?target_id=7&run_id=abc&actie=%20opdracht.&actor=ui:jonas&opdracht=3&voor=x")
    limiet, k = nep_logboek[-1]
    assert limiet == 200
    assert k == {"voor_id": None, "target_id": 7, "run_id": None, "actie": "opdracht.",
                 "actor": "ui:jonas", "opdracht_id": 3,
                 "van_ts": None, "tot_ts": None}  # T6: datumfilter (leeg = geen)


def test_te_grote_limiet_houdt_de_link_naar_ouder(c, nep_logboek):
    """Vroeger: limiet=5000 gaf hooguit 1000 regels en dan verdween 'Oudere regels'."""
    html = c.get("/logboek?limiet=5000&opdracht=3&actie=opdracht.").text
    assert nep_logboek[-1][0] == 1000
    link = html[html.index('href="/logboek?voor='):].split('"')[1]
    assert "voor=" + str(500 - 999) in link and "limiet=1000" in link
    # Het opdrachtfilter blijft behouden op de volgende pagina.
    assert "opdracht=3" in link and "actie=opdracht." in link


def test_minder_dan_limiet_geen_link(c, nep_logboek, monkeypatch):
    monkeypatch.setattr(actielog, "recent", lambda limiet, **k: _nep_regels(3))
    assert "Oudere regels" not in c.get("/logboek").text


def test_onleesbaar_logboek_geeft_pagina_met_reden(c, monkeypatch):
    def boem(*a, **k):
        raise RuntimeError("relation action_log does not exist")
    monkeypatch.setattr(actielog, "recent", boem)
    r = c.get("/logboek")
    assert r.status_code == 200 and "logboek niet leesbaar" in r.text


def test_verifieer_geeft_json(c, nep_logboek):
    assert c.get("/logboek/verifieer").json()["laatste_id"] == 500


@db_nodig
def test_filter_op_actie_in_de_echte_db(c):
    c.get("/logboek/export.jsonl")          # zorgt voor minstens één 'logboek.export'
    html = c.get("/logboek?actie=logboek.").text
    assert "logboek.export" in html and "http.POST" not in html
