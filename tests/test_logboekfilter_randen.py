# =============================================================================
# tests/test_logboekfilter_randen.py  -  Logboekfilter met rare parameters (O9)
# =============================================================================
# WAT:   (1) LIKE-voorvoegsel: '%', '_' en '\' worden letterlijk gezocht;
#        (2) /logboek met een NUL of regeleinde in actie/actor, een onbekende actie,
#            enorme of niet-ASCII-getallen, negatieve en lege waarden: altijd een
#            pagina (200), de filters gaan schoon naar actielog.recent();
#        (3) een fout bij het laden van de regels toont NIET "keten niet in orde",
#            en een fout in de keten niet als "regels niet geladen";
#        (4) met test-DB: 'ui:j_nas' vindt 'ui:jonas' niet meer; '%' vindt niet alles.
# WAAROM: bugs: '_' was een jokerteken; een NUL in de filter gaf een DB-fout die
#        als "KETEN NIET IN ORDE" verscheen (vals alarm over de integriteit).
# =============================================================================
import os

import pytest
from fastapi.testclient import TestClient

from backend import actielog
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
KETEN_OK = {"ok": True, "aantal": 1, "laatste_id": 1, "laatste_hash": "a" * 64, "breuk_id": None}


@pytest.mark.parametrize("invoer, uit", [
    ("ui:jonas", "ui:jonas%"), ("50%", "50\\%%"), ("ui:j_nas", "ui:j\\_nas%"),
    ("a\\", "a\\\\%"), ("", "%"),
])
def test_like_voorvoegsel(invoer, uit):
    assert actielog._like_voorvoegsel(invoer) == uit


@pytest.fixture
def c(monkeypatch):
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    gevraagd = []
    monkeypatch.setattr(actielog, "recent", lambda *a, **k: gevraagd.append((a, k)) or [])
    monkeypatch.setattr(actielog, "verifieer_keten", lambda **k: KETEN_OK)
    return TestClient(app, follow_redirects=False), gevraagd


@pytest.mark.parametrize("params, verwacht", [
    ({"actie": "run.\x00start", "actor": "ui:\njonas"}, {"actie": "run.start", "actor": "ui: jonas"}),
    ({"actie": "bestaat.niet"}, {"actie": "bestaat.niet"}),
    ({"actie": "x" * 500}, {"actie": "x" * 100}),
    ({"target_id": "9" * 30, "run_id": "٣", "voor": "-5", "opdracht": "1e3"},
     {"target_id": None, "run_id": None, "voor_id": None, "opdracht_id": None}),
    ({"target_id": "42", "opdracht": "7"}, {"target_id": 42, "opdracht_id": 7}),
])
def test_filters_schoon_naar_recent(c, params, verwacht):
    client, gevraagd = c
    assert client.get("/logboek", params=params).status_code == 200
    _, k = gevraagd[-1]
    for sleutel, waarde in verwacht.items():
        assert k[sleutel] == waarde, (sleutel, k[sleutel])


@pytest.mark.parametrize("limiet, code", [("-5", 200), ("99999999", 200), ("abc", 422)])
def test_limiet(c, limiet, code):
    client, gevraagd = c
    assert client.get("/logboek", params={"limiet": limiet}).status_code == code
    if code == 200:
        assert 1 <= gevraagd[-1][0][0] <= 1000


def test_regelfout_is_geen_ketenfout(c, monkeypatch):
    client, _ = c

    def boem(*a, **k):
        raise RuntimeError("PostgreSQL text fields cannot contain NUL")
    monkeypatch.setattr(actielog, "recent", boem)
    html = client.get("/logboek").text
    assert "Regels niet geladen: logboek niet leesbaar (RuntimeError)" in html
    assert "KETEN NIET IN ORDE" not in html and "Keten intact" in html


def test_ketenfout_is_geen_regelfout(c, monkeypatch):
    client, _ = c

    def boem(**k):
        raise RuntimeError("weg")
    monkeypatch.setattr(actielog, "verifieer_keten", boem)
    html = client.get("/logboek").text
    assert "KETEN NIET IN ORDE" in html and "Regels niet geladen" not in html


@db_nodig
def test_jokertekens_letterlijk_in_de_db():
    # Via log_actie (niet met de hand): zo blijft de hash-keten van de test-DB heel.
    actielog.log_actie("o9.test", actor="ui:jonas-o9", doel="x", resultaat="x")
    assert actielog.recent(10, actor="ui:jonas-o9")
    assert not actielog.recent(10, actor="ui:j_nas-o9")
    assert not actielog.recent(10, actor="%-o9")
    assert actielog.recent(10, actie="o9.test")
