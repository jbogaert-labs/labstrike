# =============================================================================
# tests/test_eventlus.py  -  De event-loop wacht nooit op de database
# =============================================================================
# WAT:   uploads, het opslaan van een infra-doel en de foutpagina's lezen of schrijven in
#        de database. Dat moet in een thread gebeuren.
# WAAROM: er is één event-loop. Wacht die op een trage database, dan antwoordt de hele
#        app niet meer, de STOP-knop inbegrepen.
# =============================================================================
import asyncio

import pytest
from fastapi.testclient import TestClient

from backend import auth, db, infrakern, main, uiterlijk
from backend.config import config


@pytest.fixture
def aanroepen(monkeypatch):
    """Per databasevraag: liep ze op de event-loop? (Er hoeft geen database te zijn.)"""
    uit = []

    def vraag(*a, **k):
        try:
            asyncio.get_running_loop()
            uit.append(True)
        except RuntimeError:
            uit.append(False)
        return []

    for naam in ("query", "execute"):
        monkeypatch.setattr(db, naam, vraag)
    uiterlijk.wis_cache()
    yield uit
    uiterlijk.wis_cache()


def _controleer(aanroepen):
    assert aanroepen, "deze test hoort minstens één databasevraag te zien"
    assert not any(aanroepen), "databasevraag op de event-loop"


@pytest.mark.parametrize("pad,velden,bestand", [
    ("/opdrachten/1/toestemming", {}, "document"),
    ("/opdrachten/1/doelen-import", {"actie": "voorbeeld"}, "bestand"),
    ("/opdrachten/1/huisstijl", {"kleur": "#112233"}, "logo"),
])
def test_uploads(aanroepen, monkeypatch, pad, velden, bestand):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    r = TestClient(main.app).post(pad, data=velden, files={bestand: ("a.pdf", b"%PDF-1.4 test")},
                                  follow_redirects=False)
    assert r.status_code == 303 and "onbekende" in r.headers["location"]
    _controleer(aanroepen)


def test_infra_doel_opslaan(aanroepen, monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    r = TestClient(main.app).post("/infra/docker/doelen", data={"naam": "x"}, follow_redirects=False)
    assert r.status_code == 303 and "fout=" in r.headers["location"]
    _controleer(aanroepen)


def test_groot_meetresultaat_komt_aan(monkeypatch):
    """Het framework weigert velden boven 1 MB; het meetresultaat mag 2 MB zijn."""
    from backend import infra_segmentatie, infra_web
    gezien = []
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(infra_web, "_seg_doel", lambda i: ({"id": i}, {"ok": 1}))

    def verwerk(schoon, tekst):
        gezien.append(len(tekst))
        raise infrakern.InfraError("genoeg gezien")
    monkeypatch.setattr(infra_segmentatie, "verwerk_extern", verwerk)
    r = TestClient(main.app).post("/infra/segmentatie/doelen/1/meetpunt",
                                  data={"resultaat": "a" * 1_500_000}, follow_redirects=False)
    assert r.status_code == 303 and gezien == [1_500_000]


@pytest.mark.parametrize("kop,status", [
    ({"host": "elders.example.com"}, 421),
    ({"origin": "https://elders.example.com"}, 403),
    ({"content-length": str(10 ** 9)}, 413),
])
def test_foutpaginas_voor_de_login(aanroepen, kop, status):
    r = TestClient(main.app).post("/run", headers=kop, content=b"")
    assert r.status_code == status and "<h1>" in r.text
    _controleer(aanroepen)


def test_vergrendelde_pagina(aanroepen, monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_MODUS", "auto")
    monkeypatch.setattr(auth, "ontbrekende_config", lambda: ["AUTH_OIDC_ISSUER"])
    monkeypatch.setattr(auth, "lokaal_mogelijk", lambda *a: False)
    assert TestClient(main.app).get("/").status_code == 403
    _controleer(aanroepen)


def test_mislukte_login(aanroepen, monkeypatch):
    from backend import lokale_accounts

    def weiger(*a):
        raise lokale_accounts.LoginFout("nee")
    monkeypatch.setattr(lokale_accounts, "inloggen", weiger)
    monkeypatch.setattr(auth, "_ip_pogingen", {})
    r = TestClient(main.app).post("/auth/lokaal", data={"gebruiker": "a", "wachtwoord": "b"})
    assert r.status_code == 401
    _controleer(aanroepen)
