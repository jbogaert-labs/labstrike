# =============================================================================
# tests/test_foutpaginas_browser.py  -  404, 405 en 422: pagina of JSON
# =============================================================================
# WAT:   een browser krijgt een pagina in de eigen taal met een weg terug, een script of
#        de API krijgt dezelfde JSON als voorheen.
# =============================================================================
import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.config import config

HTML = {"accept": "text/html,application/xhtml+xml,*/*;q=0.8"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(main.app)


@pytest.mark.parametrize("taal,titels", [
    ("nl", ("Niet gevonden", "Dit adres is geen pagina", "Ongeldige invoer")),
    ("en", ("Not found", "This address is not a page", "Invalid input"))])
def test_browser_krijgt_een_pagina(client, taal, titels):
    client.cookies.set("taal", taal)
    for (methode, pad, status), titel in zip(
            (("GET", "/bestaat-niet", 404), ("GET", "/run", 405), ("GET", "/targets/abc", 422)), titels):
        r = client.request(methode, pad, headers=HTML)
        assert r.status_code == status and f"<h1>{titel}</h1>" in r.text, pad
        assert "href='/'" in r.text and r.headers["content-type"].startswith("text/html")
        assert "content-security-policy" in r.headers
    assert client.get("/run", headers=HTML).headers["allow"] == "POST"


def test_script_en_api_houden_json(client):
    assert client.get("/bestaat-niet").json() == {"detail": "Not Found"}
    assert client.get("/api/bestaat-niet", headers=HTML).json() == {"detail": "Not Found"}
    assert client.get("/run").json() == {"detail": "Method Not Allowed"}
    fout = client.get("/targets/abc").json()["detail"][0]
    assert fout["loc"] == ["path", "target_id"]


@pytest.mark.parametrize("pad", ["/infra/bestaat-niet"])
def test_onbekend_onderdeel(client, pad):
    r = client.get(pad, headers=HTML)
    assert r.status_code == 404 and "viewport" in r.text and "href='/'" in r.text


@pytest.mark.parametrize("module,functie,pad", [
    ("webpentest", "get_run", "/webpentest/runs/9"), ("dbpentest", "get_run", "/dbpentest/runs/9"),
    ("codescan", "get_run", "/codescan/runs/9"), ("infrakern", "get_run", "/infra/runs/9")])
def test_onbekende_run(client, monkeypatch, module, functie, pad):
    import importlib
    monkeypatch.setattr(importlib.import_module("backend." + module), functie, lambda i: None)
    r = client.get(pad, headers=HTML)
    assert r.status_code == 404 and "<h1>" in r.text and "href='/'" in r.text
