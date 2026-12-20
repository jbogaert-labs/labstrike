# =============================================================================
# tests/test_host_controle.py  -  DNS-rebinding guard and no-store (deep scan 20-12)
# =============================================================================
# WHAT:  (1) host_toegelaten: IP addresses, localhost, single-label names, private
#            suffixes and configured names pass; other public names do not;
#            WEB_TOEGELATEN_HOSTS supports exact names, "*.domain" and "*";
#        (2) through the real app: an unknown host name gets 421 (also for GET,
#            /health and the open login page) in the visitor's language, with the
#            security headers, and the host name is escaped in the page;
#        (3) dynamic responses carry "Cache-Control: no-store"; /static does not.
# WHY:   with DNS rebinding an attacker's domain resolves to the dashboard's LAN
#        address, so the browser lets the attacker's page read and post to it. The
#        Origin then equals the Host, so the cross-site check alone does not help.
# =============================================================================
import pytest
from fastapi.testclient import TestClient

from backend import webbeveiliging as w
from backend.config import config


@pytest.fixture
def leeg(monkeypatch):
    monkeypatch.setattr(config, "WEB_TOEGELATEN_HOSTS", [])
    monkeypatch.setattr(config, "WEB_TOEGELATEN_ORIGINS", [])
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "")
    monkeypatch.setattr(config, "ORCHESTRATOR_UI_URL", "")


@pytest.mark.parametrize("host", [
    "10.0.0.5:8090", "10.0.0.5", "[::1]:8090", "::1", "localhost:8090", "LOCALHOST",
    "orchestrator", "pentest-orchestrator:8000", "testserver", "pentest.lan", "x.home.arpa",
    "box.local", "a.internal:8090", "app.localhost", "pentest.lan.", "", None,
])
def test_altijd_toegelaten(leeg, host):
    assert w.host_toegelaten(host)


@pytest.mark.parametrize("host", [
    "evil.example", "evil.example:8090", "EVIL.Example.", "10.0.0.5.nip.io", "lan.evil.example",
    "localhost.evil.example",
])
def test_publieke_naam_geweigerd(leeg, host):
    assert not w.host_toegelaten(host)


def test_ingestelde_namen(leeg, monkeypatch):
    monkeypatch.setattr(config, "WEB_TOEGELATEN_HOSTS", ["pentest.example.org", "*.lab.example.org"])
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "https://login-terug.example.org/auth/callback")
    monkeypatch.setattr(config, "ORCHESTRATOR_UI_URL", "http://ui.example.org:8090")
    monkeypatch.setattr(config, "WEB_TOEGELATEN_ORIGINS", ["https://proxy.example.org", "kaal.example.org:8443"])
    for host in ("pentest.example.org", "PENTEST.example.org:8090", "a.lab.example.org", "x.y.lab.example.org",
                 "login-terug.example.org", "ui.example.org:8090", "proxy.example.org", "kaal.example.org"):
        assert w.host_toegelaten(host), host
    for host in ("lab.example.org", "evillab.example.org", "example.org", "pentest.example.org.evil.example"):
        assert not w.host_toegelaten(host), host


def test_sterretje_zet_controle_uit(leeg, monkeypatch):
    monkeypatch.setattr(config, "WEB_TOEGELATEN_HOSTS", ["*"])
    assert w.host_toegelaten("evil.example")


@pytest.fixture
def client(leeg):
    from backend.main import app
    return TestClient(app)


@pytest.mark.parametrize("methode,pad", [("get", "/"), ("get", "/health"), ("get", "/auth/aanmelden"),
                                         ("post", "/scheduler/killswitch")])
def test_onbekende_host_421(client, methode, pad):
    r = getattr(client, methode)(pad, headers={"host": "evil.example:8090"}, follow_redirects=False)
    assert r.status_code == 421
    assert "WEB_TOEGELATEN_HOSTS" in r.text and "evil.example" in r.text
    assert r.headers["x-frame-options"] == "DENY" and "content-security-policy" in r.headers


def test_421_in_eigen_taal_en_escaped(client):
    client.cookies.set("taal", "nl")
    r = client.get("/", headers={"host": "<b>x</b>.example"})
    assert r.status_code == 421 and "Onbekende hostnaam" in r.text
    assert "<b>x</b>" not in r.text


def test_bekende_host_werkt(client):
    assert client.get("/health", headers={"host": "10.0.0.5:8090"}).status_code == 200


def test_no_store_op_dynamische_antwoorden(client):
    r = client.get("/health")
    assert r.headers["cache-control"] == "no-store"
    r = client.get("/", follow_redirects=False)
    assert r.headers["cache-control"] == "no-store"


def test_static_houdt_eigen_caching(client):
    r = client.get("/static/app.js")
    assert r.headers.get("cache-control") != "no-store"
