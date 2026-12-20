# =============================================================================
# tests/test_crosssite_randen.py  -  Randen van de cross-site-controle (backlog N4)
# =============================================================================
# WAT:   webbeveiliging.beoordeel() met hoofdletters in Origin/Host, de standaard-
#        poort aan één kant, IPv6-hosts, IDN (punycode), een Referer zonder Origin,
#        Origin én Referer samen, userinfo-trucs ('host@kwaad') en lege of rare
#        waarden. Plus de middleware: een geweigerde POST bereikt de route nooit.
# WAAROM: de controle vergelijkt host:poort als tekst. Elke rand waar twee
#        schrijfwijzen van dezelfde host verschillen, geeft ofwel een valse
#        weigering (knoppen werken niet), ofwel een gat (een andere site mag posten).
# =============================================================================
import pytest
from fastapi.testclient import TestClient

from backend import webbeveiliging as wb
from backend.config import config

HOST = "10.0.10.151:8090"


@pytest.fixture(autouse=True)
def cfg(monkeypatch):
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "")
    monkeypatch.setattr(config, "WEB_TOEGELATEN_ORIGINS", [])


@pytest.mark.parametrize("host, origin", [
    (HOST, "HTTP://10.0.10.151:8090"),                 # schema/host in hoofdletters
    ("PENTEST.LAN:8090", "http://pentest.lan:8090"),      # Host in hoofdletters
    ("pentest.lan", "http://pentest.lan:80"),             # standaardpoort in Origin
    ("pentest.lan:80", "http://pentest.lan"),             # standaardpoort in Host
    ("pentest.lan:443", "https://pentest.lan"),
    ("[fd00::151]:8090", "http://[fd00::151]:8090"),      # IPv6
    ("[fd00::151]", "http://[FD00::151]:80"),
    ("xn--bcher-kva.lan:8090", "http://xn--bcher-kva.lan:8090"),  # IDN = punycode
    (" pentest.lan:8090 ", " http://pentest.lan:8090"),   # witruimte rond de waarden
])
def test_zelfde_site_in_andere_schrijfwijze_mag(host, origin):
    assert wb.beoordeel("POST", host, origin, None) is None


@pytest.mark.parametrize("host, origin", [
    (HOST, "http://10.0.10.151:8090@kwaad.example"),   # userinfo-truc
    (HOST, "http://kwaad.example@10.0.10.151:8090"),   # ook userinfo: geweigerd
    (HOST, "http://10.0.10.151.kwaad.example:8090"),
    (HOST, "http://10.0.10.151:80901"),
    ("[fd00::151]:8090", "http://[fd00::152]:8090"),
    ("xn--bcher-kva.lan:8090", "http://bücher.lan:8090"),  # niet-punycode = andere tekst
    (HOST, "http://10.0.10.151:8090, http://kwaad.example"),  # twee waarden
    (HOST, ""), (HOST, "   "), (HOST, " NULL "), (HOST, "javascript:alert(1)"),
    (None, "http://10.0.10.151:8090"),                 # geen Host en niets toegelaten
])
def test_andere_of_onleesbare_bron_geweigerd(host, origin):
    assert wb.beoordeel("POST", host, origin, None)


def test_referer_zonder_origin():
    assert wb.beoordeel("POST", HOST, None, "http://10.0.10.151:8090/opdrachten/3?x=1") is None
    assert wb.beoordeel("POST", HOST, None, "https://kwaad.example/10.0.10.151:8090")
    assert wb.beoordeel("POST", HOST, None, "about:blank")
    assert wb.beoordeel("POST", HOST, None, "") is None    # lege Referer = geen browsercontext


def test_origin_gaat_voor_referer():
    # Een goede Referer redt een vreemde Origin niet, en omgekeerd.
    assert wb.beoordeel("POST", HOST, "https://kwaad.example", "http://10.0.10.151:8090/")
    assert wb.beoordeel("POST", HOST, "http://10.0.10.151:8090", "https://kwaad.example/") is None


@pytest.mark.parametrize("methode", ["post", "PUT", "Patch", "DELETE"])
def test_methode_hoofdletterongevoelig(methode):
    assert wb.beoordeel(methode, HOST, "https://kwaad.example", None)


@pytest.mark.parametrize("methode", ["GET", "head", "OPTIONS"])
def test_lezen_altijd_door(methode):
    assert wb.beoordeel(methode, HOST, "null", None) is None


def test_toegelaten_origins_met_pad_hoofdletters_en_poort(monkeypatch):
    monkeypatch.setattr(config, "WEB_TOEGELATEN_ORIGINS",
                        ["HTTPS://Pentest.Thuis.LAN/pad/", "proxy.lan:443", "  "])
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "https://login.lan:8443/auth/callback")
    for o in ("https://pentest.thuis.lan", "https://proxy.lan", "https://login.lan:8443"):
        assert wb.beoordeel("POST", HOST, o, None) is None, o
    assert wb.beoordeel("POST", HOST, "https://login.lan", None)


def test_middleware_weigert_voor_de_route(monkeypatch):
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit", raising=False)
    monkeypatch.setattr(config, "WEB_CSRF_CHECK", True)
    monkeypatch.setattr(wb, "_log_geweigerd", lambda *a: None)
    c = TestClient(app, follow_redirects=False)
    r = c.post("/auth/sessies-intrekken",
               headers={"Origin": "http://testserver@kwaad.example"})
    assert r.status_code == 403
    r = c.post("/auth/sessies-intrekken", headers={"Origin": "HTTP://TESTSERVER"})
    assert r.status_code == 303
