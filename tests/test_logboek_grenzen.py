# =============================================================================
# tests/test_logboek_grenzen.py  -  Geweigerde anonieme requests in het actielogboek
# =============================================================================
# WAT:   (1) in de vergrendelde stand en bij een cross-site-weigering komt er hooguit één
#            rij per adres per minuut in het logboek, welk pad er ook gevraagd wordt;
#            wat onderdrukt werd, staat geteld in de volgende rij;
#        (2) over alle adressen samen is er een maximum per minuut;
#        (3) elke request wordt nog altijd geweigerd.
# =============================================================================
import pytest
from fastapi.testclient import TestClient

from backend import actielog, auth, lokale_accounts

config = auth.config


@pytest.fixture
def rijen(monkeypatch):
    uit = []
    monkeypatch.setattr(actielog, "_anoniem", {})
    monkeypatch.setattr(actielog, "_anoniem_totaal", [0.0, 0])
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **k: uit.append((actie, k)))
    monkeypatch.setattr(lokale_accounts, "aantal_actief", lambda: 0)
    for k, v in {"AUTH_ENABLED": True, "AUTH_MODUS": "auto", "AUTH_OIDC_ISSUER": "",
                 "AUTH_PROXY_IPS": [], "WEB_PROXY_IPS": []}.items():
        monkeypatch.setattr(config, k, v)
    return uit


def _client(ip="10.0.20.7"):
    from backend.main import app
    return TestClient(app, client=(ip, 1), follow_redirects=False)


@pytest.mark.parametrize("kop, tekst", [({}, "vergrendeld"),
                                        ({"Origin": "https://ander.example"}, "cross-site")])
def test_een_rij_per_adres(rijen, monkeypatch, kop, tekst):
    c = _client()
    assert {c.post(f"/runs/{i}", headers=kop).status_code for i in range(20)} == {403}
    assert len(rijen) == 1 and tekst in rijen[0][1]["resultaat"]
    assert rijen[0][1]["details"] == {"client_ip": "10.0.20.7"}
    assert _client("10.0.20.8").post("/x", headers=kop).status_code == 403
    assert len(rijen) == 2
    for v in actielog._anoniem.values():
        v[0] -= 61
    c.post("/y", headers=kop)
    assert rijen[-1][1]["details"]["onderdrukt_vorige_minuut"] == 19


def test_totaal_over_alle_adressen(rijen, monkeypatch):
    monkeypatch.setattr(actielog, "_ANONIEM_MAX_RIJEN", 5)
    goed = [actielog._anoniem_toelaten(f"10.0.30.{i}", "x")[0] for i in range(12)]
    assert goed.count(True) == 5
    actielog._anoniem_totaal[0] -= 61
    assert actielog._anoniem_toelaten("10.0.30.99", "x")[0]
