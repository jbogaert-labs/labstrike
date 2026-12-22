# =============================================================================
# tests/test_client_adres.py  -  Adres van de bezoeker achter een reverse proxy
# =============================================================================
# WAT:   (1) X-Forwarded-For telt enkel als de verbinding van een ingestelde proxy komt,
#            en dan van rechts naar links tot het eerste adres dat geen proxy is;
#        (2) de forward-auth blijft naar de echte verbinding kijken;
#        (3) de rem op aanmelden telt per bezoeker achter de proxy, en het actielogboek
#            krijgt dat adres;
#        (4) elke manier om de app te starten zet uvicorn's eigen verwerking uit, en de
#            drie stacks geven WEB_PROXY_IPS door.
# =============================================================================
from pathlib import Path

import pytest
import yaml

from backend import auth, lokale_accounts as la

config = auth.config
ROOT = Path(__file__).resolve().parent.parent
PROXY = "10.0.0.20"


@pytest.fixture(autouse=True)
def _proxy(monkeypatch):
    monkeypatch.setattr(config, "WEB_PROXY_IPS", [PROXY])
    monkeypatch.setattr(config, "AUTH_PROXY_IPS", [])


def _scope(peer, *xff):
    return {"client": (peer, 1), "headers": [(b"x-forwarded-for", x.encode()) for x in xff]}


@pytest.mark.parametrize("peer, xff, verwacht", [
    (PROXY, ["10.0.30.5"], "10.0.30.5"),
    (PROXY, ["10.0.99.9, 10.0.30.5"], "10.0.30.5"),            # links = door de bezoeker verzonnen
    (PROXY, ["10.0.99.9", "10.0.30.5"], "10.0.30.5"),          # header twee keer
    (PROXY, ["10.0.30.5, 10.0.0.20"], "10.0.30.5"),           # eigen proxy in de keten
    (PROXY, [], PROXY), (PROXY, [""], PROXY), (PROXY, ["onzin"], PROXY),
    (PROXY, ["10.0.99.9, onzin"], PROXY),
    ("::ffff:10.0.0.20", ["2001:db8::1"], "2001:db8::1"),
    ("10.0.30.7", ["10.0.30.5"], "10.0.30.7"),                # rechtstreeks: header telt niet
    ("127.0.0.1", ["10.0.30.5"], "127.0.0.1"),
])
def test_adres(peer, xff, verwacht):
    assert auth.client_adres(_scope(peer, *xff)) == verwacht


def test_auth_proxy_telt_mee_en_alles_vertrouwen_niet(monkeypatch):
    monkeypatch.setattr(config, "WEB_PROXY_IPS", ["0.0.0.0/0", "fout"])
    assert auth.client_adres(_scope(PROXY, "10.0.30.5")) == PROXY
    monkeypatch.setattr(config, "AUTH_PROXY_IPS", ["10.0.0.0/24"])
    assert auth.client_adres(_scope(PROXY, "10.0.30.5")) == "10.0.30.5"


def test_web_proxy_geeft_geen_login(monkeypatch):
    s = _scope(PROXY, "10.0.30.5")
    s["headers"].append((b"x-authentik-username", b"iemand"))
    assert auth.proxy_gebruiker(s) is None
    # Een doorgestuurd adres maakt van een bezoeker nooit een vertrouwde proxy.
    monkeypatch.setattr(config, "AUTH_PROXY_IPS", ["10.0.0.99"])
    s = _scope(PROXY, "10.0.0.99")
    s["headers"].append((b"x-authentik-username", b"iemand"))
    assert auth.proxy_gebruiker(s) is None


def test_rem_en_logboek_per_bezoeker(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import actielog
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "LOKAAL_IP_POGINGEN", 2)
    auth._ip_pogingen.clear()
    monkeypatch.setattr(actielog, "_anoniem", {})
    adressen = []
    monkeypatch.setattr(actielog, "log_actie", lambda a, **k: adressen.append(k["details"]["client_ip"]))

    def fout(*a):
        raise la.LoginFout()
    monkeypatch.setattr(la, "inloggen", fout)
    c = TestClient(app, client=(PROXY, 5), follow_redirects=False)

    def post(ip):
        return c.post("/auth/lokaal", data={"gebruiker": "x", "wachtwoord": "y", "mfa_token": "1"},
                      headers={"X-Forwarded-For": ip}).status_code
    assert [post("10.0.30.5") for _ in range(3)] == [401, 401, 429]
    assert post("10.0.99.9, 10.0.30.5") == 429
    assert post("10.0.30.6") == 401
    assert set(adressen) == {"10.0.30.5", "10.0.30.6"}
    auth._ip_pogingen.clear()


def test_starten_zonder_uvicorn_proxyheaders():
    assert '"--no-proxy-headers"' in (ROOT / "Dockerfile.orchestrator").read_text()
    for pad in ("deploy/compose.yaml", "deploy/plugin/compose.yml"):
        orch = yaml.safe_load((ROOT / pad).read_text())["services"]["orchestrator"]
        assert "--no-proxy-headers" in orch["command"][-1]
        assert orch["environment"]["WEB_PROXY_IPS"] == "${WEB_PROXY_IPS:-}"
    # De ontwikkelstack start met de CMD van de image en leest config.env.
    orch = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["orchestrator"]
    assert "command" not in orch and orch["env_file"]
    assert "\nWEB_PROXY_IPS=" in (ROOT / "config/config.env.example").read_text()
