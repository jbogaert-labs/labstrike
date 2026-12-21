# =============================================================================
# tests/test_login_standaard.py  -  Login standaard aan (auto), vergrendeling, STOP
# =============================================================================
# WAT:   Test de drie login-standen (auto/aan/uit), dat STOP in elke stand werkt,
#        en forward-auth: de gebruikersnaam-header telt enkel van een vertrouwd IP.
# WAAROM: testronde 30/11: het dashboard had geen login en iedereen op het LAN kon
#        'Cyclus nu draaien', triage of de kill-switch bedienen. Dit slot mag niet
#        stil terug openvallen, en STOP mag nooit achter de login vastzitten.
# VEILIG: minimale Starlette-app, geen DB (logboek-aanroep nagebootst).
# =============================================================================
import os
import subprocess
import sys

import pytest
from starlette.applications import Starlette
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from backend import auth
from backend.config import config


async def _ok(request):
    return PlainTextResponse("ok")


async def _wie(request):
    return JSONResponse({"actor": auth.actor(request)})


def _met_client(app, ip):
    """Zet het bron-IP van elke request (TestClient-versies verschillen hierin)."""
    async def wrapper(scope, receive, send):
        if scope["type"] == "http":
            scope["client"] = (ip, 4444)
        await app(scope, receive, send)
    return wrapper


def _app():
    app = Starlette(routes=[
        Route("/", _ok), Route("/run", _ok, methods=["POST"]),
        Route("/scheduler/stop", _ok, methods=["POST"]),
        Route("/wie", _wie, methods=["GET", "POST"]),
    ])
    app.add_middleware(auth.AuthMiddleware)
    app.add_middleware(SessionMiddleware, secret_key="x" * 40)
    return app


@pytest.fixture
def geen_oidc(monkeypatch):
    """OIDC niet ingesteld (zoals nu op de box)."""
    monkeypatch.setattr(config, "AUTH_OIDC_ISSUER", "")
    monkeypatch.setattr(config, "AUTH_OIDC_CLIENT_ID", "")
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "")
    monkeypatch.setattr(config, "AUTH_OIDC_CLIENT_SECRET_FILE", "/bestaat/niet")
    monkeypatch.setattr(config, "AUTH_PROXY_IPS", [])
    monkeypatch.setattr(auth, "_log_vergrendeld", lambda scope: None)
    # V3: standaard geen lokaal account (dan geldt de oude vergrendelde stand).
    from backend import lokale_accounts
    monkeypatch.setattr(lokale_accounts, "aantal_actief", lambda: 0)
    return monkeypatch


def _modus(mp, modus):
    mp.setattr(config, "AUTH_MODUS", modus)
    mp.setattr(config, "AUTH_ENABLED", modus != "uit")


def test_auto_zonder_login_is_vergrendeld(geen_oidc):
    _modus(geen_oidc, "auto")
    c = TestClient(_app())
    # PT-01: vergrendeld = enkel de instelpagina, geen dashboard-inhoud meer.
    r = c.get("/")
    assert r.status_code == 403 and "lokale_accounts aanmaken" in r.text and "ok" != r.text
    r = c.post("/run")
    assert r.status_code == 403 and "Vergrendeld" in r.text
    assert "/scheduler/stop" in r.text              # STOP-knop op de weigerpagina
    assert c.post("/scheduler/stop").status_code == 200
    assert auth.vergrendeld() is True


def test_aan_zonder_config_dicht_maar_stop_werkt(geen_oidc):
    _modus(geen_oidc, "aan")
    c = TestClient(_app())
    assert c.get("/").status_code == 503
    assert c.post("/run").status_code == 503
    assert c.post("/scheduler/stop").status_code == 200


def test_uit_is_open(geen_oidc):
    _modus(geen_oidc, "uit")
    c = TestClient(_app())
    assert c.post("/run").status_code == 200
    assert auth.vergrendeld() is False


def test_forward_auth_van_vertrouwde_proxy(geen_oidc):
    _modus(geen_oidc, "auto")
    geen_oidc.setattr(config, "AUTH_PROXY_IPS", ["10.0.0.5/32"])
    proxy = TestClient(_met_client(_app(), "10.0.0.5"))
    h = {"X-authentik-username": "jonas", "X-authentik-groups": "admins|pentest"}
    # Zonder AUTH_BEHEER_GROUPS is een SSO-gebruiker alleen-lezen (PT-18): geen beheer.
    geen_oidc.setattr(config, "AUTH_BEHEER_GROUPS", [])
    assert proxy.post("/run", headers=h).status_code == 403
    geen_oidc.setattr(config, "AUTH_BEHEER_GROUPS", ["admins"])
    assert proxy.post("/run", headers=h).status_code == 200
    assert proxy.get("/wie", headers=h).json()["actor"] == "ui:jonas"
    # Zonder header via de proxy: nog steeds vergrendeld.
    assert proxy.post("/run").status_code == 403
    # Geen cookie met de login: een volgende request zonder header is niet ingelogd
    # (PT-01: en krijgt dus enkel de instelpagina, niet de route zelf).
    assert proxy.get("/wie").status_code == 403


def test_forward_auth_header_van_elders_genegeerd(geen_oidc):
    _modus(geen_oidc, "auto")
    geen_oidc.setattr(config, "AUTH_PROXY_IPS", ["10.0.0.5/32"])
    lan = TestClient(_met_client(_app(), "10.0.10.77"))
    r = lan.post("/run", headers={"X-authentik-username": "jonas"})
    assert r.status_code == 403


def test_forward_auth_respecteert_beheergroep(geen_oidc):
    _modus(geen_oidc, "auto")
    geen_oidc.setattr(config, "AUTH_PROXY_IPS", ["10.0.0.5"])
    geen_oidc.setattr(config, "AUTH_BEHEER_GROUPS", ["admins"])
    geen_oidc.setattr(auth, "_log_geweigerd", lambda g, s: None)
    proxy = TestClient(_met_client(_app(), "10.0.0.5"))
    kijker = {"X-authentik-username": "klant", "X-authentik-groups": "klanten"}
    assert proxy.post("/run", headers=kijker).status_code == 403
    assert proxy.post("/scheduler/stop", headers=kijker).status_code == 200


@pytest.mark.parametrize("waarde,modus", [(None, "auto"), ("auto", "auto"),
                                          ("false", "uit"), ("true", "aan")])
def test_standaard_is_auto(waarde, modus):
    """Zonder AUTH_ENABLED in config.env staat de login AAN (auto), niet uit."""
    env = {k: v for k, v in os.environ.items() if k != "AUTH_ENABLED"}
    if waarde is not None:
        env["AUTH_ENABLED"] = waarde
    uit = subprocess.run([sys.executable, "-c",
                          "from backend.config import config as c; print(c.AUTH_MODUS)"],
                         env=env, capture_output=True, text=True, check=True,
                         cwd=os.path.dirname(os.path.dirname(__file__)))
    assert uit.stdout.strip() == modus
