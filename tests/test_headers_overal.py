# =============================================================================
# tests/test_headers_overal.py  -  Beveiligingsheaders en cookie-vlaggen overal (M5)
# =============================================================================
# WAT:   (1) de vaste headers (X-Frame-Options, nosniff, CSP, Referrer-Policy,
#            Permissions-Policy) staan op gewone pagina's, op 404, op een
#            cross-site-403, op /health, op een download én op een 500;
#        (2) bugfix: een onverwachte fout gaf Starlette's eigen 500, buiten de
#            header-laag; nu een sobere 500 met headers, zonder traceback of
#            foutmelding in de pagina, en met de fout in de containerlog;
#        (3) de sessie-cookie is HttpOnly en SameSite=Lax.
# WAAROM: clickjacking en MIME-sniffing werken op elke pagina die zonder headers
#        terugkomt, ook een foutpagina. Een traceback in de browser toont paden,
#        SQL en soms waarden.
# =============================================================================
import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from backend import webbeveiliging
from backend.config import config
from tests.test_oidc_verloop import omgeving  # noqa: F401  (fixture)

VAST = {"x-frame-options": "DENY", "x-content-type-options": "nosniff",
        "referrer-policy": "same-origin"}


def _heeft_headers(r):
    for k, v in VAST.items():
        assert r.headers.get(k) == v, (k, r.status_code)
    assert "frame-ancestors 'none'" in r.headers.get("content-security-policy", "")
    assert "camera=()" in r.headers.get("permissions-policy", "")


@pytest.fixture
def mini(monkeypatch):
    monkeypatch.setattr(config, "WEB_CSRF_CHECK", True)

    def kapot(request):
        raise RuntimeError("geheime-fout-detail /app/backend/x.py token=abc123")

    def ok(request):
        return PlainTextResponse("ok")

    def download(request):
        return PlainTextResponse("a,b", headers=webbeveiliging.bijlage("x.csv"))
    app = Starlette(routes=[Route("/kapot", kapot), Route("/ok", ok),
                            Route("/download", download), Route("/post", ok, methods=["POST"])])
    app.add_middleware(webbeveiliging.WebBeveiligingMiddleware)
    return TestClient(app, raise_server_exceptions=False)


def test_overal_headers(mini, monkeypatch):
    monkeypatch.setattr(webbeveiliging, "_log_geweigerd", lambda *a: None)
    for r in (mini.get("/ok"), mini.get("/bestaat-niet"), mini.get("/download"),
              mini.post("/post", headers={"Origin": "https://kwaad.test"})):
        _heeft_headers(r)
    assert mini.post("/post", headers={"Origin": "https://kwaad.test"}).status_code == 403


def test_500_met_headers_en_zonder_details(mini, monkeypatch):
    gelogd = []
    monkeypatch.setattr(webbeveiliging._log, "exception", lambda *a: gelogd.append(a))
    r = mini.get("/kapot")
    assert r.status_code == 500
    _heeft_headers(r)
    for lek in ("geheime-fout-detail", "Traceback", "/app/backend", "abc123", "RuntimeError"):
        assert lek not in r.text
    assert gelogd and gelogd[0][2] == "/kapot"


def test_echte_app_pagina_en_404(monkeypatch):
    from fastapi.testclient import TestClient as FTC
    from backend import main
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    c = FTC(main.app, raise_server_exceptions=False)
    for pad in ("/health", "/bestaat-niet-xyz"):
        _heeft_headers(c.get(pad))


def test_sessiecookie_vlaggen(omgeving):  # noqa: F811
    c, _ = omgeving
    r = c.get("/auth/login", params={"next": "/ik"})
    cookie = r.headers.get("set-cookie", "")
    assert cookie.startswith("pentest_sessie=")
    assert "httponly" in cookie.lower() and "samesite=lax" in cookie.lower()
    _heeft_headers(r)
