# =============================================================================
# tests/test_webbeveiliging.py  -  Cross-site POST-weigering + beveiligingsheaders
# =============================================================================
# WAT:   Test de regels van webbeveiliging.beoordeel() zonder webserver, en de
#        middleware zelf met een minimale Starlette-app (geen DB nodig).
# WAAROM: dit slot houdt een vreemde webpagina tegen die een aanval of de
#        kill-switch zou posten; een regressie hier merk je anders niet.
# =============================================================================
import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from backend import webbeveiliging as wb
from backend.config import config

HOST = "10.0.10.151:8090"


def test_get_altijd_door():
    assert wb.beoordeel("GET", HOST, "https://kwaad.example", None) is None


def test_zelfde_site_door():
    assert wb.beoordeel("POST", HOST, "http://10.0.10.151:8090", None) is None
    assert wb.beoordeel("POST", HOST, None, "http://10.0.10.151:8090/targets/3") is None


def test_andere_site_geweigerd():
    assert wb.beoordeel("POST", HOST, "https://kwaad.example", None)
    assert wb.beoordeel("POST", HOST, None, "https://kwaad.example/x")
    # andere poort op dezelfde host is ook een andere site
    assert wb.beoordeel("POST", HOST, "http://10.0.10.151:9999", None)


def test_null_origin_geweigerd():
    assert wb.beoordeel("POST", HOST, "null", None)


def test_zonder_headers_door():
    # curl/scripts/de deploy-timer sturen geen Origin of Referer.
    assert wb.beoordeel("POST", HOST, None, None) is None


def test_standaardpoort_en_extra_origin(monkeypatch):
    assert wb.beoordeel("POST", "pentest.lan:443", "https://pentest.lan", None) is None
    monkeypatch.setattr(config, "WEB_TOEGELATEN_ORIGINS", ["https://pentest.thuis.lan"])
    assert wb.beoordeel("POST", HOST, "https://pentest.thuis.lan", None) is None


def _client():
    async def ok(request):
        return PlainTextResponse("ok")
    app = Starlette(routes=[Route("/", ok, methods=["GET", "POST"])])
    app.add_middleware(wb.WebBeveiligingMiddleware)
    return TestClient(app, base_url="http://10.0.10.151:8090")


def test_middleware_headers_en_weigering(monkeypatch):
    monkeypatch.setattr(wb, "_log_geweigerd", lambda scope, reden: None)  # geen DB
    c = _client()
    r = c.get("/")
    assert r.status_code == 200
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert c.post("/", headers={"Origin": "http://10.0.10.151:8090"}).status_code == 200
    r = c.post("/", headers={"Origin": "https://kwaad.example"})
    assert r.status_code == 403
    assert r.headers["x-frame-options"] == "DENY"


def test_middleware_uit_te_zetten(monkeypatch):
    monkeypatch.setattr(config, "WEB_CSRF_CHECK", False)
    c = _client()
    assert c.post("/", headers={"Origin": "https://kwaad.example"}).status_code == 200


def test_csp_scripts_enkel_van_onszelf():
    # Backlog B6: geen 'unsafe-inline' meer voor scripts (alles in /static/app.js).
    csp = dict(wb._headers_nu())[b"content-security-policy"].decode()
    script_src = next(d for d in csp.split(";") if d.strip().startswith("script-src"))
    assert script_src.strip() == "script-src 'self'"


def test_static_app_js_bereikbaar():
    from backend import main
    r = TestClient(main.app).get("/static/app.js")
    assert r.status_code == 200 and "data-bevestig" in r.text


def test_hsts_enkel_achter_https(monkeypatch):
    """Backlog E8: HSTS enkel als AUTH_COOKIE_SECURE=true (dashboard achter HTTPS);
    op plain http :8090 nooit. Zonder includeSubDomains/preload."""
    monkeypatch.setattr(config, "AUTH_COOKIE_SECURE", False)
    assert "strict-transport-security" not in _client().get("/").headers
    monkeypatch.setattr(config, "AUTH_COOKIE_SECURE", True)
    h = _client().get("/").headers["strict-transport-security"]
    assert h == "max-age=31536000"


# --- CSP form-action (security scan 20-12) ------------------------------------

def test_csp_form_action_alleen_eigen_origin(monkeypatch):
    # Without OIDC: forms may only post to this app (an injected form cannot
    # send data to another site).
    monkeypatch.setattr(config, "AUTH_OIDC_ISSUER", "")
    csp = _client().get("/").headers["content-security-policy"]
    assert "form-action 'self'" in csp
    assert csp.rstrip().endswith("form-action 'self'")
    assert "frame-ancestors 'none'" in csp and "default-src 'self'" in csp


def test_csp_form_action_met_oidc_issuer(monkeypatch):
    # Logout redirects to Authentik's end-session endpoint: its origin is allowed,
    # never its path (CSP source lists match on origin here).
    uitgever = "https://Login.Example.org:9443/application/o/pentest/"
    monkeypatch.setattr(config, "AUTH_OIDC_ISSUER", uitgever)
    csp = _client().get("/").headers["content-security-policy"]
    assert "form-action 'self' https://login.example.org:9443;" in csp + ";"


@pytest.mark.parametrize("issuer", [
    "javascript:alert(1)", "ftp://auth.example.org/", "https://", "niet een url",
    "https://a.example.org; script-src *", "https://x@auth.example.org/",
    "https://[::1/",
])
def test_csp_form_action_negeert_rare_issuer(monkeypatch, issuer):
    # A malformed issuer must never widen the policy or inject another directive.
    monkeypatch.setattr(config, "AUTH_OIDC_ISSUER", issuer)
    assert wb._form_action() == b"; form-action 'self'"
