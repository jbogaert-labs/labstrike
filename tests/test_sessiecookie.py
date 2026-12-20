# =============================================================================
# tests/test_sessiecookie.py  -  Sessiecookie (backlog S6)
# =============================================================================
# WAT:   (1) de sessiecookie na inloggen is HttpOnly + SameSite=Lax, en Secure als
#            AUTH_COOKIE_SECURE aan staat;
#        (2) AUTH_COOKIE_SECURE leeg = automatisch: aan bij een https-AUTH_REDIRECT_URL;
#        (3) een verlopen, vervalste, met een andere sleutel ondertekende of vreemd
#            gevulde sessie (login_ts 'abc', sv None, NaN) geeft opnieuw inloggen
#            (302), nooit een 500.
# WAAROM: float('abc') in de middleware gaf een 500; en wie vergat
#        AUTH_COOKIE_SECURE=true te zetten, stuurde de cookie ook over plain http.
# =============================================================================
import base64
import importlib
import json
import os
import time

import pytest
from itsdangerous import TimestampSigner

from backend import auth
from backend.config import config
from tests.test_oidc_verloop import _start, omgeving  # noqa: F401  (fixture hergebruiken)

DB = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")


@pytest.mark.parametrize("waarde,verwacht", [
    (None, 0.0), (12.5, 12.5), (3, 3.0), ("7", 7.0), ("abc", -1.0), ("", -1.0),
    (float("nan"), -1.0), (float("inf"), -1.0), ("1e999", -1.0), (True, -1.0), ([1], -1.0), ({}, -1.0),
])
def test_sessie_getal(waarde, verwacht):
    assert auth._sessie_getal(waarde) == verwacht


@pytest.mark.parametrize("env,redirect,verwacht", [
    (None, "https://pentest.lan/auth/callback", True),
    ("", "HTTPS://pentest.lan/auth/callback", True),
    (None, "http://10.0.10.151:8090/auth/callback", False),
    (None, "", False),
    ("false", "https://pentest.lan/auth/callback", False),   # expliciet gaat voor
    ("true", "http://x/auth/callback", True),
])
def test_secure_standaard_volgt_redirect(monkeypatch, env, redirect, verwacht):
    import backend.config as cfg
    if env is None:
        monkeypatch.delenv("AUTH_COOKIE_SECURE", raising=False)
    else:
        monkeypatch.setenv("AUTH_COOKIE_SECURE", env)
    monkeypatch.setenv("AUTH_REDIRECT_URL", redirect)
    try:
        assert importlib.reload(cfg).config.AUTH_COOKIE_SECURE is verwacht
    finally:
        monkeypatch.undo()
        importlib.reload(cfg)


def test_middleware_gebruikt_de_instelling():
    from starlette.middleware.sessions import SessionMiddleware
    from backend.main import app
    sm = [m for m in app.user_middleware if m.cls is SessionMiddleware]
    assert len(sm) == 1
    kw = sm[0].kwargs
    assert kw["same_site"] == "lax" and kw["https_only"] == config.AUTH_COOKIE_SECURE


def _sessie_middleware():
    from starlette.middleware.sessions import SessionMiddleware
    from backend.main import app
    app.build_middleware_stack()
    laag = app.middleware_stack
    while laag is not None and not isinstance(laag, SessionMiddleware):
        laag = getattr(laag, "app", None)
    return laag


def _cookie(sessie: dict, sleutel=None) -> str:
    """Een sessiecookie zoals Starlette ze maakt (base64-JSON, ondertekend)."""
    signer = TimestampSigner(str(sleutel)) if sleutel else _sessie_middleware().signer
    data = base64.b64encode(json.dumps(sessie).encode())
    return signer.sign(data).decode()


@DB
def test_cookie_vlaggen_na_login(omgeving):  # noqa: F811
    c, nep = omgeving
    r = c.get(nep.autoriseer(_start(c)))
    assert r.status_code == 303
    sc = [v for k, v in r.headers.multi_items() if k.lower() == "set-cookie" and "pentest_sessie=" in v]
    assert sc, r.headers
    vlaggen = sc[-1].lower()
    assert "httponly" in vlaggen and "samesite=lax" in vlaggen
    assert ("secure" in vlaggen.replace("samesite", "")) == config.AUTH_COOKIE_SECURE


GEBRUIKER = {"gebruikersnaam": "jonas", "groepen": ["pentest-beheer"]}


@DB
@pytest.mark.parametrize("sessie", [
    {"gebruiker": GEBRUIKER, "login_ts": "abc", "sv": 0},
    {"gebruiker": GEBRUIKER, "login_ts": None, "sv": 0},
    {"gebruiker": GEBRUIKER, "login_ts": float("nan"), "sv": 0},
    {"gebruiker": GEBRUIKER, "login_ts": time.time(), "sv": "x"},
    {"gebruiker": GEBRUIKER, "login_ts": time.time(), "sv": [1]},
    {"gebruiker": GEBRUIKER, "login_ts": time.time() - 13 * 3600, "sv": 0},  # verlopen
])
def test_vreemde_of_verlopen_sessie_geeft_login(omgeving, sessie):  # noqa: F811
    c, _ = omgeving
    auth._sv_cache = (0.0, None)
    c.cookies.set("pentest_sessie", _cookie(sessie))
    r = c.get("/ik")
    assert r.status_code == 302 and "/auth/login" in r.headers["location"]


@DB
def test_geldige_sessie_werkt(omgeving):  # noqa: F811
    """Controle op de test zelf: dezelfde cookie-opbouw met geldige waarden is ingelogd."""
    c, _ = omgeving
    auth._sv_cache = (0.0, None)
    c.cookies.set("pentest_sessie", _cookie({"gebruiker": GEBRUIKER, "login_ts": time.time(),
                                             "sv": auth.sessie_versie(vers=True),
                                             "sid": auth.nieuwe_sid()}))
    assert c.get("/ik").status_code == 200


@pytest.mark.parametrize("waarde", ["rommel", "eyJ4IjoxfQ==.abc.def", _cookie.__name__ * 50])
def test_vervalste_cookie_geeft_login(omgeving, waarde):  # noqa: F811
    c, _ = omgeving
    c.cookies.set("pentest_sessie", waarde)
    r = c.get("/ik")
    assert r.status_code == 302 and "/auth/login" in r.headers["location"]


def test_andere_sleutel_geeft_login(omgeving):  # noqa: F811
    c, _ = omgeving
    c.cookies.set("pentest_sessie", _cookie({"gebruiker": GEBRUIKER, "login_ts": time.time(), "sv": 0},
                                            sleutel="x" * 48))
    r = c.get("/ik")
    assert r.status_code == 302 and "/auth/login" in r.headers["location"]
