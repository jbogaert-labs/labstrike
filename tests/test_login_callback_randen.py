# =============================================================================
# tests/test_login_callback_randen.py  -  Login-callback met rare invoer (O8)
# =============================================================================
# WAT:   /auth/callback met: een state vol niet-ASCII-tekens, een te lange state of
#        code, een ontbrekende of lege state/code, dubbele parameters, een 'error'
#        van Authentik met een regeleinde (logregel vervalsen), en een ID-token
#        waarvan naam/gebruikersnaam stuurtekens of een regeleinde bevatten.
#        Telkens een nette 400/403 of een schone naam, nooit een 500.
# WAAROM: bugs: 'state=é' gaf een 500 (compare_digest weigert niet-ASCII-tekst);
#        'error' en de gebruikersnaam gingen ongefilterd de containerlog en het
#        actielogboek in, zodat een regeleinde er een valse regel van maakte.
# =============================================================================
import logging

import pytest

from tests.test_oidc_verloop import _start, omgeving  # noqa: F401  (fixture)


@pytest.mark.parametrize("staat", ["é", "状態", "\x00", "a" * 201, " "])
def test_rare_state_geeft_400(omgeving, staat):  # noqa: F811
    c, nep = omgeving
    nep.autoriseer(_start(c))
    r = c.get("/auth/callback", params={"code": "code-0", "state": staat})
    assert r.status_code == 400 and "verlopen" in r.text


@pytest.mark.parametrize("params", [{}, {"code": "x"}, {"state": "x"}, {"code": "", "state": ""},
                                    {"code": "c" * 2001, "state": "x"}])
def test_ontbrekend_of_te_lang(omgeving, params):  # noqa: F811
    c, nep = omgeving
    _start(c)
    assert c.get("/auth/callback", params=params).status_code == 400


def test_dubbele_parameters_en_zonder_flow(omgeving):  # noqa: F811
    c, nep = omgeving
    terug = nep.autoriseer(_start(c))
    r = c.get(terug + "&state=vervalst")          # laatste waarde telt: vervalst
    assert r.status_code == 400
    c.cookies.clear()
    assert c.get("/auth/callback?code=x&state=y").status_code == 400


def test_error_kan_geen_logregel_vervalsen(omgeving, caplog):  # noqa: F811
    c, nep = omgeving
    _start(c)
    with caplog.at_level(logging.WARNING):
        r = c.get("/auth/callback", params={"error": "access_denied\n2026-12-01 INFO login: admin\x1b[2J"})
    assert r.status_code == 403
    regels = [rec.getMessage() for rec in caplog.records if "geweigerd door Authentik" in rec.getMessage()]
    assert regels and all("\n" not in m and "\x1b" not in m for m in regels)


@pytest.mark.parametrize("claims, naam", [
    ({"preferred_username": "alice\nINFO login: admin", "name": "J\x1b[31m"}, "alice INFO login: admin"),
    ({"preferred_username": "\x00\x07", "email": None}, "u-123"),
    ({"preferred_username": "ﬀ" * 300}, "ﬀ" * 100),
])
def test_naam_uit_token_schoon(omgeving, claims, naam):  # noqa: F811
    c, nep = omgeving
    nep.claims_aanpassing = claims
    assert c.get(nep.autoriseer(_start(c))).status_code == 303
    html = c.get("/ik").text
    assert f"ui:{naam}" in html
    assert "\x1b" not in html and "\x07" not in html


@pytest.mark.parametrize("flow", [{"state": "s", "ts": "abc"}, {"state": "s", "ts": None}, {"state": "s", "ts": {}},
                                  "geen dict", ["s"]])
def test_onleesbare_flow_telt_als_verlopen(flow):
    from starlette.requests import Request
    from backend import auth
    req = Request({"type": "http", "method": "GET", "path": "/auth/callback", "query_string": b"",
                   "headers": [(b"cookie", b"taal=nl")], "session": {"oidc_flow": flow}})
    r = auth.callback(req, code="c", state="s")
    assert r.status_code == 400 and "verlopen" in r.body.decode()
