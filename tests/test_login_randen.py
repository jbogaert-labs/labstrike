# =============================================================================
# tests/test_login_randen.py  -  Randen van de Authentik-login (backlog J5)
# =============================================================================
# WAT:   met dezelfde nep-Authentik als test_oidc_verloop.py (geen netwerk):
#        (1) Authentik onbereikbaar of fout ingesteld (issuer klopt niet, veld
#            ontbreekt) -> nette foutpagina 502, nooit een stacktrace;
#        (2) callback-randen: Authentik weigert (error=...), token-endpoint geeft
#            500, antwoord zonder id_token, onbekende sleutel (kid) -> JWKS één
#            keer opnieuw ophalen en dan weigeren; 'groups' dat geen lijst is;
#        (3) uitloggen met Authentik onbereikbaar -> lokaal uitgelogd;
#        (4) proxy-IP's met een foute regel, sessieversie bij DB-fout, intrekken
#            als het actielogboek faalt;
#        (5) de opstartmelding: login uit, Docker-netwerk als proxy, onvolledige
#            config (vergrendeld of 503), volledig.
# WAAROM: de login is de voordeur. Een onverwachte fout mag nooit iemand binnen-
#        laten en ook nooit de STOP-knop of het dashboard laten crashen.
#        auth.py stond op 86 %.
# =============================================================================
import logging

import httpx
import pytest

from backend import auth
from backend.config import config
from tests.test_oidc_verloop import ISSUER, _start, omgeving  # noqa: F401 (fixture)


def _vervang_handler(monkeypatch, nep, wrapper):
    """Laat de nep-Authentik bepaalde verzoeken anders beantwoorden."""
    origineel = nep.handler

    def h(req):
        return wrapper(req) or origineel(req)
    monkeypatch.setattr(auth, "_http", lambda: httpx.Client(transport=httpx.MockTransport(h)))


# ---------------------------------------------------------------- (1) discovery
@pytest.mark.parametrize("antwoord", [
    lambda req: (_ for _ in ()).throw(httpx.ConnectError("weg")),
    lambda req: httpx.Response(503),
    lambda req: httpx.Response(200, json={"issuer": "https://ander.test/", "authorization_endpoint": "a",
                                          "token_endpoint": "t", "jwks_uri": "j"}),
    lambda req: httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": "a",
                                          "token_endpoint": "t"}),
], ids=["onbereikbaar", "503", "andere-issuer", "geen-jwks"])
def test_login_met_kapotte_discovery_geeft_502(omgeving, monkeypatch, antwoord):  # noqa: F811
    c, nep = omgeving
    _vervang_handler(monkeypatch, nep,
                     lambda req: antwoord(req) if "openid-configuration" in req.url.path else None)
    r = c.get("/auth/login")
    assert r.status_code == 502 and "Authentik onbereikbaar" in r.text
    assert "Traceback" not in r.text


# ---------------------------------------------------------------- (2) callback
def test_authentik_weigert(omgeving):  # noqa: F811
    c, _ = omgeving
    r = c.get("/auth/callback", params={"error": "access_denied"})
    assert r.status_code == 403 and "Login geweigerd" in r.text


@pytest.mark.parametrize("antwoord", [
    httpx.Response(500, text="interne fout met geheim"),
    httpx.Response(200, json={"access_token": "x"}),
], ids=["token-500", "geen-id-token"])
def test_token_endpoint_randen(omgeving, monkeypatch, antwoord):  # noqa: F811
    c, nep = omgeving
    terug = nep.autoriseer(_start(c))
    _vervang_handler(monkeypatch, nep, lambda req: antwoord if req.url.path.endswith("/token/") else None)
    r = c.get(terug)
    assert r.status_code == 403 and "Login mislukt" in r.text
    assert c.get("/ik").status_code in (302, 401)      # niet ingelogd


def test_onbekende_sleutel_haalt_jwks_een_keer_opnieuw(omgeving, monkeypatch):  # noqa: F811
    c, nep = omgeving
    jwks_vragen = []
    _vervang_handler(monkeypatch, nep, lambda req: (jwks_vragen.append(1) or httpx.Response(
        200, json={"keys": [{"kty": "RSA", "kid": "andere", "n": "AQAB", "e": "AQAB"}]}))
        if req.url.path.endswith("/jwks/") else None)
    r = c.get(nep.autoriseer(_start(c)))
    assert r.status_code == 403
    # Eerste keer + één keer opnieuw (sleutelrotatie), daarna opgeven: geen lus.
    assert len(jwks_vragen) == 2


def test_groups_geen_lijst_telt_als_geen_groepen(omgeving, monkeypatch):  # noqa: F811
    c, nep = omgeving
    monkeypatch.setattr(config, "AUTH_ALLOWED_GROUPS", ["pentest-beheer"])
    nep.claims_aanpassing = {"groups": "pentest-beheer"}     # string i.p.v. lijst
    r = c.get(nep.autoriseer(_start(c)))
    assert r.status_code == 403 and "Geen toegang" in r.text


# ---------------------------------------------------------------- (3) logout
def test_uitloggen_met_authentik_onbereikbaar(omgeving, monkeypatch):  # noqa: F811
    c, nep = omgeving
    assert c.get(nep.autoriseer(_start(c))).status_code in (302, 303)
    monkeypatch.setattr(auth, "_discovery", None)

    def weg():
        raise httpx.ConnectError("weg")
    monkeypatch.setattr(auth, "discovery", weg)
    r = c.post("/auth/logout")
    assert r.status_code == 303 and r.headers["location"] == "/auth/login"
    assert c.get("/ik").status_code in (302, 401)


# ---------------------------------------------------------------- (4) hulpjes
def test_proxy_ip_met_foute_regel(monkeypatch):
    monkeypatch.setattr(config, "AUTH_PROXY_IPS", ["geen-netwerk", "10.0.10.20/32"])
    assert auth._ip_vertrouwd("10.0.10.20") is True
    assert auth._ip_vertrouwd("10.0.10.21") is False
    assert auth._ip_vertrouwd("geen-ip") is False
    assert auth._ip_vertrouwd(None) is False


def test_sessieversie_bij_db_fout_laatst_gekende(monkeypatch):
    from backend import db

    def weg(*a, **k):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(db, "query", weg)
    monkeypatch.setattr(auth, "_sv_cache", (0.0, 7))
    assert auth.sessie_versie(vers=True) == 7
    monkeypatch.setattr(auth, "_sv_cache", (0.0, None))
    assert auth.sessie_versie(vers=True) == 0


def test_intrekken_als_actielog_faalt(monkeypatch, caplog):
    from backend import actielog, db
    monkeypatch.setattr(db, "execute", lambda sql, p=(): {"sessie_versie": 4})

    def stuk(*a, **k):
        raise RuntimeError("logboek weg")
    monkeypatch.setattr(actielog, "log_actie", stuk)
    monkeypatch.setattr(auth, "_sv_cache", (0.0, None))
    assert auth.trek_sessies_in("jonas") == 4
    assert "niet in actielog" in caplog.text
    assert auth._sv_cache[1] == 4


# ---------------------------------------------------------------- (5) opstart
def _opstart(monkeypatch, caplog, **kw):
    basis = {"AUTH_ENABLED": True, "AUTH_PROXY_IPS": [], "AUTH_MODUS": "aan"}
    basis.update(kw)
    for k, v in basis.items():
        monkeypatch.setattr(config, k, v)
    caplog.clear()
    with caplog.at_level(logging.INFO):
        auth.log_status_bij_opstart()
    return caplog.text


def test_opstartmelding(monkeypatch, caplog):
    assert "SIGN-IN IS OFF" in _opstart(monkeypatch, caplog, AUTH_ENABLED=False)

    monkeypatch.setattr(auth, "ontbrekende_config", lambda: [])
    t = _opstart(monkeypatch, caplog, AUTH_PROXY_IPS=["172.16.0.0/12", "rommel", "10.0.10.20"])
    assert "Docker network" in t and "invalid value 'rommel'" in t
    assert "sign-in through Authentik active" in t

    monkeypatch.setattr(auth, "ontbrekende_config", lambda: ["AUTH_OIDC_ISSUER"])
    # Vergrendeld enkel zonder lokaal account: met een account werkt aanmelden gewoon.
    monkeypatch.setattr(auth, "lokaal_mogelijk", lambda: False)
    assert "LOCKED" in _opstart(monkeypatch, caplog, AUTH_MODUS="auto")
    monkeypatch.setattr(auth, "lokaal_mogelijk", lambda: True)
    t = _opstart(monkeypatch, caplog, AUTH_MODUS="auto")
    assert "LOCKED" not in t and "local accounts" in t
    assert "(503)" in _opstart(monkeypatch, caplog, AUTH_MODUS="aan")
