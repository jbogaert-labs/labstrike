# =============================================================================
# tests/test_oidc_verloop.py  -  volledig OIDC-verloop tegen een nep-Authentik (B11)
# =============================================================================
# WAT:   een nep-provider (httpx.MockTransport: discovery, JWKS, token-endpoint met
#        een echte RSA-sleutel) en de echte routes /auth/login -> /auth/callback ->
#        /ik -> /auth/logout. Plus de aanvallen die de code moet tegenhouden:
#        vervalste state, hergebruikte callback, verkeerde nonce/audience/issuer,
#        alg 'none', foute PKCE-verifier, open redirect, groep zonder toegang,
#        verlopen sessie, alleen-lezen-rol.
# WAAROM: de login-code had enkel losse unit-tests. Een fout in de samenhang (PKCE
#        niet meegestuurd, nonce niet vergeleken, sessie niet vernieuwd) zie je
#        enkel als je het hele verloop doorloopt. Geen netwerk: alles is nagebootst.
# =============================================================================
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from backend import auth
from backend.config import config

ISSUER = "https://authentik.test/application/o/pentest-orchestrator/"
CLIENT_ID = "orch-client"
SECRET = "nep-client-secret-enkel-voor-tests"
REDIRECT = "https://testserver/auth/callback"

_SLEUTEL = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_JWK = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_SLEUTEL.public_key()))
_JWK.update(kid="sleutel-1", use="sig", alg="RS256")


class NepAuthentik:
    """Gedraagt zich als Authentik's OIDC-provider. 'claims_aanpassing' en 'alg'
    laten een test een vervalst of fout token uitgeven."""

    def __init__(self):
        self.codes = {}           # code -> (challenge, nonce)
        self.claims_aanpassing = {}
        self.alg = "RS256"
        self.groepen = ["pentest-beheer"]

    def autoriseer(self, auth_url: str) -> str:
        """Wat Authentik doet na een geslaagde login: code teruggeven aan de redirect."""
        q = {k: v[0] for k, v in parse_qs(urlparse(auth_url).query).items()}
        assert q["client_id"] == CLIENT_ID and q["redirect_uri"] == REDIRECT
        assert q["code_challenge_method"] == "S256" and q["response_type"] == "code"
        code = "code-" + str(len(self.codes))
        self.codes[code] = (q["code_challenge"], q["nonce"])
        return f"/auth/callback?code={code}&state={q['state']}"

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={
                "issuer": ISSUER,
                "authorization_endpoint": "https://authentik.test/application/o/authorize/",
                "token_endpoint": "https://authentik.test/application/o/token/",
                "jwks_uri": "https://authentik.test/application/o/pentest-orchestrator/jwks/",
                "end_session_endpoint": "https://authentik.test/application/o/pentest-orchestrator/end-session/",
            })
        if req.url.path.endswith("/jwks/"):
            return httpx.Response(200, json={"keys": [_JWK]})
        if req.url.path.endswith("/token/"):
            f = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            if f.get("client_secret") != SECRET or f.get("client_id") != CLIENT_ID:
                return httpx.Response(401, json={"error": "invalid_client"})
            if f.get("code") not in self.codes:
                return httpx.Response(400, json={"error": "invalid_grant"})
            challenge, nonce = self.codes.pop(f["code"])   # code is éénmalig
            # PKCE: de verifier moet hashen naar de challenge uit de login-stap.
            berekend = base64.urlsafe_b64encode(
                hashlib.sha256(f.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
            if berekend != challenge:
                return httpx.Response(400, json={"error": "invalid_grant", "reden": "pkce"})
            nu = int(time.time())
            claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "u-123", "iat": nu, "exp": nu + 300,
                      "nonce": nonce, "preferred_username": "jonas", "name": "Jonas Test",
                      "email": "jonas@example.test", "groups": self.groepen}
            claims.update(self.claims_aanpassing)
            if self.alg == "none":
                token = jwt.encode(claims, None, algorithm="none")
            else:
                token = jwt.encode(claims, _SLEUTEL, algorithm="RS256", headers={"kid": "sleutel-1"})
            return httpx.Response(200, json={"id_token": token, "access_token": "x", "token_type": "Bearer"})
        return httpx.Response(404)


@pytest.fixture
def omgeving(monkeypatch, tmp_path):
    geheim = tmp_path / "client_secret"
    geheim.write_text(SECRET)
    for k, v in {"AUTH_ENABLED": True, "AUTH_MODUS": "aan", "AUTH_OIDC_ISSUER": ISSUER,
                 "AUTH_OIDC_CLIENT_ID": CLIENT_ID, "AUTH_OIDC_CLIENT_SECRET_FILE": str(geheim),
                 "AUTH_REDIRECT_URL": REDIRECT, "AUTH_ALLOWED_GROUPS": [],
                 "AUTH_BEHEER_GROUPS": ["pentest-beheer"], "AUTH_PROXY_IPS": []}.items():
        monkeypatch.setattr(config, k, v)
    nep = NepAuthentik()
    monkeypatch.setattr(auth, "_http", lambda: httpx.Client(transport=httpx.MockTransport(nep.handler)))
    # Caches leeg: anders hergebruikt een test de discovery/JWKS van een vorige.
    monkeypatch.setattr(auth, "_discovery", None)
    monkeypatch.setattr(auth, "_jwks", None)
    # V3: geen lokale accounts (zoals een box met enkel Authentik). Anders hangt de
    # redirect (/auth/login of de keuzepagina) af van wat andere tests in de DB zetten.
    from backend import lokale_accounts
    monkeypatch.setattr(lokale_accounts, "aantal_actief", lambda: 0)
    # Actielog niet echt schrijven (geen DB nodig voor deze test).
    import backend.actielog as al
    monkeypatch.setattr(al, "log_actie", lambda *a, **k: None)
    from backend.main import app
    # https: de sessie-cookie kan Secure zijn; zo stuurt de testclient hem altijd mee.
    c = TestClient(app, base_url="https://testserver", follow_redirects=False)
    return c, nep


def _start(c, nxt="/ik"):
    r = c.get("/auth/login", params={"next": nxt})
    assert r.status_code == 302 and r.headers["location"].startswith("https://authentik.test/")
    return r.headers["location"]


def test_volledig_verloop_en_wie_ben_ik(omgeving):
    c, nep = omgeving
    assert c.get("/ik").status_code == 302                 # niet ingelogd -> naar login
    terug = nep.autoriseer(_start(c))
    r = c.get(terug)
    assert r.status_code == 303 and r.headers["location"] == "/ik"
    r = c.get("/ik")
    assert r.status_code == 200
    assert "Jonas Test" in r.text and "pentest-beheer" in r.text and "beheer" in r.text
    assert "ui:jonas" in r.text and "verloopt uiterlijk" in r.text
    # Uitloggen: sessie weg en door naar Authentik's end-session.
    r = c.post("/auth/logout", headers={"origin": "https://testserver"})
    assert r.status_code == 303 and "end-session" in r.headers["location"]
    assert c.get("/ik").status_code == 302


def test_callback_niet_herbruikbaar(omgeving):
    c, nep = omgeving
    terug = nep.autoriseer(_start(c))
    assert c.get(terug).status_code == 303
    c.cookies.clear()
    assert c.get(terug).status_code == 400                 # flow is éénmalig


def test_vervalste_state(omgeving):
    c, nep = omgeving
    terug = nep.autoriseer(_start(c))
    vals = terug.split("&state=")[0] + "&state=vervalst"
    assert c.get(vals).status_code == 400


@pytest.mark.parametrize("aanpassing", [
    {"nonce": "andere-nonce"},
    {"aud": "andere-app"},
    {"iss": "https://kwaadaardig.test/"},
    {"exp": int(time.time()) - 3600},
])
def test_ongeldig_token_geweigerd(omgeving, aanpassing):
    c, nep = omgeving
    nep.claims_aanpassing = aanpassing
    assert c.get(nep.autoriseer(_start(c))).status_code == 403
    assert c.get("/ik").status_code == 302                 # niet ingelogd geraakt


def test_alg_none_geweigerd(omgeving):
    c, nep = omgeving
    nep.alg = "none"
    assert c.get(nep.autoriseer(_start(c))).status_code == 403


def test_foute_pkce_verifier_geweigerd(omgeving, monkeypatch):
    c, nep = omgeving
    auth_url = _start(c)
    # Nep-provider bewaart een ANDERE challenge: de echte verifier past er dan niet op.
    terug = nep.autoriseer(auth_url)
    code = parse_qs(urlparse(terug).query)["code"][0]
    nep.codes[code] = ("verkeerde-challenge", nep.codes[code][1])
    assert c.get(terug).status_code == 403


def test_geen_open_redirect(omgeving):
    c, nep = omgeving
    terug = nep.autoriseer(_start(c, nxt="//kwaadaardig.test/x"))
    assert c.get(terug).headers["location"] == "/"


def test_groep_zonder_toegang(omgeving, monkeypatch):
    c, nep = omgeving
    monkeypatch.setattr(config, "AUTH_ALLOWED_GROUPS", ["pentesters"])
    nep.groepen = ["klant"]
    assert c.get(nep.autoriseer(_start(c))).status_code == 403


def test_alleen_lezen_rol_op_ik_en_bij_wijzigen(omgeving):
    c, nep = omgeving
    nep.groepen = ["klant"]
    c.get(nep.autoriseer(_start(c)))
    r = c.get("/ik")
    assert r.status_code == 200 and "alleen-lezen" in r.text and "klant" in r.text
    r = c.post("/cve/verrijk", data={"terug": "/"}, headers={"origin": "https://testserver"})
    assert r.status_code == 403


def test_sessie_verloopt(omgeving, monkeypatch):
    c, nep = omgeving
    c.get(nep.autoriseer(_start(c)))
    assert c.get("/ik").status_code == 200
    monkeypatch.setattr(config, "AUTH_SESSION_MAX_UUR", 0)
    assert c.get("/ik").status_code == 302
