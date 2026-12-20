# =============================================================================
# tests/test_lokaal_uitloggen.py  -  Uitloggen zonder omweg voor lokale accounts (V6)
# =============================================================================
# WAT:   met test-DB en een volledig ingestelde (nep-)Authentik:
#        (1) wie lokaal inlogde, logt uit naar /auth/aanmelden, zonder Authentik's
#            end-session en zonder Authentik zelfs maar te vragen (mag plat liggen);
#        (2) "alle sessies intrekken" door een lokaal account stuurt naar de lokale
#            login, niet naar Authentik;
#        (3) de gebruikersbalk toont dat je met een lokaal account werkt;
#        (4) een SSO-gebruiker gaat zoals vroeger langs Authentik's end-session.
# WAAROM: principe Jonas (1-12): lokale login hoort niet af te hangen van Authentik,
#        ook niet bij het uitloggen.
# =============================================================================
import os
import time
import uuid

import pytest

from backend import auth, lokale_accounts as la
from tests.test_lokale_login import _weg
from tests.test_oidc_verloop import _start, omgeving  # noqa: F401 (fixture)

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"
ORIGIN = {"origin": "https://testserver"}


@pytest.fixture
def lokaal(omgeving):  # noqa: F811
    c, nep = omgeving
    info = la.aanmaken("u" + uuid.uuid4().hex[:10], W, "beheer")
    r = c.post("/auth/lokaal", headers=ORIGIN, data={
        "gebruiker": info["naam"], "wachtwoord": W,
        "mfa_token": la.totp_code(info["totp_geheim"], time.time())})
    assert r.status_code == 303
    yield c, info
    _weg(info["naam"])


def test_uitloggen_zonder_authentik(lokaal, monkeypatch):
    c, info = lokaal
    assert "lokaal account" in c.get("/ik").text
    monkeypatch.setattr(auth, "discovery", lambda: pytest.fail("Authentik gevraagd bij lokaal uitloggen"))
    r = c.post("/auth/logout", headers=ORIGIN)
    assert r.status_code == 303 and r.headers["location"] == "/auth/aanmelden"
    assert c.get("/ik").status_code == 302


def test_sessies_intrekken_lokaal(lokaal, monkeypatch):
    c, _ = lokaal
    import backend.actielog as al
    monkeypatch.setattr(al, "log_actie", lambda *a, **k: None)
    # Niet echt intrekken: de sessieversie is gedeeld met andere tests in dezelfde DB.
    monkeypatch.setattr(auth, "trek_sessies_in", lambda door: 1)
    r = c.post("/auth/sessies-intrekken", headers=ORIGIN)
    assert r.status_code == 303 and r.headers["location"] == "/auth/aanmelden?next=/ik"


def test_sso_uitloggen_zoals_vroeger(omgeving):  # noqa: F811
    c, nep = omgeving
    assert c.get(nep.autoriseer(_start(c))).status_code == 303
    r = c.post("/auth/logout", headers=ORIGIN)
    assert r.status_code == 303 and "end-session" in r.headers["location"]
