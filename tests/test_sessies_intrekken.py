# =============================================================================
# tests/test_sessies_intrekken.py  -  "alle sessies intrekken" (backlog D5)
# =============================================================================
# WAT:   met de nep-Authentik uit test_oidc_verloop: inloggen, sessies intrekken,
#        en dan is de cookie ongeldig (ook bij een tweede, los ingelogde gebruiker);
#        opnieuw inloggen werkt. Een alleen-lezen-gebruiker mag niet intrekken.
# WAAROM: wie uit een Authentik-groep gehaald wordt, hield anders tot 12 uur lang
#        een geldige cookie. Dit pint vast dat het intrekken echt elke sessie raakt.
# =============================================================================
import os

import pytest

from backend import auth
from tests.test_oidc_verloop import _start, omgeving  # noqa: F401  (fixture hergebruiken)

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
ORIGIN = {"origin": "https://testserver"}


@pytest.fixture(autouse=True)
def versie_terug():
    """Na elke test de versie terug op 0: andere tests maken sessies zonder 'sv'."""
    yield
    from backend import db
    db.execute("UPDATE auth_status SET sessie_versie = 0 WHERE id = 1")
    auth._sv_cache = (0.0, None)


def _login(c, nep):
    assert c.get(nep.autoriseer(_start(c))).status_code == 303
    assert c.get("/ik").status_code == 200


def test_intrekken_maakt_elke_sessie_ongeldig(omgeving):  # noqa: F811
    c, nep = omgeving
    _login(c, nep)
    from fastapi.testclient import TestClient
    from backend.main import app
    ander = TestClient(app, base_url="https://testserver", follow_redirects=False)
    _login(ander, nep)
    assert "Alle sessies intrekken" in c.get("/ik").text
    r = c.post("/auth/sessies-intrekken", headers=ORIGIN)
    assert r.status_code == 303 and r.headers["location"].startswith("/auth/login")
    assert c.get("/ik").status_code == 302
    assert ander.get("/ik").status_code == 302      # ook de andere gebruiker
    _login(c, nep)                                   # opnieuw inloggen werkt


def test_alleen_lezen_mag_niet(omgeving):  # noqa: F811
    c, nep = omgeving
    nep.groepen = ["klant"]
    _login(c, nep)
    assert "Alle sessies intrekken" not in c.get("/ik").text
    assert c.post("/auth/sessies-intrekken", headers=ORIGIN).status_code == 403
    assert auth.sessie_versie(vers=True) == 0
