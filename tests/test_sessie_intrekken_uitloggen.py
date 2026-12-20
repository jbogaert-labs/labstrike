# =============================================================================
# tests/test_sessie_intrekken_uitloggen.py  -  Logout revokes the session server-side
# =============================================================================
# WHAT:  (1) after logging out, a copy of the old session cookie no longer works
#            (local account and Authentik/OIDC);
#        (2) the revocation is stored in ingetrokken_sessies, so it also holds for
#            another process (fresh caches) and lasts until the cookie would have
#            expired anyway;
#        (3) a session without a (valid) session id counts as expired;
#        (4) another, still active session of the same user keeps working;
#        (5) a DB failure while signing out never blocks the logout itself.
# WHY:   deep scan 20-12. The session is a signed cookie; clearing it in the
#        browser left a copied cookie valid for up to AUTH_SESSION_MAX_UUR.
# =============================================================================
import os
import time
import uuid

import pytest

from backend import auth, db, lokale_accounts as la
from tests.test_lokale_login import _weg
from tests.test_oidc_verloop import _start, omgeving  # noqa: F401 (fixture)

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"
ORIGIN = {"origin": "https://testserver"}


def _vergeet_caches():
    """As if another process (or a restart) answers: only the DB counts."""
    with auth._sid_lock:
        auth._sid_ingetrokken.clear()
        auth._sid_geldig.clear()


def _lokaal_inloggen(c, info, stap: int = 0):
    r = c.post("/auth/lokaal", headers=ORIGIN, data={
        "gebruiker": info["naam"], "wachtwoord": W,
        "mfa_token": la.totp_code(info["totp_geheim"], time.time() + 30 * stap)})
    assert r.status_code == 303, r.text[:200]
    return c.cookies.get("pentest_sessie")


@pytest.fixture
def account():
    info = la.aanmaken("u" + uuid.uuid4().hex[:10], W, "beheer")
    yield info
    _weg(info["naam"])


def test_lokale_cookie_werkt_niet_meer_na_uitloggen(omgeving, account):  # noqa: F811
    c, _ = omgeving
    oud = _lokaal_inloggen(c, account)
    assert c.get("/ik").status_code == 200
    assert c.post("/auth/logout", headers=ORIGIN).status_code == 303
    # The stolen copy of the cookie, replayed after logout:
    c.cookies.set("pentest_sessie", oud)
    assert c.get("/ik").status_code == 302
    # Also when another process answers (no in-memory knowledge): the DB holds it.
    _vergeet_caches()
    c.cookies.set("pentest_sessie", oud)
    r = c.get("/ik")
    assert r.status_code == 302 and "/auth/" in r.headers["location"]


def test_intrekking_staat_in_de_db_tot_de_cookie_toch_verloopt(omgeving, account):  # noqa: F811
    c, _ = omgeving
    _lokaal_inloggen(c, account)
    voor = time.time()
    c.post("/auth/logout", headers=ORIGIN)
    rijen = db.query("SELECT extract(epoch FROM tot) AS tot FROM ingetrokken_sessies "
                     "ORDER BY tot DESC LIMIT 1")
    assert rijen
    verwacht = voor + auth.config.AUTH_SESSION_MAX_UUR * 3600
    assert abs(float(rijen[0]["tot"]) - verwacht) < 120


def test_andere_sessie_van_dezelfde_gebruiker_blijft_geldig(omgeving, account):  # noqa: F811
    c, _ = omgeving
    eerste = _lokaal_inloggen(c, account, stap=0)
    c.cookies.clear()
    _lokaal_inloggen(c, account, stap=1)           # second browser, own session id
    tweede = c.cookies.get("pentest_sessie")
    c.cookies.set("pentest_sessie", eerste)
    c.post("/auth/logout", headers=ORIGIN)          # sign out the first one only
    _vergeet_caches()
    c.cookies.set("pentest_sessie", tweede)
    assert c.get("/ik").status_code == 200


def test_oidc_cookie_werkt_niet_meer_na_uitloggen(omgeving):  # noqa: F811
    c, nep = omgeving
    assert c.get(nep.autoriseer(_start(c))).status_code == 303
    oud = c.cookies.get("pentest_sessie")
    assert c.get("/ik").status_code == 200
    c.post("/auth/logout", headers=ORIGIN)
    c.cookies.set("pentest_sessie", oud)
    assert c.get("/ik").status_code == 302


def test_db_storing_bij_uitloggen_blokkeert_niets(omgeving, account, monkeypatch):  # noqa: F811
    c, _ = omgeving
    oud = _lokaal_inloggen(c, account)

    def kapot(*a, **k):
        raise RuntimeError("db weg")
    monkeypatch.setattr(db, "execute", kapot)
    r = c.post("/auth/logout", headers=ORIGIN)
    assert r.status_code == 303
    monkeypatch.undo()
    # This process still knows the session was signed out.
    c.cookies.set("pentest_sessie", oud)
    assert c.get("/ik").status_code == 302


@pytest.mark.parametrize("sid", [None, "", "kort", 12345, ["x" * 22], "x" * 65, "a b" * 10, "<script>xxxxxxxx"])
def test_ongeldige_sid_telt_als_ingetrokken(sid):
    assert auth.sessie_ingetrokken(sid) is True


def test_nieuwe_sid_is_geldig_en_uniek():
    a, b = auth.nieuwe_sid(), auth.nieuwe_sid()
    assert a != b and auth._sid_ok(a) and auth._sid_ok(b)
    _vergeet_caches()
    assert auth.sessie_ingetrokken(a) is False
