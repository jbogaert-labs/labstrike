# =============================================================================
# tests/test_sessie_na_accountwijziging.py  -  Sessions end when the account changes
# =============================================================================
# WHAT:  (1) a new password, a new MFA secret or disabling a local account ends the
#            sessions that were already signed in; signing in again works;
#        (2) a session does not come back when the account is enabled again;
#        (3) other accounts, API tokens and sessions from before the update (without
#            an account version in the cookie) are left alone;
#        (4) a sign-in that was checked against the old password does not survive the
#            change that happened in between;
#        (5) with a database that does not have the column yet, changing the password
#            and signing in keep working;
#        (6) the role of a session that stays valid still follows the account.
# WHY:   the session is a signed cookie. Whoever replaces the password or the MFA
#        secret of an account expects that what is signed in stops.
# =============================================================================
import io
import os
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from backend import auth, db, lokale_accounts as la
from tests.test_lokale_login import _weg, client  # noqa: F401 (fixture)
from tests.test_sessiecookie import _cookie

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"
W2 = "een-heel-nieuw-wachtwoord-1"


@pytest.fixture
def maak():
    namen = []

    def _maak(rol="beheer"):
        info = la.aanmaken("v" + uuid.uuid4().hex[:10], W, rol)
        namen.append(info["naam"])
        return info
    yield _maak
    for naam in namen:
        _weg(naam)
    la._token_cache.clear()


def _inloggen(c, info, wachtwoord=W, stap=0):
    r = c.post("/auth/lokaal", data={
        "gebruiker": info["naam"], "wachtwoord": wachtwoord,
        "mfa_token": la.totp_code(info["totp_geheim"], time.time() + 30 * stap)})
    assert r.status_code == 303, r.text[:200]
    return c.cookies.get("pentest_sessie")


def _browser(c, cookie=None):
    """Another browser, empty or with (a copy of) a session cookie."""
    ander = TestClient(c.app, follow_redirects=False)
    if cookie:
        ander.cookies.set("pentest_sessie", cookie)
    return ander


def _elders():
    """As if another process answers, such as the web app after a command in the container."""
    la._actief_cache.clear()


def test_nieuw_wachtwoord_beeindigt_de_sessie(client, maak):  # noqa: F811
    acc, ander = maak(), maak()
    oud = _inloggen(client, acc)
    sessie_ander = _inloggen(_browser(client), ander)
    token = la.token_maken(acc["naam"])["token"]
    assert client.get("/ik").status_code == 200
    la.zet_wachtwoord(acc["naam"], W2)
    _elders()
    r = _browser(client, oud).get("/ik")
    assert r.status_code == 302 and "/auth/" in r.headers["location"]
    assert _browser(client, oud).post("/x-bestaat-niet").status_code == 401
    # The other account and the API token of this account are not touched.
    assert _browser(client, sessie_ander).get("/ik").status_code == 200
    assert TestClient(client.app).get("/ik", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    # Signing in with the new password gives a session that works.
    nieuw = _inloggen(_browser(client), acc, wachtwoord=W2, stap=1)
    assert _browser(client, nieuw).get("/ik").status_code == 200


def test_nieuw_mfa_geheim_beeindigt_de_sessie(client, maak):  # noqa: F811
    acc = maak()
    oud = _inloggen(client, acc)
    acc["totp_geheim"] = la.nieuwe_mfa(acc["naam"])["totp_geheim"]
    _elders()
    assert _browser(client, oud).get("/ik").status_code == 302
    nieuw = _inloggen(_browser(client), acc)
    assert _browser(client, nieuw).get("/ik").status_code == 200


def test_sessie_komt_niet_terug_na_uit_en_inschakelen(client, maak):  # noqa: F811
    maak()                                   # a second active account keeps sign-in possible
    acc = maak()
    oud = _inloggen(client, acc)
    la.zet_uitgeschakeld(acc["naam"], True)
    _elders()
    assert _browser(client, oud).get("/ik").status_code == 302
    la.zet_uitgeschakeld(acc["naam"], False)
    _elders()
    assert _browser(client, oud).get("/ik").status_code == 302     # the old cookie stays refused
    nieuw = _inloggen(_browser(client), acc, stap=1)
    assert _browser(client, nieuw).get("/ik").status_code == 200
    # Enabling an account by itself ends nothing.
    la.zet_uitgeschakeld(acc["naam"], False)
    _elders()
    assert _browser(client, nieuw).get("/ik").status_code == 200


def test_rol_volgt_het_account_zonder_opnieuw_inloggen(client, maak):  # noqa: F811
    acc = maak()
    sessie = _inloggen(client, acc)
    assert _browser(client, sessie).post("/x-bestaat-niet").status_code == 404
    db.execute("UPDATE lokale_gebruikers SET rol = 'lezen' WHERE naam = %s", (acc["naam"],))
    _elders()
    r = _browser(client, sessie).post("/x-bestaat-niet")
    assert r.status_code == 403 and "Alleen-lezen" in r.text    # read-only from the next request
    assert _browser(client, sessie).get("/ik").status_code == 200    # and still signed in


def test_sessie_van_voor_de_update_blijft_geldig(client, maak):  # noqa: F811
    acc = maak()
    sessie = {"gebruiker": {"sub": "lokaal:" + acc["naam"], "gebruikersnaam": acc["naam"],
                            "naam": acc["naam"], "email": "", "groepen": [], "via": "lokaal",
                            "rol": "beheer"},
              "login_ts": time.time(), "sid": auth.nieuwe_sid(), "sv": auth.sessie_versie(vers=True)}
    oud = _cookie(sessie)                    # no account version: made before this check existed
    assert _browser(client, oud).get("/ik").status_code == 200
    la.zet_wachtwoord(acc["naam"], W2)
    _elders()
    assert _browser(client, oud).get("/ik").status_code == 302
    # A cookie with something odd in the field means signing in again, never an error.
    for vreemd in ("abc", [1], True, -1):
        assert _browser(client, _cookie({**sessie, "av": vreemd})).get("/ik").status_code == 302


def test_wijziging_tijdens_het_inloggen(client, maak, monkeypatch):  # noqa: F811
    acc = maak()
    echt, gedaan = la.totp_stap_van, []

    def intussen(geheim, code, *a, **k):
        # The administrator sets a new password after the old one was read and checked.
        if not gedaan:
            gedaan.append(1)
            la.zet_wachtwoord(acc["naam"], W2)
        return echt(geheim, code, *a, **k)
    monkeypatch.setattr(la, "totp_stap_van", intussen)
    cookie = _inloggen(client, acc)
    assert gedaan
    _elders()
    assert _browser(client, cookie).get("/ik").status_code == 302


def test_beheerscript_beeindigt_de_sessie(client, maak, monkeypatch, capsys):  # noqa: F811
    acc = maak()
    oud = _inloggen(client, acc)
    monkeypatch.setattr("sys.stdin", io.StringIO(W2 + "\n"))
    assert la.hoofd(["password", acc["naam"]]) == 0
    assert W2 not in capsys.readouterr().out
    assert la.zoek(acc["naam"])["sessie_versie"] == 1
    _elders()
    assert _browser(client, oud).get("/ik").status_code == 302


def test_zonder_de_kolom_blijft_alles_werken(client, maak, caplog):  # noqa: F811
    """A database that was not updated yet (db/schema.sql not reloaded)."""
    acc = maak()
    oud = _inloggen(client, acc)
    db.execute("ALTER TABLE lokale_gebruikers RENAME COLUMN sessie_versie TO sessie_versie_weg")
    db.sluit_pools()                         # no statements prepared for the other columns
    try:
        _elders()
        assert _browser(client, oud).get("/ik").status_code == 200
        with caplog.at_level("WARNING"):
            la.zet_wachtwoord(acc["naam"], W2)
        assert "sessie_versie" in caplog.text and W2 not in caplog.text
        assert la.controleer_wachtwoord(W2, la.zoek(acc["naam"])["wachtwoord_hash"])
        la.zet_uitgeschakeld(acc["naam"], True)
        la.zet_uitgeschakeld(acc["naam"], False)
        _elders()
        nieuw = _inloggen(_browser(client), acc, wachtwoord=W2, stap=1)
        assert _browser(client, nieuw).get("/ik").status_code == 200
    finally:
        db.execute("ALTER TABLE lokale_gebruikers RENAME COLUMN sessie_versie_weg TO sessie_versie")
        db.sluit_pools()
        _elders()
