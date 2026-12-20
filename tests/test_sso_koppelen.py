# =============================================================================
# tests/test_sso_koppelen.py  -  SSO maakt of koppelt nooit vanzelf (V4)
# =============================================================================
# WAT:   (1) een lokaal account en een SSO-gebruiker met dezelfde naam zijn twee
#            identiteiten: andere actor ('ui:lokaal:x' vs 'ui:x'), en "mijn
#            bevindingen" van de SSO-gebruiker bevat het lokale account niet;
#        (2) met test-DB: een SSO-login met de naam van een bestaand lokaal account
#            koppelt NIET en maakt niets aan; koppelen kan enkel op /ik/koppelen met
#            wachtwoord + verse code; fout = niets gekoppeld; dezelfde SSO-identiteit
#            kan maar aan één account; daarna weet een nieuwe SSO-login de koppeling
#            (op sub, niet op naam); ontkoppelen vraagt opnieuw wachtwoord + code.
# WAAROM: principe Jonas (1-12): automatisch koppelen op naam/e-mail is een
#        account-overname-risico; koppelen enkel expliciet, met bevestiging.
# =============================================================================
import os
import time
import uuid

import pytest

from backend import auth, db, lokale_accounts as la
from tests.test_oidc_verloop import _start, omgeving  # noqa: F401 (fixture)

DB = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                        reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"
ORIGIN = {"origin": "https://testserver"}


# ---------------------------------------------------------------- (1) zonder DB
def test_lokaal_en_sso_zijn_andere_identiteiten():
    lokaal = {"gebruikersnaam": "jonas", "via": "lokaal", "rol": "beheer"}
    sso = {"gebruikersnaam": "jonas", "email": "jonas@example.test", "sub": "u-1"}
    assert auth._actor_van(lokaal) == "ui:lokaal:jonas"
    assert auth._actor_van(sso) == "ui:jonas"
    assert "lokaal:jonas" in auth.eigen_namen(lokaal)
    assert not any(n.startswith(("lokaal:", "ui:lokaal:")) for n in auth.eigen_namen(sso))
    # Pas na een expliciete koppeling (sessie draagt lokaal_account) telt het mee.
    assert "lokaal:jonas" in auth.eigen_namen({**sso, "lokaal_account": "jonas"})


# ---------------------------------------------------------------- (2) met DB
def _sso_login(c, nep, sub):
    nep.claims_aanpassing = {"sub": sub}
    r = c.get(nep.autoriseer(_start(c)))
    assert r.status_code == 303


def _sessie(c):
    r = c.get("/ik")
    assert r.status_code == 200
    return r.text


@pytest.fixture
def acc():
    # Zelfde naam als de SSO-gebruiker uit de nep-Authentik ('jonas') zou botsen met
    # andere tests; de naam doet er niet toe: koppelen gaat nooit op naam.
    naam = "k" + uuid.uuid4().hex[:10]
    info = la.aanmaken(naam, W, "lezen")
    yield info
    db.execute("DELETE FROM lokale_gebruikers WHERE naam = %s", (naam,))
    la._vergeet_aantal()


def _code(info, delta=0):
    return la.totp_code(info["totp_geheim"], time.time() + delta)


@DB
def test_sso_met_zelfde_naam_koppelt_niet(omgeving, monkeypatch):  # noqa: F811
    c, nep = omgeving
    naam = "jonas"
    bestaand = la.zoek(naam)
    if bestaand is None:
        la.aanmaken(naam, W)
    try:
        sub = "u-" + uuid.uuid4().hex
        _sso_login(c, nep, sub)          # preferred_username 'jonas'
        tekst = _sessie(c)
        assert "Gekoppeld lokaal account" not in tekst and "ui:jonas" in tekst
        assert la.zoek(naam)["oidc_sub"] is None           # niets vanzelf gekoppeld
        assert la.account_voor_sub(sub) is None
    finally:
        if bestaand is None:
            db.execute("DELETE FROM lokale_gebruikers WHERE naam = %s", (naam,))
            la._vergeet_aantal()


@DB
def test_expliciet_koppelen_en_ontkoppelen(omgeving, acc):  # noqa: F811
    c, nep = omgeving
    sub = "u-" + uuid.uuid4().hex
    _sso_login(c, nep, sub)
    assert "Koppelen" in _sessie(c)
    # Fout wachtwoord: niets gekoppeld, telt als mislukte poging.
    r = c.post("/ik/koppelen", headers=ORIGIN,
               data={"gebruiker": acc["naam"], "wachtwoord": W + "x", "mfa_token": _code(acc)})
    assert r.status_code == 303 and r.headers["location"] == "/ik?koppeling=fout"
    assert la.zoek(acc["naam"])["oidc_sub"] is None and la.zoek(acc["naam"])["mislukt"] == 1
    # Juist: gekoppeld op sub.
    r = c.post("/ik/koppelen", headers=ORIGIN,
               data={"gebruiker": acc["naam"], "wachtwoord": W, "mfa_token": _code(acc)})
    assert r.headers["location"] == "/ik?koppeling=ok"
    assert la.zoek(acc["naam"])["oidc_sub"] == sub and la.account_voor_sub(sub) == acc["naam"]
    assert "Gekoppeld lokaal account" in _sessie(c)
    # Tweede account aan dezelfde SSO-identiteit: geweigerd.
    ander = la.aanmaken("k" + uuid.uuid4().hex[:10], W)
    try:
        with pytest.raises(la.KoppelFout):
            la.koppel(ander["naam"], W, _code(ander), sub)
        assert la.zoek(ander["naam"])["oidc_sub"] is None
    finally:
        db.execute("DELETE FROM lokale_gebruikers WHERE naam = %s", (ander["naam"],))
    # Nieuwe SSO-login: koppeling volgt uit de sub.
    c.cookies.clear()
    _sso_login(c, nep, sub)
    assert acc["naam"] in _sessie(c)
    # Ontkoppelen vraagt een verse code (de vorige is al gebruikt: volgende stap).
    r = c.post("/ik/ontkoppelen", headers=ORIGIN, data={"wachtwoord": W, "mfa_token": _code(acc, 30)})
    assert r.headers["location"] == "/ik?koppeling=weg"
    assert la.zoek(acc["naam"])["oidc_sub"] is None


@DB
def test_lokale_sessie_kan_niet_koppelen(omgeving, acc):  # noqa: F811
    c, _ = omgeving
    r = c.post("/auth/lokaal", headers=ORIGIN,
               data={"gebruiker": acc["naam"], "wachtwoord": W, "mfa_token": _code(acc)})
    assert r.status_code == 303
    r = c.post("/ik/koppelen", headers=ORIGIN,
               data={"gebruiker": acc["naam"], "wachtwoord": W, "mfa_token": _code(acc, 30)})
    assert r.headers["location"] == "/ik?koppeling=niet-mogelijk"
    assert la.zoek(acc["naam"])["oidc_sub"] is None


@DB
def test_uitgeschakeld_account_volgt_niet(acc):
    sub = "u-" + uuid.uuid4().hex
    la.koppel(acc["naam"], W, _code(acc), sub)
    la.zet_uitgeschakeld(acc["naam"], True)
    assert la.account_voor_sub(sub) is None
    assert la.account_voor_sub("") is None
