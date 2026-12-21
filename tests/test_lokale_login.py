# =============================================================================
# tests/test_lokale_login.py  -  Lokale login met verplichte MFA (V2)
# =============================================================================
# WAT:   met test-DB:
#        (1) inloggen() vraagt wachtwoord én code; elk fout deel telt als mislukte
#            poging; na LOKAAL_SLOT_POGINGEN gaat het account op slot, ook de juiste
#            gegevens werken dan niet; een nieuw wachtwoord heft het slot op;
#        (2) een code werkt maar één keer; uitgeschakeld of onbekend = geweigerd;
#        (3) de route /auth/lokaal: werkt zonder Authentik-config, geeft bij een fout
#            altijd dezelfde melding, zet een sessie, en de rol van het account telt
#            (lezen = POST geweigerd, beheer = door);
#        (4) uitschakelen beëindigt een lopende sessie;
#        (5) het actielogboek bevat het wachtwoord en de code niet.
# WAAROM: Jonas (1-12): lokale aanmelding met MFA moet altijd werken naast Authentik.
# =============================================================================
import os
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from backend import actielog, auth, db, lokale_accounts as la
from backend.config import config

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
W = "correct-paard-batterij-niet"


def _weg(naam):
    """Account weer wissen. WAAROM (V3): een actief lokaal account verandert de
    login-stand (niet meer vergrendeld); andere tests in dezelfde wegwerp-DB rekenen
    op de standaardstand zonder lokaal account."""
    db.execute("DELETE FROM lokale_gebruikers WHERE naam = %s", (naam,))
    la._vergeet_aantal()
    la._actief_cache.clear()


@pytest.fixture
def acc():
    naam = "l" + uuid.uuid4().hex[:10]
    info = la.aanmaken(naam, W, "beheer")
    la._actief_cache.clear()
    yield info
    _weg(naam)


def _code(info, delta=0):
    return la.totp_code(info["totp_geheim"], time.time() + delta)


def test_juist_en_eenmalig(acc):
    code = _code(acc)
    assert la.inloggen(acc["naam"], W, code) == {"naam": acc["naam"], "rol": "beheer"}
    with pytest.raises(la.LoginFout):
        la.inloggen(acc["naam"], W, code)              # zelfde code nog eens
    assert la.zoek(acc["naam"])["laatste_login"] is not None


@pytest.mark.parametrize("deel", ["wachtwoord", "code", "beide"])
def test_fout_deel_telt(acc, deel):
    w = W + "x" if deel in ("wachtwoord", "beide") else W
    c = "000000" if deel in ("code", "beide") else _code(acc)
    if c == _code(acc) and deel != "wachtwoord":
        c = "111111"
    with pytest.raises(la.LoginFout):
        la.inloggen(acc["naam"], w, c)
    assert la.zoek(acc["naam"])["mislukt"] == 1


def test_slot_na_te_veel_pogingen(acc, monkeypatch):
    monkeypatch.setattr(config, "LOKAAL_SLOT_POGINGEN", 3)
    for _ in range(3):
        with pytest.raises(la.LoginFout):
            la.inloggen(acc["naam"], "fout-fout-fout-fout", "123456")
    rij = la.zoek(acc["naam"])
    assert rij["slot_tot"] is not None and rij["mislukt"] == 0
    # Foute pogingen tijdens het slot verlengen niets en tellen niet op ...
    with pytest.raises(la.LoginFout):
        la.inloggen(acc["naam"], "fout-fout-fout-fout", "123456")
    assert la.zoek(acc["naam"])["mislukt"] == 0
    # ... maar de echte eigenaar (juist wachtwoord + juiste code) komt wel binnen, zodat
    # een aanvaller een account niet op slot kan houden (PT-14).
    assert la.inloggen(acc["naam"], W, _code(acc))["naam"] == acc["naam"]


def test_uitgeschakeld_en_onbekend(acc):
    la.zet_uitgeschakeld(acc["naam"], True)
    with pytest.raises(la.LoginFout):
        la.inloggen(acc["naam"], W, _code(acc))
    for naam in ("bestaatniet" + uuid.uuid4().hex[:6], "", "Rare Naam!"):
        with pytest.raises(la.LoginFout):
            la.inloggen(naam, W, "123456")


# ------------------------------------------------------------------ route
@pytest.fixture
def client(monkeypatch):
    # Stand auto zonder Authentik-config: precies de situatie "Authentik plat/niet ingesteld".
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_MODUS", "auto")
    monkeypatch.setattr(config, "AUTH_OIDC_ISSUER", "")
    monkeypatch.setattr(config, "AUTH_PROXY_IPS", [])
    from backend.main import app
    return TestClient(app, follow_redirects=False)


def _login(c, info, wachtwoord=W, delta=0):
    return c.post("/auth/lokaal", data={"gebruiker": info["naam"], "wachtwoord": wachtwoord,
                                        "mfa_token": _code(info, delta), "next": "/runs"})


def test_route_fout_dan_juist(client, acc, monkeypatch):
    logs = []
    monkeypatch.setattr(actielog, "_anoniem", {})   # anonieme rijen zijn per minuut begrensd
    echt = actielog.log_actie
    monkeypatch.setattr(actielog, "log_actie", lambda a, **k: logs.append((a, k)) or echt(a, **k))
    assert client.get("/auth/lokaal").status_code == 200
    r = _login(client, acc, wachtwoord="helemaal-fout-wachtwoord")
    assert r.status_code == 401 and "klopt niet" in r.text
    r2 = client.post("/auth/lokaal", data={"gebruiker": "bestaatniet", "wachtwoord": W, "mfa_token": "123456"})
    assert r2.status_code == 401 and "klopt niet" in r2.text   # zelfde melding
    r = _login(client, acc)
    assert r.status_code == 303 and r.headers["location"] == "/runs"
    assert auth.mag_beheren({"via": "lokaal", "rol": "beheer"})
    # Ingelogd: een wijzigende request komt door de middleware (404 = route bestaat niet).
    assert client.post("/x-bestaat-niet").status_code == 404
    tekst = repr(logs)
    assert W not in tekst and "helemaal-fout" not in tekst
    login_logs = [k for a, k in logs if a == "http.POST" and k.get("doel") == "/auth/lokaal"]
    # Zonder sessie bewaart het logboek geen formulierwaarden, ook niet gemaskeerd (PT-14).
    assert login_logs and all(k["details"]["velden"] is None and k["actor"] == "anoniem"
                              for k in login_logs)


def test_lezen_mag_niets_wijzigen(client):
    info = la.aanmaken("r" + uuid.uuid4().hex[:10], W, "lezen")
    try:
        assert _login(client, info).status_code == 303
        r = client.post("/x-bestaat-niet")
        assert r.status_code == 403 and "Alleen-lezen" in r.text
        assert client.get("/auth/lokaal").status_code == 302      # al ingelogd
    finally:
        _weg(info["naam"])


def test_uitschakelen_beeindigt_sessie(client, acc):
    assert _login(client, acc).status_code == 303
    assert client.post("/x-bestaat-niet").status_code == 404
    la.zet_uitgeschakeld(acc["naam"], True)
    la._actief_cache.clear()          # anders na hooguit 15 s
    r = client.post("/x-bestaat-niet")
    assert r.status_code in (401, 403)


def test_open_redirect_kan_niet(client, acc):
    r = client.post("/auth/lokaal", data={"gebruiker": acc["naam"], "wachtwoord": W,
                                          "mfa_token": _code(acc), "next": "https://kwaad.example/"})
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_db_weg_geeft_geen_500(client, monkeypatch):
    def boem(*a, **k):
        raise RuntimeError("db weg")
    monkeypatch.setattr(db, "query", boem)
    r = client.post("/auth/lokaal", data={"gebruiker": "jonas", "wachtwoord": W, "mfa_token": "123456"})
    assert r.status_code == 503 and "db weg" not in r.text
