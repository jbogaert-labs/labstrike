# =============================================================================
# tests/test_login_los.py  -  Lokale login los van Authentik en proxy (V3)
# =============================================================================
# WAT:   (1) met een actief lokaal account is er altijd een login: stand auto zonder
#            Authentik-config is NIET vergrendeld maar stuurt naar de keuzepagina,
#            stand true geeft geen 503; zonder lokaal account blijft het oude gedrag;
#        (2) Authentik ingesteld + lokaal account: redirect naar /auth/aanmelden met
#            beide keuzes; Authentik ingesteld zonder lokaal account: zoals vroeger
#            meteen naar /auth/login;
#        (3) /auth/login zonder config stuurt naar de keuzepagina; Authentik plat
#            (502) toont "Lokaal inloggen" als uitweg;
#        (4) STOP werkt in elke stand; aantal_actief bij DB-fout = 0 (veilige stand).
# WAAROM: principe Jonas (1-12): SSO is een toevoeging; als Authentik of nginx plat
#        ligt, moet een beheerder nog altijd binnen kunnen.
# VEILIG: geen DB nodig (aantal lokale accounts nagebootst), geen netwerk.
# =============================================================================
import httpx
import pytest
from fastapi.testclient import TestClient

from backend import auth, db, lokale_accounts as la
from backend.config import config
from tests.test_login_standaard import _app, _modus, geen_oidc  # noqa: F401 (fixture)
from tests.test_oidc_verloop import omgeving  # noqa: F401 (fixture)

_ECHT_AANTAL = la.aantal_actief     # vóór de fixtures het vervangen


def _accounts(mp, n):
    mp.setattr(la, "aantal_actief", lambda: n)


# ---------------------------------------------------------------- (1) zonder Authentik
def test_auto_met_lokaal_account_vraagt_login(geen_oidc):  # noqa: F811
    _modus(geen_oidc, "auto")
    _accounts(geen_oidc, 1)
    c = TestClient(_app(), follow_redirects=False)
    assert auth.vergrendeld() is False
    r = c.get("/")
    assert r.status_code == 302 and r.headers["location"] == "/auth/aanmelden?next=%2F"
    r = c.post("/run")
    assert r.status_code == 401 and r.json()["login"] == "/auth/aanmelden"
    assert c.post("/scheduler/stop").status_code == 200


def test_aan_met_lokaal_account_geen_503(geen_oidc):  # noqa: F811
    _modus(geen_oidc, "aan")
    _accounts(geen_oidc, 2)
    c = TestClient(_app(), follow_redirects=False)
    assert c.get("/").status_code == 302
    assert c.post("/scheduler/stop").status_code == 200
    _accounts(geen_oidc, 0)                 # geen enkele login: dan wél dicht
    assert c.get("/").status_code == 503


def test_keuzepagina_zonder_authentik(geen_oidc):  # noqa: F811
    _modus(geen_oidc, "auto")
    _accounts(geen_oidc, 1)
    from backend.main import app
    c = TestClient(app, follow_redirects=False)
    r = c.get("/auth/aanmelden", params={"next": "/runs"})
    assert r.status_code == 200 and 'name="mfa_token"' in r.text
    assert "Authentik" not in r.text          # niet ingesteld: geen dode knop
    r = c.get("/auth/login", params={"next": "/runs"})
    assert r.status_code == 302 and r.headers["location"] == "/auth/aanmelden?next=%2Fruns"


# ---------------------------------------------------------------- (2) met Authentik
def test_authentik_zonder_lokaal_account_zoals_vroeger(omgeving):  # noqa: F811
    c, _ = omgeving
    r = c.get("/ik")
    assert r.status_code == 302 and r.headers["location"].startswith("/auth/login?")


def test_authentik_met_lokaal_account_toont_beide(omgeving, monkeypatch):  # noqa: F811
    c, _ = omgeving
    _accounts(monkeypatch, 1)
    r = c.get("/ik")
    assert r.status_code == 302 and r.headers["location"] == "/auth/aanmelden?next=%2Fik"
    r = c.get("/auth/aanmelden", params={"next": "/ik"})
    assert r.status_code == 200
    assert 'href="/auth/login?next=%2Fik"' in r.text and "Inloggen via Authentik" in r.text
    assert 'action="/auth/lokaal"' in r.text
    # Open redirect via de keuzepagina kan niet: next wordt een lokaal pad.
    r = c.get("/auth/aanmelden", params={"next": "https://kwaad.example/"})
    assert "kwaad.example" not in r.text


def test_authentik_plat_toont_lokale_uitweg(omgeving, monkeypatch):  # noqa: F811
    c, _ = omgeving
    monkeypatch.setattr(auth, "_http", lambda: httpx.Client(transport=httpx.MockTransport(
        lambda req: (_ for _ in ()).throw(httpx.ConnectError("weg")))))
    r = c.get("/auth/login", params={"next": "/ik"})
    assert r.status_code == 502 and "Lokaal inloggen" in r.text
    assert 'href="/auth/aanmelden?next=%2Fik"' in r.text


# ---------------------------------------------------------------- (4) DB-fout
def test_aantal_bij_db_fout_is_nul(monkeypatch):
    monkeypatch.setattr(la, "_aantal_cache", None)
    monkeypatch.setattr(db, "query", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db weg")))
    assert _ECHT_AANTAL() == 0
    # Gecachet: een tweede vraag kost geen nieuwe verbindingspoging.
    monkeypatch.setattr(db, "query", lambda *a, **k: pytest.fail("niet opnieuw vragen"))
    assert _ECHT_AANTAL() == 0


@pytest.mark.parametrize("modus", ["auto", "aan"])
def test_zonder_lokaal_bij_db_fout_oude_stand(geen_oidc, modus):  # noqa: F811
    _modus(geen_oidc, modus)
    geen_oidc.setattr(la, "_aantal_cache", None)
    geen_oidc.setattr(la, "aantal_actief", _ECHT_AANTAL)
    geen_oidc.setattr(db, "query", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db weg")))
    c = TestClient(_app(), follow_redirects=False)
    # auto: vergrendeld = enkel de instelpagina (PT-01: 403); aan: fail-closed 503.
    assert c.get("/").status_code == (403 if modus == "auto" else 503)
    assert config.AUTH_ENABLED is True
