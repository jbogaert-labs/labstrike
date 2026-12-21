# =============================================================================
# tests/test_rollen.py  -  Alleen-lezen-rol via Authentik-groepen
# =============================================================================
# WAT:   Met AUTH_BEHEER_GROUPS mag een ingelogde gebruiker zonder beheergroep enkel
#        kijken: wijzigen = 403 (en gelogd), de STOP-knop mag wel, vrijgeven niet.
# WAAROM: bij echte opdrachten kijken soms anderen mee (klant, collega); die mogen
#        nooit per ongeluk een doel op 'wegwerp' zetten of een cyclus starten.
# Draaien: pytest tests/  (geen database nodig; sessie wordt nagebootst)
# =============================================================================
from backend import auth
from backend.config import config


def _zet(monkeypatch, beheer):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(config, "AUTH_BEHEER_GROUPS", beheer)


def test_zonder_beheergroepen_is_sso_alleen_lezen(monkeypatch):
    # PT-18: zonder AUTH_BEHEER_GROUPS is een SSO-gebruiker geen beheerder meer;
    # een lokaal beheeraccount blijft wel beheren.
    _zet(monkeypatch, [])
    assert not auth.mag_beheren({"groepen": []})
    assert auth.mag_beheren({"via": "lokaal", "rol": "beheer"})


def test_beheergroep_vereist(monkeypatch):
    _zet(monkeypatch, ["pentest-beheer"])
    assert auth.mag_beheren({"groepen": ["pentest-beheer", "x"]})
    assert not auth.mag_beheren({"groepen": ["klant"]})
    assert not auth.mag_beheren(None)


def test_login_uit_blokkeert_niets(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_BEHEER_GROUPS", ["pentest-beheer"])
    assert auth.mag_beheren({"groepen": []})


def test_middleware_weigert_post_voor_alleen_lezen(monkeypatch):
    import asyncio
    _zet(monkeypatch, ["pentest-beheer"])
    monkeypatch.setattr(auth, "ontbrekende_config", lambda: [])
    gelogd = []
    monkeypatch.setattr(auth, "_log_geweigerd", lambda g, s: gelogd.append(s["path"]))
    doorgelaten = []

    async def app(scope, receive, send):
        doorgelaten.append(scope["path"])

    mw = auth.AuthMiddleware(app)
    # sid: every login carries a session id (deep scan 20-12); without one = expired.
    monkeypatch.setattr(auth, "sessie_ingetrokken", lambda sid: sid != "s" * 22)
    sessie = {"gebruiker": {"naam": "klant", "groepen": ["klant"]}, "login_ts": 9e18, "sid": "s" * 22}
    statussen = []

    async def send(bericht):
        if bericht["type"] == "http.response.start":
            statussen.append(bericht["status"])

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    def req(methode, pad):
        scope = {"type": "http", "method": methode, "path": pad, "session": sessie,
                 "headers": [], "query_string": b""}
        asyncio.run(mw(scope, receive, send))

    req("GET", "/")
    req("POST", "/targets/1/doeltype")
    req("POST", "/scheduler/killswitch")
    assert doorgelaten == ["/", "/scheduler/killswitch"]
    assert statussen == [403] and gelogd == ["/targets/1/doeltype"]
