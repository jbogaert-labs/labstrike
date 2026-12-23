# =============================================================================
# tests/test_integratie.py  -  Samenwerking tussen login, actielogboek en opdrachten
# =============================================================================
# WAT:   Controleert de lijm tussen de losse PR's: (1) het actielogboek neemt de
#        naam van de Authentik-login over, (2) een zelf meegestuurde
#        X-authentik-username-header wordt NIET geloofd tenzij expliciet aangezet,
#        (3) de opdracht-filter van het logboek bouwt veilige, geparametriseerde SQL.
# WAAROM: het logboek is bewijs bij klantopdrachten; een vervalsbare 'wie' of een
#        filter die stil niets teruggeeft ondermijnt dat.
# Draaien:  pytest tests/   (geen database nodig)
# =============================================================================
from backend import actielog, auth
from backend.config import config


def test_actor_uit_authentik_sessie():
    scope = {"session": {"gebruiker": {"gebruikersnaam": "alice", "sub": "abc"}}}
    assert actielog._actor_uit_scope(scope, {}) == "ui:alice"
    # Zelfde vorm als de audit-trails (finding_events, engagement_events).
    assert auth.actor_uit_sessie(scope["session"]) == "ui:alice"


def test_valse_header_wordt_genegeerd(monkeypatch):
    monkeypatch.setattr(config, "ACTIELOG_PROXY_HEADERS", False)
    assert actielog._actor_uit_scope({}, {"x-authentik-username": "baas"}) == "ui"


def test_sessie_gaat_voor_op_header(monkeypatch):
    monkeypatch.setattr(config, "ACTIELOG_PROXY_HEADERS", True)
    scope = {"session": {"gebruiker": {"email": "j@voorbeeld.lan"}}}
    assert actielog._actor_uit_scope(scope, {"x-authentik-username": "baas"}) == "ui:j@voorbeeld.lan"
    # Zonder sessie en met de vlag aan: de proxy-header telt wel.
    assert actielog._actor_uit_scope({}, {"x-authentik-username": "baas"}) == "ui:baas"


def test_opdracht_filter_is_geparametriseerd(monkeypatch):
    gezien = {}

    def nep_query(sql, params=()):
        gezien["sql"], gezien["params"] = sql, params
        return []

    monkeypatch.setattr(actielog.db, "query", nep_query)
    actielog.recent(50, opdracht_id=7)
    assert "engagement_id = %s" in gezien["sql"]
    assert gezien["params"][:2] == (7, 7)
    assert "7" not in gezien["sql"]  # waarde nooit in de SQL-tekst zelf
