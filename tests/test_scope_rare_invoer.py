# =============================================================================
# tests/test_scope_rare_invoer.py  -  Scope-poort met rare invoer (backlog N3)
# =============================================================================
# WAT:   check_in_scope() met kapotte subnetregels, IPv6, IPv4-in-IPv6
#        ('::ffff:…'), een IPv6-zone, spaties, voorloopnullen, regeleindes, getallen
#        en booleans. Alles wat geen gewoon, toegestaan IP is, wordt geweigerd.
# WAAROM: de scope-poort is het laatste vangnet vóór een aanval. Twee gaten waren
#        echt: '::ffff:<AI-box>' omzeilde de nooit-aanraken-regel van de AI-box
#        (als IPv6 binnen scope stond), en een tikfout in SCOPE_NEVER_TOUCH liet het
#        beschermde toestel stil onbeschermd. ip_address(True) is bovendien 0.0.0.1.
# =============================================================================
import ipaddress

import pytest

from backend import scope
from backend.config import config

AIBOX = "10.0.10.151"


@pytest.fixture(autouse=True)
def cfg(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16", "::/0"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [AIBOX])
    monkeypatch.setattr(config, "ONLY_PRIVATE_RANGES", True)


@pytest.mark.parametrize("ip", [
    "10.0.010.151", " 10.0.250.171", "10.0.250.171 ", "10.0.250.171\n",
    "10.0.250.171/32", "10.0.250", "", "fe80::1%eth0", "fd00::171%1",
    3232299691, True, False, None, b"10.0.250.171", ["10.0.250.171"],
])
def test_rare_vormen_geweigerd(ip):
    with pytest.raises(scope.ScopeError):
        scope.check_in_scope(ip)
    assert scope.waarom_geblokkeerd(ip)


@pytest.mark.parametrize("ip", [
    "::ffff:10.0.10.151", "::FFFF:10.0.10.151", "::ffff:a00:a97",
    "0:0:0:0:0:ffff:0a00:0a97",
])
def test_ipv4_in_ipv6_raakt_de_aibox_niet(ip):
    with pytest.raises(scope.ScopeError, match="nooit-aanraken"):
        scope.check_in_scope(ip)


def test_ipv4_in_ipv6_naar_publiek_ip_geweigerd():
    with pytest.raises(scope.ScopeError, match="geen privé-adres"):
        scope.check_in_scope("::ffff:8.8.8.8")


def test_geldige_vormen_gaan_door(monkeypatch):
    scope.check_in_scope("10.0.250.171")
    scope.check_in_scope(ipaddress.ip_address("10.0.250.171"))  # psycopg geeft inet zo
    scope.check_in_scope("::ffff:10.0.250.171")
    scope.check_in_scope("fd00::171")
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    with pytest.raises(scope.ScopeError, match="buiten alle"):
        scope.check_in_scope("fd00::171")


@pytest.mark.parametrize("regel", ["10.0.10.1515", "aibox", "10.0.10.0/33", "::ffff:zz"])
def test_foute_nooit_aanraken_regel_blokkeert_alles(monkeypatch, regel):
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [regel, AIBOX])
    with pytest.raises(scope.ScopeError, match="foute regel in SCOPE_NEVER_TOUCH"):
        scope.check_in_scope("10.0.250.171")


def test_foute_toegestane_regel_wordt_overgeslagen(monkeypatch):
    # Een kapotte toestaan-regel maakt de scope enkel kleiner: overslaan is veilig.
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.250.0/33", "10.0.250.0/24"])
    scope.check_in_scope("10.0.250.171")
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.250.0/33"])
    with pytest.raises(scope.ScopeError, match="buiten alle"):
        scope.check_in_scope("10.0.250.171")


def test_subnet_met_hostbits_en_ipv6_nooit_aanraken(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151/24", "fd00::/64"])
    for ip in ("10.0.10.7", "fd00::5"):
        with pytest.raises(scope.ScopeError, match="nooit-aanraken"):
            scope.check_in_scope(ip)
    scope.check_in_scope("10.0.11.7")
