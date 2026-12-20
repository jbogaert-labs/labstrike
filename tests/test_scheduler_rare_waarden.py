# =============================================================================
# tests/test_scheduler_rare_waarden.py  -  Autonome scheduler bij rare waarden (L8)
# =============================================================================
# WAT:   welke exploits de autonome cyclus start bij rare DB- en config-waarden:
#        vlan NULL, vlan=250 met een IP buiten 10.0.250.0/24 (de vlan-kolom
#        geeft geen toestemming, enkel het IP telt), doeltype NULL (= productie),
#        pentest_allowed NULL, een IPv6- of kapot IP, en een opdracht zonder
#        max_destructiveness. Plus de bugfix: een te breed destructief-subnet in
#        config.env (/16, 0.0.0.0/0) of een subnet met de AI-box telt niet mee.
# WAAROM: de scheduler valt zonder mens aan. Elke onverwachte waarde moet naar
#        'enkel read-only' vallen, nooit naar 'destructief'.
# =============================================================================
import pytest

from backend import scheduler
from backend.config import config
from tests.test_scheduler_poort import cyclus  # noqa: F401  (fixture)

BASIS = {"id": 9, "ip": "10.0.250.169", "doeltype": "wegwerp", "pentest_allowed": True, "vlan": 250}


def _gestart(cyclus, **doel):  # noqa: F811
    cyclus.doelen = [{**BASIS, **doel}]
    cyclus.gestart.clear()
    scheduler._run_cycle("auto")
    return sorted(e for _, e, _ in cyclus.gestart)


ALLES = ["EXP-ex", "EXP-in", "EXP-ro"]


def test_gewoon_wegwerpdoel_krijgt_alles(cyclus):  # noqa: F811
    assert _gestart(cyclus) == ALLES
    assert _gestart(cyclus, vlan=None) == ALLES        # vlan-kolom speelt geen rol


@pytest.mark.parametrize("doel", [
    {"ip": "10.0.10.169", "vlan": 250},            # vlan zegt 250, IP niet
    {"ip": "10.0.251.5"},
    {"doeltype": None},                               # NULL = productie
    {"doeltype": "unknown"},
    {"doeltype": "Wegwerp"},                          # geen losse schrijfwijze
    {"pentest_allowed": None},
    {"pentest_allowed": False},
    {"ip": "fd00::250:1"},
    {"ip": "niet-een-ip"},
    {"ip": None},
])
def test_rare_waarde_is_enkel_read_only(cyclus, doel):  # noqa: F811
    assert _gestart(cyclus, **doel) == ["EXP-ro"]


def test_opdracht_zonder_maximum_is_read_only(cyclus):  # noqa: F811
    cyclus.opdracht = {**cyclus.opdracht, "max_destructiveness": None}
    assert _gestart(cyclus) == ["EXP-ro"]


@pytest.mark.parametrize("subnets, ip", [
    (["10.0.0.0/16"], "10.0.1.20"),
    (["0.0.0.0/0"], "10.0.1.20"),
    (["10.0.250.0/23"], "10.0.250.20"),
    (["::/0"], "fd00::1"),
    (["10.0.10.0/24"], "10.0.10.20"),          # bevat de AI-box (nooit aanraken)
])
def test_te_breed_of_gevaarlijk_subnet_telt_niet(cyclus, monkeypatch, subnets, ip):  # noqa: F811
    # Een 'wegwerp'-doel in zo'n subnet krijgt toch enkel read-only.
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151"])
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", subnets)
    monkeypatch.setattr(scheduler, "_al_gewaarschuwd", set())
    assert _gestart(cyclus, ip=ip) == ["EXP-ro"]


def test_kleiner_subnet_en_kapotte_regel(cyclus, monkeypatch):  # noqa: F811
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151", "rommel"])
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS",
                        ["kapot/99", "10.0.0.0/16", "10.0.250.128/25"])
    assert _gestart(cyclus, ip="10.0.250.200") == ALLES
    assert _gestart(cyclus, ip="10.0.250.20") == ["EXP-ro"]


def test_waarschuwing_een_keer(monkeypatch):
    import ipaddress
    fouten = []
    monkeypatch.setattr(scheduler, "_al_gewaarschuwd", set())
    monkeypatch.setattr(scheduler._log, "error", lambda *a: fouten.append(a))
    for _ in range(3):
        assert scheduler._destructief_subnet_aanvaardbaar(ipaddress.ip_network("10.0.0.0/8")) is False
    assert len(fouten) == 1 and "breder dan één VLAN" in fouten[0][-1]
