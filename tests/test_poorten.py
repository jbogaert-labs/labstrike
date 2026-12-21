# =============================================================================
# tests/test_poorten.py  -  De veiligheidspoorten vóór elke aanval
# =============================================================================
# WAT:   Test zonder database en zonder Proxmox/attacker dat
#        (1) de scope-poort de AI-box, publieke IP's en adressen buiten de
#            toegestane subnetten weigert;
#        (2) de runner bij elke ontbrekende voorwaarde (in_scope, doeltype wegwerp,
#            pentest_allowed, vm_id, geslaagde snapshot) blokkeert VÓÓR er een
#            snapshot of aanval-commando gestart wordt;
#        (3) de autonome scheduler destructief enkel draait op een wegwerp-doel met
#            pentest_allowed in VLAN 250, en standaard helemaal niet destructief.
# WAAROM: dit zijn de remmen die voorkomen dat een productie-machine aangevallen
#        wordt (zie het incident van 22/23-11). Tot nu toe testte enkel de e2e-test
#        het goede pad; een stille regressie in een poort zou niemand merken.
# VEILIG: alles nagebootst (monkeypatch); er gaat geen pakket het netwerk op.
# =============================================================================
import os
import subprocess
import sys

import pytest

from backend import runner, scheduler, scope
from backend.config import config

AI_BOX = "10.0.10.151"


class Verboden(AssertionError):
    """Een snapshot of aanval werd gestart terwijl de poort had moeten weigeren."""


# ---------------------------------------------------------------- 1. scope-poort
@pytest.fixture
def scope_cfg(monkeypatch):
    monkeypatch.setattr(config, "ONLY_PRIVATE_RANGES", True)
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [AI_BOX + "/32"])
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.10.0/24", "10.0.250.0/24"])


def test_scope_ai_box_nooit(scope_cfg):
    with pytest.raises(scope.ScopeError, match="nooit-aanraken"):
        scope.check_in_scope(AI_BOX)


@pytest.mark.parametrize("ip,reden", [
    ("8.8.8.8", "privé"),
    ("10.0.99.5", "buiten"),
    ("niet-een-ip", "Ongeldig"),
])
def test_scope_weigert(scope_cfg, ip, reden):
    with pytest.raises(scope.ScopeError, match=reden):
        scope.check_in_scope(ip)


def test_scope_laat_toe_en_foute_regel_blokkeert(scope_cfg, monkeypatch):
    scope.check_in_scope("10.0.250.20")  # geen exception
    assert scope.waarom_geblokkeerd("10.0.250.20") is None
    assert "nooit" in scope.waarom_geblokkeerd(AI_BOX)
    # N3: een foute nooit-aanraken-regel werd vroeger overgeslagen. Nu blokkeert ze
    # alles (fail-closed), zodat een tikfout het beschermde toestel nooit vrijgeeft.
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [AI_BOX + "/32", "kapot/regel"])
    assert "foute regel" in scope.waarom_geblokkeerd("10.0.250.20")


# ---------------------------------------------------------------- 2. runner-poorten
@pytest.fixture
def runner_nep(monkeypatch, scope_cfg):
    """Runner zonder DB: _blokkeer geeft de reden terug, snapshot/aanval zijn verboden
    tenzij een test ze expliciet toelaat."""
    monkeypatch.setattr(runner, "_blokkeer",
                        lambda tid, eid, reden: {"status": "geblokkeerd", "reden": reden})
    monkeypatch.setattr(runner.engagements, "check_run", lambda t, d: {"id": 1})

    def geen_snapshot(*a, **k):
        raise Verboden("snapshot gestart")

    def geen_aanval(*a, **k):
        raise Verboden("aanval gestart")
    monkeypatch.setattr(runner.proxmox, "create_snapshot", geen_snapshot)
    monkeypatch.setattr(runner, "run_attack", geen_aanval)
    monkeypatch.setattr(runner.db, "execute", lambda *a, **k: (_ for _ in ()).throw(Verboden("DB-insert")))
    return monkeypatch


def _doel(**kw):
    d = {"id": 7, "ip": "10.0.250.20", "in_scope": True, "doeltype": "wegwerp",
         "pentest_allowed": True, "rollback_allowed": True, "vm_id": 9103,
         "proxmox_node": "I9", "vm_type": "lxc", "vlan": 250}
    d.update(kw)
    return d


DESTRUCTIEF = {"id": "EXP-test", "destructiveness": "exploit", "tool_template": "x"}


@pytest.mark.parametrize("wijziging,verwacht", [
    ({"in_scope": False}, "scope"),
    ({"ip": AI_BOX}, "nooit-aanraken"),
    ({"doeltype": "productie"}, "productie-doel"),
    ({"doeltype": None}, "productie-doel"),          # onbekend telt als productie
    ({"pentest_allowed": False}, "pentest_allowed"),
    ({"vm_id": None}, "vm_id"),
])
def test_runner_blokkeert_voor_snapshot(runner_nep, wijziging, verwacht):
    res = runner.execute_run(_doel(**wijziging), DESTRUCTIEF)
    assert res["status"] == "geblokkeerd"
    assert verwacht in res["reden"]


def test_runner_opdracht_poort(runner_nep):
    def geen_opdracht(t, d):
        raise scope.ScopeError("geen actieve opdracht")
    runner_nep.setattr(runner.engagements, "check_run", geen_opdracht)
    res = runner.execute_run(_doel(), DESTRUCTIEF)
    assert "opdracht" in res["reden"]


def test_runner_mislukte_snapshot_geen_aanval(runner_nep):
    def snapshot_faalt(*a, **k):
        raise runner.proxmox.ProxmoxError("Proxmox onbereikbaar")
    runner_nep.setattr(runner.proxmox, "create_snapshot", snapshot_faalt)
    res = runner.execute_run(_doel(), DESTRUCTIEF)
    assert res["status"] == "geblokkeerd"
    assert "snapshot mislukt" in res["reden"]


# ---------------------------------------------------------------- 3. scheduler
EXPLOITS = [
    {"id": "EXP-ro", "destructiveness": "read-only"},
    {"id": "EXP-ex", "destructiveness": "exploit"},
]
DOELEN = [
    {"id": 1, "ip": "10.0.250.10", "doeltype": "productie", "pentest_allowed": True},
    {"id": 2, "ip": "10.0.10.60", "doeltype": "wegwerp", "pentest_allowed": True},
    {"id": 3, "ip": "10.0.250.11", "doeltype": "wegwerp", "pentest_allowed": False},
    {"id": 4, "ip": "10.0.250.12", "doeltype": "wegwerp", "pentest_allowed": True},
]


@pytest.fixture
def cyclus(monkeypatch):
    """Scheduler-cyclus zonder DB; geeft de lijst (doel, exploit) die gestart werd."""
    gestart = []

    def query(sql, params=None):
        if "exploit_catalog" in sql:
            # Bootst de SQL-filter na: zonder INCLUDE_DESTRUCTIVE enkel read-only.
            return [e for e in EXPLOITS if "read-only'" not in sql or e["destructiveness"] == "read-only"]
        if "FROM targets" in sql:
            return [dict(d) for d in DOELEN]
        return []
    monkeypatch.setattr(scheduler.db, "query", query)
    monkeypatch.setattr(scheduler.db, "execute", lambda *a, **k: {"id": 1})
    monkeypatch.setattr(scheduler, "_sluit_log", lambda *a, **k: None)
    monkeypatch.setattr(scheduler.engagements, "actief", lambda: {
        "id": 1, "naam": "test", "autonoom_toegestaan": True, "max_destructiveness": "exploit"})
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler, "in_venster", lambda nu=None: True)
    # Vaste resttijd: anders hangt de test af van de klok (om :58 zou hij falen).
    monkeypatch.setattr(scheduler, "rest_seconden", lambda nu=None: 600)
    monkeypatch.setattr(scheduler.ai, "beoordeel_onbeoordeeld", lambda: None)
    monkeypatch.setattr(scheduler.cleanup, "ruim_verlaten_snapshots", lambda: None)
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", False)
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", ["10.0.250.0/24"])
    monkeypatch.setattr(scheduler.runner, "execute_run",
                        lambda t, e, **k: gestart.append((t["id"], e["id"])) or {})
    return gestart


def test_scheduler_standaard_enkel_read_only(cyclus, monkeypatch):
    monkeypatch.setattr(config, "SCHEDULER_INCLUDE_DESTRUCTIVE", False)
    scheduler._run_cycle("auto")
    assert cyclus and all(e == "EXP-ro" for _, e in cyclus)


def test_scheduler_destructief_enkel_wegwerp_toegestaan_vlan250(cyclus, monkeypatch):
    monkeypatch.setattr(config, "SCHEDULER_INCLUDE_DESTRUCTIVE", True)
    scheduler._run_cycle("auto")
    destructief = [t for t, e in cyclus if e == "EXP-ex"]
    # Enkel doel 4: wegwerp + pentest_allowed + in 10.0.250.0/24.
    assert destructief == [4]
    assert {t for t, e in cyclus if e == "EXP-ro"} == {1, 2, 3, 4}


def test_scheduler_killswitch_start_niets(cyclus, monkeypatch):
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)
    res = scheduler._run_cycle("auto")
    assert res["afgebroken"] and cyclus == []


def test_scheduler_zonder_opdracht_start_niets(cyclus, monkeypatch):
    monkeypatch.setattr(scheduler.engagements, "actief", lambda: None)
    res = scheduler._run_cycle("auto")
    assert res["afgebroken"] and cyclus == []


def test_standaardwaarden_veilig():
    """Zonder config.env: destructief uit, scheduler uit, enkel privé-adressen, en
    autonoom destructief beperkt tot het wegwerp-VLAN. Apart proces zodat de echte
    standaardwaarden gelezen worden en niet wat andere tests zetten."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("SCHEDULER_", "ONLY_PRIVATE", "SCOPE_"))}
    code = ("from backend.config import config as c;"
            "print(c.SCHEDULER_INCLUDE_DESTRUCTIVE, c.SCHEDULER_ENABLED,"
            " c.ONLY_PRIVATE_RANGES, c.SCHEDULER_DESTRUCTIVE_SUBNETS)")
    uit = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True,
                         text=True, check=True, cwd=os.path.dirname(os.path.dirname(__file__)))
    # Publieke release: standaard geen destructief subnet (= nooit autonoom destructief).
    assert uit.stdout.strip() == "False False True []"


# ---------------------------------------------------------------- 4. venster
from datetime import datetime, timezone  # noqa: E402


def _om(minuut, seconde=0):
    return datetime(2026, 11, 30, 1, minuut, seconde, tzinfo=timezone.utc)


def test_geen_late_inhaalcyclus(monkeypatch):
    """Testronde 30/11: een cyclus begon om 01:58 (na een herstart). Na :50 mag
    er geen autonome cyclus meer beginnen, ook al is het venster technisch open."""
    monkeypatch.setattr(config, "SCHEDULER_WINDOW_START_MIN", 45)
    monkeypatch.setattr(config, "SCHEDULER_WINDOW_END_MIN", 60)
    monkeypatch.setattr(config, "SCHEDULER_LAATSTE_START_MIN", 50)
    assert scheduler.mag_cyclus_starten(_om(45))
    assert scheduler.mag_cyclus_starten(_om(49, 59))
    assert not scheduler.mag_cyclus_starten(_om(58))
    assert not scheduler.mag_cyclus_starten(_om(20))
    assert scheduler.rest_seconden(_om(58, 30)) == 90
    assert scheduler.rest_seconden(_om(10)) == 0


def test_run_krijgt_resttijd_en_stopt_voor_einde(cyclus, monkeypatch):
    """Elke autonome run krijgt de resterende venstertijd als max. duur, en bij te
    weinig resttijd start er geen nieuwe run meer."""
    monkeypatch.setattr(config, "SCHEDULER_INCLUDE_DESTRUCTIVE", False)
    duur = []
    monkeypatch.setattr(scheduler.runner, "execute_run",
                        lambda t, e, **k: duur.append(k.get("max_sec")) or {})
    monkeypatch.setattr(scheduler, "rest_seconden", lambda nu=None: 600)
    scheduler._run_cycle("auto")
    assert duur and set(duur) == {600}
    duur.clear()
    monkeypatch.setattr(scheduler, "rest_seconden", lambda nu=None: 60)
    res = scheduler._run_cycle("auto")
    assert duur == [] and res["afgebroken"]


def test_engine_timeout_afgekapt(monkeypatch):
    """max_sec kapt de timeout van het aanval-commando af, nooit hoger dan ATTACK_TIMEOUT."""
    from backend import engine
    gezien = {}

    def nep_log(actie, **k):
        if actie == "aanval.start":
            gezien["cmd"] = k.get("commando")
        raise engine.actielog.ActielogFout("stop hier")  # niets echt uitvoeren
    monkeypatch.setattr(engine.actielog, "log_actie", nep_log)
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", 900)
    with pytest.raises(engine.EngineError):
        engine.run_attack("10.0.250.20", None, "nmap -sV {ip}", max_sec=120)
    assert gezien["cmd"].startswith("timeout -k 10 120 ")   # PT-04: -k 10 = hard na 10 s
