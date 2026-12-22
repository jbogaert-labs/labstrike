# =============================================================================
# tests/test_security_killswitch.py  -  PT-04 (security review 21-12)
# =============================================================================
# WAT:   (1) killswitch_actief() is fail-closed: een DB-fout telt als STOP actief;
#        (2) de STOP-knop schrijft ook een stopbestand in RESULTS_DIR, dat zonder DB
#            blijft gelden en bij vrijgeven verdwijnt;
#        (3) de kill-switch-poort zit in de runner: ook een handmatige run (POST
#            /run) wordt geblokkeerd, zonder snapshot of aanval;
#        (4) een lopende aanval wordt in de container gestopt bij STOP of "Run
#            afbreken", en het resultaat zegt 'gestopt';
#        (5) de modules (web/db/infra) stoppen ook als de stand onbekend is.
# VEILIG: nep-container en nep-DB; geen docker, geen netwerk.
# =============================================================================
import threading
import time
from types import SimpleNamespace

import pytest

from backend import engine, hartslag, runner, scheduler, webpentest
from backend.config import config


@pytest.fixture
def map_(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "SCHEDULER_KILLSWITCH_FILE", str(tmp_path / "bestaat-niet"))
    monkeypatch.setattr(scheduler.actielog, "log_actie", lambda *a, **k: 1)
    return tmp_path


def _db_weg(*a, **k):
    raise RuntimeError("db weg")


def test_db_fout_telt_als_stop(map_, monkeypatch):
    monkeypatch.setattr(scheduler.db, "query", _db_weg)
    assert scheduler.killswitch_actief() is True


def test_geen_stop_als_alles_leesbaar_en_uit(map_, monkeypatch):
    monkeypatch.setattr(scheduler.db, "query", lambda *a, **k: [{"killswitch": False}])
    assert scheduler.killswitch_actief() is False


def test_stopknop_schrijft_bestand_en_overleeft_db_storing(map_, monkeypatch):
    monkeypatch.setattr(scheduler.db, "execute", _db_weg)          # DB plat bij het drukken
    scheduler.set_killswitch(True, door="test")                    # geen exceptie: bestand werkt
    assert (map_ / "SCHEDULER_STOP").exists()
    monkeypatch.setattr(scheduler.db, "query", lambda *a, **k: [{"killswitch": False}])
    assert scheduler.killswitch_actief() is True
    # Vrijgeven met een kapotte DB faalt en laat STOP staan (fail-safe).
    with pytest.raises(RuntimeError):
        scheduler.set_killswitch(False, door="test")
    assert (map_ / "SCHEDULER_STOP").exists()
    # Vrijgeven met een werkende DB wist het bestand.
    monkeypatch.setattr(scheduler.db, "execute", lambda *a, **k: None)
    scheduler.set_killswitch(False, door="test")
    assert not (map_ / "SCHEDULER_STOP").exists()
    assert scheduler.killswitch_actief() is False


def test_handmatige_run_geblokkeerd_door_killswitch(monkeypatch):
    geblokkeerd = []
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)
    monkeypatch.setattr(runner, "_blokkeer", lambda t, e, reden: geblokkeerd.append(reden) or
                        {"status": "geblokkeerd", "reden": reden, "run_id": None})
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: pytest.fail("aanval mocht niet starten"))
    res = runner.execute_run({"id": 1, "ip": "10.0.250.9", "in_scope": True},
                             {"id": "EXP-recon-nmap-top100", "destructiveness": "read-only"})
    assert res["status"] == "geblokkeerd" and "kill-switch" in geblokkeerd[0]


def test_killswitch_onleesbaar_blokkeert_run(monkeypatch):
    monkeypatch.setattr(scheduler, "killswitch_actief", _db_weg)
    monkeypatch.setattr(runner, "_blokkeer", lambda t, e, reden: {"status": "geblokkeerd", "reden": reden})
    res = runner.execute_run({"id": 1, "ip": "10.0.250.9", "in_scope": True},
                             {"id": "X", "destructiveness": "read-only"})
    assert res["status"] == "geblokkeerd"


class TraagContainer:
    """Aanval die blijft lopen tot hij een kill krijgt (zoals een echte docker exec)."""
    def __init__(self):
        self.gedood = threading.Event()
        self.cmds = []

    def exec_run(self, cmd, demux=False):
        self.cmds.append(cmd[-1])
        if "kill -TERM" in cmd[-1]:
            self.gedood.set()
            return SimpleNamespace(exit_code=0, output=b"")
        if demux:
            assert self.gedood.wait(10), "aanval werd niet gestopt"
            return SimpleNamespace(exit_code=143, output=(b"half", b""))
        return SimpleNamespace(exit_code=0, output=b"")


@pytest.fixture
def traag(monkeypatch, tmp_path):
    c = TraagContainer()
    monkeypatch.setattr(engine, "_get_client",
                        lambda: SimpleNamespace(containers=SimpleNamespace(get=lambda n: c)))
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(engine.actielog, "log_actie", lambda *a, **k: 1)
    return c


def test_stop_doodt_lopende_aanval(traag, monkeypatch):
    stop = {"aan": False}
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: stop["aan"])
    threading.Timer(1.2, lambda: stop.update(aan=True)).start()
    t0 = time.monotonic()
    res = engine.run_attack("10.0.250.9", None, "nikto -h {ip}", target_id=1, run_id=77)
    assert res["gestopt"] is True and res["exit_code"] == 143
    assert time.monotonic() - t0 < 8
    aanval, kill = traag.cmds[0], traag.cmds[1]
    assert "exec timeout -k 10 " in aanval and "echo $$ > /tmp/orch_" in aanval
    pid = aanval.split("echo $$ > ")[1].split(";")[0]
    assert pid in kill                                   # precies DEZE aanval


def test_run_afbreken_doodt_enkel_die_run(traag, monkeypatch):
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    threading.Timer(1.2, lambda: engine.breek_af(78)).start()
    res = engine.run_attack("10.0.250.9", None, "nikto -h {ip}", target_id=1, run_id=78)
    assert res["gestopt"] is True
    assert 78 not in engine._afbreken                     # opgeruimd na de run


def test_modules_stoppen_als_stand_onbekend(monkeypatch):
    monkeypatch.setattr(scheduler, "killswitch_actief", _db_weg)
    assert webpentest._killswitch() == hartslag.STAND_ONBEKEND


def test_reden_onderscheidt_stop_van_onbekend(monkeypatch, tmp_path):
    """Een databasepoll die mislukt stopt nog altijd, maar niet onder de naam van STOP."""
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "SCHEDULER_KILLSWITCH_FILE", "")
    monkeypatch.setattr(scheduler.db, "query", _db_weg)
    assert webpentest._killswitch() == engine._moet_stoppen(None) == hartslag.STAND_ONBEKEND
    monkeypatch.setattr(scheduler.db, "query", lambda *a: [{"killswitch": True}])
    assert webpentest._killswitch() is True and engine._moet_stoppen(None) is True
    monkeypatch.setattr(scheduler.db, "query", lambda *a: [])
    assert not webpentest._killswitch() and not engine._moet_stoppen(None)
    assert hartslag.stop_reden(True) == "gestopt via STOP-knop/kill-switch"
    assert "database" in hartslag.stop_reden(hartslag.STAND_ONBEKEND)


@pytest.mark.parametrize("rij, status, onthouden", [([], 404, False), ([{"status": "geslaagd"}], 303, False),
                                                    ([{"status": "bezig"}], 303, True)])
def test_afbreken_enkel_van_een_lopende_run(monkeypatch, rij, status, onthouden):
    """Een nummer dat nog niet bestaat mag niet onthouden worden: het zou later die run stoppen."""
    from fastapi.testclient import TestClient
    from backend import actielog, main
    monkeypatch.setattr(main.config, "AUTH_ENABLED", False)
    monkeypatch.setattr(main.db, "query", lambda *a, **k: rij)
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: 1)
    try:
        r = TestClient(main.app).post("/runs/987654/afbreken", follow_redirects=False)
        assert r.status_code == status and (987654 in engine._afbreken) is onthouden
        assert TestClient(main.app).post(f"/runs/{2**40}/afbreken").status_code == 404
    finally:
        engine._afbreken.discard(987654)
