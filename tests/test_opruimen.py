# =============================================================================
# tests/test_opruimen.py  -  oude ruwe run-output opruimen (backlog B8)
# =============================================================================
# WAT:   ruim_ruwe_output() in een tijdelijke RESULTS_DIR: oud weg, nieuw blijft,
#        submappen en andere extensies blijven, beschermde runs blijven, 0 = uit.
#        Plus (met test-DB) dat de bescherm-query echt de open bevindingen vindt.
# WAAROM: dit is code die bestanden WIST. Elke grens (map, extensie, leeftijd,
#        open bevinding) moet vastgepind zijn, anders verdwijnt ooit bewijs of
#        een toestemmingsdocument.
# =============================================================================
import os
import time

import pytest

from backend import opruimen
from backend.config import config

DAG = 86400
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def _maak(pad, leeftijd_dagen, nu):
    with open(pad, "w") as f:
        f.write("x" * 10)
    t = nu - leeftijd_dagen * DAG
    os.utime(pad, (t, t))


@pytest.fixture
def map_(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    # Geen DB nodig voor de bestandslogica; actielog niet echt schrijven.
    monkeypatch.setattr(opruimen, "_beschermd", lambda: {"oud_beschermd.log"})
    import backend.actielog as al
    gelogd = []
    monkeypatch.setattr(al, "log_actie", lambda *a, **k: gelogd.append((a, k)))
    return tmp_path, gelogd


def test_oud_weg_nieuw_blijft(map_):
    d, gelogd = map_
    nu = time.time()
    _maak(d / "oud.log", 200, nu)
    _maak(d / "oud.xml", 200, nu)
    _maak(d / "nieuw.log", 10, nu)
    _maak(d / "oud.pdf", 200, nu)            # andere extensie: nooit
    _maak(d / "oud_beschermd.log", 200, nu)  # open bevinding: blijft
    (d / "opdrachten" / "7").mkdir(parents=True)
    _maak(d / "opdrachten" / "7" / "oud.log", 400, nu)  # submap: nooit

    uit = opruimen.ruim_ruwe_output(dagen=180, nu=nu)

    assert uit == {"verwijderd": 2, "bytes": 20, "beschermd": 1}
    over = sorted(p.name for p in d.iterdir())
    assert over == sorted(["nieuw.log", "oud.pdf", "oud_beschermd.log", "opdrachten"])
    assert (d / "opdrachten" / "7" / "oud.log").exists()
    assert gelogd and gelogd[0][0][0] == "opruimen.ruwe_output"


def test_nul_is_uit(map_):
    d, gelogd = map_
    nu = time.time()
    _maak(d / "heel_oud.log", 5000, nu)
    assert opruimen.ruim_ruwe_output(dagen=0, nu=nu)["verwijderd"] == 0
    assert (d / "heel_oud.log").exists() and not gelogd


def test_niets_te_doen_geen_logregel(map_):
    d, gelogd = map_
    _maak(d / "nieuw.log", 1, time.time())
    assert opruimen.ruim_ruwe_output(dagen=180)["verwijderd"] == 0
    assert not gelogd


def test_symlink_wordt_niet_gevolgd(map_, tmp_path_factory):
    # WAAROM: een symlink in results/ mag nooit leiden tot wissen buiten de map.
    d, _ = map_
    buiten = tmp_path_factory.mktemp("buiten") / "doel.log"
    nu = time.time()
    _maak(buiten, 400, nu)
    os.symlink(buiten, d / "link.log")
    opruimen.ruim_ruwe_output(dagen=180, nu=nu)
    assert buiten.exists()


@db_nodig
def test_beschermd_query_open_bevinding():
    from backend import db
    ip = "10.0.250.94"
    # WAAROM db.execute: dat commit; db.query doet dat niet.
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'opruim-test') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id",
                     (ip,))["id"]
    # Read-only module: de DB-poort weigert terecht destructieve runs op productie.
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    rid, rid2 = (db.execute("INSERT INTO attack_runs (target_id, exploit_id, raw_output_path) "
                            "VALUES (%s, %s, %s) RETURNING id", (tid, exp, pad))["id"]
                 for pad in ("/app/results/opruim_open_x.log", "/app/results/opruim_dicht_x.log"))
    for fid, status, run in (("F-opruim01", "Bevestigd", rid), ("F-opruim02", "Opgelost", rid2)):
        db.execute("INSERT INTO findings (id, target_id, host, title, status, first_run_id) "
                   "VALUES (%s, %s, %s, 'opruim-test', %s, %s) "
                   "ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, "
                   "first_run_id = EXCLUDED.first_run_id",
                   (fid, tid, ip, status, run))
    b = opruimen._beschermd()
    assert {"opruim_open_x.log", "opruim_open_x.xml"} <= b
    assert "opruim_dicht_x.log" not in b
