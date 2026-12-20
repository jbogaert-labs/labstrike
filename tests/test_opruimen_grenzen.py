# =============================================================================
# tests/test_opruimen_grenzen.py  -  Opruimen raakt enkel wat het mag (M10)
# =============================================================================
# WAT:   aanvulling op test_opruimen.py. Blijft altijd staan: submappen (ook een
#        map die 'x.log' heet), een symlink zelf, hoofdletter-extensies (.LOG),
#        bestanden met een toekomstige datum, andere extensies (.pdf, .json, .zip),
#        en alles als de bescherm-query faalt (DB weg). Met test-DB: de ruwe output
#        van een AANVAARD risico blijft ook (nieuw), die van een vals positief niet.
# WAAROM: dit is code die bestanden wist, onbewaakt, elke dag. Een aanvaard risico
#        vervalt en komt terug; dan wil je het oorspronkelijke bewijs nog hebben.
# =============================================================================
import os
import time

import pytest

from backend import opruimen
from backend.config import config

DAG = 86400
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def _oud(pad, dagen=400, map_=False):
    if map_:
        os.mkdir(pad)
    else:
        pad.write_text("x")
    t = time.time() - dagen * DAG
    os.utime(pad, (t, t))


@pytest.fixture
def d(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    (tmp_path / "results").mkdir()
    monkeypatch.setattr(opruimen, "_beschermd", lambda: set())
    import backend.actielog as al
    monkeypatch.setattr(al, "log_actie", lambda *a, **k: None)
    return tmp_path / "results"


def test_enkel_oude_log_en_xml_direct_in_de_map(d, tmp_path):
    _oud(d / "weg.log")
    _oud(d / "weg.xml")
    _oud(d / "MAP.log", map_=True)
    _oud(d / "HOOFD.LOG")
    _oud(d / "rapport.pdf")
    _oud(d / "export.json")
    _oud(d / "archief.zip")
    (d / "toekomst.log").write_text("x")
    t = time.time() + 30 * DAG
    os.utime(d / "toekomst.log", (t, t))
    buiten = tmp_path / "buiten.log"
    _oud(buiten)
    os.symlink(buiten, d / "link.log")
    uit = opruimen.ruim_ruwe_output(dagen=180)
    assert uit["verwijderd"] == 2
    over = sorted(os.listdir(d))
    assert over == sorted(["MAP.log", "HOOFD.LOG", "rapport.pdf", "export.json", "archief.zip",
                           "toekomst.log", "link.log"])
    assert buiten.exists()


def test_db_weg_dan_niets_gewist(d, monkeypatch):
    _oud(d / "run_1.log")

    def weg():
        raise RuntimeError("DB weg")
    monkeypatch.setattr(opruimen, "_beschermd", weg)
    with pytest.raises(RuntimeError):
        opruimen.ruim_ruwe_output(dagen=1)
    assert (d / "run_1.log").exists()


def test_resultatenmap_ontbreekt(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "bestaat-niet"))
    assert opruimen.ruim_ruwe_output(dagen=1) == {"verwijderd": 0, "bytes": 0, "beschermd": 0}


@db_nodig
def test_aanvaard_risico_houdt_zijn_output():
    from backend import db
    ip = "10.0.250.170"
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'opruim-m10') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id",
                     (ip,))["id"]
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    runs = {}
    for naam in ("m10_risico", "m10_vals"):
        runs[naam] = db.execute("INSERT INTO attack_runs (target_id, exploit_id, raw_output_path) "
                                "VALUES (%s, %s, %s) RETURNING id",
                                (tid, exp, f"/app/results/{naam}.log"))["id"]
    for fid, status, naam in (("F-m10-1", "Geaccepteerd risico", "m10_risico"),
                              ("F-m10-2", "Vals positief", "m10_vals")):
        db.execute("INSERT INTO findings (id, target_id, host, title, status, first_run_id) "
                   "VALUES (%s, %s, %s, 'm10', %s, %s) ON CONFLICT (id) DO UPDATE SET "
                   "status = EXCLUDED.status, first_run_id = EXCLUDED.first_run_id",
                   (fid, tid, ip, status, runs[naam]))
    b = opruimen._beschermd()
    assert {"m10_risico.log", "m10_risico.xml"} <= b
    assert "m10_vals.log" not in b
