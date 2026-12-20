# =============================================================================
# tests/test_cfpatch.py  -  CF-patchstatus per bevinding (backlog D10)
# =============================================================================
# WAT:   koppel(): strenge koppeling van CF-items aan bevindingen (host, poort,
#        titel/CVE), en dat een vaag item niets kleurt. Met test-DB: haal_op()
#        bewaart de stand, de knop werkt, de doelpagina toont de badge, en NIETS
#        verandert aan de status van een bevinding.
# WAAROM: CF is context, geen bewijs. Een te losse koppeling zou bevindingen
#        "gefixt" laten lijken die het niet zijn.
# =============================================================================
import os

import pytest

from backend import cfpatch
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

BEV = [
    {"id": "F-a", "host": "10.0.0.5", "port": 22, "title": "SSH zwakke algoritmes", "evidence": "", "refs": "CVE-2023-48795"},
    {"id": "F-b", "host": "10.0.0.5", "port": 22, "title": "OpenSSH verouderd", "evidence": "", "refs": ""},
    {"id": "F-c", "host": "10.0.0.5", "port": 80, "title": "Directory listing", "evidence": "", "refs": ""},
    {"id": "F-d", "host": "10.0.0.6", "port": 80, "title": "Directory listing", "evidence": "", "refs": ""},
]


def _stand(*items):
    return {"ok": True, "gefixt": list(items)}


def test_poort_zonder_titel_raakt_alles_op_die_poort_van_die_host():
    per, los = cfpatch.koppel(BEV, _stand({"host": "10.0.0.5", "port": "80", "titel": "", "cve": ""}))
    assert set(per) == {"F-c"} and not los


def test_poort_met_titel_kiest_de_juiste():
    per, _ = cfpatch.koppel(BEV, _stand({"host": "10.0.0.5", "port": 22, "titel": "openssh verouderd", "cve": ""}))
    assert set(per) == {"F-b"}


def test_cve_zonder_poort_via_refs():
    per, _ = cfpatch.koppel(BEV, _stand({"host": "", "port": "", "titel": "", "cve": "CVE-2023-48795"}))
    assert set(per) == {"F-a"}


def test_vaag_item_kleurt_niets():
    # Enkel een host: mag geen enkele bevinding als gefixt tonen.
    per, los = cfpatch.koppel(BEV, _stand({"host": "10.0.0.5", "port": "", "titel": "", "cve": ""}))
    assert per == {} and len(los) == 1


def test_andere_titel_op_zelfde_poort_blijft_los():
    per, los = cfpatch.koppel(BEV, _stand({"host": "10.0.0.5", "port": 22, "titel": "iets heel anders", "cve": ""}))
    assert per == {} and len(los) == 1


def test_mislukte_stand_koppelt_niets():
    assert cfpatch.koppel(BEV, {"ok": False, "gefixt": [{"port": 22}]}) == ({}, [])
    assert cfpatch.koppel(BEV, None) == ({}, [])


@db_nodig
def test_ophalen_bewaren_tonen_en_niets_wijzigen(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db, hertest
    from backend.main import app
    ip = "10.0.250.131"
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'cfpatch-test') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id", (ip,))["id"]
    c = TestClient(app, follow_redirects=False)
    monkeypatch.setattr(config, "AUTH_ENABLED", False)

    # Zonder CF-run: niets op te vragen, niets bewaard, knop niet getoond.
    assert cfpatch.haal_op(tid)["bewaard"] is False
    assert "CF-patchstatus ophalen" not in c.get(f"/targets/{tid}").text

    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' ORDER BY id LIMIT 1")[0]["id"]
    rid = db.execute("INSERT INTO attack_runs (target_id, exploit_id, status, cf_run_id) "
                     "VALUES (%s, %s, 'geslaagd', 'cf-77') RETURNING id", (tid, exp))["id"]
    db.execute("INSERT INTO findings (id, target_id, host, port, title, status, first_run_id) "
               "VALUES ('F-cfpatch1', %s, %s, 8080, 'Tomcat manager open', 'Bevestigd', %s) "
               "ON CONFLICT (id) DO UPDATE SET status = 'Bevestigd' RETURNING id", (tid, ip, rid))
    gevraagd = []
    monkeypatch.setattr(hertest, "lees_cf_patchstatus",
                        lambda t: gevraagd.append(t) or {"ok": True, "status": "klaar",
                                                         "fixed": [{"ip": ip, "port": 8080, "title": "tomcat manager open"},
                                                                   {"ip": ip, "port": 9999}]})
    r = c.post(f"/targets/{tid}/cf-patchstatus")
    assert r.status_code == 303 and r.headers["location"].endswith("cfpatch=2") and gevraagd == [tid]

    rij = cfpatch.laatste(tid)
    assert rij["ok"] and rij["cf_run_id"] == "cf-77" and len(rij["gefixt"]) == 2 and rij["door"].startswith("ui:")
    pagina = c.get(f"/targets/{tid}").text
    assert "nog niet bevestigd, hertest aangeraden" in pagina
    assert "1 CF-item(s) zonder passende bevinding" in pagina
    # CF is context: de status van de bevinding is NIET veranderd.
    assert db.query("SELECT status FROM findings WHERE id = 'F-cfpatch1'")[0]["status"] == "Bevestigd"

    # Een CF-fout wordt bewaard als ok=False en gemeld, niet gecrasht.
    monkeypatch.setattr(hertest, "lees_cf_patchstatus", lambda t: {"ok": False, "fout": "HTTP 502"})
    r = c.post(f"/targets/{tid}/cf-patchstatus")
    assert "cfpatch=fout" in r.headers["location"]
    assert cfpatch.laatste(tid)["ok"] is False

    # De hertest leest CF al; die stand komt ook in de tabel (door = 'hertest').
    # F-cfpatch1 heeft geen exploit_id, dus de hertest draait hier geen enkele run.
    monkeypatch.setattr(hertest, "lees_cf_patchstatus",
                        lambda t: {"ok": True, "status": "klaar", "fixed": []})
    assert hertest.hertest_target(tid)["hertest_runs"] == []
    assert cfpatch.laatste(tid)["door"] == "hertest"
