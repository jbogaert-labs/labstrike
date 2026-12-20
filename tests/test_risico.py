# =============================================================================
# tests/test_risico.py  -  Geaccepteerd risico met vervaldatum (backlog D2)
# =============================================================================
# WAT:   datumregels (leeg = maximum, verleden/vandaag/te ver = geweigerd), een
#        andere status wist de datum, en heropen_verlopen() zet enkel verlopen
#        acceptaties terug op 'Te verifiëren' met een audit-regel door 'systeem'.
# WAAROM: "we aanvaarden dit" mag geen eeuwige vrijbrief zijn, en de terugzetting
#        mag nooit een bevinding raken die een mens intussen anders zette.
# =============================================================================
import os
from datetime import date, timedelta

import pytest

from backend import findings
from backend.config import config

VANDAAG = date(2026, 11, 30)
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def test_datumregels(monkeypatch):
    monkeypatch.setattr(config, "RISICO_MAX_DAGEN", 365)
    assert findings._parse_risico_tot("", VANDAAG) == (VANDAAG + timedelta(days=365), None)
    assert findings._parse_risico_tot("2027-01-15", VANDAAG) == (date(2027, 1, 15), None)
    for fout in ("2026-11-30", "2026-01-01", "2028-01-01", "morgen", "15-01-2027"):
        d, f = findings._parse_risico_tot(fout, VANDAAG)
        assert d is None and f, fout


@pytest.fixture
def bevinding():
    from backend import db
    ip = "10.0.250.97"
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'risico-test') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id",
                     (ip,))["id"]
    for fid in ("F-risico01", "F-risico02", "F-risico03"):
        db.execute("""INSERT INTO findings (id, target_id, host, title, severity, status)
                      VALUES (%s, %s, %s, 'risico-test', 'HOOG', 'Bevestigd')
                      ON CONFLICT (id) DO UPDATE SET status = 'Bevestigd', risico_tot = NULL""",
                   (fid, tid, ip))
    return db


@db_nodig
def test_aanvaarden_zet_datum_en_andere_status_wist(bevinding):
    db = bevinding
    r = findings.zet_status("F-risico01", "Geaccepteerd risico", "test", vandaag=VANDAAG,
                            risico_tot="2027-02-01")
    assert r["ok"] and r["risico_tot"] == date(2027, 2, 1)
    rij = db.query("SELECT risico_tot FROM findings WHERE id = 'F-risico01'")[0]
    assert rij["risico_tot"] == date(2027, 2, 1)
    ev = db.query("SELECT notitie FROM finding_events WHERE finding_id = 'F-risico01' "
                  "ORDER BY id DESC LIMIT 1")[0]
    assert "aanvaard tot 01-02-2027" in ev["notitie"]
    assert not findings.zet_status("F-risico01", "Geaccepteerd risico", "x", vandaag=VANDAAG,
                                   risico_tot="2020-01-01")["ok"]
    assert findings.zet_status("F-risico01", "Bevestigd", "", vandaag=VANDAAG)["ok"]
    assert db.query("SELECT risico_tot FROM findings WHERE id = 'F-risico01'")[0]["risico_tot"] is None


@db_nodig
def test_heropen_enkel_verlopen(bevinding):
    from backend import risico
    db = bevinding
    db.execute("UPDATE findings SET status = 'Geaccepteerd risico', risico_tot = %s WHERE id = 'F-risico01'",
               (VANDAAG - timedelta(days=1),))        # verlopen
    db.execute("UPDATE findings SET status = 'Geaccepteerd risico', risico_tot = %s WHERE id = 'F-risico02'",
               (VANDAAG,))                            # vervaldag zelf: nog geldig
    db.execute("UPDATE findings SET status = 'Geaccepteerd risico', risico_tot = NULL WHERE id = 'F-risico03'")
    heropend = risico.heropen_verlopen(VANDAAG)
    assert "F-risico01" in heropend and "F-risico02" not in heropend and "F-risico03" not in heropend
    st = {r["id"]: r["status"] for r in db.query(
        "SELECT id, status FROM findings WHERE id LIKE 'F-risico0%%'")}
    assert st == {"F-risico01": "Te verifiëren", "F-risico02": "Geaccepteerd risico",
                  "F-risico03": "Geaccepteerd risico"}
    ev = db.query("SELECT door, notitie FROM finding_events WHERE finding_id = 'F-risico01' "
                  "ORDER BY id DESC LIMIT 1")[0]
    assert ev["door"] == "systeem" and "verlopen" in ev["notitie"]
    assert risico.heropen_verlopen(VANDAAG) == []   # idempotent


@db_nodig
def test_route_en_doelpagina(bevinding, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c = TestClient(app, follow_redirects=False)
    morgen = (date.today() + timedelta(days=40)).isoformat()
    r = c.post("/findings/F-risico03/status", data={"status": "Geaccepteerd risico", "notitie": "ok",
                                                     "risico_tot": morgen, "terug": "/"})
    assert r.status_code == 303 and "fout" not in r.headers["location"]
    tid = bevinding.query("SELECT target_id FROM findings WHERE id = 'F-risico03'")[0]["target_id"]
    assert "tot " in c.get(f"/targets/{tid}").text
