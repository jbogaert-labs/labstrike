# =============================================================================
# tests/test_db_laag.py  -  De DB-helpers zelf (H8)
# =============================================================================
# WAT:   (1) zonder DB: wait_until_ready probeert opnieuw tot de database antwoordt,
#            en geeft na het laatste mislukte aantal pogingen de echte fout door
#            (geen eindeloze lus, geen stille start zonder DB);
#        (2) met test-DB: execute zonder RETURNING geeft None, met RETURNING de rij;
#            een statement dat halverwege faalt laat niets achter (geen half
#            weggeschreven rij); query geeft dicts.
# WAAROM: elke poort (scope, snapshot, opdracht) leunt op deze vier functies. Een
#        execute die bij een fout toch commit, zou een half bijgewerkte run of
#        bevinding achterlaten. db.py stond op 64 %.
# =============================================================================
import os

import pytest

from backend import db

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.151"


class _NepConn:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def cursor(self):
        return self

    def execute(self, sql):
        assert sql == "SELECT 1"


# ---------------------------------------------------------------- (1) wachten
def test_wacht_tot_db_antwoordt(monkeypatch):
    pogingen, slaap = [], []

    def connect():
        pogingen.append(1)
        if len(pogingen) < 3:
            raise OSError("connection refused")
        return _NepConn()
    monkeypatch.setattr(db, "connect", connect)
    monkeypatch.setattr("time.sleep", slaap.append)
    db.wait_until_ready(pogingen=5, pauze_s=0.5)
    assert len(pogingen) == 3 and slaap == [0.5, 0.5]


def test_geeft_op_na_laatste_poging(monkeypatch):
    pogingen = []

    def connect():
        pogingen.append(1)
        raise OSError("connection refused")
    monkeypatch.setattr(db, "connect", connect)
    monkeypatch.setattr("time.sleep", lambda s: None)
    with pytest.raises(OSError, match="refused"):
        db.wait_until_ready(pogingen=4, pauze_s=0)
    assert len(pogingen) == 4


# ---------------------------------------------------------------- (2) echte DB
@db_nodig
def test_execute_met_en_zonder_returning():
    assert db.execute("UPDATE targets SET hostname = hostname WHERE id = -1") is None
    rij = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'h8') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'h8' RETURNING id, hostname", (IP,))
    assert rij["hostname"] == "h8" and isinstance(rij["id"], int)
    assert db.query("SELECT hostname FROM targets WHERE ip = %s", (IP,)) == [{"hostname": "h8"}]


@db_nodig
def test_fout_halverwege_laat_niets_achter():
    import psycopg
    db.execute("DELETE FROM targets WHERE ip = %s", (IP,))
    with pytest.raises(psycopg.errors.DivisionByZero):
        db.execute("WITH nieuw AS (INSERT INTO targets (ip, hostname) VALUES (%s, 'h8-half') RETURNING id) "
                   "SELECT 1 / 0 FROM nieuw", (IP,))
    assert db.query("SELECT id FROM targets WHERE ip = %s", (IP,)) == []
