# =============================================================================
# tests/test_risico_heropenen_randen.py  -  Risico-heropening op de randen (R9)
# =============================================================================
# WAT:   (1) een vervaldatum ver in het verleden (jaar 1) wordt gewoon heropend, met
#            de oude datum in de audit-notitie;
#        (2) faalt het schrijven van de audit-regel, dan blijft ook de status staan
#            (één transactie: nooit heropend zonder audit);
#        (3) een tijd i.p.v. een datum als 'vandaag' werkt;
#        (4) een mens die de status intussen wijzigde, wordt niet overschreven;
#        (5) een absurd grote RISICO_MAX_DAGEN geeft geen 500 bij triage.
# WAAROM: de heropening zet een bevinding terug open "door systeem". Zonder audit-
#        regel weet niemand meer waarom; een overschreven triage is verloren werk.
# =============================================================================
import os
from datetime import date, datetime, timezone

import pytest

from backend import findings, risico
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.186"
VANDAAG = date(2026, 12, 2)


@pytest.fixture
def rij():
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'r9') ON CONFLICT (ip) "
                     "DO UPDATE SET hostname = 'r9' RETURNING id", (IP,))["id"]
    db.execute("""INSERT INTO findings (id, target_id, host, title, severity, status, risico_tot)
                  VALUES ('F-r9', %s, %s, 'r9', 'HOOG', 'Geaccepteerd risico', '0001-01-01')
                  ON CONFLICT (id) DO UPDATE SET status = 'Geaccepteerd risico', risico_tot = '0001-01-01'""",
               (tid, IP))
    return db


def _status(db):
    return db.query("SELECT status::text AS s FROM findings WHERE id = 'F-r9'")[0]["s"]


@db_nodig
def test_jaar_een_en_audit_met_oude_datum(rij):
    assert "F-r9" in risico.heropen_verlopen(datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc))
    ev = rij.query("SELECT notitie FROM finding_events WHERE finding_id = 'F-r9' ORDER BY id DESC LIMIT 1")[0]
    assert "aanvaard tot 01-01-0001" in ev["notitie"] and _status(rij) == "Te verifiëren"


@db_nodig
def test_audit_faalt_dan_ook_geen_heropening(rij):
    with rij.connect() as conn:   # tijdelijk een trigger die elke audit-regel weigert
        conn.execute("""CREATE OR REPLACE FUNCTION r9_weiger() RETURNS trigger AS $$
                        BEGIN RAISE EXCEPTION 'r9'; END $$ LANGUAGE plpgsql""")
        conn.execute("CREATE TRIGGER r9_weiger BEFORE INSERT ON finding_events "
                     "FOR EACH ROW WHEN (NEW.finding_id = 'F-r9') EXECUTE FUNCTION r9_weiger()")
        conn.commit()
    try:
        with pytest.raises(Exception):
            risico.heropen_verlopen(VANDAAG)
        assert _status(rij) == "Geaccepteerd risico"
    finally:
        with rij.connect() as conn:
            conn.execute("DROP TRIGGER r9_weiger ON finding_events")
            conn.commit()


@db_nodig
def test_mens_wijzigde_intussen(rij):
    rij.execute("UPDATE findings SET status = 'Vals positief', risico_tot = '0001-01-01' WHERE id = 'F-r9'")
    assert "F-r9" not in risico.heropen_verlopen(VANDAAG)
    assert _status(rij) == "Vals positief"


@pytest.mark.parametrize("dagen", [10 ** 12, 0, -5])
def test_absurde_max_dagen(monkeypatch, dagen):
    monkeypatch.setattr(config, "RISICO_MAX_DAGEN", dagen)
    tot, fout = findings._parse_risico_tot("", VANDAAG)
    assert fout is None and VANDAAG < tot <= date(2036, 12, 2)
    _, fout = findings._parse_risico_tot("9999-12-31", VANDAAG)
    assert "hooguit" in fout
