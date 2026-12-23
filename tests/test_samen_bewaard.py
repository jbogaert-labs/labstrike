# =============================================================================
# tests/test_samen_bewaard.py  -  Changes that belong together are saved together
# =============================================================================
# WHAT:  an engagement and its history, a resolved finding and its confirmation, an action
#        log line and its seal: both or neither. A weekly notification that got stuck is
#        tried again, and the report style does not wait forever for another change.
# =============================================================================
import os
import threading
from datetime import date

import pytest

from backend import actielog, db, engagements, findings, huisstijl, ntfy, weekoverzicht

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")


@pytest.fixture
def opdracht():
    eid = engagements.opslaan({"naam": "Samen bewaard", "scope_subnets": "10.0.66.0/24"}, door="test")
    yield eid
    db.execute("DELETE FROM targets WHERE engagement_id = %s", (eid,))
    db.execute("DELETE FROM engagement_events WHERE engagement_id = %s", (eid,))
    db.execute("DELETE FROM engagements WHERE id = %s", (eid,))


def _acties(eid):
    return [r["actie"] for r in db.query("SELECT actie FROM engagement_events WHERE engagement_id = %s ORDER BY id", (eid,))]


def _weiger(tabel):
    """The second write of the pair fails, like a crash halfway."""
    db.execute("CREATE OR REPLACE FUNCTION proef_weiger() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'proef'; END $$ LANGUAGE plpgsql")
    db.execute(f"CREATE TRIGGER proef_weiger BEFORE INSERT ON {tabel} FOR EACH ROW EXECUTE FUNCTION proef_weiger()")


@pytest.fixture
def weiger():
    tabellen = []

    def zet(tabel):
        tabellen.append(tabel)
        _weiger(tabel)
    yield zet
    for t in tabellen:
        db.execute(f"DROP TRIGGER proef_weiger ON {t}")


def test_opdracht_en_historiek(opdracht, weiger):
    engagements.opslaan({"naam": "Samen bewaard 2", "scope_subnets": "10.0.66.0/24"}, opdracht, door="test")
    engagements.stop(opdracht, "test")
    assert _acties(opdracht) == ["aangemaakt", "gewijzigd", "gestopt"]
    weiger("engagement_events")
    with pytest.raises(Exception, match="proef"):
        engagements.opslaan({"naam": "Samen bewaard 3", "scope_subnets": "10.0.66.0/24"}, opdracht, door="test")
    assert engagements.get(opdracht)["naam"] == "Samen bewaard 2"


def test_doel_koppelen_en_loskoppelen(opdracht):
    tid = db.execute("INSERT INTO targets (ip) VALUES ('10.0.66.6') RETURNING id")["id"]
    engagements.koppel_doel(tid, opdracht, "test")
    assert _acties(opdracht)[-1] == "doel-gekoppeld"
    engagements.koppel_doel(tid, None, "test")
    assert db.query("SELECT engagement_id FROM targets WHERE id = %s", (tid,))[0]["engagement_id"] is None
    db.execute("DELETE FROM targets WHERE id = %s", (tid,))
    with pytest.raises(ValueError, match="onbekend doel"):
        engagements.koppel_doel(tid, opdracht, "test")


def test_opgelost_en_bevestiging(opdracht, weiger):
    tid = db.execute("INSERT INTO targets (ip, engagement_id) VALUES ('10.0.66.7', %s) RETURNING id", (opdracht,))["id"]
    ex = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' LIMIT 1")[0]["id"]
    run = db.execute("INSERT INTO attack_runs (target_id, exploit_id) VALUES (%s, %s) RETURNING id", (tid, ex))["id"]
    db.execute("INSERT INTO findings (id, target_id, host, title, exploit_id, status) "
               "VALUES ('F-samen', %s, '10.0.66.7', 'x', %s, 'Bevestigd')", (tid, ex))
    status = "SELECT status::text AS s FROM findings WHERE id = 'F-samen'"
    try:
        weiger("fixes")
        with pytest.raises(Exception, match="proef"):
            findings.markeer_opgelost_indien_verdwenen(tid, ex, [], run)
        assert db.query(status)[0]["s"] == "Bevestigd"
    finally:
        db.execute("DELETE FROM findings WHERE id = 'F-samen'")
        db.execute("DELETE FROM attack_runs WHERE id = %s", (run,))


def test_logregel_en_zegel_in_een_transactie(monkeypatch):
    zegel = "SELECT count(*) AS n FROM action_log_zegel WHERE action_id = %s"
    nr = actielog.log_actie("samen.proef")
    assert db.query(zegel, (nr,))[0]["n"] == 1

    class Weg(BaseException):
        pass

    def stopt(*_a):
        raise Weg
    voor = db.query("SELECT max(id) AS m FROM action_log")[0]["m"]
    monkeypatch.setattr(actielog, "_zegel", stopt)
    with pytest.raises(Weg):                 # the app stops between the line and its seal
        actielog.log_actie("samen.proef2")
    assert db.query("SELECT max(id) AS m FROM action_log")[0]["m"] == voor
    monkeypatch.setattr(actielog, "_zegel", lambda *_a: None)      # the seal itself fails: the line stays
    nr = actielog.log_actie("samen.proef3")
    assert nr and db.query(zegel, (nr,))[0]["n"] == 0


def test_vastgelopen_weekmelding_opnieuw(monkeypatch):
    ws, verstuurd = date(2026, 1, 5), []
    monkeypatch.setattr(weekoverzicht, "bereken", lambda _ws: {"totaal": {"doelen": 0, "gem_score": None}})
    monkeypatch.setattr(weekoverzicht, "melding", lambda _i: ("t", "x"))
    monkeypatch.setattr(ntfy, "enabled", lambda: True)
    monkeypatch.setattr(ntfy, "verstuur", lambda *a, **k: verstuurd.append(a))
    try:
        db.execute("INSERT INTO weekoverzichten (week_start, inhoud, melding_info, melding_sinds) VALUES (%s, '{}', 'bezig', now())", (ws,))
        weekoverzicht.maak(ws)
        assert verstuurd == []               # someone else is sending it right now
        db.execute("UPDATE weekoverzichten SET melding_sinds = now() - interval '11 minutes' WHERE week_start = %s", (ws,))
        weekoverzicht.maak(ws)
        weekoverzicht.maak(ws)
        assert len(verstuurd) == 1
    finally:
        db.execute("DELETE FROM weekoverzichten WHERE week_start = %s", (ws,))


def test_huisstijl_wacht_niet_eeuwig(monkeypatch):
    monkeypatch.setattr(huisstijl, "SLOT_WACHT_S", 0.3)
    bezet, klaar = threading.Event(), threading.Event()

    def houd():
        with huisstijl._slot(1):
            bezet.set()
            klaar.wait(10)
    t = threading.Thread(target=houd)
    t.start()
    assert bezet.wait(5)
    with pytest.raises(ValueError, match="loopt al een wijziging"):
        with huisstijl._slot(1):
            pass
    klaar.set()
    t.join(5)
    with huisstijl._slot(1):
        pass
