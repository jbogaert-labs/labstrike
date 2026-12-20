# =============================================================================
# tests/test_weekoverzicht.py  -  Wekelijkse hardening-samenvatting (backlog A4)
# =============================================================================
# WAT:   weekberekening, tijdstip, de ntfy-tekst (zonder bewijs) en, tegen een
#        wegwerp-DB, een volledige samenvatting met trend t.o.v. vorige week en
#        dat een week maar één keer gemeld wordt.
# WAAROM: het overzicht gaat wekelijks als melding naar buiten: kort, juist en
#        nooit dubbel.
# =============================================================================
import os
from datetime import date, datetime
from zoneinfo import ZoneInfo

import pytest

from backend import weekoverzicht as W

BE = ZoneInfo("Europe/Brussels")


def test_week_start_en_tijd(monkeypatch):
    assert W.week_start(date(2026, 12, 3)) == date(2026, 11, 30)    # donderdag -> maandag
    monkeypatch.setattr(W.config, "WEEKOVERZICHT_DAG", 0)
    monkeypatch.setattr(W.config, "WEEKOVERZICHT_UUR", 8)
    assert W.is_tijd(datetime(2026, 11, 30, 8, 5, tzinfo=BE))
    assert not W.is_tijd(datetime(2026, 11, 30, 7, 59, tzinfo=BE))
    assert not W.is_tijd(datetime(2026, 12, 1, 9, 0, tzinfo=BE))


def test_melding_kort_en_zonder_bewijs():
    inhoud = {"periode": ["2026-11-23", "2026-11-29"],
              "totaal": {"doelen": 2, "gem_score": 75.0, "vorige_gem_score": 70.0, "nieuw": 3,
                         "nieuw_hoog": 1, "opgelost": 2, "open_hoog": 1, "runs": 40, "runs_fout": 2},
              "doelen": [{"hostname": "db1", "ip": "10.0.10.5", "score": 50},
                         {"hostname": None, "ip": "10.0.10.6", "score": 100}]}
    titel, tekst = W.melding(inhoud)
    assert "2026-11-23" in titel
    assert "75.0 (+5.0)" in tekst and "db1 50" in tekst and "10.0.10.6" not in tekst


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="wegwerp-DB nodig")
def test_maak_met_trend_en_eenmalige_melding(monkeypatch):
    from backend import db
    verstuurd = []
    monkeypatch.setattr(W.ntfy, "enabled", lambda: True)
    monkeypatch.setattr(W.ntfy, "verstuur", lambda titel, tekst, **k: verstuurd.append(titel))
    db.execute("DELETE FROM weekoverzichten")
    ip = "10.0.250.96"
    tid = db.execute("""INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, 'week', TRUE)
                        ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE, gearchiveerd = FALSE RETURNING id""",
                     (ip,))["id"]
    db.execute("DELETE FROM findings WHERE host = %s", (ip,))
    W.maak(date(2026, 11, 23))
    db.execute("""INSERT INTO findings (id, target_id, host, port, title, severity, created_at)
                  VALUES ('F-week-1', %s, %s, 80, 'x', 'HOOG', '2026-11-25 12:00+01')""", (tid, ip))
    inhoud = W.maak(date(2026, 11, 30))
    d = next(x for x in inhoud["doelen"] if x["id"] == tid)
    assert d["score"] == 80 and d["vorige_score"] == 100 and d["trend"] == -20
    assert d["open"]["HOOG"] == 1 and d["nieuw"] == 1
    assert inhoud["totaal"]["nieuw_hoog"] >= 1
    W.maak(date(2026, 11, 30))                     # herberekenen: niet opnieuw melden
    assert len(verstuurd) == 2
    db.execute("UPDATE targets SET in_scope = FALSE WHERE id = %s", (tid,))
