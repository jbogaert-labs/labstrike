# =============================================================================
# tests/test_weekoverzicht_trend.py  -  Weekoverzicht-trend op de randen (Q7)
# =============================================================================
# WAT:   (1) eerste week (geen vorig overzicht): geen trend, geen crash;
#        (2) een vorig overzicht met rare inhoud (score ontbreekt, is tekst, NaN of
#            null; doel zonder id; totaal geen getal) laat de berekening niet crashen;
#        (3) ligt het vorige overzicht verder dan een week terug, dan zegt de melding
#            met welke week ze vergelijkt;
#        (4) een gearchiveerd doel staat niet in de lijst, en de totalen tellen dan
#            ook enkel de doelen in de lijst (de rest staat apart).
# WAAROM: één oud overzicht met een ontbrekende score liet de maandagmelding
#        crashen; na een paar weken box-uit heette een trend t.o.v. maand X
#        "t.o.v. vorige week"; en "nieuw" klopte niet met de som per doel.
# =============================================================================
import os
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from backend import weekoverzicht as W

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
OUD, NU = date(2027, 2, 1), date(2027, 3, 1)      # maandagen, enkel voor deze test
IP = "10.0.250.185"


def _inhoud(gem, vorig, vgl, ws="2027-03-01"):
    return {"week_start": ws, "periode": ["2027-02-22", "2027-02-28"], "doelen": [],
            "totaal": {"doelen": 0, "gem_score": gem, "vorige_gem_score": vorig, "vergeleken_met": vgl,
                       "nieuw": 0, "nieuw_hoog": 0, "opgelost": 0, "open_hoog": 0,
                       "runs": 0, "runs_fout": 0}}


@pytest.mark.parametrize("gem, vorig, vgl, verwacht", [
    (80.0, None, None, "score 80.0 over"),                     # eerste week: geen trend
    (80.0, 75.0, "2027-02-22", "score 80.0 (+5.0) over"),      # gewone vorige week
    (80.0, 90.0, "2027-02-01", "(-10.0 t.o.v. week van 2027-02-01)"),
    (80.0, "abc", "2027-02-22", "score 80.0 over"),             # rommel: geen trend
    (None, 75.0, "2027-02-22", "score — over"),
])
def test_melding_trend(gem, vorig, vgl, verwacht):
    _, tekst = W.melding(_inhoud(gem, vorig, vgl))
    assert verwacht in tekst


@pytest.mark.parametrize("waarde, verwacht", [
    (5, 5.0), ("7", 7.0), (None, None), ("x", None), (float("nan"), None), (float("inf"), None),
    (True, None), ([1], None)])
def test_getal(waarde, verwacht):
    assert W._getal(waarde) == verwacht


@pytest.fixture
def weken():
    from backend import db
    db.execute("DELETE FROM weekoverzichten WHERE week_start >= %s", (OUD,))
    yield db
    db.execute("DELETE FROM weekoverzichten WHERE week_start >= %s", (OUD,))


@db_nodig
def test_eerste_week_geen_trend(weken):
    # Niets vóór deze week in de toekomst-reeks? Er kunnen oudere rijen bestaan;
    # daarom kijken we enkel of elk doel zonder vorige score ook geen trend heeft.
    inhoud = W.bereken(NU)
    for d in inhoud["doelen"]:
        assert (d["trend"] is None) == (d["vorige_score"] is None)


@db_nodig
def test_rare_vorige_inhoud_crasht_niet(weken):
    rommel = {"doelen": [{"id": "x", "score": 3}, {"id": 1, "score": "nan"}, {"id": 2, "score": None},
                         {"score": 50}, "rommel"],
              "totaal": {"gem_score": "abc"}}
    weken.execute("INSERT INTO weekoverzichten (week_start, inhoud) VALUES (%s, %s::jsonb)",
                  (OUD, __import__("json").dumps(rommel)))
    inhoud = W.bereken(NU)
    assert inhoud["totaal"]["vergeleken_met"] == OUD.isoformat()
    assert inhoud["totaal"]["vorige_gem_score"] is None
    assert all(d["vorige_score"] is None for d in inhoud["doelen"])
    W.melding(inhoud)


@db_nodig
def test_vorige_inhoud_geen_object(weken):
    weken.execute("INSERT INTO weekoverzichten (week_start, inhoud) VALUES (%s, '[1, 2]'::jsonb)", (OUD,))
    assert W.vorige(NU) is None
    W.bereken(NU)


@db_nodig
def test_gearchiveerd_doel_en_totalen():
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope, gearchiveerd) VALUES (%s, 'q7', TRUE, TRUE) "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'q7', in_scope = TRUE, gearchiveerd = TRUE "
                     "RETURNING id", (IP,))["id"]
    db.execute("INSERT INTO findings (id, target_id, host, title, status) VALUES ('F-q7-archief', %s, %s, "
               "'q7', 'Te verifiëren') ON CONFLICT (id) DO NOTHING", (tid, IP))
    # de week die vandaag bevat: de bevinding is net gemaakt
    ws = W.week_start(datetime.now(ZoneInfo("Europe/Brussels")).date()) + timedelta(days=7)
    inhoud = W.bereken(ws)
    assert tid not in {d["id"] for d in inhoud["doelen"]}
    t = inhoud["totaal"]
    assert t["nieuw"] == sum(d["nieuw"] for d in inhoud["doelen"])
    assert t["opgelost"] == sum(d["opgelost"] for d in inhoud["doelen"])
    assert t["nieuw_buiten_overzicht"] >= 1
