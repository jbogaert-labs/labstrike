# =============================================================================
# tests/test_weekoverzicht_fout.py  -  Weekoverzicht: foutpaden (O7)
# =============================================================================
# WAT:   (1) een andere fout dan NtfyError (bv. httpx.InvalidURL met de ntfy-URL en
#            het topic erin) komt enkel als soort in melding_info, nooit met tekst;
#        (2) twee aanroepen tegelijk (de tweede komt binnen terwijl de eerste nog
#            verstuurt) geven één melding: de rij wordt eerst atomair geclaimd;
#        (3) een week zonder doelen, bevindingen of runs geeft een overzicht en
#            een melding zonder crash;
#        (4) de lus overleeft een DB-fout.
# WAAROM: bug (1): het topic kan gevoelig zijn en stond zo in de DB en op
#        /samenvatting. Bug (2): lezen-dan-sturen was niet atomair.
# =============================================================================
import os
from datetime import date

import httpx
import pytest

from backend import weekoverzicht as W

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
WEEK = date(2026, 12, 14)   # een maandag, enkel voor deze test
TOPIC = "klant-topic-o7"


@pytest.fixture
def week():
    from backend import db
    db.execute("DELETE FROM weekoverzichten WHERE week_start = %s", (WEEK,))
    yield db
    db.execute("DELETE FROM weekoverzichten WHERE week_start = %s", (WEEK,))


def _rij(db):
    return db.query("SELECT gemeld, melding_info FROM weekoverzichten WHERE week_start = %s", (WEEK,))[0]


@db_nodig
@pytest.mark.parametrize("fout", [httpx.InvalidURL(f"https://ntfy.lan/{TOPIC}"), ValueError(TOPIC)])
def test_vreemde_ntfy_fout_zonder_tekst(week, monkeypatch, fout):
    monkeypatch.setattr(W.ntfy, "enabled", lambda: True)

    def boem(*a, **k):
        raise fout
    monkeypatch.setattr(W.ntfy, "verstuur", boem)
    W.maak(WEEK)
    rij = _rij(week)
    assert rij["gemeld"] is False and TOPIC not in rij["melding_info"]
    assert rij["melding_info"] == f"ntfy-fout ({type(fout).__name__})"


@db_nodig
def test_twee_tegelijk_een_melding(week, monkeypatch):
    verstuurd = []
    monkeypatch.setattr(W.ntfy, "enabled", lambda: True)

    def stuur(titel, tekst, **k):
        verstuurd.append(titel)
        if len(verstuurd) == 1:
            W.maak(WEEK)            # tweede aanroep terwijl de eerste nog verstuurt
    monkeypatch.setattr(W.ntfy, "verstuur", stuur)
    W.maak(WEEK)
    assert len(verstuurd) == 1
    assert _rij(week) == {"gemeld": True, "melding_info": "verstuurd"}
    W.maak(WEEK)                    # en daarna ook niet meer
    assert len(verstuurd) == 1


@db_nodig
def test_nu_berekenen_claimt_niets(week, monkeypatch):
    monkeypatch.setattr(W.ntfy, "enabled", lambda: True)
    monkeypatch.setattr(W.ntfy, "verstuur", lambda *a, **k: pytest.fail("geen melding"))
    W.maak(WEEK, melden=False)
    assert _rij(week) == {"gemeld": False, "melding_info": None}


def test_lege_week(monkeypatch):
    monkeypatch.setattr(W.db, "query", lambda sql, p=(): [{"n": 0, "fout": 0}] if "attack_runs" in sql else [])
    inhoud = W.bereken(WEEK)
    assert inhoud["totaal"]["doelen"] == 0 and inhoud["totaal"]["gem_score"] is None
    titel, tekst = W.melding(inhoud)
    assert "—" in tekst and "Laagste" not in tekst and "2026-12-07" in titel


def test_lus_overleeft_db_fout(monkeypatch):
    def weg(*a, **k):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(W.db, "query", weg)
    teller = iter([False, False, True])
    monkeypatch.setattr(W._stop, "is_set", lambda: next(teller))
    wachten = []
    monkeypatch.setattr(W._stop, "wait", lambda s: wachten.append(s))
    W._lus()
    assert wachten == [900, 900]
