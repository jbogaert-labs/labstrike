# =============================================================================
# tests/test_weekoverzicht_lus.py  -  De lus en de melding van het weekoverzicht (I6)
# =============================================================================
# WAT:   aanvulling op test_weekoverzicht.py (berekening, trend, eenmalige melding):
#        (1) bugfix: "Nu berekenen" op maandag vóór het meldingsuur maakte de rij
#            al aan, en de lus keek enkel of de rij bestond: de wekelijkse melding
#            kwam die week nooit. Nu kijkt de lus of er al een melding (of poging)
#            was;
#        (2) een ntfy-fout wordt bewaard als reden en breekt maak() niet;
#        (3) de lus overleeft een fout; start enkel als aan, nooit twee threads.
# WAAROM: een stille week zonder melding valt pas op als je erop wacht.
#        weekoverzicht.py stond op 82 %.
# =============================================================================
import os
from datetime import date, datetime

import pytest

from backend import weekoverzicht as W
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
WEEK = date(2026, 12, 7)   # een maandag, enkel voor deze test


def _een_ronde(monkeypatch, nu):
    """Draai de lus precies één ronde op tijdstip 'nu'."""
    class NepDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return nu
    monkeypatch.setattr(W, "datetime", NepDatetime)
    teller = iter([False, True])
    monkeypatch.setattr(W._stop, "is_set", lambda: next(teller))
    monkeypatch.setattr(W._stop, "wait", lambda s: None)
    W._lus()


# ---------------------------------------------------------------- (1) bugfix
@db_nodig
def test_nu_berekenen_houdt_de_maandagmelding_niet_tegen(monkeypatch):
    from backend import db
    verstuurd = []
    monkeypatch.setattr(W.ntfy, "enabled", lambda: True)
    monkeypatch.setattr(W.ntfy, "verstuur", lambda titel, tekst, **k: verstuurd.append(titel))
    monkeypatch.setattr(config, "WEEKOVERZICHT_DAG", 0)
    monkeypatch.setattr(config, "WEEKOVERZICHT_UUR", 8)
    db.execute("DELETE FROM weekoverzichten WHERE week_start = %s", (WEEK,))
    try:
        W.maak(WEEK, melden=False)                                 # de knop, om 07:30
        _een_ronde(monkeypatch, datetime(2026, 12, 7, 8, 15, tzinfo=W._BE_TZ))
        assert len(verstuurd) == 1
        rij = db.query("SELECT gemeld, melding_info FROM weekoverzichten WHERE week_start = %s", (WEEK,))
        assert rij == [{"gemeld": True, "melding_info": "verstuurd"}]
        _een_ronde(monkeypatch, datetime(2026, 12, 7, 8, 30, tzinfo=W._BE_TZ))
        assert len(verstuurd) == 1                                 # geen tweede melding
    finally:
        db.execute("DELETE FROM weekoverzichten WHERE week_start = %s", (WEEK,))


# ---------------------------------------------------------------- (2) ntfy-fout
@db_nodig
def test_ntfy_fout_wordt_reden(monkeypatch):
    from backend import db
    monkeypatch.setattr(W.ntfy, "enabled", lambda: True)

    def boem(*a, **k):
        raise W.ntfy.NtfyError("ntfy 503")      # O7: enkel NtfyError-tekst wordt bewaard
    monkeypatch.setattr(W.ntfy, "verstuur", boem)
    db.execute("DELETE FROM weekoverzichten WHERE week_start = %s", (WEEK,))
    try:
        W.maak(WEEK)
        rij = db.query("SELECT gemeld, melding_info FROM weekoverzichten WHERE week_start = %s", (WEEK,))
        assert rij == [{"gemeld": False, "melding_info": "ntfy-fout: ntfy 503"}]
    finally:
        db.execute("DELETE FROM weekoverzichten WHERE week_start = %s", (WEEK,))


# ---------------------------------------------------------------- (3) lus en start
def test_lus_overleeft_fout(monkeypatch):
    def boem(*a, **k):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(W.db, "query", boem)
    _een_ronde(monkeypatch, datetime(2026, 12, 7, 9, 0, tzinfo=W._BE_TZ))   # geen uitzondering


def test_start_enkel_als_aan(monkeypatch):
    gestart = []

    class NepThread:
        def __init__(self, target, name, daemon):
            gestart.append(name)

        def start(self):
            pass

        def is_alive(self):
            return True
    monkeypatch.setattr(W.threading, "Thread", NepThread)
    monkeypatch.setattr(W, "_thread", None)
    monkeypatch.setattr(config, "WEEKOVERZICHT_ENABLED", False)
    W.start()
    monkeypatch.setattr(config, "WEEKOVERZICHT_ENABLED", True)
    W.start()
    W.start()
    assert gestart == ["weekoverzicht"]
    W.stop()
    assert W._stop.is_set()
    W._stop.clear()
