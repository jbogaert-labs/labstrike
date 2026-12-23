# =============================================================================
# tests/test_db_verbindingen.py  -  Limits on connections, failover settings, notifications
# =============================================================================
# WHAT:  at most POOL_MAX + LOS_MAX connections, then a clear error; the settings in the
#        connection string; several hosts; and no locked row while a notification is sent.
# =============================================================================
import os
import threading
import time

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

from backend import db, meldproblemen, ntfy
from backend.config import config

met_db = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")


@pytest.fixture
def klein(monkeypatch):
    monkeypatch.setattr(db, "POOL_MAX", 1)
    monkeypatch.setattr(db, "POOL_WACHT_S", 0.2)
    monkeypatch.setattr(db, "_los", threading.BoundedSemaphore(2))
    db.sluit_pools()
    yield
    db.sluit_pools()


@met_db
def test_nooit_meer_verbindingen_dan_de_grens(klein):
    with db.connect(), db.connect(), db.connect():
        with pytest.raises(db.TeDruk):
            with db.connect():
                pass
    for _ in range(4):                   # everything is given back, also after the error
        assert db.query("SELECT 1 AS n") == [{"n": 1}]
    with pytest.raises(ZeroDivisionError):
        with db.connect(), db.connect(), db.connect():
            1 / 0
    with db.connect(), db.connect(), db.connect():
        pass


def test_te_druk_is_een_gewone_databasefout():
    assert issubclass(db.TeDruk, psycopg.OperationalError)


def test_verbindingsstring(monkeypatch):
    monkeypatch.setattr(config, "DB_HOST", "db-a,db-b")
    d = conninfo_to_dict(config.dsn())
    assert d["host"] == "db-a,db-b" and d["target_session_attrs"] == "read-write"
    assert (d["keepalives_idle"], d["application_name"]) == ("30", "orchestrator")


@met_db
def test_grenzen_en_tweede_host(monkeypatch):
    monkeypatch.setattr(config, "DB_STATEMENT_TIMEOUT", 1)
    db.sluit_pools()
    try:
        with pytest.raises(psycopg.errors.QueryCanceled):
            db.query("SELECT pg_sleep(3)")
        # The first host does not answer: the next one is used.
        monkeypatch.setattr(config, "DB_HOST", f"127.0.0.9,{config.DB_HOST}")
        assert db.query("SHOW idle_in_transaction_session_timeout")[0]["idle_in_transaction_session_timeout"] == "5min"
        # The server also notices a node that left the network; its locks are free after a minute.
        if not config.DB_HOST.rsplit(",", 1)[-1].startswith("/"):      # a socket has no keepalives
            assert db.query("SHOW tcp_keepalives_idle")[0]["tcp_keepalives_idle"] == "30"
            assert db.query("SHOW tcp_keepalives_count")[0]["tcp_keepalives_count"] == "3"
    finally:
        db.sluit_pools()


# ---------------------------------------------------------------- notifications
PID = "pentest-run-mislukt"


def _bij(sleutel, prio=4, eraf=()):
    return meldproblemen.bijwerken(PID, "run-mislukt", erbij={sleutel: {"prio": prio}} if sleutel else {}, eraf=eraf,
                                   maak_tekst=lambda items, nieuw, t: ("titel", ",".join(sorted(nieuw))),
                                   opgelost_tekst=("Opgelost", "weg"))


@pytest.fixture
def opslag(monkeypatch):
    if os.environ.get("ORCH_TEST_DB") != "1":
        pytest.skip("test-DB nodig")
    monkeypatch.setattr(ntfy, "enabled", lambda: True)
    monkeypatch.setattr(ntfy, "min_prioriteit", lambda: 1)
    monkeypatch.setattr(config, "NTFY_DEDUP_MIN", 60)
    db.execute("DELETE FROM meld_problemen WHERE probleem_id = %s", (PID,))
    o = meldproblemen.DbOpslag()
    meldproblemen.zet_opslag(o)
    yield lambda: db.query("SELECT * FROM meld_problemen WHERE probleem_id = %s", (PID,))[0]
    db.execute("DELETE FROM meld_problemen WHERE probleem_id = %s", (PID,))


def test_rij_is_vrij_tijdens_het_versturen(opslag, monkeypatch):
    verstuurd, bezig, verder = [], threading.Event(), threading.Event()

    def traag(titel, tekst, **_kw):
        verstuurd.append((titel, tekst))
        bezig.set()
        verder.wait(10)
    monkeypatch.setattr(ntfy, "verstuur", traag)
    uit = []
    t = threading.Thread(target=lambda: uit.append(_bij("a")))
    t.start()
    assert bezig.wait(10)
    begin = time.monotonic()
    r = _bij("b")                        # the same problem, while the first is being sent
    assert time.monotonic() - begin < 2 and r["actie"] == "stil" and "gebundeld" in r["info"]
    verder.set()
    t.join(10)
    assert uit == [{"actie": "gemeld", "info": "verstuurd"}] and verstuurd == [("titel", "a")]
    items = opslag()["items"]
    assert "wacht" not in items["a"] and items["b"]["wacht"] is True


def test_uitval_tijdens_versturen_blijft_wachten(opslag, monkeypatch):
    class Weg(BaseException):
        pass

    def stopt(*_a, **_k):
        raise Weg
    monkeypatch.setattr(ntfy, "verstuur", stopt)
    with pytest.raises(Weg):
        _bij("a")
    assert opslag()["items"]["a"]["wacht"] is True       # onderhoud() sends it later


def test_mislukt_versturen_herstelt_en_opgelost_blijft_staan(opslag, monkeypatch):
    def fout(*_a, **_k):
        raise ntfy.NtfyError("HTTP 500")
    monkeypatch.setattr(ntfy, "verstuur", fout)
    assert _bij("a")["actie"] == "stil"
    rij = opslag()
    assert rij["laatst_luid"] is None and not rij["op_gsm"] and rij["items"]["a"]["wacht"]
    monkeypatch.setattr(ntfy, "verstuur", lambda *a, **k: None)
    assert _bij("a")["actie"] == "gemeld" and opslag()["op_gsm"]
    monkeypatch.setattr(ntfy, "verstuur", fout)
    assert _bij(None, eraf=["a"])["actie"] == "stil" and opslag()["op_gsm"]   # tried again later
    monkeypatch.setattr(ntfy, "verstuur", lambda *a, **k: None)
    assert _bij(None)["actie"] == "opgelost" and not opslag()["op_gsm"]


def test_opgelost_haalt_een_trage_melding_in(opslag, monkeypatch):
    """The problem is resolved while its message is still on the way: 'resolved' comes last."""
    gsm, bezig, verder = [], threading.Event(), threading.Event()

    def verstuur(titel, *_a, **_kw):
        if titel == "titel":
            bezig.set()
            verder.wait(10)
        gsm.append(titel)
    monkeypatch.setattr(ntfy, "verstuur", verstuur)
    t = threading.Thread(target=lambda: _bij("a"))
    t.start()
    assert bezig.wait(10)
    assert _bij(None, eraf=["a"])["actie"] == "opgelost"
    verder.set()
    t.join(10)
    assert gsm == ["Opgelost", "titel"] and not opslag()["open"]
    meldproblemen.onderhoud()
    assert len(gsm) == 3 and "pgelost" in gsm[-1] and not opslag()["op_gsm"]
    meldproblemen.onderhoud()
    assert len(gsm) == 3                                 # and only once
