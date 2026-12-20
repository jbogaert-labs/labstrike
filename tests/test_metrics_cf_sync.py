# =============================================================================
# tests/test_metrics_cf_sync.py  -  Leeftijd van de CF-sync in /metrics (U7)
# =============================================================================
# WAT:   (1) sync uit (geen URL of leestoken): geen orch_cf_sync_*-regels;
#        (2) nog nooit gelukt: orch_cf_sync_laatste_ok 0 en geen leeftijd;
#        (3) laatst gelukt 2 uur geleden en daarna een mislukte poging: leeftijd
#            ~7200 s en laatste_ok 0; daarna een geslaagde: leeftijd ~0, laatste_ok 1;
#        (4) enkel 'inventaris' telt (een geslaagde findings-push verjongt niets);
#        (5) een DB-fout in dit deel geeft orch_metrics_fout{deel="cf"} 1, de rest blijft.
# WAAROM: een sync die al uren faalt, zag je enkel als je het dashboard opende.
#        Intussen kon CF de aanvalstoestemming van een doel intrekken zonder dat de
#        orchestrator het wist.
# =============================================================================
import os
import re

import pytest

from backend import clusterforge, db, metrics

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def _w(tekst, naam):
    m = re.search(r"^" + re.escape(naam) + r" (-?\d+)$", tekst, re.M)
    return int(m.group(1)) if m else None


def test_sync_uit_geen_regels(monkeypatch):
    monkeypatch.setattr(clusterforge, "inventory_enabled", lambda: False)
    uit = []
    metrics._cf_sync(uit)
    assert uit == []


def test_db_fout_is_een_deel_fout(monkeypatch):
    from backend import gezondheid
    monkeypatch.setattr(gezondheid, "toestand", lambda: {"database": "ok", "threads": {}, "versie": "x"})
    monkeypatch.setattr(clusterforge, "inventory_enabled", lambda: True)
    for deel in ("_bevindingen", "_runs", "_doelen"):
        monkeypatch.setattr(metrics, deel, lambda uit: None)

    def stuk(*a, **k):
        raise RuntimeError("tabel weg")
    monkeypatch.setattr(metrics.db, "query", stuk)
    tekst = metrics.tekst()
    assert 'orch_metrics_fout{deel="cf"} 1' in tekst and _w(tekst, "orch_up") == 1


@db_nodig
def test_leeftijd_en_laatste_poging(monkeypatch):
    monkeypatch.setattr(clusterforge, "inventory_enabled", lambda: True)
    db.execute("DELETE FROM cf_sync_log")

    def meet():
        uit = []
        metrics._cf_sync(uit)
        tekst = "\n".join(uit)
        return _w(tekst, "orch_cf_sync_laatste_ok"), _w(tekst, "orch_cf_sync_leeftijd_seconden")

    assert meet() == (None, None)                      # nog geen enkele poging
    db.execute("INSERT INTO cf_sync_log (soort, ok, samenvatting) VALUES ('inventaris', FALSE, 'HTTP 401')")
    assert meet() == (0, None)                         # nooit gelukt: geen leeftijd
    db.execute("""INSERT INTO cf_sync_log (soort, ok, samenvatting, created_at)
                  VALUES ('inventaris', TRUE, '3 opgehaald', now() - interval '2 hours')""")
    db.execute("INSERT INTO cf_sync_log (soort, ok, samenvatting) VALUES ('inventaris', FALSE, 'time-out')")
    db.execute("INSERT INTO cf_sync_log (soort, ok, samenvatting) VALUES ('findings-push', TRUE, 'ok')")
    ok, leeftijd = meet()
    assert ok == 0 and 7190 <= leeftijd <= 7300
    db.execute("INSERT INTO cf_sync_log (soort, ok, samenvatting) VALUES ('inventaris', TRUE, '3 opgehaald')")
    ok, leeftijd = meet()
    assert ok == 1 and 0 <= leeftijd < 60
    db.execute("DELETE FROM cf_sync_log")
