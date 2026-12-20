# =============================================================================
# tests/test_cf_sync.py  -  Periodieke CF-inventaris-sync (zonder netwerk/DB)
# =============================================================================
# WAT:   De achtergrond-sync start enkel met URL + sleutel en interval > 0, en een
#        ontbrekende sleutel komt als fout in het CF-paneel (cf_sync_log).
# WAAROM: testronde 30/11: 'inventaris aan, nog geen contact' omdat de sync enkel
#        via een knop liep en een ontbrekende sleutel nergens zichtbaar werd.
# =============================================================================
from backend import clusterforge as cf
from backend.config import config


def test_start_niet_zonder_sleutel_of_interval(monkeypatch):
    gestart = []
    monkeypatch.setattr(cf._threading, "Thread",
                        lambda *a, **k: gestart.append(k) or type("T", (), {"start": lambda s: None,
                                                                             "is_alive": lambda s: True})())
    monkeypatch.setattr(cf, "_sync_thread", None)
    monkeypatch.setattr(config, "CF_SYNC_INTERVAL_MIN", 0)
    monkeypatch.setattr(cf, "inventory_enabled", lambda: True)
    cf.start_periodieke_sync()
    assert gestart == []
    monkeypatch.setattr(config, "CF_SYNC_INTERVAL_MIN", 60)
    monkeypatch.setattr(cf, "inventory_enabled", lambda: False)
    cf.start_periodieke_sync()
    assert gestart == []
    monkeypatch.setattr(cf, "inventory_enabled", lambda: True)
    cf.start_periodieke_sync()
    assert len(gestart) == 1 and gestart[0]["args"] == (60,)


def test_ontbrekende_sleutel_zichtbaar(monkeypatch):
    gelogd = []
    monkeypatch.setattr(cf, "log_sync", lambda soort, ok, tekst, **k: gelogd.append((soort, ok, tekst)))
    monkeypatch.setattr(cf, "inventory_enabled", lambda: False)
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_URL", "http://cf.lan/api/import/v1/nodes")
    res = cf.sync_targets_vanuit_cf()
    assert not res["ok"]
    assert gelogd and gelogd[0][0] == "inventaris" and gelogd[0][1] is False
