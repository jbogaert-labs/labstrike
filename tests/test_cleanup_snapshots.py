# =============================================================================
# tests/test_cleanup_snapshots.py  -  verlaten snapshots opruimen (backlog E4)
# =============================================================================
# WAT:   cleanup.ruim_verlaten_snapshots() met een nep-Proxmox en nep-DB: enkel
#        eigen 'preattack-'-snapshots ouder dan de grens gaan weg; snapshots van
#        anderen, te jonge, zonder snaptime of van een lopende run blijven; een
#        Proxmox-fout op één doel stopt de rest niet; uit = niets.
# WAAROM: dit is code die bij elke scheduler-cyclus snapshots WIST. Een snapshot
#        is het terugrolpunt van een aanval; één te veel gewist = niet meer terug.
# =============================================================================
import time

import pytest

from backend import cleanup, proxmox
from backend.config import config

NU = time.time()
UUR = 3600


@pytest.fixture
def omgeving(monkeypatch):
    monkeypatch.setattr(config, "SNAPSHOT_CLEANUP_ENABLED", True)
    monkeypatch.setattr(config, "SNAPSHOT_MAX_AGE_HOURS", 24)
    monkeypatch.setattr(config, "SNAPSHOT_PREFIX", "preattack-")
    monkeypatch.setattr(config, "PROXMOX_NODE", "I9")
    doelen = [{"id": 1, "ip": "10.0.250.10", "proxmox_node": None, "vm_id": 9103, "vm_type": "lxc"},
              {"id": 2, "ip": "10.0.250.11", "proxmox_node": "I9", "vm_id": 9104, "vm_type": None}]
    snaps = {
        9103: [{"name": "preattack-oud", "snaptime": NU - 48 * UUR},
               {"name": "preattack-jong", "snaptime": NU - 2 * UUR},
               {"name": "preattack-zondertijd"},
               {"name": "preattack-rommeltijd", "snaptime": "gisteren"},
               {"name": "preattack-lopend", "snaptime": NU - 72 * UUR},
               {"name": "jonas-voor-upgrade", "snaptime": NU - 900 * UUR}],
        9104: [{"name": "preattack-oud2", "snaptime": NU - 30 * UUR}],
    }
    gewist, db_updates = [], []

    def query(sql, params=()):
        if "FROM targets" in sql:
            return doelen
        if "attack_runs" in sql:                       # lopende runs per doel
            return [{"proxmox_snapname": "preattack-lopend"}] if params[0] == 1 else []
        raise AssertionError(sql)

    monkeypatch.setattr(cleanup.db, "query", query)
    monkeypatch.setattr(cleanup.db, "execute", lambda sql, p: db_updates.append(p))
    monkeypatch.setattr(proxmox, "list_snapshots", lambda node, vm, t: list(snaps[vm]))
    monkeypatch.setattr(proxmox, "delete_snapshot",
                        lambda node, vm, t, naam: gewist.append((node, vm, naam)))
    return snaps, gewist, db_updates


def test_enkel_oude_eigen_snapshots(omgeving):
    _, gewist, db_updates = omgeving
    r = cleanup.ruim_verlaten_snapshots()
    assert sorted(gewist) == [("I9", 9103, "preattack-oud"), ("I9", 9104, "preattack-oud2")]
    assert r == {"ok": True, "verwijderd": 2, "bekeken": 6, "beschermd": 3}
    assert sorted(p[1] for p in db_updates) == ["preattack-oud", "preattack-oud2"]


def test_proxmoxfout_op_een_doel_stopt_de_rest_niet(omgeving, monkeypatch):
    snaps, gewist, _ = omgeving

    def lijst(node, vm, t):
        if vm == 9103:
            raise proxmox.ProxmoxError("node onbereikbaar")
        return list(snaps[vm])
    monkeypatch.setattr(proxmox, "list_snapshots", lijst)
    assert cleanup.ruim_verlaten_snapshots()["verwijderd"] == 1 and gewist == [("I9", 9104, "preattack-oud2")]


def test_mislukt_wissen_telt_niet(omgeving, monkeypatch):
    def faal(node, vm, t, naam):
        raise proxmox.ProxmoxError("lock")
    monkeypatch.setattr(proxmox, "delete_snapshot", faal)
    r = cleanup.ruim_verlaten_snapshots()
    assert r["ok"] and r["verwijderd"] == 0


def test_uit_of_zonder_node(omgeving, monkeypatch):
    _, gewist, _ = omgeving
    monkeypatch.setattr(config, "SNAPSHOT_CLEANUP_ENABLED", False)
    assert cleanup.ruim_verlaten_snapshots()["ok"] is False and gewist == []
    monkeypatch.setattr(config, "SNAPSHOT_CLEANUP_ENABLED", True)
    monkeypatch.setattr(config, "PROXMOX_NODE", "")       # doel 1 heeft geen eigen node
    cleanup.ruim_verlaten_snapshots()
    assert all(vm == 9104 for _, vm, _ in gewist)


@pytest.mark.skipif(__import__("os").environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")
def test_lopende_run_query_tegen_echt_schema(monkeypatch):
    """Dezelfde bescherming, maar de 'lopende run'-query tegen het echte schema."""
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope, vm_id, proxmox_node) "
                     "VALUES ('10.0.250.143', 'cleanup-test', TRUE, 9143, 'I9') "
                     "ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE, vm_id = 9143 RETURNING id")["id"]
    sid = db.execute("INSERT INTO snapshots (target_id, proxmox_snapname) VALUES (%s, 'preattack-e4') "
                     "RETURNING id", (tid,))["id"]
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' ORDER BY id LIMIT 1")[0]["id"]
    db.execute("INSERT INTO attack_runs (target_id, exploit_id, status, snapshot_id) "
               "VALUES (%s, %s, 'bezig', %s) RETURNING id", (tid, exp, sid))
    monkeypatch.setattr(config, "SNAPSHOT_CLEANUP_ENABLED", True)
    monkeypatch.setattr(config, "SNAPSHOT_MAX_AGE_HOURS", 24)
    gewist = []
    monkeypatch.setattr(proxmox, "list_snapshots",
                        lambda n, vm, t: [{"name": "preattack-e4", "snaptime": NU - 99 * UUR}] if vm == 9143 else [])
    monkeypatch.setattr(proxmox, "delete_snapshot", lambda n, vm, t, naam: gewist.append(naam))
    cleanup.ruim_verlaten_snapshots()
    assert "preattack-e4" not in gewist
