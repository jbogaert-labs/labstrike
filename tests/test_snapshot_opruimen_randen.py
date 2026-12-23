# =============================================================================
# tests/test_snapshot_opruimen_randen.py  -  Snapshot-opruiming met rare data (R4)
# =============================================================================
# WAT:   (1) snaptime NaN, oneindig, True, negatief of 0 = leeftijd onbekend =
#            beschermd (NaN werd vroeger GEWIST, True telde als 1970);
#        (2) een naam die geen tekst is, of enkel de prefix, wordt niet aangeraakt;
#            een vreemd element in de lijst breekt de sweep niet;
#        (3) een lege of te algemene SNAPSHOT_PREFIX = niets opruimen;
#        (4) SNAPSHOT_MAX_AGE_HOURS 0 of negatief: toch minstens 1 uur oud;
#        (5) een onverwachte fout op één doel (vm_id geen getal) stopt de rest niet.
# WAAROM: deze sweep WIST snapshots: het terugrolpunt van een aanval. Een lege
#        prefix zou alle snapshots raken, ook die van de beheerder.
# =============================================================================
import pytest

from backend import cleanup, proxmox
from backend.config import config
from tests.test_cleanup_snapshots import NU, UUR, omgeving  # noqa: F401  (fixture)


def test_rare_snaptime_is_beschermd(omgeving):  # noqa: F811
    snaps, gewist, _ = omgeving
    snaps[9103][:] = [{"name": f"preattack-{i}", "snaptime": t} for i, t in enumerate(
        [float("nan"), float("inf"), True, -5, 0, "nan", None])]
    snaps[9104][:] = []
    r = cleanup.ruim_verlaten_snapshots()
    assert gewist == [] and r["beschermd"] == 7


def test_rare_namen_en_elementen(omgeving):  # noqa: F811
    snaps, gewist, _ = omgeving
    snaps[9103][:] = [{"name": 5, "snaptime": NU - 99 * UUR}, {"name": None},
                      {"name": "preattack-", "snaptime": NU - 99 * UUR},
                      {"name": "PREATTACK-x", "snaptime": NU - 99 * UUR},
                      {"name": "xpreattack-y", "snaptime": NU - 99 * UUR},
                      "rommel", ["lijst"],
                      {"name": "preattack-echt", "snaptime": NU - 99 * UUR}]
    snaps[9104][:] = []
    assert cleanup.ruim_verlaten_snapshots()["verwijderd"] == 1
    assert gewist == [("I9", 9103, "preattack-echt")]


@pytest.mark.parametrize("prefix", ["", "-", "p", "a-", "pre", "preattack", "../x-", None, "é" * 5 + "-"])
def test_te_algemene_prefix_ruimt_niets(omgeving, monkeypatch, prefix):  # noqa: F811
    _, gewist, _ = omgeving
    monkeypatch.setattr(config, "SNAPSHOT_PREFIX", prefix)
    r = cleanup.ruim_verlaten_snapshots()
    assert r["ok"] is False and gewist == []


@pytest.mark.parametrize("uren", [0, -24])
def test_minimale_leeftijd(omgeving, monkeypatch, uren):  # noqa: F811
    snaps, gewist, _ = omgeving
    monkeypatch.setattr(config, "SNAPSHOT_MAX_AGE_HOURS", uren)
    snaps[9103][:] = [{"name": "preattack-net", "snaptime": NU - 60},
                      {"name": "preattack-twee-uur", "snaptime": NU - 2 * UUR}]
    snaps[9104][:] = []
    cleanup.ruim_verlaten_snapshots()
    assert gewist == [("I9", 9103, "preattack-twee-uur")]


def test_fout_op_een_doel_stopt_de_rest_niet(omgeving, monkeypatch):  # noqa: F811
    _, gewist, _ = omgeving
    echte = cleanup.db.query

    def query(sql, params=()):
        rijen = echte(sql, params)
        if "FROM targets" in sql:
            return [{**rijen[0], "vm_id": "geen-getal"}, rijen[1]]
        return rijen
    monkeypatch.setattr(cleanup.db, "query", query)
    r = cleanup.ruim_verlaten_snapshots()
    assert r["ok"] and gewist == [("I9", 9104, "preattack-oud2")]


def test_lijst_geen_lijst(omgeving, monkeypatch):  # noqa: F811
    monkeypatch.setattr(proxmox, "list_snapshots", lambda *a: {"name": "preattack-x"})
    assert cleanup.ruim_verlaten_snapshots() == {"ok": True, "verwijderd": 0, "bekeken": 0, "beschermd": 0}
