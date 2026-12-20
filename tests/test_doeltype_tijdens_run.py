# =============================================================================
# tests/test_doeltype_tijdens_run.py  -  Doel wijzigt vlak vóór de aanval (Q4)
# =============================================================================
# WAT:   (1) _poorten_na_snapshot leest doeltype, scope en aanval-toestemming uit de
#            DB; productie, uit scope, toestemming uit, verdwenen doel of een DB-fout
#            = weigeren (fail-closed);
#        (2) wordt een doel tijdens het maken van de snapshot op productie gezet (of
#            uit scope, of toestemming uit), dan gaat de aanval NIET door: geen run,
#            geen aanval-commando, en de nutteloze snapshot wordt weer verwijderd;
#        (3) lukt dat verwijderen niet, dan zegt de reden dat de snapshot blijft staan;
#        (4) read-only runs worden niet opnieuw nagekeken (die mogen op productie).
# WAAROM: de runner controleerde de rij zoals de aanroeper die las. De scheduler doet
#        dat soms minuten vóór de run; zo kon een doel dat net naar productie ging,
#        toch nog een destructieve aanval krijgen.
# =============================================================================
import pytest

from backend import runner
from tests.test_runner_poorten import DESTRUCTIEF, _doel, nep  # noqa: F401  (fixture)

OPEN = {"in_scope": True, "doeltype": "wegwerp", "pentest_allowed": True}


@pytest.mark.parametrize("rij, reden", [
    (None, "bestaat niet meer"),
    ({**OPEN, "in_scope": False}, "niet meer in scope"),
    ({**OPEN, "doeltype": "productie"}, "geen wegwerp-doel meer"),
    ({**OPEN, "doeltype": None}, "geen wegwerp-doel meer"),
    ({**OPEN, "pentest_allowed": False}, "staat intussen uit"),
    (OPEN, None),
])
def test_poorten_na_snapshot(monkeypatch, rij, reden):
    monkeypatch.setattr(runner.db, "query", lambda sql, p=(): [rij] if rij else [])
    uit = runner._poorten_na_snapshot(7)
    assert (uit is None) if reden is None else (reden in uit)


def test_db_fout_is_weigeren(monkeypatch):
    def kapot(*a, **k):
        raise RuntimeError("db weg")
    monkeypatch.setattr(runner.db, "query", kapot)
    assert "DB-fout" in runner._poorten_na_snapshot(7)


@pytest.fixture
def wijzigt_tijdens_snapshot(nep, monkeypatch):  # noqa: F811
    """Na create_snapshot zegt de DB 'productie'; houdt bij of de aanval startte."""
    toestand = {"rij": dict(OPEN), "aanval": False}
    echte_query = runner.db.query

    def snapshot(*a, **k):
        nep.snapshots.append(a)
        toestand["rij"] = {**OPEN, "doeltype": "productie"}   # iemand klikt 'productie'

    def query(sql, params=()):
        if "FROM targets WHERE id" in sql:
            return [toestand["rij"]]
        return echte_query(sql, params)

    def aanval(*a, **k):
        toestand["aanval"] = True
        return {"exit_code": 0, "commando": "x", "logpad": "/tmp/l", "xml_pad": None, "stdout": ""}
    monkeypatch.setattr(runner.proxmox, "create_snapshot", snapshot)
    monkeypatch.setattr(runner.db, "query", query)
    monkeypatch.setattr(runner, "run_attack", aanval)
    return toestand


def test_productie_tijdens_snapshot_blokkeert(nep, wijzigt_tijdens_snapshot):  # noqa: F811
    res = runner.execute_run(_doel(), DESTRUCTIEF)
    assert res["status"] == "geblokkeerd" and "geen wegwerp-doel meer" in res["reden"]
    assert "snapshot weer verwijderd" in res["reden"]
    assert not wijzigt_tijdens_snapshot["aanval"]
    assert len(nep.snapshots) == 1 and len(nep.gewist) == 1
    assert not any("INSERT INTO attack_runs" in s for s in nep.sql)


def test_verwijderen_mislukt_wordt_gemeld(nep, wijzigt_tijdens_snapshot, monkeypatch):  # noqa: F811
    def faalt(*a):
        raise runner.proxmox.ProxmoxError("weg")
    monkeypatch.setattr(runner.proxmox, "delete_snapshot", faalt)
    res = runner.execute_run(_doel(), DESTRUCTIEF)
    assert res["status"] == "geblokkeerd" and "blijft staan" in res["reden"]
    assert not wijzigt_tijdens_snapshot["aanval"]


def test_read_only_niet_opnieuw_nagekeken(nep, monkeypatch):  # noqa: F811
    gevraagd = []
    monkeypatch.setattr(runner, "_poorten_na_snapshot", lambda tid: gevraagd.append(tid) or "nee")
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: {
        "exit_code": 0, "commando": "x", "logpad": "/tmp/l", "xml_pad": None, "stdout": ""})
    monkeypatch.setattr(runner.findings_mod, "parse_findings", lambda *a: [])
    ro = {**DESTRUCTIEF, "destructiveness": "read-only"}
    res = runner.execute_run(_doel(doeltype="productie", pentest_allowed=False), ro)
    assert res["status"] != "geblokkeerd" and gevraagd == []
