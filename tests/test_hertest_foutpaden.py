# =============================================================================
# tests/test_hertest_foutpaden.py  -  Hertest van een heel doel: foutpaden (O2)
# =============================================================================
# WAT:   hertest_target() en de knop POST /hertest met: een onbekend doel, geen
#        open bevindingen, de kill-switch aan (vooraf en halverwege), een niet-
#        read-only check buiten het pentest-venster, en een check die al loopt.
#        De knop toont wat er echt gebeurde (gedraaid / overgeslagen / opgelost).
# WAAROM: twee bugs. (1) De knop "hertest" draaide elke open check, ook nikto en
#        sqlmap buiten het venster of na STOP; de gerichte hertest had die rem al.
#        (2) De melding was altijd "Hertest klaar", ook bij een onbekend doel of
#        als er niets gedraaid had.
# =============================================================================
from urllib.parse import parse_qs, urlparse

import pytest

from backend import hertest, scheduler
from backend.config import config

DOEL = {"id": 3, "ip": "10.0.250.175", "hostname": "kloon"}
CAT = {"EXP-ro": {"id": "EXP-ro", "destructiveness": "read-only", "enabled": True},
       "EXP-web-nikto": {"id": "EXP-web-nikto", "destructiveness": "intrusive", "enabled": True},
       "EXP-web-sqlmap": {"id": "EXP-web-sqlmap", "destructiveness": "exploit", "enabled": True}}


@pytest.fixture
def ht(monkeypatch):
    staat = {"doel": DOEL, "open": list(CAT), "stop": False, "venster": True, "gedraaid": []}
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): (
        ([staat["doel"]] if staat["doel"] else []) if "FROM targets" in sql else
        ([CAT[p[0]]] if p[0] in CAT else []) if "exploit_catalog" in sql else []))
    monkeypatch.setattr(hertest, "open_findings_exploits", lambda tid: staat["open"])
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: staat["stop"])
    monkeypatch.setattr(scheduler, "in_venster", lambda *a: staat["venster"])

    def run(target, exploit, is_hertest=False):
        staat["gedraaid"].append(exploit["id"])
        if exploit["id"] == "EXP-ro" and staat.get("stop_na_eerste"):
            staat["stop"] = True                      # STOP halverwege de lus
        return {"status": "geslaagd", "run_id": len(staat["gedraaid"]),
                "opgeloste_findings": ["F-" + exploit["id"]]}
    monkeypatch.setattr(hertest.runner, "execute_run", run)
    return staat


def _status(uit):
    return {r["exploit_id"]: r["status"] for r in uit["hertest_runs"]}


def test_onbekend_doel(ht):
    ht["doel"] = None
    assert hertest.hertest_target(99, lees_cf=False) == {"status": "fout", "fout": "onbekend target"}
    assert ht["gedraaid"] == []


def test_geen_open_bevindingen(ht):
    ht["open"] = []
    uit = hertest.hertest_target(3, lees_cf=False)
    assert uit["status"] == "klaar" and uit["hertest_runs"] == [] and ht["gedraaid"] == []


def test_binnen_venster_draait_alles(ht):
    uit = hertest.hertest_target(3, lees_cf=False)
    assert ht["gedraaid"] == list(CAT) and len(uit["opgeloste_findings"]) == 3


def test_buiten_venster_enkel_read_only(ht):
    ht["venster"] = False
    uit = hertest.hertest_target(3, lees_cf=False)
    assert ht["gedraaid"] == ["EXP-ro"]
    assert _status(uit) == {"EXP-ro": "geslaagd", "EXP-web-nikto": "overgeslagen",
                            "EXP-web-sqlmap": "overgeslagen"}
    assert uit["opgeloste_findings"] == ["F-EXP-ro"]


def test_killswitch_vooraf_draait_niets(ht):
    ht["stop"] = True
    uit = hertest.hertest_target(3, lees_cf=False)
    assert ht["gedraaid"] == [] and set(_status(uit).values()) == {"overgeslagen"}


def test_killswitch_halverwege_stopt_de_rest(ht):
    ht["stop_na_eerste"] = True
    uit = hertest.hertest_target(3, lees_cf=False)
    assert ht["gedraaid"] == ["EXP-ro"]
    assert _status(uit)["EXP-web-sqlmap"] == "overgeslagen"


@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


def _hertest_param(r):
    assert r.status_code == 303
    return parse_qs(urlparse(r.headers["location"]).query)["hertest"][0]


@pytest.mark.parametrize("uit, verwacht", [
    ({"status": "fout", "fout": "onbekend target"}, "fout:onbekend target"),
    ({"status": "klaar", "hertest_runs": [], "opgeloste_findings": []}, "klaar:0|0|0"),
    ({"status": "klaar", "opgeloste_findings": ["F-1"],
      "hertest_runs": [{"status": "geslaagd"}, {"status": "overgeslagen"}]}, "klaar:1|1|1|anders=1"),  # T2: reden mee
])
def test_knop_toont_de_uitkomst(c, monkeypatch, uit, verwacht):
    monkeypatch.setattr(hertest, "hertest_target", lambda tid: uit)
    assert _hertest_param(c.post("/hertest", data={"target_id": "3"})) == verwacht


@pytest.mark.parametrize("q, tekst", [
    ("fout:onbekend target", "Hertest niet gestart: onbekend target"),
    ("klaar:2|0|1", "2 check(s) gedraaid, 1 bevinding(en) opgelost."),
    ("klaar:1|2|0", "2 check(s) overgeslagen"),
    ("klaar:x|y", "0 check(s) gedraaid"),
])
def test_flash(q, tekst):
    # De dashboardpagina zelf heeft een DB nodig; de vertaling naar een melding niet.
    from types import SimpleNamespace
    from backend import main
    m = main._dashboard_melding(SimpleNamespace(query_params={"hertest": q}))
    assert tekst in m["tekst"]
    assert m["soort"] == ("fout" if q.startswith("fout") else "info" if "|2|" in q else "ok")
