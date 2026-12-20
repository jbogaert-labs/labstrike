# =============================================================================
# tests/test_hertest_web.py  -  Gerichte hertest sluit nooit iets op een gok (L5)
# =============================================================================
# WAT:   (1) runner: een web-tool zonder XML (nikto/sqlmap) die niets vindt, roept
#            de opgelost-vergelijking NIET aan en meldt doel_bereikbaar=False;
#        (2) hertest_finding: zo'n run geeft 'onbeslist', nooit 'opgelost';
#        (3) bugfix: een run met een verwerkfout (K2) en een bereikbaar doel gaf
#            'opgelost' omdat de bevinding "niet meer gezien" was; nu 'onbeslist';
#        (4) ter controle: bereikbaar + niet gezien zonder fout blijft 'opgelost'.
# WAAROM: een web-tool zegt niets over de vraag of het doel er was. Zonder die
#        zekerheid mag 'niets gevonden' nooit 'opgelost' worden: dan verdwijnt een
#        echte kwetsbaarheid uit het rapport.
# =============================================================================
import pytest

from backend import hertest
from tests.test_runner_verwerking import NIKTO, _doel, nep  # noqa: F401  (fixture)


def test_runner_web_zonder_xml_vergelijkt_niet(nep, monkeypatch):  # noqa: F811
    nep.gevonden = []
    nep.res.update(xml_pad=None, stdout="+ Target IP: 10.0.250.158\n+ 0 item(s) reported")
    vergeleken = []
    monkeypatch.setattr(hertest.findings_mod, "markeer_opgelost_indien_verdwenen",
                        lambda *a: vergeleken.append(a) or ["F-x"])
    from backend import runner
    res = runner.execute_run(_doel(), NIKTO, is_hertest=True)
    assert res["status"] == "geslaagd" and res["doel_bereikbaar"] is False
    assert res["opgeloste_findings"] == [] and vergeleken == []


@pytest.fixture
def hertest_met(monkeypatch):
    """hertest_finding zonder DB: één open web-bevinding op een wegwerp-doel."""
    vast = []
    bevinding = {"id": "F-web", "status": "Open", "target_id": 7, "exploit_id": "EXP-web-sqlmap"}
    exploit = {"id": "EXP-web-sqlmap", "enabled": True, "destructiveness": "read-only"}

    def query(sql, params=()):
        if "FROM findings" in sql:
            return [bevinding]
        if "FROM targets" in sql:
            return [_doel()]
        if "FROM exploit_catalog" in sql:
            return [exploit]
        return []
    monkeypatch.setattr(hertest.db, "query", query)
    monkeypatch.setattr(hertest.findings_mod, "leg_hertest_vast",
                        lambda fid, res, detail, rid, door="": vast.append((res, detail)))

    def met(run_resultaat):
        monkeypatch.setattr(hertest.runner, "execute_run", lambda *a, **k: run_resultaat)
        uit = hertest.hertest_finding("F-web")
        assert vast[-1][0] == uit["resultaat"]
        return uit
    return met


BASIS = {"status": "geslaagd", "run_id": 9, "finding_ids": [], "opgeloste_findings": []}


def test_web_zonder_xml_is_onbeslist(hertest_met):
    uit = hertest_met({**BASIS, "doel_bereikbaar": False})
    assert uit["resultaat"] == "onbeslist"


def test_verwerkfout_is_nooit_opgelost(hertest_met):
    uit = hertest_met({**BASIS, "doel_bereikbaar": True,
                       "verwerkfout": "bevindingen opslaan mislukt: stuk"})
    assert uit["resultaat"] == "onbeslist" and "niet verwerkt" in uit["detail"]


def test_nog_aanwezig_wint_van_verwerkfout(hertest_met):
    # Gezien is gezien: een latere fout (bv. in de vergelijking) verandert dat niet.
    uit = hertest_met({**BASIS, "finding_ids": ["F-web"], "doel_bereikbaar": True,
                       "verwerkfout": "hertest-vergelijking mislukt: stuk"})
    assert uit["resultaat"] == "nog aanwezig"


def test_bereikbaar_zonder_fout_blijft_opgelost(hertest_met):
    assert hertest_met({**BASIS, "doel_bereikbaar": True, "verwerkfout": None})["resultaat"] == "opgelost"
    assert hertest_met({**BASIS, "opgeloste_findings": ["F-web"]})["resultaat"] == "opgelost"
