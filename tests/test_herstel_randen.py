# =============================================================================
# tests/test_herstel_randen.py  -  Herstelvoorstel met rare CVE-data (backlog R3)
# =============================================================================
# WAT:   (1) CVSS of EPSS als tekst, NaN, oneindig of buiten bereik: geen crash,
#            telt niet mee voor de prioriteit;
#        (2) een KEV-teller of aantal als tekst of bool telt niet;
#        (3) een top-lijst met items zonder id, met een id dat geen CVE is, of geen
#            lijst: enkel echte CVE-nummers komen in de tekst;
#        (4) product/versie die geen tekst zijn worden '?';
#        (5) een onbekende taal geeft Nederlands, ook in basisadvies.
# WAAROM: de CVE-samenvatting komt van NVD/FIRST via de cache. Eén rare waarde
#        liet het rapport (TypeError/KeyError) of de doelpagina vallen.
# =============================================================================
import pytest

from backend import herstel

B = {"exploit_id": "EXP-onbekend", "categorie": "onbekend", "severity": "LAAG"}


@pytest.mark.parametrize("cve, verwacht", [
    ({"max_cvss": "9.8"}, "nu"),                       # tekst die een getal is: telt
    ({"max_cvss": "hoog"}, "gepland"),
    ({"max_cvss": float("nan")}, "gepland"),
    ({"max_cvss": float("inf")}, "gepland"),
    ({"max_cvss": 42}, "gepland"),                     # buiten 0-10
    ({"max_epss": 0.5}, "week"),
    ({"max_epss": 5}, "gepland"),                      # buiten 0-1
    ({"max_epss": "x"}, "gepland"),
    ({"kev": "ja"}, "gepland"),
    ({"kev": True}, "gepland"),
    ({"kev": 1}, "nu"),
    ("geen dict", "gepland"),
    (None, "gepland"),
])
def test_prioriteit(cve, verwacht):
    assert herstel.prioriteit(B, cve) == verwacht


def test_rare_top_lijst_en_product():
    cve = {"aantal": 3, "max_cvss": 7.5, "product": ["x"], "version": 3,
           "top": [{"id": "CVE-2024-1234"}, {"geen": "id"}, {"id": "<script>"}, "rommel", {"id": 5}]}
    v = herstel.voorstel(B, cve, "nl")
    assert "CVE-2024-1234" in v["tekst"] and "<script>" not in v["tekst"]
    assert "Werk ? bij" in v["tekst"] and v["prioriteit"] == "week"
    cve["top"] = "geen lijst"
    assert "(bv." not in herstel.voorstel(B, cve, "nl")["tekst"]


@pytest.mark.parametrize("aantal", [None, "3", True, -1, 0])
def test_aantal_geen_getal_geeft_geen_cve_zin(aantal):
    v = herstel.voorstel(B, {"aantal": aantal, "max_cvss": 5}, "nl")
    assert "bekende CVE" not in v["tekst"] and "None" not in v["tekst"]


def test_onbekende_taal():
    assert herstel.basisadvies(B, "fr") == herstel.basisadvies(B, "nl")
    v = herstel.voorstel(B, {"aantal": 1, "max_cvss": "nan"}, "fr")
    assert v["prioriteit_label"] == "Gepland" and "hoogste CVSS ?" in v["tekst"]
