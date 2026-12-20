# =============================================================================
# tests/test_cve_nan.py  -  CVE/EPSS met NaN, oneindig en tekst (backlog P5)
# =============================================================================
# WAT:   zonder netwerk (httpx.MockTransport) en zonder DB:
#        (1) _getal_in: NaN, oneindig, bool, tekst en waarden buiten het bereik = None;
#        (2) NVD: een CVSS als "NaN", tekst of 99 wordt None; "9.8" als tekst = 9.8;
#        (3) FIRST: een EPSS buiten 0..1, NaN, een CVE die we niet vroegen of een
#            onzin-datum komt niet in de cache;
#        (4) wat al in de cache staat (van vóór deze controle) wordt schoon gelezen:
#            max_cvss/max_epss nooit NaN en sorteren geeft geen TypeError.
# WAAROM: float("nan") is een geldige float en NUMERIC slaat NaN op. Een NaN of een
#        CVSS als tekst maakte max() en sorteren onvoorspelbaar of liet de
#        doelpagina en het rapport crashen; een EPSS van 5 toonde als 500 %.
# =============================================================================
import json
import math
from decimal import Decimal

import httpx
import pytest

from backend import cve

CVE_A, CVE_B, CVE_C = "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"


@pytest.mark.parametrize("waarde, verwacht", [
    (7.5, 7.5), (0, 0.0), (10, 10.0), ("9.8", 9.8), (Decimal("4.3"), 4.3),
    (float("nan"), None), ("NaN", None), (float("inf"), None), ("-Infinity", None),
    (Decimal("NaN"), None), (True, None), (None, None), ("hoog", None), ([], None),
    (10.01, None), (-0.1, None), ("1e400", None),
])
def test_getal_in_cvss_bereik(waarde, verwacht):
    assert cve._getal_in(waarde, 0.0, 10.0) == verwacht


def _nvd(score):
    return {"cve": {"id": CVE_A, "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": score, "baseSeverity": "HIGH"}}]}}}


@pytest.mark.parametrize("score, verwacht", [("NaN", None), (float("nan"), None), (99, None),
                                             ("kritiek", None), ("9.8", 9.8), (5, 5.0)])
def test_nvd_cvss_schoon(score, verwacht):
    assert cve.parse_nvd_cve(_nvd(score))["cvss"] == verwacht


def _ext(data):
    def handler(req):
        # NaN/Infinity als JSON-tekst, zoals een kapotte server ze kan sturen.
        return httpx.Response(200, content=json.dumps({"data": data}).encode(),
                              headers={"content-type": "application/json"})
    return cve._Extern(transport=httpx.MockTransport(handler), slaap=lambda s: None)


def test_epss_buiten_bereik_en_vreemde_cve_genegeerd():
    ext = _ext([
        {"cve": CVE_A, "epss": "0.5", "percentile": "0.9", "date": "2026-12-01"},
        {"cve": CVE_B, "epss": "5.0", "percentile": "0.9", "date": "2026-12-01"},
        {"cve": CVE_C, "epss": float("nan"), "percentile": "0.9"},
        {"cve": "CVE-2099-9999", "epss": "0.1", "percentile": "0.1"},   # niet gevraagd
        "geen dict",
    ])
    uit = ext.epss([CVE_A, CVE_B, CVE_C])
    assert set(uit) == {CVE_A}
    assert uit[CVE_A] == {"epss": 0.5, "percentile": 0.9, "datum": "2026-12-01"}


@pytest.mark.parametrize("datum", ["2026-13-45", "gisteren", "2026-12-01T00:00", 20261201, None,
                                   "٢٠٢٦-12-01"])
def test_epss_onzin_datum_wordt_none(datum):
    uit = _ext([{"cve": CVE_A, "epss": 0.2, "percentile": 1.5, "date": datum}]).epss([CVE_A])
    # percentiel 1.5 valt buiten 0..1 -> None, maar de kans zelf blijft.
    assert uit[CVE_A] == {"epss": 0.2, "percentile": None, "datum": None}


def test_cache_met_nan_wordt_schoon_gelezen():
    ruw = [{"id": CVE_A, "cvss": "NaN", "kev": False},
           {"id": CVE_B, "cvss": "9.8", "kev": False},
           {"id": CVE_C, "cvss": 7.0, "kev": False}]
    epss = {CVE_A: {"epss": Decimal("NaN")}, CVE_B: {"epss": Decimal("0.3")},
            CVE_C: {"epss": Decimal("4")}}
    s = cve._samenvatting(ruw, epss)
    assert s["max_cvss"] == 9.8 and s["max_epss"] == 0.3
    assert [c["id"] for c in s["top"]][0] == CVE_B
    assert not any(isinstance(c["cvss"], float) and math.isnan(c["cvss"]) for c in s["top"])


def test_voor_target_met_nan_in_cache(monkeypatch):
    rijen = [{"host": "10.0.250.182", "port": 22, "proto": "tcp", "cves": [
        {"id": CVE_A, "cvss": "NaN"}, {"id": CVE_B, "cvss": 5.0}]}]
    epss = [{"cve_id": CVE_A, "epss": Decimal("NaN"), "percentile": Decimal("Infinity"),
             "epss_datum": None}]
    monkeypatch.setattr(cve.db, "query", lambda sql, p=(): rijen if "software_inventory" in sql else epss)
    r = cve.voor_target(1)[0]
    assert r["max_cvss"] == 5.0 and r["max_epss"] is None
    a = next(c for c in r["cves"] if c["id"] == CVE_A)
    assert a["cvss"] is None and a["epss"] is None and a["percentile"] is None
