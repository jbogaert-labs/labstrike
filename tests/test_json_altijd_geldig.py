# =============================================================================
# tests/test_json_altijd_geldig.py  -  JSON-uitvoer altijd geldige JSON (backlog Q1)
# =============================================================================
# WAT:   (1) jsonveilig.dumps: NaN/oneindig (float en Decimal) -> null, Decimal ->
#            getal, datum/tijd -> ISO 8601, set/tuple -> lijst, bytes -> hex;
#            resultaat is te lezen door een STRIKTE parser (geen NaN/Infinity);
#        (2) de JSON-export van bevindingen met een NaN-score is geldige JSON;
#        (3) de logboek-export blijft byte voor byte gelijk aan vroeger, zodat een
#            eerder bewaarde export en de hash-keten buiten de box blijven kloppen.
# WAAROM: één NaN maakte het hele exportbestand onleesbaar voor jq, JavaScript en
#        PostgreSQL. De logboek-export is bewijs: die mag niet ongemerkt veranderen.
# =============================================================================
import json
import os
from datetime import date, datetime, time, timezone
from decimal import Decimal

import pytest

from backend import export, jsonveilig


def _strikt(tekst: str):
    """json.loads die NaN/Infinity weigert, zoals jq, JavaScript en PostgreSQL."""
    def weiger(waarde):
        raise ValueError(f"geen geldige JSON: {waarde}")
    return json.loads(tekst, parse_constant=weiger)


@pytest.mark.parametrize("waarde, verwacht", [
    (float("nan"), None), (float("inf"), None), (float("-inf"), None), (1.5, 1.5),
    (Decimal("NaN"), None), (Decimal("Infinity"), None), (Decimal("4.30"), 4.3), (Decimal("7"), 7),
    (Decimal("1E+2"), 100), (True, True), (None, None), ("NaN", "NaN"),
    (date(2026, 12, 1), "2026-12-01"), (time(9, 30), "09:30:00"),
    (datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc), "2026-12-01T09:00:00+00:00"),
    (b"\x00\xff", "00ff"), ((1, float("nan")), [1, None]), ({3, 1}, [1, 3]),
])
def test_schoon(waarde, verwacht):
    assert _strikt(jsonveilig.dumps({"x": waarde}))["x"] == verwacht


def test_geneste_structuur_en_vreemd_object():
    class Ding:
        def __str__(self):
            return "ding"
    uit = _strikt(jsonveilig.dumps({"a": [{"b": {1: float("nan")}}], "c": Ding()}))
    assert uit == {"a": [{"b": {"1": None}}], "c": "ding"}


def test_export_met_nan_is_geldige_json():
    rijen = [{"id": "F-q1", "cvss": float("nan"), "cve_max_cvss": Decimal("Infinity"),
              "titel": "Redis – open", "eerst_gezien": datetime(2026, 12, 1, tzinfo=timezone.utc)}]
    tekst = export.naar_json({"id": 3, "naam": "Klant", "klant": None}, rijen)
    data = _strikt(tekst)
    assert data["bevindingen"][0]["cvss"] is None and data["bevindingen"][0]["cve_max_cvss"] is None
    assert "Redis – open" in tekst           # ensure_ascii=False blijft


def test_oude_json_was_ongeldig():
    # Documenteert het probleem: zo schreef de oude code een NaN weg.
    with pytest.raises(ValueError):
        _strikt(json.dumps({"cvss": float("nan")}, default=str))


@pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                    reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
def test_logboek_export_byte_voor_byte_gelijk():
    from backend import actielog
    actielog.log_actie("test.q1", actor="test", doel="q1 – é", resultaat="ok",
                       details={"getal": 1, "tekst": "xé"})
    rijen = list(actielog.alle_rijen())
    assert rijen
    for r in rijen[-20:]:
        r = dict(r)
        r["ts"] = r["ts"].isoformat()
        oud = json.dumps(r, ensure_ascii=False, default=str)
        assert jsonveilig.dumps(r) == oud
