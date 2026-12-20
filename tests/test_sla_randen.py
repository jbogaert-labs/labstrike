# =============================================================================
# tests/test_sla_randen.py  -  SLA-termijn met rare waarden (backlog R1)
# =============================================================================
# WAT:   (1) SLA_DAGEN met een vreemd cijfer ('²', Arabisch-Indisch), een negatief,
#            leeg of enorm getal: nooit een crash, enorm wordt begrensd;
#        (2) een deadline als tekst (ISO-datum of -tijd) telt; een onleesbare
#            deadline valt terug op de SLA;
#        (3) eerst gezien als tekst, zonder tijdzone of vlak bij het jaar 9999;
#        (4) verrijk() over een lijst met al die gevallen geeft geen uitzondering.
# WAAROM: één '²' in config.env of een enorme termijn liet het dashboard, /metrics en
#        het rapport crashen (ValueError en OverflowError).
# =============================================================================
from datetime import date, datetime, timezone

import pytest

from backend import sla

VANDAAG = date(2026, 12, 1)


@pytest.mark.parametrize("waarde, verwacht", [
    ("KRITIEK=7,HOOG=30", {"KRITIEK": 7, "HOOG": 30}),
    ("HOOG=3²", {}),                       # superscript twee
    ("HOOG=٣", {}),                        # Arabisch-Indische drie
    ("HOOG=-5,LAAG=0,MIDDEL=", {}),
    ("HOOG=99999999", {"HOOG": sla.MAX_SLA_DAGEN}),
    ("HOOG=1" + "0" * 30, {}),                  # absurd lang: genegeerd
    (" hoog = 30 ,, =4", {"HOOG": 30}),
    (None, {}),
])
def test_sla_dagen(monkeypatch, waarde, verwacht):
    monkeypatch.setattr(sla.config, "SLA_DAGEN", waarde)
    assert sla.sla_dagen() == verwacht


@pytest.mark.parametrize("f, vervalt, bron", [
    ({"deadline": "2026-12-10"}, date(2026, 12, 10), "deadline"),
    ({"deadline": "2026-12-10T09:00:00+00:00"}, date(2026, 12, 10), "deadline"),
    ({"deadline": "morgen", "severity": "HOOG", "created_at": date(2026, 11, 1)}, date(2026, 12, 1), "sla"),
    ({"deadline": "morgen", "severity": "INFO", "created_at": date(2026, 11, 1)}, None, None),
    ({"severity": "HOOG", "created_at": "2026-11-01"}, date(2026, 12, 1), "sla"),
    ({"severity": "HOOG", "created_at": datetime(2026, 11, 1, 23, 30)}, date(2026, 12, 1), "sla"),
    ({"severity": "HOOG", "created_at": datetime(2026, 10, 31, 23, 30, tzinfo=timezone.utc)},
     date(2026, 12, 1), "sla"),                  # 00:30 Brusselse tijd op 1-11
    ({"severity": "HOOG", "created_at": date(9999, 12, 15)}, None, None),
    ({"severity": "hoog", "created_at": "rommel"}, None, None),
    ({"severity": None, "created_at": date(2026, 11, 1)}, None, None),
])
def test_termijn(f, vervalt, bron):
    t = sla.termijn(f, VANDAAG, {"HOOG": 30})
    assert (t is None) if vervalt is None else (t["vervalt"], t["bron"]) == (vervalt, bron)


def test_verrijk_met_alles_door_elkaar(monkeypatch):
    monkeypatch.setattr(sla.config, "SLA_DAGEN", "KRITIEK=7,HOOG=3²,LAAG=99999999")
    rijen = [{"severity": "KRITIEK", "created_at": "2026-11-01"},
             {"severity": "HOOG", "created_at": date(2026, 11, 1)},
             {"severity": "LAAG", "created_at": date(9000, 1, 1)},
             {"severity": "LAAG", "created_at": date(9999, 12, 31)},
             {"deadline": "kapot", "severity": "KRITIEK", "created_at": "2026-11-30"},
             {"status": "Opgelost", "severity": "KRITIEK", "created_at": "2000-01-01"}]
    over = sla.verrijk(rijen, VANDAAG, ("Opgelost",))
    assert [f["severity"] for f in over] == ["KRITIEK"]
    assert rijen[1]["termijn"] is None and rijen[3]["termijn"] is None and rijen[5]["termijn"] is None
    assert rijen[2]["termijn"]["vervalt"] == date(9009, 12, 30)
    assert rijen[4]["termijn"]["bron"] == "sla"
