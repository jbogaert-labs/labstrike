# =============================================================================
# tests/test_metrics_robuust.py  -  Metrics-labels en deelfouten (backlog Q6)
# =============================================================================
# WAT:   (1) labelwaarden met \r, NUL, ANSI, bidi, aanhalingsteken, backslash en
#            regeleinde blijven één geldige meetregel;
#        (2) faalt één DB-deel (bv. de termijnberekening), dan krijg je nog steeds
#            orch_up en de andere delen, plus orch_metrics_fout{deel=...} 1;
#        (3) faalt de gezondheidscheck zelf, dan orch_up 0 en geen 500.
# WAAROM: een kapotte teller mocht niet de hele scrape (en dus orch_up) laten
#        verdwijnen: de monitor zag dan "box weg".
# =============================================================================
import re

import pytest

from backend import gezondheid, metrics, sla

GEZOND = {"versie": "abc123", "database": "ok", "threads": {"watchdog": True}, "killswitch": False,
          "ai_gepauzeerd": False}
REGEL = re.compile(r'^[a-z_]+(\{([a-z_]+="([^"\\]|\\.)*",?)*\})? -?[0-9.e+]+$')


@pytest.mark.parametrize("waarde", ["a\rb", "a\x00b", "a\x1b[31mb", "a\u202eb", 'a"b', "a\\b", "a\nb",
                                    "a\r\n} 99\nnep 1"])
def test_label_blijft_een_regel(waarde):
    uit = []
    metrics._regel(uit, "orch_test", "test", [({"x": waarde}, 1)])
    meet = [r for r in uit if not r.startswith("#")]
    assert len(meet) == 1 and REGEL.match(meet[0]), meet
    assert "\r" not in meet[0] and "\x00" not in meet[0] and "\x1b" not in meet[0]


def _db_query(sql, p=()):
    if "attack_runs" in sql:
        return [{"status": "geslaagd", "n": 4}]
    if "doeltype" in sql:
        return [{"dt": "wegwerp", "n": 2}]
    return []


def test_een_deel_kapot_rest_blijft(monkeypatch):
    monkeypatch.setattr(gezondheid, "toestand", lambda: dict(GEZOND))
    monkeypatch.setattr(metrics.db, "query", _db_query)

    def kapot(*a, **k):
        raise RuntimeError("sla stuk")
    monkeypatch.setattr(sla, "verrijk", kapot)
    tekst = metrics.tekst()
    assert "orch_up 1" in tekst
    assert 'orch_runs{status="geslaagd"} 4' in tekst and 'orch_doelen{doeltype="wegwerp"} 2' in tekst
    assert 'orch_metrics_fout{deel="bevindingen"} 1' in tekst
    for r in tekst.strip().splitlines():
        assert r.startswith("#") or REGEL.match(r), r


def test_alles_goed_geen_foutregel(monkeypatch):
    monkeypatch.setattr(gezondheid, "toestand", lambda: dict(GEZOND))
    monkeypatch.setattr(metrics.db, "query", _db_query)
    assert "orch_metrics_fout{" not in metrics.tekst()


def test_gezondheid_kapot_geeft_up_0(monkeypatch):
    def kapot():
        raise ImportError("stuk")
    monkeypatch.setattr(gezondheid, "toestand", kapot)
    tekst = metrics.tekst()
    assert "orch_up 0" in tekst and "Traceback" not in tekst
