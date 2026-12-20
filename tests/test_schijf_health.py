# =============================================================================
# tests/test_schijf_health.py  -  Vrije schijfruimte in /health en /metrics (T1)
# =============================================================================
# WAT:   (1) schijf() geeft vrij_procent en laag volgens SCHIJF_MIN_VRIJ_PROCENT;
#            0 = geen drempel; onleesbaar = None voor beide, zonder pad of fout;
#        (2) /health: een lage schijf zet "laag": true maar 'ok' blijft true en de
#            status blijft 200 (een herstart lost een volle schijf niet op);
#        (3) /metrics: orch_schijf_vrij_ratio en orch_schijf_laag, ook zonder DB;
#            onbekend = de regels ontbreken (geen nepwaarde).
# WAAROM: /health is een SELECT 1 en bleef groen bij een volle schijf, terwijl
#        Postgres al niet meer kon schrijven (draaiboek §15).
# =============================================================================
from collections import namedtuple

import pytest

from backend import gezondheid, metrics
from backend.config import config

Gebruik = namedtuple("Gebruik", "total used free")


def _schijf(monkeypatch, gebruik=None, fout=None):
    import shutil

    def du(pad):
        if fout:
            raise fout
        return gebruik
    monkeypatch.setattr(shutil, "disk_usage", du)


@pytest.mark.parametrize("vrij, drempel, procent, laag", [
    (50, 10, 50.0, False), (9, 10, 9.0, True), (10, 10, 10.0, False), (0, 10, 0.0, True),
    (5, 0, 5.0, False),
])
def test_schijf_drempel(monkeypatch, vrij, drempel, procent, laag):
    _schijf(monkeypatch, Gebruik(100, 100 - vrij, vrij))
    monkeypatch.setattr(config, "SCHIJF_MIN_VRIJ_PROCENT", drempel)
    assert gezondheid.schijf() == {"vrij_procent": procent, "laag": laag}


@pytest.mark.parametrize("gebruik, fout", [
    (None, FileNotFoundError(2, "weg", "/app/results/geheim")), (None, PermissionError(13, "nee")),
    (Gebruik(0, 0, 0), None),
])
def test_schijf_onbekend(monkeypatch, gebruik, fout):
    _schijf(monkeypatch, gebruik, fout)
    assert gezondheid.schijf() == {"vrij_procent": None, "laag": None}


GEZOND = {"versie": "abc", "database": "ok", "threads": {}, "killswitch": False, "ai_gepauzeerd": False}


def test_health_blijft_200_bij_lage_schijf(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(gezondheid.db, "query", lambda *a, **k: [{"ok": 1}])
    monkeypatch.setattr(config, "SCHIJF_MIN_VRIJ_PROCENT", 10)
    _schijf(monkeypatch, Gebruik(1000, 990, 10))
    r = TestClient(app).get("/health")
    assert r.status_code == 200
    j = r.json()
    assert j["schijf"] == {"vrij_procent": 1.0, "laag": True}
    assert "results" not in r.text


def test_metrics_schijf(monkeypatch):
    monkeypatch.setattr(gezondheid, "toestand",
                        lambda: {**GEZOND, "database": "fout", "schijf": {"vrij_procent": 7.5, "laag": True}})
    t = metrics.tekst()
    assert "orch_schijf_vrij_ratio 0.075" in t and "orch_schijf_laag 1" in t and "orch_up 0" in t


def test_metrics_schijf_onbekend_geen_regel(monkeypatch):
    monkeypatch.setattr(gezondheid, "toestand",
                        lambda: {**GEZOND, "database": "fout", "schijf": {"vrij_procent": None, "laag": None}})
    assert "orch_schijf" not in metrics.tekst()
