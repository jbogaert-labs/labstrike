# =============================================================================
# tests/test_gezondheid.py  -  /health: zonder login, geen gevoelige data
# =============================================================================
# WAT:   /health geeft 200 + ok/fout per onderdeel als de database werkt, 503 als
#        niet, is bereikbaar zonder login (ook als het dashboard vergrendeld is),
#        en bevat geen IP-adressen.
# WAAROM: monitoring en de deploy-timer moeten de box kunnen checken zonder login,
#        maar /health mag niets over het netwerk prijsgeven.
# =============================================================================
import re

from fastapi.testclient import TestClient

from backend import db, gezondheid, main


def test_health_ok(monkeypatch):
    monkeypatch.setattr(db, "query", lambda *a, **k: [{"ok": 1}])
    r = TestClient(main.app).get("/health")
    assert r.status_code == 200
    j = r.json()
    assert j["database"] == "ok" and "threads" in j and "versie" in j
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", r.text)  # geen IP's
    assert r.headers.get("cache-control") == "no-store"


def test_health_db_weg(monkeypatch):
    def kapot(*a, **k):
        raise RuntimeError("geen db")
    monkeypatch.setattr(db, "query", kapot)
    r = TestClient(main.app).get("/health")
    assert r.status_code == 503 and r.json()["ok"] is False


def test_dode_thread_zet_ok_uit(monkeypatch):
    monkeypatch.setattr(db, "query", lambda *a, **k: [{"ok": 1}])

    class Dood:
        def is_alive(self):
            return False
    from backend import watchdog
    monkeypatch.setattr(watchdog, "_thread", Dood())
    t = gezondheid.toestand()
    assert t["ok"] is False and "watchdog" in t["dode_threads"]


def test_health_open_zonder_login(monkeypatch):
    # Login 'auto' zonder OIDC = vergrendeld; /health moet toch open zijn.
    from backend import auth
    assert "/health" in auth.OPEN_PADEN


def test_elke_achtergrondthread_staat_in_health():
    """Backlog E7: elke module die main._startup start, staat in /health. WAAROM:
    een nieuwe thread die stilvalt zonder in /health te staan, merkt niemand op."""
    import inspect
    import re
    from backend import gezondheid, main
    gestart = set(re.findall(r"^\s+(\w+)\.start\w*\(\)", inspect.getsource(main._startup), re.M))
    bron = inspect.getsource(gezondheid.toestand)
    ontbreekt = [m for m in gestart if f"_thread_leeft({m}," not in bron]
    assert not ontbreekt, f"threads zonder /health-regel: {ontbreekt}"
    # P7: rapportjob heeft meerdere werkthreads en zegt zelf of er een gezonde is.
    assert "rapportjob.thread_leeft()" in bron
