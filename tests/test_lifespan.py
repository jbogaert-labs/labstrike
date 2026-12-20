# =============================================================================
# tests/test_lifespan.py  -  opstarten/afsluiten via lifespan (backlog E5)
# =============================================================================
# WAT:   de app start _startup() bij het opstarten en _shutdown() bij het afsluiten
#        (ook na een fout in een request), en _shutdown stopt elke achtergrond-
#        thread die _startup start.
# WAAROM: @app.on_event is verouderd; bij de overstap mag geen thread vergeten
#        worden (de CF-sync werd al nooit gestopt).
# =============================================================================
import inspect
import re

from fastapi.testclient import TestClient

from backend import main


def test_lifespan_roept_start_en_stop(monkeypatch):
    volgorde = []
    monkeypatch.setattr(main, "_startup", lambda: volgorde.append("start"))
    monkeypatch.setattr(main, "_shutdown", lambda: volgorde.append("stop"))
    with TestClient(main.app) as c:
        assert volgorde == ["start"]
        c.get("/health")
    assert volgorde == ["start", "stop"]


def test_elke_gestarte_thread_wordt_gestopt():
    # Per module: wat _startup start, moet _shutdown stoppen. Namen volgen de
    # conventie start()/stop() of start_X()/stop_X().
    start = inspect.getsource(main._startup)
    stop = inspect.getsource(main._shutdown)
    gestart = re.findall(r"^\s+(\w+)\.(start\w*)\(\)", start, re.M)
    assert len(gestart) >= 8
    for module, fn in gestart:
        assert f"{module}.{fn.replace('start', 'stop', 1)}()" in stop, f"{module}.{fn} wordt nooit gestopt"


def test_geen_on_event_meer():
    assert "@app.on_event" not in inspect.getsource(main)
