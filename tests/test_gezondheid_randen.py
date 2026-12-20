# =============================================================================
# tests/test_gezondheid_randen.py  -  /health als een onderdeel zelf faalt (I8)
# =============================================================================
# WAT:   aanvulling op test_gezondheid.py: een thread-object dat bij is_alive()
#        crasht telt als dood (ok=false); een kapotte kill-switch- of AI-status
#        geeft null in plaats van een 500; een gepauzeerde AI-sweep staat erin.
# WAAROM: /health is wat de deploy-timer en monitoring lezen. Faalt de check zelf,
#        dan moet hij "niet ok" of "onbekend" zeggen, nooit crashen of "ok" liegen.
#        gezondheid.py stond op 83 %.
# =============================================================================
from backend import ai, gezondheid, scheduler, watchdog


def test_crashende_thread_telt_als_dood(monkeypatch):
    monkeypatch.setattr(gezondheid.db, "query", lambda *a, **k: [{"ok": 1}])

    class Kapot:
        def is_alive(self):
            raise RuntimeError("raar object")
    monkeypatch.setattr(watchdog, "_thread", Kapot())
    t = gezondheid.toestand()
    assert t["threads"]["watchdog"] is False and "watchdog" in t["dode_threads"] and t["ok"] is False


def test_kapotte_onderdelen_geven_null(monkeypatch):
    monkeypatch.setattr(gezondheid.db, "query", lambda *a, **k: [{"ok": 1}])

    def boem(*a, **k):
        raise RuntimeError("stuk")
    monkeypatch.setattr(scheduler, "killswitch_actief", boem)
    monkeypatch.setattr(ai, "sweep_status", boem)
    t = gezondheid.toestand()
    assert t["killswitch"] is None and t["ai_gepauzeerd"] is None


def test_gepauzeerde_sweep_staat_erin(monkeypatch):
    monkeypatch.setattr(gezondheid.db, "query", lambda *a, **k: [{"ok": 1}])
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: True)
    monkeypatch.setattr(ai, "sweep_status", lambda: {"backoff": {"gepauzeerd": True}})
    t = gezondheid.toestand()
    assert t["killswitch"] is True and t["ai_gepauzeerd"] is True
