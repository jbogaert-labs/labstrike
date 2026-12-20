# =============================================================================
# tests/test_watchdog_lus.py  -  Randen van de run-watchdog (H7)
# =============================================================================
# WAT:   aanvulling op test_watchdog_hertest.py (drempel, reden, race, logfout):
#        (1) de reden voor een run zonder enig tijdstip ("?") en met een tijdstip
#            zonder tijdzone (uit een oude rij) breekt niet;
#        (2) de lus: een DB-fout in één ronde doodt de thread niet, en hij wacht
#            nooit korter dan 10 s, ook niet bij RUN_WATCHDOG_INTERVAL_SEC=0;
#        (3) start: een te lage drempel wordt opgetrokken, nooit twee threads,
#            stop zet de vlag.
# WAAROM: een watchdog die stil sterft laat runs weer eeuwig op 'bezig' staan
#        (zoals run #122); een interval van 0 zou de DB elke milliseconde
#        bevragen. watchdog.py stond op 79 %.
# =============================================================================
from datetime import datetime, timedelta, timezone

from backend import watchdog
from backend.config import config


def test_reden_zonder_tijdstip_en_zonder_tijdzone():
    assert "sinds ? (drempel 30 min)" in watchdog._reden({"laatste_moment": None}, 30)
    naief = (datetime.now(timezone.utc) - timedelta(minutes=90)).replace(tzinfo=None)
    reden = watchdog._reden({"laatste_moment": naief, "voortgang_fase": "aanval"}, 30)
    assert "1 u 30 min" in reden or "1 u 29 min" in reden
    assert "Laatste stap: aanval." in reden


def test_lus_overleeft_fout_en_wacht_minstens_10s(monkeypatch):
    rondes = iter([RuntimeError("DB weg"), []])
    gedaan, wachttijden = [], []

    def controleer():
        u = next(rondes)
        gedaan.append(u)
        if isinstance(u, Exception):
            raise u
        return u
    monkeypatch.setattr(watchdog, "controleer", controleer)
    monkeypatch.setattr(config, "RUN_WATCHDOG_INTERVAL_SEC", 0)
    teller = iter([False, False, True])
    monkeypatch.setattr(watchdog._stop, "is_set", lambda: next(teller))
    monkeypatch.setattr(watchdog._stop, "wait", wachttijden.append)
    watchdog._loop()
    assert len(gedaan) == 2 and wachttijden == [10, 10]


def test_start_trekt_drempel_op_en_start_maar_een_keer(monkeypatch):
    gestart = []

    class NepThread:
        def __init__(self, target, name, daemon):
            gestart.append(name)

        def start(self):
            pass

        def is_alive(self):
            return True
    monkeypatch.setattr(watchdog.threading, "Thread", NepThread)
    monkeypatch.setattr(watchdog, "_thread", None)
    monkeypatch.setattr(config, "RUN_WATCHDOG_MIN", 1)
    monkeypatch.setattr(config, "ATTACK_TIMEOUT", 1800)
    assert watchdog.drempel_min() == 35            # 30 min timeout + 5 marge
    watchdog.start()
    watchdog.start()
    assert gestart == ["run-watchdog"]
    watchdog.stop()
    assert watchdog._stop.is_set()
    watchdog._stop.clear()
