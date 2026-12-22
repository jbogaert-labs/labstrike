# =============================================================================
# backend/hartslag.py  -  Hartslag van lopende web-/infra-/db-pentestruns
# =============================================================================
# WAT:   klopt(tabel, run_id): context manager die zolang de run loopt elke
#        HARTSLAG_INTERVAL_SEC seconden 'hartslag_op = now()' zet op de run-rij.
#        WEES_SQL: de voorwaarde waarmee de opruimfuncties ENKEL runs zonder recente
#        hartslag als wees ('onderbroken') afsluiten.
# WAAROM: security-bundel 13-12 ronde 2: bij de start van een nieuwe infra-run zette
#        de opruimfunctie een nog lopende run (ander proces, bv. de CLI of een docker
#        exec-script) op 'mislukt', die daarna gewoon tot 'klaar' afwerkte. Een
#        in-proceslock ziet een ander proces niet; een hartslag in de DB wel.
# VEILIG: niet-fataal (een mislukte update logt enkel); de hartslag-thread is een
#        daemon en stopt bij het verlaten van de context.
# =============================================================================
from __future__ import annotations

import contextlib
import threading

from . import db
from .logging_setup import log

_log = log("hartslag")


def stop_reden(stand) -> str:
    """De tekst bij een gestopte run. 'stand' is wat stop() teruggaf: True, of een tekst
    als de reden anders is. Onbekend blijft stoppen (fail-closed), maar wie de run leest
    moet niet denken dat iemand op STOP drukte."""
    return stand if isinstance(stand, str) else GESTOPT

HARTSLAG_INTERVAL_SEC = 20
# Een run zonder hartslag sinds zoveel seconden (en ook niet recent aangemaakt/gestart)
# is een wees. Ruim boven het interval, zodat een trage DB-update nooit een levende run raakt.
WEES_NA_SEC = 120
GESTOPT = "gestopt via STOP-knop/kill-switch"
STAND_ONBEKEND = "gestopt: stand van de STOP-knop onbekend (database niet bereikbaar)"
TABELLEN = ("webpentest_runs", "infra_runs", "dbpentest_runs", "codescan_runs")
WEES_SQL = (f"COALESCE(hartslag_op, gestart_op, aangemaakt_op) < now() - interval '{WEES_NA_SEC} seconds'")


def _tik(tabel: str, run_id: int) -> None:
    if tabel not in TABELLEN:        # vaste namen: nooit vrije invoer in de SQL
        raise ValueError(tabel)
    try:
        db.execute(f"UPDATE {tabel} SET hartslag_op = now() WHERE id = %s", (run_id,))  # noqa: S608
    except Exception as e:
        _log.warning("hartslag %s #%s mislukt: %s", tabel, run_id, type(e).__name__)


@contextlib.contextmanager
def klopt(tabel: str, run_id: int, interval: float = HARTSLAG_INTERVAL_SEC):
    """Houdt de hartslag van deze run bij zolang de 'with'-blok loopt."""
    stop = threading.Event()
    _tik(tabel, run_id)

    def lus():
        while not stop.wait(interval):
            _tik(tabel, run_id)
    t = threading.Thread(target=lus, name=f"hartslag-{tabel}-{run_id}", daemon=True)
    t.start()
    try:
        yield
    finally:
        stop.set()


def begin(tabel: str, run_id: int, interval: float = HARTSLAG_INTERVAL_SEC):
    """Zelfde als klopt(), maar zonder 'with': geeft een functie terug die de hartslag
    stopt (handig in een bestaande try/finally)."""
    cm = klopt(tabel, run_id, interval)
    cm.__enter__()
    return lambda: cm.__exit__(None, None, None)
