# =============================================================================
# backend/achtergrond.py  -  Een lange knopactie op een eigen thread
# =============================================================================
# WAT:   start(sleutel, werk) draait 'werk' op een thread en wacht hoogstens enkele
#        seconden. Is het dan klaar, dan krijgt de route de gewone uitkomst (bv. een
#        poort die meteen weigert). Zo niet, dan stuurt de route de browser door en
#        loopt het werk verder.
# WAAROM: "Start", "Hertest" en "Cyclus nu draaien" antwoordden pas als alles af was,
#        tot een kwartier per aanval. Een browser of reverse proxy gaf dan een time-out
#        en een tweede klik kreeg "bezig". De poorten zelf veranderen niet: het werk is
#        dezelfde functie als voorheen.
# =============================================================================
from __future__ import annotations

import contextvars
import threading
from typing import Any, Callable

from .logging_setup import log

_log = log("achtergrond")

WACHT_SEC = 2.0

_slot = threading.Lock()
_lopend: set[str] = set()
# De taak waarin de huidige thread draait; de runner meldt er zijn run-nummer aan.
_huidig: contextvars.ContextVar["Taak | None"] = contextvars.ContextVar("achtergrond_taak", default=None)


class Taak:
    """De stand van één achtergrondactie. 'uitkomst' telt pas als 'klaar' waar is."""

    def __init__(self) -> None:
        self.klaar = False
        self.uitkomst: Any = None
        self.fout: Exception | None = None
        self.run_id: int | None = None
        self._nieuws = threading.Condition()

    def _meld(self, **velden) -> None:
        with self._nieuws:
            for k, v in velden.items():
                setattr(self, k, v)
            self._nieuws.notify_all()

    def wacht(self, seconden: float, tot_run: bool) -> None:
        with self._nieuws:
            self._nieuws.wait_for(lambda: self.klaar or (tot_run and self.run_id is not None), seconden)


def meld_run(run_id: int) -> None:
    """Door de runner: de run staat in de database. Buiten een achtergrondactie (de
    scheduler, de CLI) doet dit niets."""
    taak = _huidig.get()
    if taak is not None:
        taak._meld(run_id=run_id)


def start(sleutel: str, werk: Callable[[], Any], *, tot_run: bool = False) -> Taak | None:
    """Start 'werk' en wacht even op de uitkomst. tot_run=True: ook terugkeren zodra het
    run-nummer bekend is. None = er loopt al een actie met deze sleutel (dubbele klik).
    Een fout binnen de wachttijd komt gewoon bij de aanroeper terecht."""
    with _slot:
        if sleutel in _lopend:
            return None
        _lopend.add(sleutel)
    taak = Taak()

    def draai() -> None:
        _huidig.set(taak)
        uitkomst, fout = None, None
        try:
            uitkomst = werk()
        except Exception as e:
            _log.exception("achtergrondactie %s gestopt door een fout", sleutel)
            fout = e
        finally:
            with _slot:
                _lopend.discard(sleutel)
            taak._meld(klaar=True, uitkomst=uitkomst, fout=fout)

    # copy_context: de ingelogde gebruiker (actielogboek) blijft bekend op de thread.
    draad = threading.Thread(target=contextvars.copy_context().run, args=(draai,), daemon=True,
                             name=f"knop-{sleutel}")
    try:
        draad.start()
    except RuntimeError:             # geen thread meer te krijgen: slot niet laten hangen
        with _slot:
            _lopend.discard(sleutel)
        raise
    taak.wacht(WACHT_SEC, tot_run)
    if taak.klaar and taak.fout is not None:
        raise taak.fout
    return taak
