# =============================================================================
# backend/risico.py  -  Geaccepteerd risico met vervaldatum (backlog D2)
# =============================================================================
# WAT:   Een bevinding op 'Geaccepteerd risico' heeft een vervaldatum (risico_tot,
#        gezet bij de triage; standaard en maximum RISICO_MAX_DAGEN). Elk uur kijkt
#        deze thread of er acceptaties verlopen zijn: die bevindingen gaan terug naar
#        'Te verifiëren', met een regel in finding_events (door 'systeem') en in het
#        actielogboek.
# WAAROM: zoals DefectDojo's risk acceptance expiry: "we aanvaarden dit" mag geen
#        eeuwige vrijbrief worden. Na de datum moet een mens opnieuw beslissen.
# VEILIG: enkel administratie (status + audit). Start geen run, raakt geen scope.
#        Acceptaties van vóór deze wijziging (risico_tot NULL) blijven ongemoeid;
#        de doelpagina toont daar "geen vervaldatum".
# =============================================================================
from __future__ import annotations

import threading
from datetime import date, datetime

from . import db, tijdzone
from .logging_setup import log

_log = log("risico")
_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)


def heropen_verlopen(vandaag: date | None = None) -> list[str]:
    """Zet verlopen acceptaties terug op 'Te verifiëren'. Geeft de id's terug.
    'Verlopen' = risico_tot vóór vandaag (de vervaldag zelf telt nog mee)."""
    vandaag = vandaag or datetime.now(_TZ).date()
    # Eén statement: enkel rijen die NU nog op 'Geaccepteerd risico' staan, zodat een
    # gelijktijdige triage nooit overschreven wordt. RETURNING geeft de oude datum mee
    # voor de audit-regel.
    if isinstance(vandaag, datetime):   # R9: een tijd i.p.v. een datum: enkel de dag telt
        vandaag = (vandaag.astimezone(_TZ) if vandaag.tzinfo else vandaag).date()
    rijen = _update(vandaag)
    if rijen:
        try:
            from . import actielog
            actielog.log_actie("bevinding.risico_verlopen", actor="systeem",
                               resultaat=f"{len(rijen)} acceptatie(s) verlopen, terug op Te verifiëren",
                               details={"bevindingen": [r["id"] for r in rijen][:100]})
        except Exception as e:  # nooit-fataal: de status + finding_events staan al vast
            _log.warning("risico-verloop niet in actielog: %s", e)
        _log.info("%d verlopen risico-acceptatie(s) heropend", len(rijen))
    return [r["id"] for r in rijen]


def _dmj(d: date) -> str:
    """dd-mm-jjjj, ook voor jaartallen onder 1000 (strftime geeft dan '1')."""
    return f"{d.day:02d}-{d.month:02d}-{d.year:04d}"


def _update(vandaag: date) -> list[dict]:
    """UPDATE ... RETURNING en de audit-regels in ÉÉN transactie.
    R9: vroeger stonden de finding_events-regels in losse transacties ná de commit
    van de UPDATE. Viel de DB daartussen weg, dan stond een bevinding terug open
    zonder audit-regel (wie/waarom). Nu: allebei of geen van beide. De oude
    vervaldatum komt in de notitie (de UPDATE zet ze op NULL, dus via een CTE)."""
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute(
            """WITH oud AS (
                   SELECT id, risico_tot FROM findings
                   WHERE status = 'Geaccepteerd risico' AND risico_tot IS NOT NULL AND risico_tot < %s
                   FOR UPDATE)
               UPDATE findings f SET status = 'Te verifiëren', risico_tot = NULL, updated_at = now()
               FROM oud
               WHERE f.id = oud.id AND f.status = 'Geaccepteerd risico'
               RETURNING f.id, f.target_id, oud.risico_tot AS was_tot""", (vandaag,))
        rijen = cur.fetchall()
        for r in rijen:
            cur.execute(
                """INSERT INTO finding_events (finding_id, oud_status, nieuw_status, notitie, door)
                   VALUES (%s, 'Geaccepteerd risico', 'Te verifiëren', %s, 'systeem')""",
                (r["id"], f"risico-acceptatie verlopen (aanvaard tot {_dmj(r['was_tot'])}): "
                          "opnieuw beoordelen"))
        conn.commit()
        return rijen


_thread: threading.Thread | None = None
_stop = threading.Event()


def _lus() -> None:
    while not _stop.is_set():
        try:
            heropen_verlopen()
        except Exception as e:  # nooit de thread laten sterven
            _log.warning("controle verlopen risico's mislukt: %s", e)
        # Backlog F7: zelfde uurritme, dus geen eigen thread: loopt de actieve
        # opdracht bijna af (of is ze verlopen maar nog actief)? Eén melding.
        try:
            from . import opdrachtwacht
            opdrachtwacht.controleer()
        except Exception as e:
            _log.warning("controle einde opdracht mislukt: %s", e)
        _stop.wait(3600)


def start() -> None:
    """Elk uur verlopen acceptaties heropenen (licht: één UPDATE) en nakijken of de
    actieve opdracht bijna afloopt (opdrachtwacht.py, F7)."""
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_lus, name="risico", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()
