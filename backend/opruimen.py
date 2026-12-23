# =============================================================================
# backend/opruimen.py  -  Oude ruwe run-output opruimen
# =============================================================================
# WAT:   Eén keer per dag: ruwe logbestanden en nmap-XML (*.log, *.xml) direct in
#        RESULTS_DIR die ouder zijn dan RESULTS_BEWAAR_DAGEN (standaard 180)
#        verwijderen. 0 = nooit opruimen.
# WAAROM: elke run schrijft een logbestand en vaak een XML; op een box die elk uur
#        scant groeit dat onbeperkt. Wat het dossier nodig heeft (bevindingen,
#        geredigeerd bewijs, actielogboek, rapport) staat in de DATABASE, niet in
#        deze bestanden.
# VEILIG:
#   - Enkel bestanden direct in RESULTS_DIR met extensie .log/.xml. Submappen
#     (opdrachten/<id>/: toestemmingsdocumenten, logo's) worden NOOIT aangeraakt.
#   - Bestanden van runs die nog een OPEN bevinding aantonen (first_run_id of
#     last_seen_run) blijven staan, hoe oud ook: daar wil je de ruwe output nog.
#     Sinds M10 ook die van een AANVAARD risico (dat vervalt en komt terug).
#   - Lukt de bescherm-query niet (DB weg), dan wordt er NIETS gewist.
#   - Elke opruimronde met verwijderde bestanden komt in het actielogboek.
# =============================================================================
from __future__ import annotations

import os
import threading
import time
from datetime import datetime

from . import bewaren, db
from .config import config
from .logging_setup import log

_log = log("opruimen")
_EXT = (".log", ".xml")


# Ook een AANVAARD risico houdt zijn ruwe output. WAAROM: zo'n acceptatie
# vervalt (risico_tot) en komt dan terug als 'Te verifiëren'; wie dan opnieuw beslist,
# wil het oorspronkelijke bewijs nog kunnen nalezen (zie docs/bevinding-betwisten.md).
_OOK_BESCHERMD = ("Geaccepteerd risico",)


def _beschermd() -> set[str]:
    """Bestandsnamen (basename) van runs met een open bevinding of een aanvaard risico."""
    # WAAROM GESLOTEN_STATUSSEN: één bron van waarheid voor "open" (zie findings.py).
    from .findings import GESLOTEN_STATUSSEN
    rijen = db.query(
        """SELECT DISTINCT r.raw_output_path FROM attack_runs r
           JOIN findings f ON f.first_run_id = r.id OR f.last_seen_run = r.id
           WHERE r.raw_output_path IS NOT NULL
             AND (NOT (f.status = ANY(%s)) OR f.status = ANY(%s))""",
        (list(GESLOTEN_STATUSSEN), list(_OOK_BESCHERMD)))
    namen = set()
    for r in rijen:
        basis = os.path.splitext(os.path.basename(r["raw_output_path"]))[0]
        namen.update({basis + ".log", basis + ".xml"})
    return namen


def ruim_ruwe_output(dagen: int | None = None, nu: float | None = None) -> dict:
    """Verwijdert oude ruwe output. Geeft {verwijderd, bytes, beschermd} terug."""
    dagen = config.RESULTS_BEWAAR_DAGEN if dagen is None else dagen
    uit = {"verwijderd": 0, "bytes": 0, "beschermd": 0}
    # R5: enkel een positief geheel getal telt; tekst, NaN, bool of 0 = niet opruimen
    # (fail-safe: liever te veel bewaren dan te veel wissen).
    if isinstance(dagen, bool) or not isinstance(dagen, int) or dagen <= 0 \
            or not os.path.isdir(config.RESULTS_DIR):
        return uit
    grens = (nu or time.time()) - dagen * 86400
    beschermd = _beschermd()
    with os.scandir(config.RESULTS_DIR) as it:
        for e in it:
            # R5: een bestand dat tussen het lezen van de map en stat() verdwijnt (een
            # gelijktijdige opruiming, of de gebruiker), stopte de hele ronde: de rest
            # van de map bleef staan tot een uur later. Nu: dat ene bestand overslaan.
            try:
                if not e.is_file(follow_symlinks=False) or not e.name.endswith(_EXT):
                    continue
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if st.st_mtime >= grens:
                continue
            if e.name in beschermd:
                uit["beschermd"] += 1
                continue
            try:
                os.unlink(e.path)
                uit["verwijderd"] += 1
                uit["bytes"] += st.st_size
            except FileNotFoundError:
                continue   # R5: intussen al weg: niets te doen, geen waarschuwing
            except OSError as fout:
                _log.warning("kon %s niet verwijderen: %s", e.name, fout)
    if uit["verwijderd"]:
        try:
            from . import actielog
            actielog.log_actie("opruimen.ruwe_output", actor="systeem", doel=config.RESULTS_DIR,
                               resultaat=f"{uit['verwijderd']} bestand(en), {uit['bytes'] // 1024} KB, "
                                         f"ouder dan {dagen} dagen; {uit['beschermd']} beschermd",
                               details=uit)
        except Exception as fout:
            _log.warning("opruimen niet gelogd: %s", fout)
    _log.info("ruwe output opgeruimd: %s", uit)
    return uit


_thread: threading.Thread | None = None
_stop = threading.Event()


def _lus() -> None:
    # Elk zijn eigen dag: een onleesbare map houdt het opruimen van de database niet tegen,
    # en omgekeerd. Wat mislukt, probeert het een uur later opnieuw.
    klaar: dict = {}
    while not _stop.is_set():
        vandaag = datetime.now().date()
        for naam, ronde in (("ruwe output", ruim_ruwe_output), ("historiek", bewaren.ruim_historiek)):
            if klaar.get(naam) == vandaag:
                continue
            try:
                ronde()
                klaar[naam] = vandaag
            except Exception as e:  # nooit de thread laten sterven
                _log.warning("opruimen (%s) mislukt: %s", naam, e)
        _stop.wait(3600)


def start() -> None:
    """Dagelijkse opruimronde: ruwe output en oude historiek (bewaren.py). Doet niets als
    alle termijnen 0 zijn."""
    global _thread
    if (config.RESULTS_BEWAAR_DAGEN <= 0 and not bewaren.aan()) or (_thread and _thread.is_alive()):
        return
    _stop.clear()
    _thread = threading.Thread(target=_lus, name="opruimen", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()
