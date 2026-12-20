# =============================================================================
# backend/logging_setup.py  -  Eén centrale logger voor de orchestrator (fase 5)
# =============================================================================
# WAT:   Configureert één logger ('orchestrator') met een nette, uniforme opmaak
#        (tijd, niveau, module, bericht) naar stdout, zodat 'docker logs
#        pentest-orchestrator' alles leesbaar toont.
# WAAROM: Tot nu toe werden fouten vaak stil met 'pass' geslikt. Voor een
#        onbewaakt, autonoom systeem is dat gevaarlijk: je ziet niet dat iets
#        faalt. Deze logger maakt elke geslikte fout zichtbaar ZONDER de run te
#        laten crashen (we loggen en gaan door).
#
# GEEN SECRETS: log nooit tokens of wachtwoorden. Bevindingen-bewijs is al
#        geredigeerd (findings.py); tokens worden nergens gelogd.
#        Backlog L3: als vangnet gaat elke regel bovendien door RedactieFilter, met
#        dezelfde redactie als het actielogboek (bekende eigen geheimen, Bearer,
#        cfi_/cfa_/ghp_, user:pass@, wachtwoord=...). Ook de traceback.
#        Deep scan 20-12 (CodeQL py/log-injection): the message itself is always one
#        line. Line breaks become a visible marker and ANSI/control characters are
#        dropped, so a value from a request (a login name, a URL parameter, a target
#        name) can never forge an extra log line or recolour a terminal.
# =============================================================================
import logging
import os
import re
import sys
import threading

_bezig = threading.local()

# Every line break a log viewer may honour: CR, LF, VT, FF, NEL and the Unicode
# line/paragraph separators. Replaced by a visible marker, not removed, so the
# original text stays readable. Tracebacks keep their line breaks (exc_text is
# built by us, not by the caller).
_REGELEINDE = re.compile(r"\r\n|[\r\n\x0b\x0c\x85\u2028\u2029]")


def een_regel(bericht: str) -> str:
    """The message as a single line without control characters (see above)."""
    from .stuurtekens import zonder_stuurtekens
    return zonder_stuurtekens(_REGELEINDE.sub(" \u23ce ", bericht))


class RedactieFilter(logging.Filter):
    """Redigeert bericht en traceback van elke logregel vóór ze de container-log
    bereikt. WAAROM: 'docker logs' wordt gekopieerd, gedeeld en bewaard. Een httpx-fout
    met een token in de URL of een commando met --password mag daar niet letterlijk
    in staan, ook niet als de code die logt dat vergeten is.
    Nooit-fataal: lukt de redactie niet, dan wordt het bericht verborgen."""

    def filter(self, record: logging.LogRecord) -> bool:
        # redigeer() logt zelf een waarschuwing als ze faalt; die komt hier opnieuw
        # langs. Geen tweede ronde: anders eindeloze recursie.
        if getattr(_bezig, "actief", False):
            return True
        _bezig.actief = True
        try:
            # Laat importeren: actielog importeert deze module (kringverwijzing).
            from .actielog import redigeer
            try:
                bericht = record.getMessage()
            except Exception:  # kapotte %-opmaak: liever ruw dan niets, wel geredigeerd
                bericht = f"{record.msg} {record.args}"
            record.msg, record.args = een_regel(redigeer(bericht)), None
            if record.exc_info and not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            if record.exc_text:
                record.exc_text = redigeer(record.exc_text)
            if record.stack_info:
                record.stack_info = redigeer(record.stack_info)
        except Exception:
            record.msg, record.args, record.exc_info, record.exc_text = \
                "*** (logregel verborgen: redactie mislukt)", None, None, None
        finally:
            _bezig.actief = False
        return True

_GECONFIGUREERD = False


def _bestandshandler(formatter):
    """Logreview 13-12 (bug 8): een recreate van de container wiste de containerlog. Daarom
    ook naar een roterend bestand op de results-map (een bind-mount op de host, dus
    blijvend). Zelfde redactie als de containerlog. Niet-fataal: lukt het niet (map niet
    schrijfbaar), dan enkel stdout."""
    from logging.handlers import RotatingFileHandler
    # Pad van het blijvende logbestand; leeg = geen logbestand (enkel de containerlog).
    pad = os.environ.get("LOG_BESTAND",
                         os.path.join(os.environ.get("RESULTS_DIR", "/app/results"), "logs", "orchestrator.log"))
    if not pad:
        return None
    try:
        # Maximale grootte van één logbestand in MB vóór het roteert.
        mb = max(1, int(os.environ.get("LOG_BESTAND_MB", "20") or 20))
        # Aantal oude logbestanden dat bewaard blijft (orchestrator.log.1 ... .N).
        aantal = max(1, int(os.environ.get("LOG_BESTAND_AANTAL", "10") or 10))
        os.makedirs(os.path.dirname(pad) or ".", exist_ok=True)
        h = RotatingFileHandler(pad, maxBytes=mb * 1024 * 1024, backupCount=aantal, encoding="utf-8")
        try:
            os.chmod(pad, 0o640)
        except OSError:
            pass
    except (OSError, ValueError) as e:
        sys.stderr.write(f"logbestand niet beschikbaar ({type(e).__name__}); enkel containerlog\n")
        return None
    h.addFilter(RedactieFilter())
    h.setFormatter(formatter)
    return h


def setup() -> None:
    """Configureert de root-handler één keer (idempotent)."""
    global _GECONFIGUREERD
    if _GECONFIGUREERD:
        return
    # Logniveau van de containerlog: DEBUG, INFO (standaard), WARNING of ERROR.
    niveau = os.environ.get("LOG_LEVEL", "INFO").upper()
    handler = logging.StreamHandler(sys.stdout)
    # Op de handler (niet op de logger): dan geldt de filter ook voor child-loggers
    # zoals 'orchestrator.runner'.
    handler.addFilter(RedactieFilter())
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)-7s [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))
    root = logging.getLogger("orchestrator")
    root.setLevel(getattr(logging, niveau, logging.INFO))
    handlers = [handler]
    bestand = _bestandshandler(handler.formatter)
    if bestand is not None:
        handlers.append(bestand)
    root.handlers[:] = handlers
    root.propagate = False
    _GECONFIGUREERD = True


def log(naam: str = "orchestrator") -> logging.Logger:
    """Geeft een child-logger terug (bv. 'orchestrator.runner'). Zorgt dat de
    setup gedaan is, zodat losse modules die vroeg loggen niet in het niets praten."""
    setup()
    return logging.getLogger("orchestrator" if naam == "orchestrator" else f"orchestrator.{naam}")
