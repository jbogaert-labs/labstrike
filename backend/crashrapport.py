# =============================================================================
# backend/crashrapport.py  -  Crashreporter: onverwachte fouten bewaren, exporteren, melden
# =============================================================================
# WAT:   Beheer > Crashrapporten (routes: backend/crashrapport_web.py).
#          - vangt onverwachte fouten op drie plaatsen:
#              (1) een request die met een exception eindigt (FastAPI-handler in main.py);
#              (2) een thread of het hoofdprogramma dat crasht (threading/sys.excepthook);
#              (3) elke logregel op ERROR of hoger MET een traceback (log.exception(...)),
#                  want de achtergrondtaken vangen hun fouten op en loggen ze.
#          - bewaart ze per vingerafdruk (type + plaats in de code): dezelfde fout tien
#            keer = één rapport met teller, eerste en laatste keer. Hooguit CRASH_MAX.
#          - export(): één tekstbestand met versie, omgeving, de crashes en de laatste
#            regels van het logbestand, om te bekijken en aan een GitHub-issue te hangen.
#          - issue_url(): link naar een nieuw issue met het bug-formulier al ingevuld
#            (versie, installatie, crash-titel), ZONDER traceback of logs.
# WAAROM: Jonas 19-12: beheerders moeten een crashlog kunnen opzetten, exporteren en
#        met één klik een bug melden op GitHub.
# VEILIG/PRIVACY:
#        - er gaat NIETS automatisch naar buiten: geen telemetrie, geen upload. De
#          beheerder downloadt de export zelf en beslist wat hij deelt.
#        - alles gaat door dezelfde redactie als het actielogboek (actielog.redigeer:
#          bekende eigen geheimen, tokens, user:pass@, wachtwoord=...); de export
#          maskeert daarbovenop standaard IP-adressen en e-mailadressen.
#        - van een request bewaren we enkel methode + pad (geen query, body of headers).
#        - nooit-fataal: een fout in de crashreporter zelf wordt geslikt (met een
#          debugregel), want hij mag de app nooit zelf laten crashen.
#        - opslag in RESULTS_DIR/crashes/crashes.json (600), atomisch geschreven.
# =============================================================================
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import platform
import re
import sys
import tempfile
import threading
import traceback
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from .config import config

_log = logging.getLogger("orchestrator.crashrapport")

# Hoeveel tekens van een traceback/bericht we bewaren (een recursiefout is anders MB's).
MAX_TRACEBACK = 12000
MAX_BERICHT = 500
# Standaard aantal logregels in een export, en de grenzen die een beheerder mag kiezen.
LOGREGELS_STANDAARD = 200
LOGREGELS_MAX = 2000
# Instellingen (tabel app_instellingen): aan/uit en het aantal logregels in de export.
INSTELLINGEN = ("crash_aan", "crash_logregels")

_slot = threading.RLock()
_lokaal = threading.local()   # tegen recursie: een fout tijdens het bewaren zelf
_cache_aan: dict = {}         # {"tijd": float, "aan": bool}: niet bij elke fout de DB vragen


# --- Opslag ------------------------------------------------------------------------
def _map() -> Path:
    return Path(config.RESULTS_DIR) / "crashes"


def _bestand() -> Path:
    return _map() / "crashes.json"


def _lees() -> list[dict]:
    try:
        data = json.loads(_bestand().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [c for c in data if isinstance(c, dict)] if isinstance(data, list) else []


def _schrijf(crashes: list[dict]) -> None:
    d = _map()
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".crashes-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(crashes, f, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, _bestand())
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def lijst() -> list[dict]:
    """Bewaarde crashes, laatst gezien eerst."""
    with _slot:
        crashes = _lees()
    return sorted(crashes, key=lambda c: str(c.get("laatst", "")), reverse=True)


def wis() -> int:
    """Alle crashes weg. Geeft het aantal gewiste rapporten terug."""
    with _slot:
        n = len(_lees())
        try:
            _bestand().unlink()
        except FileNotFoundError:
            pass
    return n


# --- Instellingen ------------------------------------------------------------------
def _db_instelling(sleutel: str) -> str | None:
    from . import db
    try:
        rijen = db.query("SELECT waarde FROM app_instellingen WHERE sleutel = %s", (sleutel,))
    except Exception as e:   # DB weg: terugvallen op de omgeving
        _log.debug("crash-instelling niet leesbaar: %s", type(e).__name__)
        return None
    return str(rijen[0]["waarde"]) if rijen and rijen[0].get("waarde") is not None else None


def is_aan(vers: bool = False) -> bool:
    """Staat de crashreporter aan? UI-instelling ('1'/'0') wint van CRASH_RAPPORT.
    30 s gecachet: een storm van fouten mag de DB niet extra belasten."""
    import time
    nu = time.time()
    if not vers and _cache_aan.get("tijd", 0) > nu - 30:
        return _cache_aan["aan"]
    w = _db_instelling("crash_aan")
    aan = config.CRASH_RAPPORT if w not in ("0", "1") else w == "1"
    _cache_aan.update({"tijd": nu, "aan": aan})
    return aan


def logregels() -> int:
    w = _db_instelling("crash_logregels")
    try:
        n = int(w) if w is not None else LOGREGELS_STANDAARD
    except ValueError:
        n = LOGREGELS_STANDAARD
    return max(0, min(LOGREGELS_MAX, n))


def zet_instellingen(aan: bool, regels: int, door: str) -> None:
    """Bewaart aan/uit en het aantal logregels (begrensd). Gooit een DB-fout door."""
    from . import db
    regels = max(0, min(LOGREGELS_MAX, int(regels)))
    for sleutel, waarde in (("crash_aan", "1" if aan else "0"), ("crash_logregels", str(regels))):
        db.execute(
            "INSERT INTO app_instellingen (sleutel, waarde, gewijzigd_door) VALUES (%s, %s, %s) "
            "ON CONFLICT (sleutel) DO UPDATE SET waarde = EXCLUDED.waarde, "
            "gewijzigd_door = EXCLUDED.gewijzigd_door, gewijzigd_op = now()",
            (sleutel, waarde, (door or "onbekend")[:120]))
    _cache_aan.clear()


# --- Vastleggen --------------------------------------------------------------------
def _redigeer(tekst: str) -> str:
    try:
        from .actielog import redigeer
        return redigeer(tekst) or ""
    except Exception:   # redactie onbeschikbaar: liever niets dan een geheim
        return "*** (redactie mislukt)"


def _plaats(tb) -> str:
    """'backend/x.py:123 in functie' van het diepste frame in ONZE code (anders het
    diepste frame). WAAROM: de vingerafdruk moet dezelfde blijven als een bibliotheek
    van regelnummer wisselt; onze eigen regel zegt bovendien waar het fout liep."""
    frames = traceback.extract_tb(tb) if tb is not None else []
    if not frames:
        return ""
    eigen = [f for f in frames if "/backend/" in f.filename.replace("\\", "/")]
    f = (eigen or frames)[-1]
    pad = f.filename.replace("\\", "/")
    pad = "backend/" + pad.split("/backend/", 1)[1] if "/backend/" in pad else os.path.basename(pad)
    return f"{pad}:{f.lineno} in {f.name}"


def vingerafdruk(soort: str, plaats: str) -> str:
    return hashlib.sha256(f"{soort}|{plaats}".encode()).hexdigest()[:12]


def leg_vast(exc_type, exc, tb, bron: str, context: str = "") -> str | None:
    """Bewaart één crash (of telt hem bij een bestaand rapport). Geeft de vingerafdruk
    terug, of None als de reporter uit staat of het bewaren mislukte. Nooit-fataal."""
    if exc_type is None or getattr(_lokaal, "bezig", False):
        return None
    if issubclass(exc_type, (KeyboardInterrupt, SystemExit, GeneratorExit)):
        return None
    _lokaal.bezig = True
    try:
        if not is_aan():
            return None
        soort = f"{exc_type.__module__}.{exc_type.__qualname__}".removeprefix("builtins.")
        plaats = _plaats(tb)
        vid = vingerafdruk(soort, plaats)
        bericht = _redigeer(str(exc))[:MAX_BERICHT]
        tb_tekst = _redigeer("".join(traceback.format_exception(exc_type, exc, tb)))
        if len(tb_tekst) > MAX_TRACEBACK:
            tb_tekst = tb_tekst[:2000] + "\n… (ingekort) …\n" + tb_tekst[-(MAX_TRACEBACK - 2000):]
        nu = datetime.now(timezone.utc).isoformat(timespec="seconds")
        from . import over
        with _slot:
            crashes = _lees()
            bestaand = next((c for c in crashes if c.get("id") == vid), None)
            if bestaand:
                bestaand.update({"aantal": int(bestaand.get("aantal", 1)) + 1, "laatst": nu,
                                 "bericht": bericht, "traceback": tb_tekst,
                                 "versie": over.huidige_versie()})
                if context:
                    bestaand["context"] = _redigeer(context)[:200]
            else:
                crashes.append({"id": vid, "soort": soort, "plaats": plaats, "bericht": bericht,
                                "bron": bron[:40], "context": _redigeer(context)[:200],
                                "traceback": tb_tekst, "aantal": 1, "eerst": nu, "laatst": nu,
                                "versie": over.huidige_versie()})
            # Te veel: de rapporten die het langst niet meer voorkwamen vallen weg.
            crashes.sort(key=lambda c: str(c.get("laatst", "")), reverse=True)
            _schrijf(crashes[:max(1, config.CRASH_MAX)])
        return vid
    except Exception as e:   # de crashreporter mag zelf nooit crashen
        try:
            sys.stderr.write(f"crashreporter: niet bewaard ({type(e).__name__})\n")
        except Exception:
            pass
        return None
    finally:
        _lokaal.bezig = False


def test_crash(door: str) -> str | None:
    """Legt een testcrash vast, zodat een beheerder ziet dat de reporter werkt."""
    try:
        raise RuntimeError(f"Testcrash aangevraagd door {door[:60]} (geen echte fout)")
    except RuntimeError:
        return leg_vast(*sys.exc_info(), bron="test")


class CrashLogHandler(logging.Handler):
    """Logregels op ERROR+ met een traceback -> crashrapport. Zonder traceback niet:
    een gewone foutmelding ('doel onbereikbaar') is geen crash."""

    def __init__(self):
        super().__init__(level=logging.ERROR)

    def emit(self, record: logging.LogRecord) -> None:
        if not record.exc_info or record.exc_info[0] is None:
            return
        if record.name == _log.name:
            return
        try:
            ctx = f"{record.name}: {record.getMessage()}"
        except Exception:
            ctx = record.name
        leg_vast(*record.exc_info, bron="log", context=ctx)


_GEINSTALLEERD = False


def installeer() -> None:
    """Hangt de reporter aan de logger 'orchestrator' en aan sys/threading.excepthook.
    Idempotent; de vorige hooks blijven gewoon ook draaien."""
    global _GEINSTALLEERD
    if _GEINSTALLEERD:
        return
    logging.getLogger("orchestrator").addHandler(CrashLogHandler())
    vorige_sys = sys.excepthook
    vorige_thread = threading.excepthook

    def _sys_hook(t, e, tb):
        leg_vast(t, e, tb, bron="proces")
        vorige_sys(t, e, tb)

    def _thread_hook(args):
        naam = getattr(args.thread, "name", "") if args.thread else ""
        leg_vast(args.exc_type, args.exc_value, args.exc_traceback, bron="thread",
                 context=f"thread {naam}")
        vorige_thread(args)

    sys.excepthook = _sys_hook
    threading.excepthook = _thread_hook
    _GEINSTALLEERD = True


# --- Export ------------------------------------------------------------------------
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
# IPv6: kandidaat = hex-cijfers en ':' (begrensd, dus lineair), daarna met ipaddress
# gecontroleerd. WAAROM: het oude patroon ving enkel de volle schrijfwijze; verkorte
# adressen (fe80::1, 2001:db8::5, ::1) bleven onge-maskeerd in de export staan.
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])[0-9A-Fa-f:]{2,39}(?![0-9A-Za-z:])")
# Begrensde lengtes (RFC 5321: lokaal deel <= 64, domein <= 253, TLD <= 63).
# WAAROM: met '+' was dit kwadratisch: 40.000 x 'a.' zonder '@' kostte >1 s per regel
# logstaart (tests/test_regex_lineair.py); de logstaart bevat tekst van buiten.
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b")


def _ip6_of_niet(m: re.Match) -> str:
    """'<ip6>' als de kandidaat echt een IPv6-adres is (minstens twee ':'), anders
    ongewijzigd (een hex-woord, een tijd als 12:30, een pad met ':')."""
    w = m.group(0)
    if w.count(":") < 2:
        return w
    try:
        ipaddress.IPv6Address(w)
    except ValueError:
        return w
    return "<ip6>"


def maskeer(tekst: str) -> str:
    """IP-adressen en e-mailadressen vervangen (het bug-formulier vraagt dat ook)."""
    tekst = _IPV4.sub("<ip>", tekst)
    tekst = _IPV6.sub(_ip6_of_niet, tekst)
    return _EMAIL.sub("<e-mail>", tekst)


def _log_staart(n: int) -> list[str]:
    """De laatste n regels van het logbestand (logging_setup), geredigeerd."""
    if n <= 0:
        return []
    # Pad van het blijvende logbestand (zelfde sleutel als logging_setup); leeg = geen logstaart.
    pad = os.environ.get("LOG_BESTAND",
                         os.path.join(config.RESULTS_DIR, "logs", "orchestrator.log"))
    if not pad:
        return []
    try:
        with open(pad, encoding="utf-8", errors="replace") as f:
            staart = deque(f, maxlen=n)
    except OSError:
        return []
    return [_redigeer(r.rstrip("\n"))[:1000] for r in staart]


def export(maskeren: bool = True) -> str:
    """Eén tekstbestand om te bekijken en aan een issue te hangen."""
    from . import over
    info = over.versie_info()
    regels = [
        "# Crash report pentest-orchestrator",
        f"Created:      {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"Version:      {info['versie']} (commit {info['commit']}, build {info['builddatum'] or '?'})",
        f"Install:      {'ClusterForge' if over.beheer_modus() == 'clusterforge' else 'Docker Compose (self-update)'}",
        f"Python:       {platform.python_version()} on {platform.system()} {platform.machine()}",
        f"Reporter:     {'on' if is_aan(vers=True) else 'off'}; IP/e-mail masked: {'yes' if maskeren else 'no'}",
        "",
        "Review this file before sharing it: passwords and tokens are redacted, but it",
        "still contains paths and error messages from this installation.",
        "",
    ]
    crashes = lijst()
    regels.append(f"## Crashes ({len(crashes)})")
    if not crashes:
        regels.append("(none)")
    for c in crashes:
        regels += ["", f"### [{c.get('id')}] {c.get('soort')} — {c.get('aantal', 1)}x",
                   f"Where:   {c.get('plaats') or '?'}",
                   f"Source:  {c.get('bron')}  {c.get('context') or ''}".rstrip(),
                   f"First:   {c.get('eerst')}   Last: {c.get('laatst')}   Version: {c.get('versie')}",
                   f"Message: {c.get('bericht')}", "", str(c.get("traceback") or "").rstrip()]
    staart = _log_staart(logregels())
    regels += ["", f"## Last {len(staart)} log lines", *staart, ""]
    tekst = "\n".join(regels)
    return maskeer(tekst) if maskeren else tekst


def issue_url(crash: dict | None = None) -> str:
    """Link naar een nieuw GitHub-issue met het bug-formulier (bug_report.yml)
    al deels ingevuld. Bewust GEEN traceback of logs in de URL: die gaan via de
    export, die de beheerder eerst zelf naleest. '' als er geen geldige basis is."""
    from . import over
    basis = config.CRASH_ISSUE_URL or (
        config.BRONCODE_URL.rstrip("/") + "/issues/new" if config.BRONCODE_URL else "")
    basis = over.veilige_url(basis) or ""
    if not basis:
        return ""
    info = over.versie_info()
    versie = info["versie"] + (f" ({info['commit'][:12]})" if info["commit"] not in ("", "onbekend") else "")
    params = {"template": "bug_report.yml", "labels": "bug", "version": versie,
              "install": ("Managed by ClusterForge" if over.beheer_modus() == "clusterforge"
                          else "Docker Compose (self-update)")}
    if crash:
        titel = maskeer(f"Crash: {crash.get('soort')} in {crash.get('plaats') or '?'}")[:150]
        params["title"] = titel
        params["what"] = maskeer(
            f"The orchestrator crashed ({crash.get('aantal', 1)}x, first {crash.get('eerst')}).\n"
            f"Crash id: {crash.get('id')}\nError: {crash.get('soort')}: {crash.get('bericht')}\n\n"
            "Steps to reproduce:\n1. \n\n"
            "(The crash report export from Admin > Crash reports is attached.)")[:1500]
    return basis + ("&" if "?" in basis else "?") + urlencode(params)
