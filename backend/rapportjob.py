# =============================================================================
# backend/rapportjob.py  -  Rapport-PDF in de achtergrond (backlog D12)
# =============================================================================
# WAT:   start() zet een PDF-opdracht in de wachtrij en geeft meteen een job-id
#        terug; één werkthread rendert de PDF's na elkaar (WeasyPrint) en schrijft
#        ze naar RESULTS_DIR/rapporten/<id>.pdf (rechten 600). status() en pad()
#        voeden de wachtpagina en de download.
# WAAROM: een PDF van een grote opdracht kost tientallen seconden CPU. In de request
#        zelf hield dat de browser vast (en een uvicorn-worker), en een herlaad-klik
#        startte een tweede render. Nu krijg je meteen een wachtpagina.
# KEUZES:
#   - Eén werkthread: WeasyPrint is CPU-zwaar en de box draait ook de AI. Twee
#     rapporten tegelijk renderen maakt beide trager, niet sneller.
#   - Dedupe: dezelfde opdracht + taal die al wacht of bezig is, krijgt dezelfde job.
#   - Wachtrij max WACHTRIJ_MAX: meer = weigeren (geen eindeloze CPU-berg).
#   - Jobs leven in het geheugen; na een herstart start je het rapport opnieuw. Het
#     PDF-bestand zelf wordt na BEWAAR_UUR opgeruimd: een rapport bevat bevindingen
#     van een klant en hoort niet onbeperkt op schijf te blijven staan.
#   - Job-id's zijn willekeurig (secrets), niet opeenvolgend: niet te raden.
# =============================================================================
from __future__ import annotations

import os
import queue
import secrets
import threading
import time
from pathlib import Path

from . import rapport
from .config import config
from .logging_setup import log

_log = log("rapportjob")

WACHTRIJ_MAX = 5
BEWAAR_UUR = 24
# P7: een render die langer duurt dan dit, geldt als vastgelopen (zie _markeer_vast).
MAX_BEZIG_SEC = 15 * 60
# P7: hooguit zoveel werkthreads tegelijk, ook als er een paar vastzitten.
MAX_THREADS = 3

_jobs: dict[str, dict] = {}
_slot = threading.Lock()
_rij: "queue.Queue[str]" = queue.Queue()
_threads: list[threading.Thread] = []
_vast: set[threading.Thread] = set()   # threads die op een vastgelopen job hangen


class RapportJobFout(Exception):
    """Job kan niet gestart worden (wachtrij vol)."""


def _map() -> Path:
    return Path(config.RESULTS_DIR) / "rapporten"


def _ruim_op(nu: float | None = None) -> int:
    """PDF's ouder dan BEWAAR_UUR weg, plus hun job-records. Enkel *.pdf in de eigen
    submap; symlinks worden nooit gevolgd. Geeft het aantal gewiste bestanden."""
    nu = nu or time.time()
    grens = nu - BEWAAR_UUR * 3600
    n = 0
    d = _map()
    if d.is_dir():
        for p in d.iterdir():
            if p.suffix == ".pdf" and p.is_file() and not p.is_symlink() and p.stat().st_mtime < grens:
                p.unlink(missing_ok=True)
                n += 1
    with _slot:
        for jid in [j for j, v in _jobs.items() if v["aangemaakt"] < grens]:
            del _jobs[jid]
    return n


def _fouttekst(e: Exception) -> str:
    """P7: wat de wachtpagina toont. Enkel onze eigen melding van een RapportFout
    (tekst vóór de eerste ':'), anders enkel het soort fout. WAAROM: str(e) kon een
    serverpad of de ruwe fout van WeasyPrint/de DB bevatten; de volledige fout staat
    in de containerlog. Zelfde regel als het archief (O6)."""
    if isinstance(e, rapport.RapportFout):
        return str(e).split(":")[0][:120]
    return f"niet gelukt ({type(e).__name__}); details in de log van de orchestrator"


def _markeer_vast(nu: float) -> None:
    """P7: een job die langer dan MAX_BEZIG_SEC 'bezig' is, wordt 'fout'. Zijn thread
    telt niet meer als gezond, zodat er een nieuwe werkthread komt. WAAROM: hing
    WeasyPrint, dan gaf de dedupe in start() 24 uur lang dezelfde hangende job terug
    en kon niemand dat rapport (of een ander) nog maken tot een herstart. Moet onder
    _slot aangeroepen worden. Een thread kan je niet doden; hij blijft als daemon
    hangen en wordt niet meer meegeteld."""
    for v in _jobs.values():
        if v["status"] == "bezig" and v.get("gestart") and nu - v["gestart"] > MAX_BEZIG_SEC:
            v.update(status="fout", klaar=nu,
                     fout=f"duurde langer dan {MAX_BEZIG_SEC // 60} min; start het rapport opnieuw")
            if v.get("_thread") is not None:
                _vast.add(v["_thread"])
            _log.warning("rapport-PDF voor opdracht %s vastgelopen; opgegeven", v["opdracht_id"])


def start(opdracht_id: int, taal: str, door: str = "ui") -> dict:
    """Zet een PDF in de wachtrij (of geeft de lopende job voor dezelfde opdracht +
    taal terug). Gooit RapportJobFout als de wachtrij vol zit."""
    _ruim_op()
    with _slot:
        _markeer_vast(time.time())
    _zorg_voor_thread()
    with _slot:
        for v in _jobs.values():
            if (v["opdracht_id"], v["taal"]) == (opdracht_id, taal) and v["status"] in ("wachten", "bezig"):
                return _publiek(v)
        if sum(v["status"] == "wachten" for v in _jobs.values()) >= WACHTRIJ_MAX:
            raise RapportJobFout(f"wachtrij vol ({WACHTRIJ_MAX} rapporten); probeer zo meteen opnieuw")
        jid = secrets.token_urlsafe(12)
        _jobs[jid] = {"id": jid, "opdracht_id": opdracht_id, "taal": taal, "door": door,
                      "status": "wachten", "naam": None, "fout": None,
                      "aangemaakt": time.time(), "gestart": None, "klaar": None}
        _rij.put(jid)
        return _publiek(_jobs[jid])


def _publiek(v: dict) -> dict:
    """Kopie zonder interne sleutels (zoals de thread)."""
    return {k: w for k, w in v.items() if not k.startswith("_")}


def status(jid: str) -> dict | None:
    with _slot:
        v = _jobs.get(jid)
        return _publiek(v) if v else None


def voor(jid: str) -> int:
    """Hoeveel jobs er nog vóór deze in de wachtrij staan (of bezig zijn)."""
    with _slot:
        v = _jobs.get(jid)
        if not v or v["status"] != "wachten":
            return 0
        return sum(1 for w in _jobs.values()
                   if w["status"] == "bezig" or (w["status"] == "wachten" and w["aangemaakt"] < v["aangemaakt"]))


def pad(jid: str) -> Path | None:
    """Het PDF-bestand van een klare job, of None."""
    v = status(jid)
    if not v or v["status"] != "klaar":
        return None
    p = _map() / f"{jid}.pdf"
    return p if p.is_file() else None


def _werk(jid: str) -> None:
    """Rendert één job. Elke fout komt in de job (status 'fout'), nooit een crash van
    de werkthread."""
    with _slot:
        job = _jobs.get(jid)
        if not job or job["status"] != "wachten":
            return
        job["status"], job["gestart"] = "bezig", time.time()
        job["_thread"] = threading.current_thread()
    try:
        inhoud, naam = rapport.genereer(job["opdracht_id"], job["taal"], "pdf")
        with _slot:
            # P7: intussen als vastgelopen opgegeven? Dan niets meer schrijven: de
            # gebruiker heeft al een fout gezien en misschien al opnieuw gestart.
            if job["status"] != "bezig":
                _log.info("rapport-PDF voor opdracht %s kwam te laat; weggegooid", job["opdracht_id"])
                return
        d = _map()
        d.mkdir(parents=True, exist_ok=True)
        doel = d / f"{jid}.pdf"
        # 600 vanaf de eerste byte: O_CREAT met mode i.p.v. achteraf chmod.
        fd = os.open(doel, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(inhoud)
        with _slot:
            job.update(status="klaar", naam=naam, klaar=time.time())
        _log.info("rapport-PDF klaar: opdracht=%s taal=%s (%.1f s)", job["opdracht_id"], job["taal"],
                  job["klaar"] - job["gestart"])
    except Exception as e:
        _log.warning("rapport-PDF mislukt voor opdracht %s: %s", job["opdracht_id"], e)
        with _slot:
            if job["status"] == "bezig":
                job.update(status="fout", fout=_fouttekst(e), klaar=time.time())
    finally:
        with _slot:
            job.pop("_thread", None)
            _vast.discard(threading.current_thread())   # weer vrij = weer gezond


def _lus() -> None:
    while True:
        jid = _rij.get()
        if jid is None:
            # P7: stopteken (zie stop_threads): netjes eindigen.
            _rij.task_done()
            return
        try:
            _werk(jid)
        finally:
            _rij.task_done()


def _zorg_voor_thread() -> None:
    """Start de werkthread bij de eerste job. WAAROM lui: geen thread zolang niemand
    een PDF vraagt, en tests hoeven niets te starten."""
    with _slot:
        _threads[:] = [t for t in _threads if t.is_alive()]
        # P7: een thread die op een vastgelopen job hangt, telt niet als werker.
        if any(t not in _vast for t in _threads):
            return
        if len(_threads) >= MAX_THREADS:
            _log.warning("alle %s rapport-threads hangen; nieuwe jobs wachten", MAX_THREADS)
            return
        t = threading.Thread(target=_lus, name=f"rapport-pdf-{len(_threads) + 1}", daemon=True)
        _threads.append(t)
        t.start()


def thread_leeft() -> bool | None:
    """Voor /health (P7): None = nog geen werkthread gestart (pas bij de eerste PDF),
    True = er is een levende, niet-vastgelopen werkthread, False = alle gestarte
    threads zijn dood of hangen. WAAROM: sinds P7 zijn er mogelijk meerdere threads
    (_threads) i.p.v. één _thread; /health las anders altijd 'niet gestart'."""
    with _slot:
        if not _threads:
            return None
        return any(t.is_alive() and t not in _vast for t in _threads)


def stop_threads(n: int, timeout: float = 2.0) -> None:
    """P7: stuurt n stoptekens; elke werkthread die er een krijgt, stopt. Voor tests
    (extra threads opruimen) en een nette afsluiting."""
    for _ in range(n):
        _rij.put(None)
    eind = time.time() + timeout
    while _rij.unfinished_tasks and time.time() < eind:
        time.sleep(0.02)


def wacht_tot_leeg(timeout: float = 10.0) -> None:
    """Voor tests: wacht tot de wachtrij verwerkt is."""
    eind = time.time() + timeout
    while _rij.unfinished_tasks and time.time() < eind:
        time.sleep(0.02)
