# =============================================================================
# tests/test_rapportjob_randen.py  -  Rapportjob-foutpaden (backlog P7)
# =============================================================================
# WAT:   (1) een vastgelopen render blokkeert niet langer 24 uur: na MAX_BEZIG_SEC
#            wordt de job 'fout', een nieuwe aanvraag krijgt een nieuwe job en een
#            nieuwe werkthread, en het late resultaat van de oude job wordt
#            weggegooid;
#        (2) de wachtpagina toont geen ruwe fouttekst (serverpad, DB-melding);
#        (3) hooguit MAX_THREADS werkthreads, ook als ze allemaal hangen;
#        (4) twee aanvragen tegelijk voor hetzelfde rapport = één job.
# WAAROM: hing WeasyPrint, dan kon niemand nog een PDF maken tot een herstart.
# =============================================================================
import threading
import time

import pytest

from backend import rapport, rapportjob
from tests.test_rapportjob import rj  # noqa: F401  (fixture)


@pytest.fixture
def schoon(monkeypatch):
    # Eerst de werkthreads van eerdere tests stoppen: ze delen de wachtrij en zouden
    # anders jobs van deze test oppakken.
    rapportjob.stop_threads(sum(1 for t in rapportjob._threads if t.is_alive()))
    lijst = []
    monkeypatch.setattr(rapportjob, "_threads", lijst)
    monkeypatch.setattr(rapportjob, "_vast", set())
    yield
    # Threads die deze test startte, weer stoppen: anders pakken ze in latere tests
    # mee jobs uit de gedeelde wachtrij (test_dedupe_en_volle_wachtrij).
    rapportjob.stop_threads(sum(1 for t in lijst if t.is_alive()))


def _wacht(voorwaarde, s=5.0):
    eind = time.time() + s
    while time.time() < eind:
        if voorwaarde():
            return True
        time.sleep(0.01)
    return False


def test_vastgelopen_job_wordt_opgegeven_en_opnieuw_gestart(rj, schoon):  # noqa: F811
    _, poort, gemaakt = rj
    poort.clear()
    oud = rapportjob.start(1, "nl")
    assert _wacht(lambda: rapportjob.status(oud["id"])["status"] == "bezig")
    # doe alsof de render al langer dan de grens bezig is
    rapportjob._jobs[oud["id"]]["gestart"] -= rapportjob.MAX_BEZIG_SEC + 1
    nieuw = rapportjob.start(1, "nl")
    assert nieuw["id"] != oud["id"]
    st = rapportjob.status(oud["id"])
    assert st["status"] == "fout" and "langer dan" in st["fout"]
    # er draait een tweede, gezonde werkthread die de nieuwe job oppakt
    assert _wacht(lambda: rapportjob.status(nieuw["id"])["status"] == "bezig")
    assert len(rapportjob._threads) == 2
    poort.set()
    assert _wacht(lambda: rapportjob.status(nieuw["id"])["status"] == "klaar")
    assert _wacht(lambda: not rapportjob._vast)
    # de oude job blijft 'fout' en krijgt geen PDF, ook al kwam zijn render nog af
    assert rapportjob.status(oud["id"])["status"] == "fout"
    assert rapportjob.pad(oud["id"]) is None and rapportjob.pad(nieuw["id"]) is not None
    assert gemaakt.count((1, "nl")) == 2


def test_geen_interne_sleutels_naar_buiten(rj, schoon):  # noqa: F811
    _, poort, _ = rj
    poort.clear()
    job = rapportjob.start(2, "nl")
    assert _wacht(lambda: rapportjob.status(job["id"])["status"] == "bezig")
    assert "_thread" not in rapportjob.status(job["id"])
    assert "_thread" not in rapportjob.start(2, "nl")   # dedupe-pad
    poort.set()
    rapportjob.wacht_tot_leeg()


@pytest.mark.parametrize("fout, zichtbaar, verborgen", [
    (OSError(13, "Permission denied", "/app/results/rapporten/x.pdf"), "PermissionError", "/app/results"),
    (RuntimeError('relation "findings" does not exist DETAIL: wachtwoord=geheim'), "RuntimeError",
     "wachtwoord"),
    (rapport.RapportFout("PDF-motor niet beschikbaar: cannot load /usr/lib/libpango.so"),
     "PDF-motor niet beschikbaar", "/usr/lib"),
])
def test_fouttekst_zonder_ruwe_details(rj, schoon, monkeypatch, fout, zichtbaar, verborgen):  # noqa: F811
    monkeypatch.setattr(rapport, "genereer", lambda *a: (_ for _ in ()).throw(fout))
    job = rapportjob.start(3, "en")
    rapportjob.wacht_tot_leeg()
    st = rapportjob.status(job["id"])
    assert st["status"] == "fout" and zichtbaar in st["fout"] and verborgen not in st["fout"]


def test_hooguit_max_threads(schoon, monkeypatch):
    stop = threading.Event()
    hangers = [threading.Thread(target=stop.wait, daemon=True) for _ in range(rapportjob.MAX_THREADS)]
    for t in hangers:
        t.start()
    rapportjob._threads.extend(hangers)
    rapportjob._vast.update(hangers)
    try:
        rapportjob._zorg_voor_thread()
        assert len(rapportjob._threads) == rapportjob.MAX_THREADS
        # één thread komt vrij -> nog steeds geen nieuwe nodig (er is een gezonde)
        rapportjob._vast.discard(hangers[0])
        rapportjob._zorg_voor_thread()
        assert len(rapportjob._threads) == rapportjob.MAX_THREADS
    finally:
        stop.set()


def test_twee_aanvragen_tegelijk_een_job(rj, schoon):  # noqa: F811
    _, poort, gemaakt = rj
    poort.clear()
    ids, start = [], threading.Barrier(4)

    def vraag():
        start.wait()
        ids.append(rapportjob.start(4, "nl")["id"])
    th = [threading.Thread(target=vraag) for _ in range(4)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    assert len(set(ids)) == 1
    poort.set()
    rapportjob.wacht_tot_leeg()
    assert gemaakt.count((4, "nl")) == 1


def test_health_ziet_de_werkthreads(schoon):
    # P7: /health las rapportjob._thread, dat niet meer bestaat.
    from backend import gezondheid
    assert rapportjob.thread_leeft() is None
    stop = threading.Event()
    t = threading.Thread(target=stop.wait, daemon=True)
    t.start()
    rapportjob._threads.append(t)
    try:
        assert rapportjob.thread_leeft() is True
        assert gezondheid.toestand()["threads"]["rapport_pdf"] is True
        rapportjob._vast.add(t)
        assert rapportjob.thread_leeft() is False
    finally:
        stop.set()
