# =============================================================================
# tests/test_rapportjob.py  -  rapport-PDF in de achtergrond (backlog D12)
# =============================================================================
# WAT:   wachtrij + werkthread met een nep-generator: klaar/fout, dedupe per
#        opdracht+taal, wachtrij vol, bestand met rechten 600, opruimen na
#        BEWAAR_UUR (zonder symlinks te volgen), en de routes (redirect, wachtpagina,
#        download, 404, direct=1).
# WAAROM: rapporten bevatten klantgegevens: rechten en opruimen moeten kloppen, en
#        een herlaad-klik mag geen tweede zware render starten.
# =============================================================================
import os
import threading
import time

import pytest

from backend import rapport, rapportjob
from backend.config import config


@pytest.fixture
def rj(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(rapportjob, "_jobs", {})
    poort = threading.Event()
    poort.set()
    gemaakt = []

    def nep(oid, taal, formaat):
        assert formaat == "pdf"
        poort.wait(5)
        if oid == 666:
            raise rapport.RapportFout("PDF-motor niet beschikbaar: test")
        gemaakt.append((oid, taal))
        return b"%PDF-1.7 nep", f"rapport-{oid}-{taal}.pdf"

    monkeypatch.setattr(rapport, "genereer", nep)
    return tmp_path, poort, gemaakt


def test_klaar_met_rechten_600(rj):
    d, _, gemaakt = rj
    job = rapportjob.start(1, "nl")
    rapportjob.wacht_tot_leeg()
    st = rapportjob.status(job["id"])
    assert st["status"] == "klaar" and st["naam"] == "rapport-1-nl.pdf" and gemaakt == [(1, "nl")]
    p = rapportjob.pad(job["id"])
    assert p.read_bytes().startswith(b"%PDF") and oct(p.stat().st_mode & 0o777) == "0o600"
    assert p.parent == d / "rapporten"


def test_fout_komt_in_de_job(rj):
    job = rapportjob.start(666, "nl")
    rapportjob.wacht_tot_leeg()
    st = rapportjob.status(job["id"])
    assert st["status"] == "fout" and "PDF-motor" in st["fout"] and rapportjob.pad(job["id"]) is None


def test_dedupe_en_volle_wachtrij(rj):
    _, poort, gemaakt = rj
    poort.clear()                                   # werkthread blijft hangen op de eerste
    a = rapportjob.start(1, "nl")
    assert rapportjob.start(1, "nl")["id"] == a["id"]          # zelfde opdracht+taal
    assert rapportjob.start(1, "en")["id"] != a["id"]          # andere taal = eigen job
    for i in range(2, 2 + rapportjob.WACHTRIJ_MAX):
        try:
            rapportjob.start(i, "nl")
        except rapportjob.RapportJobFout:
            break
    else:
        pytest.fail("wachtrij werd nooit vol")
    poort.set()
    rapportjob.wacht_tot_leeg()
    assert gemaakt.count((1, "nl")) == 1


def test_opruimen_na_bewaartijd(rj, tmp_path_factory):
    d, _, _ = rj
    job = rapportjob.start(1, "nl")
    rapportjob.wacht_tot_leeg()
    p = rapportjob.pad(job["id"])
    buiten = tmp_path_factory.mktemp("buiten") / "klant.pdf"
    buiten.write_bytes(b"x")
    oud = time.time() - (rapportjob.BEWAAR_UUR + 1) * 3600
    os.utime(buiten, (oud, oud))
    os.symlink(buiten, d / "rapporten" / "link.pdf")
    os.utime(p, (oud, oud))
    rapportjob._jobs[job["id"]]["aangemaakt"] = oud
    assert rapportjob._ruim_op() == 1
    assert not p.exists() and buiten.exists() and rapportjob.status(job["id"]) is None


def test_routes(rj, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(rapport, "laad_opdracht",
                        lambda oid: (_ for _ in ()).throw(rapport.RapportFout("opdracht 9 bestaat niet"))
                        if oid == 9 else {"id": oid})
    import backend.actielog as al
    gelogd = []
    monkeypatch.setattr(al, "log_actie", lambda *a, **k: gelogd.append(a[0]))
    c = TestClient(app, follow_redirects=False)

    assert c.get("/opdrachten/9/rapport?formaat=pdf").status_code == 404
    r = c.get("/opdrachten/1/rapport?formaat=pdf&taal=en")
    assert r.status_code == 303 and r.headers["location"].startswith("/rapporten/")
    jid = r.headers["location"].rsplit("/", 1)[1]
    rapportjob.wacht_tot_leeg()
    pagina = c.get(f"/rapporten/{jid}").text
    assert "Klaar" in pagina and f"/rapporten/{jid}/download" in pagina and 'http-equiv="refresh"' not in pagina
    d = c.get(f"/rapporten/{jid}/download")
    assert d.status_code == 200 and d.content.startswith(b"%PDF")
    assert 'filename="rapport-1-en.pdf"' in d.headers["content-disposition"]
    assert gelogd == ["rapport.download"]
    assert c.get("/rapporten/bestaatniet").status_code == 404
    assert c.get("/rapporten/bestaatniet/download").status_code == 404
    # direct=1: oude gedrag, PDF in dezelfde request.
    r = c.get("/opdrachten/1/rapport?formaat=pdf&direct=1")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")


def test_wachtpagina_ververst_zolang_niet_klaar(rj, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    _, poort, _ = rj
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    poort.clear()
    job = rapportjob.start(3, "nl")
    try:
        assert 'http-equiv="refresh"' in TestClient(app).get(f"/rapporten/{job['id']}").text
    finally:
        poort.set()
        rapportjob.wacht_tot_leeg()
