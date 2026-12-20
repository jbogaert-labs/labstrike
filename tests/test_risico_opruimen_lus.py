# =============================================================================
# tests/test_risico_opruimen_lus.py  -  Achtergrond-lussen van risico en opruimen (F10)
# =============================================================================
# WAT:   test_risico.py en test_opruimen.py dekken de functies zelf; hier de randen:
#        (1) de risico-lus draait heropenen én de opdracht-einde-controle (F7), en
#            een fout in de ene houdt de andere niet tegen; een logboekfout bij het
#            heropenen is niet fataal;
#        (2) de opruim-lus ruimt één keer per dag op en probeert na een fout de
#            volgende ronde opnieuw; RESULTS_BEWAAR_DAGEN=0 start geen thread; een
#            bestand dat niet weg kan of een logboekfout breekt de ronde niet.
# WAAROM: een stille fout in zo'n lus merk je pas als er maanden niets opgeruimd of
#        heropend is. risico.py stond op 61 %, opruimen.py op 71 %.
# =============================================================================
import os
import time

import pytest

from backend import opruimen, risico
from backend.config import config


def _draai(module, monkeypatch, rondes):
    """Laat de lus van 'module' precies 'rondes' keer draaien, zonder te wachten."""
    teller = iter(range(rondes))
    monkeypatch.setattr(module._stop, "is_set", lambda: next(teller, None) is None)
    monkeypatch.setattr(module._stop, "wait", lambda s: None)
    module._lus()


# ---------------------------------------------------------------- risico
def test_risico_lus_doet_beide_ook_als_een_faalt(monkeypatch):
    from backend import opdrachtwacht
    gedaan = []

    def heropen_faalt():
        gedaan.append("heropen")
        raise RuntimeError("DB weg")
    monkeypatch.setattr(risico, "heropen_verlopen", heropen_faalt)
    monkeypatch.setattr(opdrachtwacht, "controleer", lambda: gedaan.append("opdracht"))
    _draai(risico, monkeypatch, 2)
    assert gedaan == ["heropen", "opdracht", "heropen", "opdracht"]

    gedaan.clear()
    monkeypatch.setattr(risico, "heropen_verlopen", lambda: gedaan.append("heropen"))

    def opdracht_faalt():
        raise RuntimeError("ntfy stuk")
    monkeypatch.setattr(opdrachtwacht, "controleer", opdracht_faalt)
    _draai(risico, monkeypatch, 2)
    assert gedaan == ["heropen", "heropen"]


def test_risico_logboekfout_niet_fataal(monkeypatch):
    from datetime import date
    from backend import actielog
    # R9: de audit-regels staan nu in dezelfde transactie als de UPDATE (_update).
    monkeypatch.setattr(risico, "_update", lambda vandaag: [{"id": "F-r1", "target_id": 1}])

    def boem(*a, **k):
        raise RuntimeError("logboek stuk")
    monkeypatch.setattr(actielog, "log_actie", boem)
    assert risico.heropen_verlopen(date(2026, 12, 2)) == ["F-r1"]


def test_risico_start_en_stop(monkeypatch):
    monkeypatch.setattr(risico, "_lus", lambda: None)
    monkeypatch.setattr(risico, "_thread", None)
    risico.start()
    risico._thread.join(1)
    risico.stop()
    assert risico._stop.is_set()


# ---------------------------------------------------------------- opruimen
def test_opruim_lus_een_keer_per_dag_en_opnieuw_na_fout(monkeypatch):
    rondes = []
    resultaat = iter([RuntimeError("schijf weg"), {"verwijderd": 0}, {"verwijderd": 0}])

    def ruim():
        r = next(resultaat)
        rondes.append(r)
        if isinstance(r, Exception):
            raise r
        return r
    monkeypatch.setattr(opruimen, "ruim_ruwe_output", ruim)
    # Drie rondes op dezelfde dag: eerst fout (opnieuw proberen), dan gelukt, dan niets.
    _draai(opruimen, monkeypatch, 3)
    assert len(rondes) == 2


def test_opruimen_uit_start_geen_thread(monkeypatch):
    monkeypatch.setattr(config, "RESULTS_BEWAAR_DAGEN", 0)
    monkeypatch.setattr(opruimen, "_thread", None)
    opruimen.start()
    assert opruimen._thread is None
    assert opruimen.ruim_ruwe_output(dagen=0) == {"verwijderd": 0, "bytes": 0, "beschermd": 0}


def test_opruimen_start_en_stop(monkeypatch):
    monkeypatch.setattr(config, "RESULTS_BEWAAR_DAGEN", 30)
    monkeypatch.setattr(opruimen, "_lus", lambda: None)
    monkeypatch.setattr(opruimen, "_thread", None)
    opruimen.start()
    assert opruimen._thread is not None
    opruimen._thread.join(1)
    opruimen.stop()
    assert opruimen._stop.is_set()


def test_opruimen_bestand_dat_niet_weg_kan_en_logfout(monkeypatch, tmp_path):
    from backend import actielog
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(opruimen, "_beschermd", lambda: set())
    oud = time.time() - 10 * 86400
    for naam in ("a.log", "b.xml", "c.txt"):
        p = tmp_path / naam
        p.write_text("x" * 100)
        os.utime(p, (oud, oud))
    echte_unlink = os.unlink

    def unlink(pad):
        if pad.endswith("a.log"):
            raise PermissionError("alleen-lezen")
        echte_unlink(pad)
    monkeypatch.setattr(opruimen.os, "unlink", unlink)

    def boem(*a, **k):
        raise RuntimeError("logboek stuk")
    monkeypatch.setattr(actielog, "log_actie", boem)
    uit = opruimen.ruim_ruwe_output(dagen=7)
    # b.xml weg, a.log bleef (fout gelogd), c.txt is geen ruwe output en blijft staan.
    assert uit == {"verwijderd": 1, "bytes": 100, "beschermd": 0}
    assert sorted(os.listdir(tmp_path)) == ["a.log", "c.txt"]


@pytest.mark.parametrize("dagen", [-1, 0])
def test_opruimen_nul_of_negatief_doet_niets(monkeypatch, tmp_path, dagen):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    (tmp_path / "x.log").write_text("x")
    os.utime(tmp_path / "x.log", (0, 0))
    assert opruimen.ruim_ruwe_output(dagen=dagen)["verwijderd"] == 0
    assert (tmp_path / "x.log").exists()
