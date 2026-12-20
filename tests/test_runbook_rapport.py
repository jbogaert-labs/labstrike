# =============================================================================
# tests/test_runbook_rapport.py  -  Draaiboek §13 klopt met de code (P10)
# =============================================================================
# WAT:   (1) §13 staat in de inhoudstafel en bestaat;
#        (2) elke melding die §13 citeert, komt echt uit de code (rapport.py,
#            rapportjob.py, main.py), met de getallen van nu (wachtrij, 15 min, 24 u);
#        (3) de logregel waarop §13 laat zoeken, en het /health-veld bestaan.
# WAAROM: een draaiboek met een melding die de code niet (meer) geeft, stuurt je de
#        verkeerde kant op. Wijzigt de code, dan faalt deze test en pas je §13 aan.
# =============================================================================
import inspect
from pathlib import Path

from backend import gezondheid, main, rapport, rapportjob

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
SECTIE = DOC.split("## 13. Rapport faalt", 1)[-1]


def _bron(mod) -> str:
    return inspect.getsource(mod)


def test_sectie_en_inhoudstafel():
    assert "## 13. Rapport faalt" in DOC
    assert "(#13-rapport-faalt)" in DOC


def test_meldingen_komen_uit_de_code():
    assert "PDF-motor niet beschikbaar" in SECTIE and "PDF-motor niet beschikbaar" in _bron(rapport)
    assert "duurde langer dan" in _bron(rapportjob)
    assert f"duurde langer dan {rapportjob.MAX_BEZIG_SEC // 60} min; start het rapport opnieuw" in SECTIE
    assert "details in de log van de orchestrator" in _bron(rapportjob)
    assert f"wachtrij vol ({rapportjob.WACHTRIJ_MAX} rapporten); probeer zo meteen opnieuw" in SECTIE
    assert "wachtrij vol ({WACHTRIJ_MAX} rapporten); probeer zo meteen opnieuw" in _bron(rapportjob)
    assert "Onbekend of verlopen rapport" in SECTIE and "Onbekend of verlopen rapport" in _bron(main)
    assert f"ouder dan {rapportjob.BEWAAR_UUR} uur" in SECTIE


def test_logregel_en_healthveld_bestaan():
    assert 'grep "rapport-PDF mislukt"' in SECTIE
    assert "rapport-PDF mislukt" in _bron(rapportjob)
    assert '"rapport_pdf": false' in SECTIE and '"rapport_pdf"' in _bron(gezondheid)
