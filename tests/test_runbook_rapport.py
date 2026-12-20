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
import json
from pathlib import Path

from backend import gezondheid, main, rapport, rapportjob

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
SECTIE = DOC.split("## 13. Report fails", 1)[-1]

# 20-12: het draaiboek is Engels. Het citeert de meldingen zoals de Engelse UI ze toont;
# de code schrijft de Nederlandse brontekst, die via web/locales/en.json vertaald wordt.
_EN = json.loads((ROOT / "web" / "locales" / "en.json").read_text(encoding="utf-8"))


def _en(nl: str) -> str:
    """Engelse vertaling van een servermelding (sleutel 'w.<Nederlandse tekst>')."""
    return _EN["w." + nl]


def _bron(mod) -> str:
    return inspect.getsource(mod)


def test_sectie_en_inhoudstafel():
    assert "## 13. Report fails" in DOC
    assert "(#13-report-fails)" in DOC


def test_meldingen_komen_uit_de_code():
    assert _en("PDF-motor niet beschikbaar: {v0}").startswith("PDF engine not available")
    assert "PDF engine not available" in SECTIE and "PDF-motor niet beschikbaar" in _bron(rapport)
    assert "duurde langer dan" in _bron(rapportjob)
    assert _en("duurde langer dan {v0} min; start het rapport opnieuw").format(
        v0=rapportjob.MAX_BEZIG_SEC // 60) in SECTIE
    assert "details in de log van de orchestrator" in _bron(rapportjob)
    assert _en("wachtrij vol ({v0} rapporten); probeer zo meteen opnieuw").format(
        v0=rapportjob.WACHTRIJ_MAX) in SECTIE
    assert "wachtrij vol ({WACHTRIJ_MAX} rapporten); probeer zo meteen opnieuw" in _bron(rapportjob)
    assert "Unknown or expired report" in SECTIE and _en(
        "Onbekend of verlopen rapport. Start het opnieuw vanaf de opdracht.").startswith("Unknown or expired report")
    assert "Onbekend of verlopen rapport" in _bron(main)
    assert f"older than {rapportjob.BEWAAR_UUR} hours" in SECTIE


def test_logregel_en_healthveld_bestaan():
    assert 'grep "rapport-PDF mislukt"' in SECTIE
    assert "rapport-PDF mislukt" in _bron(rapportjob)
    assert '"rapport_pdf": false' in SECTIE and '"rapport_pdf"' in _bron(gezondheid)
