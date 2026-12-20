# =============================================================================
# tests/test_runbook_scope.py  -  Draaiboek §12 klopt met de code (O10)
# =============================================================================
# WAT:   (1) §12 staat in de inhoudstafel en bestaat;
#        (2) de foutmelding die §12 citeert, is exact wat scope.py geeft bij een
#            foute nooit-aanraken-regel, en de logregel die §12 laat zoeken
#            (SCOPE-MISMATCH) bestaat nog in main.py;
#        (3) de config-sleutels die §12 noemt, bestaan;
#        (4) een foute regel in SCOPE_ALLOWED_SUBNETS blokkeert niets extra, zoals
#            §12 belooft.
# WAAROM: een draaiboek met een melding die de code niet (meer) geeft, stuurt je
#        om 23:00 de verkeerde kant op.
# =============================================================================
import json
import re
from pathlib import Path

import pytest

from backend import scope
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
SECTIE = DOC.split("## 12. Scope gate blocks everything", 1)[-1]

# 20-12: het draaiboek is Engels. Het citeert de meldingen zoals de Engelse UI ze toont;
# de code schrijft de Nederlandse brontekst, die via web/locales/en.json vertaald wordt.
_EN = json.loads((ROOT / "web" / "locales" / "en.json").read_text(encoding="utf-8"))


def _en(nl: str) -> str:
    """Engelse vertaling van een servermelding (sleutel 'w.<Nederlandse tekst>')."""
    return _EN["w." + nl]


def test_sectie_en_inhoudstafel():
    assert "## 12. Scope gate blocks everything" in DOC
    assert "(#12-scope-gate-blocks-everything)" in DOC


def test_melding_en_logregel_kloppen(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.1515"])
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    reden = scope.waarom_geblokkeerd("10.0.250.20")
    # De code geeft de Nederlandse brontekst; het (Engelse) draaiboek citeert de vertaling.
    assert reden.startswith("foute regel in SCOPE_NEVER_TOUCH") and reden.endswith("alles geblokkeerd"), reden
    vertaald = _en("foute regel in SCOPE_NEVER_TOUCH ({v0}): alles geblokkeerd").format(v0="'…'")
    assert f'"{vertaald}"' in SECTIE
    assert "SCOPE-MISMATCH" in SECTIE
    assert "SCOPE-MISMATCH" in (ROOT / "backend" / "main.py").read_text(encoding="utf-8")


def test_genoemde_sleutels_bestaan():
    code = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")
    for k in set(re.findall(r"`([A-Z][A-Z0-9_]{3,})`", SECTIE)):
        assert re.search(rf"\b{k}\s*=", code), k


@pytest.mark.parametrize("toegestaan", [["kapot/99", "10.0.0.0/16"], ["10.0.0.0/16", "x"]])
def test_foute_toegestane_regel_blokkeert_niets_extra(monkeypatch, toegestaan):
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151"])
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", toegestaan)
    assert scope.waarom_geblokkeerd("10.0.250.20") is None
    assert "nooit-aanraken" in scope.waarom_geblokkeerd("10.0.10.151")
