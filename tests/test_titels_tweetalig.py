# =============================================================================
# tests/test_titels_tweetalig.py  -  Elke titel van een check of bevinding bestaat in EN
# =============================================================================
# WAT:   leest de vaste titels en uitleg uit backend/findings.py en de checknamen uit de
#        seeds, en eist voor elk een sleutel in beide taalbestanden.
# WAAROM: zo'n titel staat in het dashboard en in het klantrapport; zonder sleutel bleef
#        hij Nederlands in de Engelse app, die de standaard is.
# =============================================================================
import ast
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VELDEN = {"titel", "title", "why"}


def _tekst(knoop) -> str | None:
    """De tekst zoals i18n hem opzoekt: een f-string wordt '... {v0} ...'."""
    if isinstance(knoop, ast.Constant) and isinstance(knoop.value, str):
        return knoop.value
    if isinstance(knoop, ast.JoinedStr):
        uit, n = "", 0
        for deel in knoop.values:
            if isinstance(deel, ast.Constant):
                uit += deel.value
            else:
                uit, n = uit + "{v%d}" % n, n + 1
        return uit
    return None


def _titels() -> set[str]:
    uit = set()
    for knoop in ast.walk(ast.parse((ROOT / "backend/findings.py").read_text())):
        if isinstance(knoop, ast.Dict):
            paren = [(s.value, w) for s, w in zip(knoop.keys, knoop.values) if isinstance(s, ast.Constant)]
        elif isinstance(knoop, ast.Call):
            paren = [(s.arg, s.value) for s in knoop.keywords]
        else:
            continue
        uit |= {t for naam, w in paren if naam in VELDEN and (t := _tekst(w))}
    return uit


def _checknamen() -> set[str]:
    uit = set()
    for f in (ROOT / "db").glob("seed*.sql"):
        uit |= {m[1].replace("''", "'") for m in
                re.finditer(r"\(\s*'EXP-[^']*',\s*'((?:[^']|'')*)'", f.read_text())}
    return uit


@pytest.mark.parametrize("taal", ["nl", "en"])
@pytest.mark.parametrize("bron, minstens", [(_titels, 30), (_checknamen, 20)])
def test_elke_titel_heeft_een_vertaling(taal, bron, minstens):
    sleutels = json.loads((ROOT / f"web/locales/{taal}.json").read_text())
    titels = bron()
    assert len(titels) >= minstens           # vindt de test zelf nog iets?
    assert sorted(t for t in titels if "w." + t not in sleutels) == []
