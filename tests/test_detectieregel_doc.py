# =============================================================================
# tests/test_detectieregel_doc.py  -  docs/detectieregel-toevoegen.md klopt (M9)
# =============================================================================
# WAT:   (1) elk genoemd bestand bestaat; (2) de genoemde tests, het GEVALLEN-
#            woordenboek en de route bestaan; (3) de velden in de tabel zijn
#            precies de velden die RULES gebruikt; (4) de genoemde ernsten bestaan.
# WAAROM: een stappenplan dat naar een hernoemde test of een verdwenen veld wijst,
#        leidt tot een regel zonder echte test, net wat de pagina wil voorkomen.
# =============================================================================
import re
from pathlib import Path

from backend import findings

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "detectieregel-toevoegen.md").read_text(encoding="utf-8")
CODE = re.findall(r"`([^`\n]+)`", DOC)
ECHT = (ROOT / "tests" / "test_nmap_echte_uitvoer.py").read_text(encoding="utf-8")
BACKEND = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "backend").glob("*.py"))


def test_bestanden_bestaan():
    paden = [c for c in CODE if re.fullmatch(r"[\w./-]+\.(py|sql|yml|md|sh)", c)]
    assert len(paden) >= 5
    assert not [p for p in paden if not (ROOT / p).exists()]


def test_tests_en_route_bestaan():
    assert "GEVALLEN = {" in ECHT and "def test_elke_regel_heeft_een_voorbeeld" in ECHT
    assert '@app.get("/runs/{run_id}"' in BACKEND
    assert "--controle" in (ROOT / "scripts" / "detectieregels.py").read_text(encoding="utf-8")


def test_velden_zijn_de_velden_van_rules():
    tabel = set(re.findall(r"^\| `(\w+)` \|", DOC, re.M))
    gebruikt = {k for r in findings.RULES.values() for k in r}
    assert tabel == gebruikt, (tabel, gebruikt)


def test_ernsten_bestaan():
    for e in ("KRITIEK", "HOOG", "MIDDEL", "LAAG", "INFO"):
        assert f"`{e}`" in DOC
    assert {r["severity"] for r in findings.RULES.values()} <= {"KRITIEK", "HOOG", "MIDDEL", "LAAG", "INFO", None}
