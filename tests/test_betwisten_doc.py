# =============================================================================
# tests/test_betwisten_doc.py  -  docs/bevinding-betwisten.md mag niet verouderen (L9)
# =============================================================================
# WAT:   (1) elk genoemd bestand bestaat; (2) elke route bestaat met dezelfde methode;
#        (3) elke genoemde triage-status bestaat in findings.py en elke hertest-
#            uitslag in hertest.py; (4) de bewering "een volgende scan heropent een
#            Vals positief niet" klopt met de ON CONFLICT-regel in opslaan().
# WAAROM: wie een bevinding betwist, volgt deze pagina letterlijk. Een verdwenen
#        knop of een status die anders werkt dan beschreven, geeft een fout rapport.
# =============================================================================
import re
from pathlib import Path

from backend import findings

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "bevinding-betwisten.md").read_text(encoding="utf-8")
CODE = re.findall(r"`([^`\n]+)`", DOC)
BACKEND = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "backend").glob("*.py"))
ROUTES = set(re.findall(r'@(?:app|router)\.(get|post)\(\s*"([^"]+)"', BACKEND))
HERTEST = (ROOT / "backend" / "hertest.py").read_text(encoding="utf-8")


def test_bestanden_bestaan():
    paden = [c for c in CODE if re.fullmatch(r"[\w./-]+\.(py|sql|yml|md|sh)", c)]
    assert len(paden) >= 4
    assert not [p for p in paden if not (ROOT / p).exists()]


def test_routes_bestaan():
    gevonden = []
    for c in CODE:
        m = re.fullmatch(r"(?:(GET|POST) )?(/[\w{}./-]*)", c)
        if not m:
            continue
        methode, pad = (m.group(1) or "").lower(), m.group(2)
        gevonden.append(c)
        ok = (methode, pad) in ROUTES if methode else any(p == pad for _, p in ROUTES)
        assert ok, f"onbekende route in de handleiding: {c}"
    assert len(gevonden) >= 5


def test_statussen_en_uitslagen_bestaan():
    for s in ("Vals positief", "Geaccepteerd risico", "Buiten scope", "Te verifiëren"):
        assert f"`{s}`" in DOC and s in findings.TOEGESTANE_TRIAGE_STATUSSEN
    for s in ("Geaccepteerd risico", "Buiten scope"):
        assert s in findings.REDEN_VERPLICHT
    assert "Vals positief" not in findings.REDEN_VERPLICHT
    for u in ("nog aanwezig", "opgelost", "onbeslist", "geblokkeerd", "mislukt"):
        assert f"`{u}`" in DOC and f'"{u}"' in HERTEST


def test_heropenen_bij_herdetectie_klopt():
    bron = Path(findings.__file__).read_text(encoding="utf-8")
    # Q5: tussen de statuslijst en THEN staat nu ook de voorwaarde "nieuwste run".
    regel = re.search(r"WHEN findings\.status IN \(([^)]*)\)[^']*?THEN 'Te verifiëren'", bron)
    assert regel and set(re.findall(r"'([^']+)'", regel.group(1))) == {"Gefixt", "Opgelost"}
