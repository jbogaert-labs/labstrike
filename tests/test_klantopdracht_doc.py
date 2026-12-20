# =============================================================================
# tests/test_klantopdracht_doc.py  -  docs/klantopdracht.md mag niet verouderen (E11)
# =============================================================================
# WAT:   (1) elk bestand dat de handleiding tussen backticks noemt, bestaat;
#        (2) elke route ("GET /…", "POST /…" of "/…") bestaat als decorator in de
#            backend, met dezelfde methode;
#        (3) elke config-sleutel die ze noemt, bestaat in backend/config.py;
#        (4) elke trigger bestaat in db/schema.sql.
# WAAROM: een handleiding die naar een verdwenen knop of route wijst, kost bij een
#        klant net de tijd die je niet hebt. Zelfde aanpak als test_architectuur_doc.
# =============================================================================
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "klantopdracht.md").read_text(encoding="utf-8")
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")
SCHEMA = (ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
CODE = re.findall(r"`([^`\n]+)`", DOC)
BACKEND = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "backend").glob("*.py"))
# (methode, pad) van elke route-decorator: @app.get("/x") of @router.post("/x").
ROUTES = set(re.findall(r'@(?:app|router)\.(get|post)\(\s*"([^"]+)"', BACKEND))


def test_genoemde_bestanden_bestaan():
    paden = [c for c in CODE if re.fullmatch(r"[\w./-]+\.(py|sql|yml|md|sh)", c)]
    assert len(paden) >= 5
    weg = [p for p in paden if not (ROOT / p).exists()]
    assert not weg, f"klantopdracht.md noemt bestanden die niet bestaan: {weg}"


def test_genoemde_routes_bestaan():
    gevonden = 0
    ontbreekt = []
    for c in CODE:
        m = re.fullmatch(r"(?:(GET|POST) )?(/[\w{}./-]*)", c.split("?")[0])
        if not m:
            continue
        methode, pad = (m.group(1) or "").lower(), m.group(2)
        gevonden += 1
        if methode:
            if (methode, pad) not in ROUTES:
                ontbreekt.append(c)
        elif not any(p == pad for _, p in ROUTES):
            ontbreekt.append(c)
    assert gevonden >= 15
    assert not ontbreekt, f"klantopdracht.md noemt onbekende routes: {ontbreekt}"


def test_genoemde_configsleutels_bestaan():
    sleutels = {c for c in CODE if re.fullmatch(r"[A-Z][A-Z0-9_]+", c)} - {"MANIFEST"}
    assert sleutels
    weg = [k for k in sleutels if not re.search(rf"\b{k}\s*=", CONFIG)]
    assert not weg, f"klantopdracht.md noemt onbekende config-sleutels: {weg}"


def test_genoemde_triggers_bestaan():
    triggers = {c for c in CODE if c.startswith("trg_")}
    weg = [t for t in triggers if f"TRIGGER {t}" not in SCHEMA]
    assert not weg, f"klantopdracht.md noemt onbekende triggers: {weg}"
