# =============================================================================
# tests/test_runbook_herstart.py  -  Draaiboek §14 klopt met de code (R10)
# =============================================================================
# WAT:   (1) §14 staat in de inhoudstafel en bestaat;
#        (2) de getallen en sleutels die §14 noemt (RUN_WATCHDOG_MIN 30,
#            SNAPSHOT_MAX_AGE_HOURS 24, SNAPSHOT_CLEANUP_ENABLED) bestaan met die
#            standaardwaarden;
#        (3) de geciteerde teksten (watchdog-reden, opruim-logregel, logboekactie)
#            komen echt uit de code; de opruiming beschermt snapshots van 'bezig'.
# WAAROM: na een herstart zijn de eerste 24 uur de enige kans om een half aangevallen
#        doel terug te rollen. Klopt het draaiboek niet meer met de code, dan faalt
#        deze test.
# =============================================================================
import inspect
import json
import re
from pathlib import Path

from backend import cleanup, watchdog

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
SECTIE = DOC.split("## 14. Restart in the middle of a run", 1)[-1]
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")

# 20-12: het draaiboek is Engels. Het citeert de meldingen zoals de Engelse UI ze toont;
# de code schrijft de Nederlandse brontekst, die via web/locales/en.json vertaald wordt.
_EN = json.loads((ROOT / "web" / "locales" / "en.json").read_text(encoding="utf-8"))


def _en(nl: str) -> str:
    """Engelse vertaling van een servermelding (sleutel 'w.<Nederlandse tekst>')."""
    return _EN["w." + nl]


def test_sectie_en_inhoudstafel():
    assert "## 14. Restart in the middle of a run" in DOC
    assert "(#14-restart-in-the-middle-of-a-run)" in DOC


def test_standaardwaarden():
    assert re.search(r'RUN_WATCHDOG_MIN = _int\("RUN_WATCHDOG_MIN", "30"\)', CONFIG)
    assert re.search(r'SNAPSHOT_MAX_AGE_HOURS = _int\("SNAPSHOT_MAX_AGE_HOURS", "24"\)', CONFIG)
    assert "SNAPSHOT_CLEANUP_ENABLED = _bool(" in CONFIG
    assert "(default 30)" in SECTIE and "(default 24)" in SECTIE


def test_teksten_komen_uit_de_code():
    wd, cl = inspect.getsource(watchdog), inspect.getsource(cleanup)
    assert "was NOT touched (not rolled back, not deleted); decide yourself." in SECTIE
    assert _en("Gekoppelde snapshot {v0} is NIET aangeraakt (niet teruggerold, niet verwijderd); beslis zelf.").endswith(
        "was NOT touched (not rolled back, not deleted); decide yourself.")
    assert "is NIET aangeraakt (niet teruggerold, niet verwijderd); beslis zelf" in wd
    assert "verlaten snapshot opgeruimd" in SECTIE and "verlaten snapshot opgeruimd" in cl
    assert "watchdog.afgebroken" in SECTIE and '"watchdog.afgebroken"' in wd
    assert "r.status = 'bezig'" in cl          # snapshot van een lopende run is beschermd
    assert "preattack-" in SECTIE
    assert "Aborted by watchdog" in SECTIE and "Afgebroken door watchdog" in wd
    assert _en("Afgebroken door watchdog: geen voortgang sinds {v0} (drempel {v1} min).").startswith("Aborted by watchdog")
    # de logboekacties die §14 noemt, bestaan in proxmox.py (<actie>.start/.einde)
    pm = (ROOT / "backend" / "proxmox.py").read_text(encoding="utf-8")
    for actie in ("proxmox.snapshot", "proxmox.rollback"):
        assert f'@_gelogd("{actie}")' in pm and f"`{actie}." in SECTIE
