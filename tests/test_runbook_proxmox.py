# =============================================================================
# tests/test_runbook_proxmox.py  -  Draaiboek §17 "Proxmox onbereikbaar" klopt (U4)
# =============================================================================
# WAT:   (1) §17 staat in de inhoudstafel en bestaat;
#        (2) elke melding die §17 citeert, staat letterlijk in de code
#            (runner.py, proxmox.py, de doelpagina);
#        (3) de standaardwaarden (30 s per call, 120 s per taak, prefix preattack-)
#            en de health-TTL van 60 s kloppen;
#        (4) de knop- en actienamen (Nagekeken, doel.rollback_nagekeken,
#            /proxmox/test) bestaan echt;
#        (5) de watchdog raakt de snapshot echt niet aan.
# WAAROM: bij een mislukte rollback volg je deze pagina terwijl een doel half
#        aangevallen staat. Een melding of knop die niet (meer) bestaat, kost dan
#        tijd op het slechtste moment.
# =============================================================================
import json
import inspect
import re
from pathlib import Path

from backend import main, proxmox, runner, watchdog

ROOT = Path(__file__).resolve().parent.parent

# i18n: de templates bevatten _t()/_th()-sleutels; vul de Nederlandse tekst in zodat
# de runbook-labels (in het Nederlands) nog letterlijk te vergelijken zijn.
_NL = json.loads((ROOT / "web" / "locales" / "nl.json").read_text(encoding="utf-8"))


def _nl_tekst(html):
    return re.sub(r"\{\{ _th?\('([^']+)'[^}]*\) \}\}", lambda m: _NL[m.group(1)], html)


DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
KOP = "## 17. Proxmox onbereikbaar of snapshot mislukt"
SECTIE = DOC.split(KOP, 1)[-1].split("\n## ", 1)[0]
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")
DOELPAGINA = _nl_tekst((ROOT / "web" / "templates" / "target.html").read_text(encoding="utf-8"))
DASHBOARD = _nl_tekst((ROOT / "web" / "templates" / "index.html").read_text(encoding="utf-8"))


def test_sectie_en_inhoudstafel():
    assert KOP in DOC and "(#17-proxmox-onbereikbaar-of-snapshot-mislukt)" in DOC


def test_meldingen_staan_in_de_code():
    px, rn = inspect.getsource(proxmox), inspect.getsource(runner)
    assert "GEBLOKKEERD: snapshot mislukt (" in rn and "GEBLOKKEERD: snapshot mislukt (" in SECTIE
    assert "Proxmox-token-bestand niet leesbaar" in px and "Proxmox-token-bestand niet leesbaar" in SECTIE
    assert "duurde te lang" in px and "Proxmox-taak … duurde te lang" in SECTIE
    assert "Proxmox-taak eindigde met fout: " in px and "Proxmox-taak eindigde met fout: …" in SECTIE
    assert runner.ROLLBACK_FOUT_REDEN.startswith("vorige rollback op dit doel mislukte")
    assert "vorige rollback op dit doel mislukte" in SECTIE
    assert "herstarten na rollback mislukt" in rn and "herstarten na rollback mislukt" in SECTIE
    assert "⚠ Rollback mislukt" in DOELPAGINA and "⚠ Rollback mislukt" in SECTIE
    assert "● onbereikbaar" in DASHBOARD and "● onbereikbaar" in SECTIE
    assert "● staat nog" in DOELPAGINA and "● staat nog" in SECTIE


def test_standaardwaarden():
    assert re.search(r'PROXMOX_TIMEOUT = _int\("PROXMOX_TIMEOUT", "30"\)', CONFIG)
    assert re.search(r'PROXMOX_TASK_TIMEOUT = _int\("PROXMOX_TASK_TIMEOUT", "120"\)', CONFIG)
    assert re.search(r'SNAPSHOT_PREFIX = os.environ.get\("SNAPSHOT_PREFIX", "preattack-"\)', CONFIG)
    assert "standaard 30 s per call" in SECTIE and "standaard 120 s" in SECTIE and "`preattack-`" in SECTIE
    assert proxmox._HEALTH_TTL == 60 and "hooguit elke minuut" in SECTIE


def test_knoppen_en_acties_bestaan():
    assert ">Nagekeken</button>" in DOELPAGINA and "**Nagekeken**" in SECTIE
    assert "doel.rollback_nagekeken" in inspect.getsource(main.rollback_nagekeken)
    assert "`doel.rollback_nagekeken`" in SECTIE
    paden = {getattr(r, "path", "") for r in main.app.routes}
    assert "/proxmox/test" in paden and "/targets/{target_id}/rollback_nagekeken" in paden
    for actie in ("proxmox.snapshot.start", "proxmox.snapshot.einde"):
        assert actie in SECTIE
    assert '"proxmox.snapshot"' in inspect.getsource(proxmox)


def test_watchdog_raakt_snapshot_niet_aan():
    bron = inspect.getsource(watchdog)
    assert "NIET aangeraakt" in bron
    assert "rollback_snapshot" not in bron and "delete_snapshot" not in bron
