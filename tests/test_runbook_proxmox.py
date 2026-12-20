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

# i18n: de templates bevatten _t()/_th()-sleutels. 20-12: het draaiboek is Engels en citeert
# de Engelse UI; vul daarom de Engelse tekst in. Servermeldingen schrijft de code in het
# Nederlands (brontekst); hun vertaling staat in en.json onder 'w.<brontekst>'.
_NL = json.loads((ROOT / "web" / "locales" / "nl.json").read_text(encoding="utf-8"))
_EN = json.loads((ROOT / "web" / "locales" / "en.json").read_text(encoding="utf-8"))


def _en_tekst(html):
    return re.sub(r"\{\{ _th?\('([^']+)'[^}]*\) \}\}", lambda m: _EN[m.group(1)], html)


def _en(nl: str) -> str:
    """Engelse vertaling van een servermelding (sleutel 'w.<Nederlandse tekst>')."""
    return _EN["w." + nl]


DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
KOP = "## 17. Proxmox unreachable or snapshot failed"
SECTIE = DOC.split(KOP, 1)[-1].split("\n## ", 1)[0]
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")
DOELPAGINA = _en_tekst((ROOT / "web" / "templates" / "target.html").read_text(encoding="utf-8"))
DASHBOARD = _en_tekst((ROOT / "web" / "templates" / "index.html").read_text(encoding="utf-8"))


def test_sectie_en_inhoudstafel():
    assert KOP in DOC and "(#17-proxmox-unreachable-or-snapshot-failed)" in DOC


def test_meldingen_staan_in_de_code():
    px, rn = inspect.getsource(proxmox), inspect.getsource(runner)
    # De code schrijft de Nederlandse brontekst; het draaiboek citeert de Engelse vertaling.
    assert "GEBLOKKEERD: snapshot mislukt (" in rn
    assert _en("GEBLOKKEERD: snapshot mislukt ({v0})").startswith("BLOCKED: snapshot failed (")
    assert "BLOCKED: snapshot failed (" in SECTIE
    assert "Proxmox-token-bestand niet leesbaar" in px and "Proxmox token file not readable" in SECTIE
    assert "duurde te lang" in px and "Proxmox task … took too long" in SECTIE
    assert _en("Proxmox-taak {v0} duurde te lang (> {v1}s)").startswith("Proxmox task {v0} took too long")
    assert "Proxmox-taak eindigde met fout: " in px and "Proxmox task ended with an error: …" in SECTIE
    assert _en("Proxmox-taak eindigde met fout: {v0}") == "Proxmox task ended with an error: {v0}"
    assert runner.ROLLBACK_FOUT_REDEN.startswith("vorige rollback op dit doel mislukte")
    assert "previous rollback on this target failed" in SECTIE
    # Containerlog blijft Nederlands: het draaiboek citeert die regel letterlijk.
    assert "herstarten na rollback mislukt" in rn and "herstarten na rollback mislukt" in SECTIE
    assert "⚠ Rollback failed" in DOELPAGINA and "⚠ Rollback failed" in SECTIE
    assert "● unreachable" in DASHBOARD and "● unreachable" in SECTIE
    assert "● still present" in DOELPAGINA and "● still present" in SECTIE


def test_standaardwaarden():
    assert re.search(r'PROXMOX_TIMEOUT = _int\("PROXMOX_TIMEOUT", "30"\)', CONFIG)
    assert re.search(r'PROXMOX_TASK_TIMEOUT = _int\("PROXMOX_TASK_TIMEOUT", "120"\)', CONFIG)
    assert re.search(r'SNAPSHOT_PREFIX = os.environ.get\("SNAPSHOT_PREFIX", "preattack-"\)', CONFIG)
    assert "default 30 s per call" in SECTIE and "default 120 s" in SECTIE and "`preattack-`" in SECTIE
    assert proxmox._HEALTH_TTL == 60 and "at most once a minute" in SECTIE


def test_knoppen_en_acties_bestaan():
    assert ">Checked</button>" in DOELPAGINA and "**Checked**" in SECTIE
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
