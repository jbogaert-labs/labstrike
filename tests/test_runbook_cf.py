# =============================================================================
# tests/test_runbook_cf.py  -  Draaiboek §16 "ClusterForge onbereikbaar" klopt (T9)
# =============================================================================
# WAT:   (1) §16 staat in de inhoudstafel en bestaat;
#        (2) elke melding die §16 citeert, staat letterlijk in clusterforge.py;
#        (3) de standaardwaarden (interval 60, time-out 30) kloppen met config.py;
#        (4) de fail-safe-beweringen kloppen: nieuw doel in_scope FALSE, enkel
#            kloonwoorden worden wegwerp, productie verliest aanvalsrecht, een lege
#            inventaris markeert niets, verdwenen = enkel markeren;
#        (5) de knopnaam bestaat echt in het dashboard.
# WAAROM: bij een CF-storing volg je de pagina letterlijk. Noemt ze een melding die
#        de code niet (meer) geeft, of belooft ze fail-safe gedrag dat er niet is,
#        dan zoek je verkeerd of vertrouw je op een rem die ontbreekt.
# =============================================================================
import json
import inspect
import re
from pathlib import Path

from backend import clusterforge

ROOT = Path(__file__).resolve().parent.parent

# i18n: de templates bevatten _t()/_th()-sleutels; vul de Nederlandse tekst in zodat
# de runbook-labels (in het Nederlands) nog letterlijk te vergelijken zijn.
_NL = json.loads((ROOT / "web" / "locales" / "nl.json").read_text(encoding="utf-8"))


def _nl_tekst(html):
    return re.sub(r"\{\{ _th?\('([^']+)'[^}]*\) \}\}", lambda m: _NL[m.group(1)], html)


DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
KOP = "## 16. ClusterForge onbereikbaar of rare inventaris"
SECTIE = DOC.split(KOP, 1)[-1].split("\n## ", 1)[0]
CF = inspect.getsource(clusterforge)
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")


def test_sectie_en_inhoudstafel():
    assert KOP in DOC and "(#16-clusterforge-onbereikbaar-of-rare-inventaris)" in DOC


def test_meldingen_staan_in_de_code():
    for melding in ("geen sleutelbestand gevonden (token-file)", "CF-leestoken niet leesbaar: ",
                    "CF-inventaris gaf HTTP ", "CF-inventaris ophalen mislukt: ",
                    "geweigerd: CF levert nog geen node_type"):
        assert melding.strip() in SECTIE, melding
        assert melding in CF, melding


def test_standaardwaarden():
    assert re.search(r'CF_SYNC_INTERVAL_MIN = _int\("CF_SYNC_INTERVAL_MIN", "60"\)', CONFIG)
    assert re.search(r'CLUSTERFORGE_TIMEOUT = _int\("CLUSTERFORGE_TIMEOUT", "30"\)', CONFIG)
    assert "(standaard 60)" in SECTIE and "standaard 30 s" in SECTIE


def test_fail_safe_beweringen():
    sync = inspect.getsource(clusterforge.sync_targets_vanuit_cf)
    assert "FALSE, 'gesynct uit ClusterForge'" in sync  # nieuw doel buiten scope
    assert "markeer_verdwenen([d[\"ip\"] for d in doelen]) if doelen else 0" in sync
    assert "DELETE" not in inspect.getsource(clusterforge.markeer_verdwenen).upper()
    assert "template-clone" in clusterforge._CF_KLOON_WOORDEN and "_CF_KLOON_WOORDEN" in SECTIE


def test_doeltype_en_rechten_gedrag():
    # Gedrag, niet enkel tekst: productie/unknown/onbekend -> productie, zonder rechten.
    nodes = [
        {"ip": "10.0.0.1", "node_type": "template-clone", "pentest_allowed": True, "rollback_allowed": True},
        {"ip": "10.0.0.2", "node_type": "production", "pentest_allowed": True, "rollback_allowed": True},
        {"ip": "10.0.0.3", "node_type": "unknown", "pentest_allowed": True},
        {"ip": "10.0.0.4", "pentest_allowed": "misschien"},
    ]
    uit = {d["ip"]: d for d in clusterforge.normaliseer_inventory({"ok": True, "items": nodes})}
    assert uit["10.0.0.1"]["doeltype"] == "wegwerp" and uit["10.0.0.1"]["pentest_allowed"] is True
    for ip in ("10.0.0.2", "10.0.0.3", "10.0.0.4"):
        assert uit[ip]["doeltype"] == "productie"
        assert uit[ip]["pentest_allowed"] is False and uit[ip]["rollback_allowed"] is False


def test_knop_bestaat():
    html = _nl_tekst((ROOT / "web" / "templates" / "index.html").read_text(encoding="utf-8"))
    assert "⟳ Sync uit ClusterForge" in html and "**⟳ Sync uit ClusterForge**" in SECTIE
