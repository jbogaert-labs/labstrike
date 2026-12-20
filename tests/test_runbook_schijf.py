# =============================================================================
# tests/test_runbook_schijf.py  -  Draaiboek §15 "Schijf vol" klopt met de code (S10)
# =============================================================================
# WAT:   (1) §15 staat in de inhoudstafel en bestaat;
#        (2) wat §15 beweert, klopt: RESULTS_BEWAAR_DAGEN standaard 180, opruimen
#            enkel *.log/*.xml, /health is een SELECT 1, aanval-commando en Proxmox
#            loggen streng, de DB weigert DELETE/TRUNCATE op action_log, het
#            database-volume heet pgdata, toestemmingsdocumenten staan onder
#            results/opdrachten/;
#        (3) geen gevaarlijk opruimcommando als advies: 'docker volume prune' en
#            '--volumes' komen enkel voor onder "nooit".
# WAAROM: bij een volle schijf om 23:00 volg je de pagina letterlijk. Wist een
#        advies het verkeerde (pgdata), dan zijn bevindingen en logboek weg.
# =============================================================================
import inspect
import re
from pathlib import Path

from backend import engine, gezondheid, opruimen, proxmox

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
SECTIE = DOC.split("## 15. Schijf vol", 1)[-1]
CONFIG = (ROOT / "backend" / "config.py").read_text(encoding="utf-8")


def test_sectie_en_inhoudstafel():
    assert "## 15. Schijf vol" in DOC and "(#15-schijf-vol)" in DOC


def test_beweringen_kloppen_met_de_code():
    assert re.search(r'RESULTS_BEWAAR_DAGEN = max\(0, _int\("RESULTS_BEWAAR_DAGEN", "180"\)\)',
                     CONFIG)
    assert "(standaard 180)" in SECTIE
    assert opruimen._EXT == (".log", ".xml") and "`*.log`/`*.xml`" in SECTIE
    assert 'db.query("SELECT 1 AS ok")' in inspect.getsource(gezondheid.toestand)
    assert "streng=True" in inspect.getsource(engine) and "streng=True" in inspect.getsource(proxmox)
    schema = (ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    assert "BEFORE TRUNCATE ON action_log" in schema and "BEFORE UPDATE OR DELETE ON action_log" in schema
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "pgdata:/var/lib/postgresql/data" in compose and "`pgdata`" in SECTIE
    assert "RESULTS_DIR/opdrachten/" in inspect.getsource(__import__("backend.engagements").engagements)
    assert "BEWAAR=\"${BACKUP_BEWAAR_DAGEN:-14}\"" in (ROOT / "deploy" / "db-backup.sh").read_text()


def test_gevaarlijke_commandos_enkel_onder_nooit():
    veilig, nooit = SECTIE.split("**Wat je nooit wist:**", 1)
    for gevaarlijk in ("docker volume prune", "--volumes", "image prune -a", "rm -rf"):
        assert gevaarlijk not in veilig, gevaarlijk
    assert "docker volume prune" in nooit and "--volumes" in nooit
