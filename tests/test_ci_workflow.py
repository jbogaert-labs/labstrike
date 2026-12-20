# =============================================================================
# tests/test_ci_workflow.py  -  Vaste afspraken in de CI-workflow (H3)
# =============================================================================
# WAT:   tekstcontrole op .github/workflows/ci.yml (geen YAML-bibliotheek nodig):
#        (1) per PR maar één run tegelijk, oudere runs van dezelfde PR worden
#            geannuleerd, maar een push op main nooit;
#        (2) de workflow bouwt of start nooit de attacker-image en heeft enkel
#            leesrechten;
#        (3) de DB-tests staan aan (ORCH_TEST_DB=1) en de dekkingsgrens komt uit
#            .coveragerc, niet uit een lagere waarde in de workflow.
# WAAROM: een stille wijziging aan de workflow (bv. cancel ook op main, of een
#        build van de aanvalscontainer op een GitHub-runner) valt anders pas op
#        als het misgaat.
# =============================================================================
import re
from pathlib import Path

CI = (Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text()


def test_een_run_per_pr_en_nooit_annuleren_op_main():
    blok = re.search(r"^concurrency:\n((?:  .*\n)+)", CI, re.M)
    assert blok, "concurrency-blok ontbreekt"
    tekst = blok.group(1)
    assert "github.event.pull_request.number || github.ref" in tekst
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in tekst


def test_geen_attacker_en_enkel_lezen():
    regels = [r for r in CI.splitlines() if not r.lstrip().startswith("#")]
    code = "\n".join(regels)
    assert "Dockerfile.attacker" not in code and "attacker" not in code.lower()
    assert re.search(r"^permissions:\n  contents: read\n", CI, re.M)


def test_db_tests_aan_en_geen_eigen_dekkingsgrens():
    assert 'ORCH_TEST_DB: "1"' in CI
    # De totale grens staat in .coveragerc; de workflow mag ze niet overschrijven.
    assert "--cov-fail-under" not in CI
