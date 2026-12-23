# =============================================================================
# tests/test_ci_workflow.py  -  Vaste afspraken in de CI-workflow (H3)
# =============================================================================
# WAT:   tekstcontrole op de workflows:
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

import pytest
import yaml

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


WORKFLOWS = sorted((Path(__file__).resolve().parents[1] / ".github/workflows").glob("*.yml"))


def test_pr_workflows_zelfde_afspraken():
    """Zelfde triggers en groep overal; zware jobs niet voor een concept, geen job na sluiten."""
    zwaar = {"image", "plugin-image", "changes", "scanner-image", "codescan-image", "wireshark-image",
             "installer-linux", "installer-windows"}
    gezien = 0
    for pad in WORKFLOWS:
        wf = yaml.safe_load(pad.read_text())
        if "pull_request" not in wf[True]:
            continue
        gezien += 1
        assert wf[True]["pull_request"]["types"] == ["opened", "synchronize", "reopened", "ready_for_review", "closed"]
        assert wf["concurrency"]["group"] == "${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}"
        assert wf["concurrency"]["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
        for naam, job in wf["jobs"].items():
            assert job["if"].startswith("github.event.action != 'closed'"), naam
            assert ("!github.event.pull_request.draft" in job["if"]) is (naam in zwaar), naam
    assert gezien == 3


def test_elke_job_heeft_een_tijdslimiet():
    for pad in WORKFLOWS:
        for naam, job in yaml.safe_load(pad.read_text())["jobs"].items():
            assert 0 < job["timeout-minutes"] <= 60, (pad.name, naam)


def test_genegeerde_kwetsbaarheid_raakt_ons_niet():
    """CVE-2026-137940 zit in PIL.ImageMath. Wordt dat ooit gebruikt, dan moet de uitzondering
    in ci.yml weg. Meer dan deze ene uitzondering mag er niet bijkomen zonder nieuwe afweging."""
    import weasyprint
    assert re.findall(r"--ignore-vuln (\S+)", CI) == ["CVE-2026-137940"]
    mappen = [Path(__file__).resolve().parents[1] / "backend", Path(weasyprint.__file__).parent]
    for m in mappen:
        assert not [p for p in m.rglob("*.py") if "ImageMath" in p.read_text(encoding="utf-8", errors="replace")]


@pytest.mark.parametrize("pad", sorted((Path(__file__).resolve().parents[1] / ".github/workflows").glob("*.yml")), ids=lambda p: p.name)
def test_acties_op_vaste_commit(pad):
    """Een tag kan verschuiven; een commit-SHA niet. Dependabot werkt ze bij."""
    los = [u for u in re.findall(r"uses:\s*(\S+)", pad.read_text())
           if not u.startswith("./") and not re.search(r"@[0-9a-f]{40}$", u)]
    assert not los
