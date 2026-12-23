# =============================================================================
# tests/test_db_backup.py  -  deploy/db-backup.sh met nep-docker
# =============================================================================
# WAT:   het echte script met een nep-'docker compose' (pg_dump schrijft een
#        nep-dump, pg_restore --list keurt die goed of af): een geslaagde back-up
#        (600, map 700), een onleesbare dump, een pg_dump die halverwege faalt
#        (bugfix: liet een half .tmp-bestand achter), de bewaartermijn (enkel eigen
#        oude dumps, nooit andere bestanden), een niet-numerieke termijn (bugfix:
#        'find' faalde ná de dump) en het slot.
# WAAROM: de back-up is het dossier (bevindingen, actielogboek, opdrachten). Een
#        stil falende back-up merk je pas als je hem nodig hebt.
# =============================================================================
import fcntl
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "db-backup.sh"
pytestmark = pytest.mark.skipif(not shutil.which("flock"), reason="flock nodig")

NEP_DOCKER = r"""#!/bin/bash
# nep 'docker compose exec -T db ...'
case "$*" in
  *pg_dump*)
    if [ -e "$TMPD/dump_faalt" ]; then printf 'PGDMP-half'; exit 1; fi
    if [ -e "$TMPD/dump_kapot" ]; then printf 'rommel'; exit 0; fi
    printf 'PGDMP-goed'; exit 0 ;;
  *pg_restore*)
    if [[ "$*" == *_proef* ]]; then cat >/dev/null; [ -e "$TMPD/proef_faalt" ] && exit 1; exit 0; fi
    inhoud=$(cat); [[ "$inhoud" == PGDMP-goed* ]] && exit 0 || exit 1 ;;
  *" orchestrator "*)
    mkdir -p "$TMPD/app/results"; tar -czf - -C "$TMPD/app" results; exit 0 ;;
esac
exit 0
"""


@pytest.fixture
def box(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "docker").write_text(NEP_DOCKER)
    (tmp_path / "bin" / "docker").chmod(0o755)
    (tmp_path / "stack").mkdir()
    return tmp_path


def _draai(box, **env):
    omgeving = {**os.environ, "STACK_DIR": str(box / "stack"), "BACKUP_DIR": str(box / "backup"),
                "BACKUP_LOG_FILE": str(box / "backup.log"), "BACKUP_LOCK_FILE": str(box / "lock"),
                "TMPD": str(box), "PATH": f"{box / 'bin'}:{os.environ['PATH']}", **env}
    r = subprocess.run(["bash", str(SCRIPT)], env=omgeving, capture_output=True, text=True, timeout=30)
    return r.returncode, r.stderr


def _bestanden(box):
    d = box / "backup"
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


def test_geslaagde_backup(box):
    code, err = _draai(box)
    assert code == 0 and "back-up ok" in err
    _merk, bestanden, dump = _bestanden(box)
    assert dump.startswith("orchestrator-") and dump.endswith(".dump")
    assert bestanden.startswith("bestanden-") and bestanden.endswith(".tgz")
    p = box / "backup" / dump
    assert p.read_text() == "PGDMP-goed"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE((box / "backup").stat().st_mode) == 0o700


def test_onleesbare_dump_laat_niets_achter(box):
    (box / "dump_kapot").touch()
    code, err = _draai(box)
    assert code == 1 and "dump onleesbaar" in err and _bestanden(box) == []


def test_mislukte_pg_dump_laat_geen_half_bestand(box):
    (box / "dump_faalt").touch()
    code, err = _draai(box)
    assert code != 0 and "FOUT" in err
    assert _bestanden(box) == []                     # vroeger: orchestrator-….dump.tmp


def test_bewaartermijn(box):
    d = box / "backup"
    d.mkdir()
    oud = time.time() - 20 * 86400
    for naam in ("orchestrator-2026-11-01_0300.dump", "orchestrator-2026-11-01_0300.dump.tmp",
                 "iets-anders.dump", "orchestrator-notities.txt"):
        (d / naam).write_text("x")
        os.utime(d / naam, (oud, oud))
    (d / "orchestrator-2026-11-25_0300.dump").write_text("recent")   # jonger dan 14 dagen
    code, err = _draai(box)
    assert code == 0 and "1 back-up(s) ouder dan 14 dagen verwijderd" in err
    over = _bestanden(box)
    assert "orchestrator-2026-11-01_0300.dump" not in over
    assert "orchestrator-2026-11-01_0300.dump.tmp" not in over        # oude halve rest weg
    for blijft in ("iets-anders.dump", "orchestrator-notities.txt", "orchestrator-2026-11-25_0300.dump"):
        assert blijft in over
    assert len([n for n in over if n.endswith(".dump") and n.startswith("orchestrator-")]) == 2


def test_mislukte_proefinlezing_is_een_fout(box):
    (box / "proef_faalt").touch()
    code, err = _draai(box)
    assert code == 1 and "proefinlezing mislukt" in err
    assert any(n.endswith(".dump") for n in _bestanden(box))         # the backup itself stays


def test_niet_numerieke_termijn(box):
    code, err = _draai(box, BACKUP_BEWAAR_DAGEN="twee weken")
    assert code == 0 and "geen getal; 14 gebruikt" in err and "klaar." in err


def test_slot(box):
    with open(box / "lock", "w") as slot:
        fcntl.flock(slot, fcntl.LOCK_EX)
        code, err = _draai(box)
    assert code == 0 and "draait nog" in err and _bestanden(box) == []


@pytest.mark.parametrize("map_", ["", "deploy"])
def test_zonder_stack_dir_vindt_het_script_zijn_map(box, map_):
    """One-line install: the script is next to compose.yaml. Source stack: in deploy/."""
    stack = box / "stack"
    if map_:
        (stack / "docker-compose.yml").write_text("services: {}\n")
    (stack / map_).mkdir(exist_ok=True)
    script = shutil.copy(SCRIPT, stack / map_ / "db-backup.sh")
    omgeving = {**os.environ, "BACKUP_LOG_FILE": str(box / "backup.log"), "TMPD": str(box),
                "BACKUP_LOCK_FILE": str(box / "lock"), "PATH": f"{box / 'bin'}:{os.environ['PATH']}"}
    omgeving.pop("STACK_DIR", None)
    omgeving.pop("BACKUP_DIR", None)
    r = subprocess.run(["bash", str(script)], env=omgeving, cwd="/", capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert list((stack / "backup").glob("orchestrator-*.dump"))
