# =============================================================================
# tests/test_schema_laden.py  -  Loading db/schema.sql next to a running app
# =============================================================================
# WHAT:  no DROP TRIGGER in the schema; two loads at once on an empty and on an existing
#        database; a load while a table is in use lets go and tries again; unchanged CHECK
#        constraints are left alone; another error stops at once.
# WHY:   between DROP TRIGGER and CREATE TRIGGER the database accepted a destructive run
#        without a snapshot, and a waiting ALTER TABLE made every other query wait too.
# =============================================================================
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = (ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
DB = "schema_test"


def _code(sql):
    return "\n".join(r.split("--")[0] for r in sql.splitlines())


def test_nooit_een_moment_zonder_trigger():
    code = _code(SCHEMA)
    assert "DROP TRIGGER" not in code
    assert not re.search(r"^CREATE TRIGGER", code, re.M)
    assert "CREATE OR REPLACE TRIGGER trg_snapshot_required" in code


def test_slot_als_eerste_en_laatste():
    stappen = [s.strip() for s in _code(SCHEMA).split(";") if s.strip()]
    assert "pg_advisory_lock(" in stappen[0] and "pg_advisory_unlock(" in stappen[-1]


@pytest.fixture
def pg():
    if os.environ.get("ORCH_TEST_DB") != "1" or not shutil.which("psql"):
        pytest.skip("zet ORCH_TEST_DB=1 + DB-env, met de postgres-client")
    env = {**os.environ, "PGHOST": os.environ.get("DB_HOST", "localhost"), "PGPORT": os.environ.get("DB_PORT", "5432"),
           "PGUSER": os.environ["POSTGRES_USER"], "PGPASSWORD": os.environ["POSTGRES_PASSWORD"],
           "POSTGRES_DB": DB, "SQL_PAUZE": "0.2"}
    # The function from deploy/gedeeld.sh, with 'docker compose exec -T db' run here.
    laad = ('log() { echo "$*" >&2; }; nep() { shift 3; "$@"; }; COMPOSE=nep; '
            f'source "{ROOT}/deploy/gedeeld.sh"; laad_sql "$1"')

    class Pg:
        @staticmethod
        def start(pad=ROOT / "db" / "schema.sql"):
            return subprocess.Popen(["bash", "-c", laad, "x", str(pad)], env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True)

        @staticmethod
        def sql(tekst, db=DB):
            return subprocess.run(["psql", "-v", "ON_ERROR_STOP=1", "-tAq", "-d", db, "-c", tekst], env=env,
                                  capture_output=True, text=True, check=True).stdout.strip()

        @staticmethod
        def houd_vast(seconden):
            return subprocess.Popen(["psql", "-q", "-d", DB, "-c", "BEGIN", "-c", "SELECT count(*) FROM attack_runs",
                                     "-c", f"SELECT pg_sleep({seconden})", "-c", "COMMIT"], env=env,
                                    stdout=subprocess.DEVNULL)
    p = Pg()
    p.sql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)", "template1")
    p.sql(f"CREATE DATABASE {DB}", "template1")
    yield p
    p.sql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)", "template1")


def _klaar(proces):
    _, err = proces.communicate(timeout=60)
    assert proces.returncode == 0, err
    return err


def test_twee_ladingen_tegelijk(pg):
    for _ronde in range(4):              # 1 = empty database, then an existing schema
        for proces in [pg.start(), pg.start(), pg.start()]:
            _klaar(proces)


def test_tabel_in_gebruik_loslaten_en_opnieuw(pg):
    _klaar(pg.start())
    vast = pg.houd_vast(7)
    time.sleep(0.5)
    laden = pg.start()
    time.sleep(1)
    begin = time.monotonic()
    pg.sql("SELECT id FROM attack_runs LIMIT 1")     # waits behind the schema, 5 s at most
    assert time.monotonic() - begin < 5.5
    assert "straks opnieuw" in _klaar(laden)
    vast.wait(timeout=20)


def test_andere_fout_stopt_meteen(pg, tmp_path):
    (tmp_path / "fout.sql").write_text("SELECT bestaat_niet;")
    proces = pg.start(tmp_path / "fout.sql")
    _, err = proces.communicate(timeout=20)
    assert proces.returncode == 1 and "FOUT bij laden" in err and "straks opnieuw" not in err


def test_checks_blijven_staan_en_oude_wordt_vervangen(pg):
    _klaar(pg.start())
    vraag = "SELECT oid FROM pg_constraint WHERE conname = 'webpentest_runs_profiel_check'"
    eerst = pg.sql(vraag)
    _klaar(pg.start())
    assert pg.sql(vraag) == eerst
    pg.sql("ALTER TABLE webpentest_runs DROP CONSTRAINT webpentest_runs_profiel_check, "
           "ADD CONSTRAINT webpentest_runs_profiel_check CHECK (profiel IN ('licht', 'zwaar'))")
    _klaar(pg.start())
    assert "diep" in pg.sql("SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                            "WHERE conname = 'webpentest_runs_profiel_check'")
