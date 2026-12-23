# =============================================================================
# tests/test_db_restore.py  -  Back up and restore for real, on a throwaway PostgreSQL
# =============================================================================
# WHAT:  deploy/db-backup.sh and deploy/db-restore.sh with a fake 'docker compose' that runs
#        the commands of the db container here, against the real schema: files next to the
#        dump, the weekly test restore, a restore over a newer schema, and the failures.
# WHY:   the other backup tests use a fake pg_restore. Only a real restore shows whether
#        rows, triggers and the action log chain come back.
# =============================================================================
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DB = "herstel_test"

NEP = r"""#!/bin/bash
# fake 'docker compose': db commands run here, the app container is $TMPD/app
[ "$1" = compose ] && shift
echo "$*" >> "$TMPD/calls"
case "$1" in
  config) echo db; echo orchestrator ;;
  exec) shift 2; dienst=$1; shift
    if [ "$dienst" = orchestrator ]; then
      [ -e "$TMPD/app_weg" ] && exit 1
      exec sh -c "${3//\/app/$TMPD/app}"
    fi
    exec "$@" ;;
esac
exit 0
"""


def test_zelfde_stappen_als_de_zelfupdate():
    def functie(naam):
        t = (ROOT / "deploy" / naam).read_text()
        return t.split("db_terugzetten() {")[1].split("\n}\n")[0].split("de db-container\n")[1]
    assert functie("db-restore.sh").replace("$DUMP", "$BDIR/db.dump") == functie("self-update.sh")


def test_docs_wijzen_naar_het_script():
    for doc in ("backup.md", "backup.nl.md", "runbook.md"):
        t = (ROOT / "docs" / doc).read_text()
        assert "db-restore.sh backup/" in t and "--clean --if-exists" not in t, doc


@pytest.fixture
def box(tmp_path):
    if os.environ.get("ORCH_TEST_DB") != "1" or not shutil.which("pg_restore"):
        pytest.skip("zet ORCH_TEST_DB=1 + DB-env, met de postgres-client")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "docker").write_text(NEP)
    (tmp_path / "bin" / "docker").chmod(0o755)
    stack = tmp_path / "stack"
    (stack / "deploy").mkdir(parents=True)
    shutil.copytree(ROOT / "db", stack / "db")
    (stack / "docker-compose.yml").write_text("services: {}\n")
    for naam in ("db-backup.sh", "db-restore.sh", "gedeeld.sh"):
        shutil.copy(ROOT / "deploy" / naam, stack / "deploy" / naam)
    app = tmp_path / "app"
    for pad in ("results/opdrachten/1/toestemming.pdf", "results/r1.log", "results/sleutel/geheim_sleutel",
                "config/config.env", "config/geheim_sleutel"):
        (app / pad).parent.mkdir(parents=True, exist_ok=True)
        (app / pad).write_text("x")
    env = {**os.environ, "PGHOST": os.environ.get("DB_HOST", "localhost"), "PGPORT": os.environ.get("DB_PORT", "5432"),
           "PGPASSWORD": os.environ["POSTGRES_PASSWORD"], "POSTGRES_DB": DB, "TMPD": str(tmp_path), "YES": "1",
           "BACKUP_LOG_FILE": str(tmp_path / "log"), "BACKUP_LOCK_FILE": str(tmp_path / "slot"),
           "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    env.pop("STACK_DIR", None)

    class Box:
        pad, map = tmp_path, stack / "backup"

        @staticmethod
        def sql(tekst, db=DB):
            return subprocess.run(["psql", "-v", "ON_ERROR_STOP=1", "-tAq", "-U", env["POSTGRES_USER"], "-d", db, "-c", tekst],
                                  env=env, capture_output=True, text=True, check=True).stdout.strip()

        @staticmethod
        def draai(naam, *args, **extra):
            return subprocess.run(["bash", str(stack / "deploy" / naam), *args], capture_output=True, text=True,
                                  timeout=90, stdin=subprocess.DEVNULL, env={**env, "STACK_DIR": str(stack), **extra})

        def stand(self):
            """Everything a restore must bring back."""
            return self.sql("""SELECT (SELECT string_agg(hostname || in_scope, ',' ORDER BY id) FROM targets),
                (SELECT count(*) FROM exploit_catalog), (SELECT string_agg(hash, ',' ORDER BY id) FROM action_log),
                (SELECT string_agg(tgname, ',' ORDER BY tgname) FROM pg_trigger WHERE NOT tgisinternal)""")

    b = Box()
    b.sql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)", "template1")
    b.sql(f"CREATE DATABASE {DB}", "template1")
    for f in ("schema", "seed", "seed_web", "seed_hardening"):
        subprocess.run(["psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", env["POSTGRES_USER"], "-d", DB, "-f",
                        str(ROOT / "db" / f"{f}.sql")], env=env, capture_output=True, check=True)
    b.sql("INSERT INTO targets (ip, hostname, in_scope) VALUES ('10.0.0.1', 'oud', FALSE)")
    b.sql("INSERT INTO action_log (actor, actie) SELECT 'test', 'x' || g FROM generate_series(1, 20) g")
    yield b
    b.sql(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)", "template1")


def test_backup_met_bestanden_en_proefinlezing(box):
    r = box.draai("db-backup.sh")
    assert r.returncode == 0, r.stderr
    assert "proefinlezing ok" in r.stderr
    (tgz,) = box.map.glob("bestanden-*.tgz")
    assert tgz.stat().st_mode & 0o777 == 0o600
    with tarfile.open(tgz) as t:
        namen = set(t.getnames())
    assert {"results/opdrachten/1/toestemming.pdf", "config/config.env"} <= namen
    assert not [n for n in namen if "sleutel" in n or n.endswith(".log")]
    assert box.sql("SELECT gewijzigd_op > now() - interval '1 minute' FROM app_instellingen "
                   "WHERE sleutel = 'laatste_backup'") == "t"
    assert box.sql("SELECT count(*) FROM pg_database WHERE datname LIKE 'herstel_test_%'") == "0"
    assert "proefinlezing" not in box.draai("db-backup.sh").stderr      # once a week


def test_backup_zonder_app_bewaart_de_database_en_meldt_een_fout(box):
    (box.pad / "app_weg").touch()
    r = box.draai("db-backup.sh")
    assert r.returncode == 1 and "niet bewaard" in r.stderr
    assert list(box.map.glob("orchestrator-*.dump")) and not list(box.map.glob("bestanden-*"))
    assert box.sql("SELECT count(*) FROM app_instellingen WHERE sleutel = 'laatste_backup'") == "0"


def test_terugzetten_over_een_nieuwer_schema(box):
    voor = box.stand()
    assert box.draai("db-backup.sh").returncode == 0
    (dump,) = box.map.glob("orchestrator-*.dump")
    box.sql("CREATE TABLE nieuw (t int REFERENCES targets(id)); UPDATE targets SET hostname = 'nieuw', in_scope = TRUE")
    box.sql("INSERT INTO action_log (actor, actie) VALUES ('test', 'later')")
    kapot = box.map / "kapot.dump"
    kapot.write_bytes(dump.read_bytes()[:3000])
    r = box.draai("db-restore.sh", str(kapot))
    assert r.returncode != 0 and box.sql("SELECT hostname FROM targets") == "nieuw"

    r = box.draai("db-restore.sh", str(dump))
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.stand() == voor and box.sql("SELECT to_regclass('nieuw') IS NULL") == "t"
    assert list(box.map.glob("before-restore-*.dump"))
    calls = (box.pad / "calls").read_text()
    assert calls.index("stop orchestrator") < calls.rindex("up -d orchestrator")


def test_terugzetten_vraagt_bevestiging(box):
    assert box.draai("db-backup.sh").returncode == 0
    (dump,) = box.map.glob("orchestrator-*.dump")
    r = box.draai("db-restore.sh", str(dump), YES="")
    assert r.returncode != 0 and "nothing changed" in r.stderr
    assert "stop orchestrator" not in (box.pad / "calls").read_text()
    assert box.draai("db-restore.sh", "weg.dump").returncode != 0
