<!--
WHAT:  How to run the orchestrator's tests locally: without a database, with a throw-away
       database, the browser smoke test and the coverage measurement. Plus the rules for
       new tests.
WHY:   CI (.github/workflows/ci.yml) does all of this, but anyone changing something
       locally must be able to repeat the same steps without reading the workflow.
-->
# Running the tests

Everything here runs **locally or in CI**, never on a production host and never against
the real database. No test starts a real attack: the attack container, Proxmox,
ClusterForge, Ollama, ntfy, NVD and FIRST are all simulated.

## 1. Quick, without a database

```bash
pip install -r backend/requirements.txt pytest pytest-cov ruff
ruff check --select F backend tests scripts     # real errors only
python scripts/configref.py --controle          # is docs/configuratie.md still up to date?
python scripts/detectieregels.py --controle     # is docs/detectieregels.md still up to date?
for f in deploy/*.sh; do bash -n "$f"; done      # shell scripts are syntactically valid
bash scripts/publiek-scan.sh                    # no secrets, internal IPs or host names
python -m pytest -q tests backend/tests
```

Without a database the database tests are **skipped** (they show up as `skipped` in the
summary). What remains: the gate logic, parsers, redaction and clients with fake APIs.

## 2. Complete, with a throw-away database

The database tests write to the database (targets, runs, engagements, the action log).
So **always use an empty database that you throw away afterwards**, never a real one.

```bash
# PostgreSQL 16, empty database 'orch_test'
createdb orch_test
for f in db/schema.sql db/seed.sql db/seed_web.sql db/seed_hardening.sql; do
  psql -v ON_ERROR_STOP=1 -q -d orch_test -f "$f"
done

export DB_HOST=localhost DB_PORT=5432 POSTGRES_DB=orch_test POSTGRES_USER=… POSTGRES_PASSWORD=…
export ORCH_TEST_DB=1                       # switches the database tests on
export RESULTS_DIR=/tmp/orch-results        # writable folder for raw output
export SCHEDULER_ENABLED=false AI_SWEEP_INTERVAL_MIN=0 CVE_ENRICH_ENABLED=false
python -m pytest -q tests backend/tests
```

Set the password only in your own shell, never in a file in the repository.

The seeds are required: `tests/test_catalogus.py` checks the exploit catalogue and fails
when the seeds are not loaded.

A second run on the same database is allowed, but some tests expect a fresh state. If a
test is red and you are unsure why, create a new database.

## 3. Browser smoke test

Starts the app in a real Chromium and checks that the pages load, the JavaScript works and
the Content Security Policy blocks nothing.

```bash
pip install playwright
python -m playwright install chromium       # or PW_CHROMIUM=/path/to/chromium
ORCH_UI_TEST=1 ORCH_TEST_DB=1 python -m pytest -q tests/ui
```

## 4. Coverage

```bash
python -m pytest -q --cov --cov-report=term tests backend/tests
```

- The lower limit for the whole code base is in `.coveragerc` (`fail_under`). Below it the
  run fails. Raising it is fine; lowering it to let a pull request through is not.
- On a pull request CI also requires that **80 %** of the changed lines are covered by
  tests (`diff-cover`).

## 5. Rules for new tests

- **Header with WHAT and WHY**, like every file in this project.
- **Database tests** get a `skipif` on `ORCH_TEST_DB != "1"`. Use your own, unique IP
  addresses in `10.0.250.0/24` (see the existing tests: each file has its own addresses), so
  tests do not interfere with each other. Only use example ranges (`10.0.0.0/16`,
  `10.20.30.0/24`) and `example.org`/`example.com`: the leak scan rejects anything else.
- **Put back what you change.** If you activate an engagement, make the same engagement
  active again after the test as before (see the fixtures in
  `tests/test_opdrachten_web.py`). Never leave a run on *running*.
- **No network.** HTTP clients get an `httpx.MockTransport` (and `trust_env=False` where
  the client is built by the code itself); the engine gets a fake container.
- **Mutation check.** For a test of a gate or of redaction: break the code for a moment and
  check that the test fails. A gate test that never fails proves nothing.
- **Never** skip or disable a test to get CI green.
