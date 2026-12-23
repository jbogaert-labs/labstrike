#!/usr/bin/env bash
# =============================================================================
# deploy/db-restore.sh  -  Put a database backup back
# =============================================================================
# WHAT:  db-restore.sh backup/orchestrator-<date>.dump
#        1. checks the dump; 2. saves the current database to
#        backup/before-restore-<time>.dump; 3. stops the app; 4. reads the dump into a
#        second, empty database and swaps it in only when that worked completely;
#        5. loads the current schema, so columns added after the backup come back;
#        6. starts the app again.
# WHY:   'pg_restore --clean' over the live database stops at nothing: a table the backup
#        does not know blocks replacing the tables it refers to. The result was a mix of
#        old and new data, for example a target that stayed in scope.
# SAFE:  a failure before the swap changes nothing. Files (config/, results/) are not
#        touched: see docs/backup.md.
# Works for the one-line install and for the stack from source. Options in the environment:
#        STACK_DIR (default: the folder above this script, or its own folder), BACKUP_DIR,
#        COMPOSE, YES=1 (do not ask).
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${STACK_DIR:-}" ]]; then
    STACK_DIR="$HERE"
    [[ -f "$HERE/../docker-compose.yml" ]] && STACK_DIR="$(cd "$HERE/.." && pwd)"
fi
BACKUP_DIR="${BACKUP_DIR:-$STACK_DIR/backup}"
COMPOSE="${COMPOSE:-docker compose}"

say()  { printf '==> %s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 1 ]] || fail "usage: $(basename "$0") <file.dump>"
[[ -f "$1" ]] || fail "no such file: $1"
DUMP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
cd "$STACK_DIR"
umask 077

$COMPOSE exec -T db pg_restore --list < "$DUMP" >/dev/null 2>&1 || fail "$DUMP is not a readable database backup."

if [[ "${YES:-}" != 1 ]]; then
    printf 'This replaces the whole database with %s.\nType yes to continue: ' "$(basename "$DUMP")"
    read -r answer || answer=""
    [[ "$answer" == yes ]] || fail "stopped, nothing changed."
fi

mkdir -p "$BACKUP_DIR"
now="$BACKUP_DIR/before-restore-$(date +%F_%H%M%S).dump"
say "Saving the current database to $now"
# shellcheck disable=SC2016  # the variables only exist inside the db container
$COMPOSE exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > "$now" \
    || { rm -f "$now"; fail "could not save the current database, nothing changed."; }

# Same steps as deploy/self-update.sh (tests/test_db_restore.py keeps them equal).
db_terugzetten() {
    # shellcheck disable=SC2016  # de variabelen bestaan enkel in de db-container
    $COMPOSE exec -T db sh -c '
        set -e
        n="${POSTGRES_DB}_terugzetten"; o="${POSTGRES_DB}_vervangen"
        sql() { psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d template1 -c "$1"; }
        sql "DROP DATABASE IF EXISTS \"$n\" WITH (FORCE)"
        sql "DROP DATABASE IF EXISTS \"$o\" WITH (FORCE)"
        sql "CREATE DATABASE \"$n\" TEMPLATE template0"
        pg_restore --exit-on-error --no-owner -U "$POSTGRES_USER" -d "$n"
        sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '"'"'$POSTGRES_DB'"'"'" >/dev/null
        sql "ALTER DATABASE \"$POSTGRES_DB\" RENAME TO \"$o\""
        sql "ALTER DATABASE \"$n\" RENAME TO \"$POSTGRES_DB\"" \
            || { sql "ALTER DATABASE \"$o\" RENAME TO \"$POSTGRES_DB\""; exit 1; }
        sql "DROP DATABASE \"$o\" WITH (FORCE)" || true
    ' < "$DUMP" >/dev/null
}

services="$($COMPOSE config --services)"
load_schema() {
    if grep -qx migrate <<<"$services"; then
        $COMPOSE run --rm -T migrate >/dev/null
    else
        local f
        for f in db/schema.sql db/seed.sql db/seed_web.sql db/seed_hardening.sql; do
            # shellcheck disable=SC2016
            $COMPOSE exec -T db sh -c 'psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$f" >/dev/null || return 1
        done
    fi
}

say "Stopping the app"
$COMPOSE stop orchestrator >/dev/null
# Never leave the app stopped: STOP, the action log and notifications must keep working.
trap '$COMPOSE up -d orchestrator >/dev/null 2>&1 || true' EXIT
say "Reading the backup into a new database"
db_terugzetten || fail "the restore failed; the database is unchanged and the app starts again."
say "Loading the current schema"
load_schema || fail "the backup is back, but loading the schema failed. Previous database: $now"
trap - EXIT
$COMPOSE up -d orchestrator >/dev/null
say "Done. Open the action log page and check the chain. Previous database: $now"
