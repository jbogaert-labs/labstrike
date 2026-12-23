#!/bin/sh
# =============================================================================
# deploy/plugin/migreer.sh  -  Schema + generieke seeds laden (plugin-DB-image)
# =============================================================================
# WAT:   laadt /pentest-db/schema.sql en daarna seed.sql, seed_web.sql en
#        seed_hardening.sql met ON_ERROR_STOP. Alles is idempotent, dus dit mag bij
#        elke start draaien (zelfde stap als 'schema.sql herladen' bij een gewone uitrol).
# WANNEER: (1) door initdb bij de eerste start van een leeg volume (via
#          /docker-entrypoint-initdb.d), (2) door de 'migrate'-dienst bij elke start.
# WAAROM: Lokale AI kopieert enkel compose.yml; het schema zit daarom in de image.
# VERBINDING: via de unix-socket (PGHOST, standaard /var/run/postgresql). Geen
#        wachtwoord: de plugin-DB luistert niet op TCP (zie compose.yml).
# =============================================================================
set -eu
DB="${POSTGRES_DB:-orchestrator}"
GEBRUIKER="${POSTGRES_USER:-orchestrator}"
export PGHOST="${PGHOST:-/var/run/postgresql}"

# Bij de migrate-dienst kan de DB net nog opstarten: kort wachten (max ~60 s).
i=0
until pg_isready -q -d "$DB" -U "$GEBRUIKER"; do
    i=$((i + 1))
    [ "$i" -ge 60 ] && { echo "migreer: database niet bereikbaar" >&2; exit 1; }
    sleep 1
done

# lock_timeout: draait de app nog (of een lange vraag), dan niet de hele database laten
# wachten maar loslaten en opnieuw proberen. Elke andere fout stopt meteen.
laad() {
    poging=0
    until fout="$(PGOPTIONS='-c lock_timeout=5s' psql -q -v ON_ERROR_STOP=1 -U "$GEBRUIKER" -d "$DB" \
                  -f "/pentest-db/$1" 2>&1 >/dev/null)"; do
        poging=$((poging + 1))
        case "$fout" in *"lock timeout"*|*"deadlock detected"*) ;; *) poging=99 ;; esac
        if [ "$poging" -ge 12 ]; then echo "$fout" | grep -v NOTICE >&2; return 1; fi
        echo "migreer: $1: een tabel is in gebruik, straks opnieuw (poging $poging)"
        sleep 5
    done
}
for f in schema.sql seed.sql seed_web.sql seed_hardening.sql; do
    echo "migreer: $f"
    laad "$f"
done
echo "migreer: klaar"
