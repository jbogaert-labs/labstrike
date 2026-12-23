#!/usr/bin/env bash
# =============================================================================
# deploy/db-backup.sh  -  Dagelijkse database-back-up met bewaartermijn (B7)
# =============================================================================
# WAT:   pg_dump (custom-formaat) van de orchestrator-DB naar backup/, rechten 600,
#        en back-ups ouder dan BACKUP_BEWAAR_DAGEN (standaard 14) weg. Controleert
#        elke dump met pg_restore --list, zodat een kapotte dump meteen opvalt.
# WAAROM: het draaiboek (§7) had enkel een handmatige back-up. Bevindingen, het
#        actielogboek (hash-keten) en de opdrachten zijn het dossier; dat moet een
#        kapotte schijf of een foute migratie overleven.
#        Daarnaast bestanden-<datum>.tgz: config/ en results/ (toestemmingen, logo's,
#        versleutelde geheimen, zegelstart), zonder ruwe output, rapporten en sleutels.
#        Eén keer per week wordt de dump echt ingelezen in een tijdelijke database
#        (<db>_proef): de inhoudstafel alleen zegt niet of de gegevens in te lezen zijn.
# VEILIG: enkel LEZEN uit de eigen DB (pg_dump); enkel <db>_proef wordt gemaakt en gewist,
#        en in app_instellingen komt de datum van deze back-up. Wist enkel eigen bestanden
#        (backup/orchestrator-*.dump en backup/bestanden-*.tgz) ouder dan de termijn. Geen secrets in het log;
#        de dump zelf is vertrouwelijk (600, backup/ staat in .gitignore).
# Draaien: handmatig of via deploy/orchestrator-backup.{service,timer}.
# =============================================================================
set -euo pipefail

# Zonder STACK_DIR: de map boven dit script (volledige stack) of de eigen map (installatie
# met één regel), net als db-restore.sh.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${STACK_DIR:-}" ]]; then
    STACK_DIR="$HERE"
    [[ -f "$HERE/../docker-compose.yml" ]] && STACK_DIR="$(cd "$HERE/.." && pwd)"
fi
BACKUP_DIR="${BACKUP_DIR:-$STACK_DIR/backup}"
BEWAAR="${BACKUP_BEWAAR_DAGEN:-14}"
# Een niet-numerieke termijn (tikfout in de timer) liet 'find' falen ná een
# geslaagde dump; dan liep de map stilaan vol. Terug naar de standaard, met een melding.
BEWAAR_FOUT=""
if ! [[ "$BEWAAR" =~ ^[0-9]+$ ]]; then BEWAAR_FOUT="$BEWAAR"; BEWAAR=14; fi
LOCK_FILE="${BACKUP_LOCK_FILE:-/tmp/orchestrator-backup.lock}"
LOG_FILE="${BACKUP_LOG_FILE:-/var/log/orchestrator-backup.log}"
COMPOSE="${COMPOSE:-docker compose}"

log() { printf '%s  %s\n' "$(date '+%F %T')" "$*" | tee -a "$LOG_FILE" >&2; }
trap 'log "FOUT: back-up afgebroken (regel $LINENO, exit $?)."' ERR

# Niet twee back-ups tegelijk.
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    log "overslaan: vorige back-up draait nog."
    exit 0
fi

cd "$STACK_DIR"
umask 077
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

[ -n "$BEWAAR_FOUT" ] && log "LET OP: BACKUP_BEWAAR_DAGEN='$BEWAAR_FOUT' is geen getal; 14 gebruikt."

doel="$BACKUP_DIR/orchestrator-$(date +%F_%H%M).dump"
tmp="$doel.tmp"
# Faalt pg_dump zelf (DB-container weg, schijf vol), dan stopt set -e het
# script vóór de 'rm' hieronder en bleef een half .tmp-bestand achter. Die vallen
# buiten de bewaartermijn (enkel *.dump) en stapelden zich op. Nu ruimt een
# EXIT-trap het halve bestand altijd op; ook oude .tmp-resten van vroeger.
trap 'rm -f "$tmp"' EXIT
find "$BACKUP_DIR" -maxdepth 1 -type f -name 'orchestrator-*.dump.tmp' -mmin +60 -delete
# Credentials komen uit de db-container zelf ($POSTGRES_USER/$POSTGRES_DB), niet
# uit dit script of de command-line.
$COMPOSE exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > "$tmp"
# Controle: een geldige custom-dump heeft een inhoudstafel.
if ! $COMPOSE exec -T db pg_restore --list < "$tmp" >/dev/null 2>&1; then
    rm -f "$tmp"
    log "FOUT: dump onleesbaar (pg_restore --list faalt); vorige back-ups blijven staan."
    exit 1
fi
mv "$tmp" "$doel"
chmod 600 "$doel"
log "back-up ok: $(basename "$doel") ($(du -h "$doel" | cut -f1))."

# Bestanden: via de app-container, want bij de installatie met één regel staat results/ in
# een volume. Sleutels blijven eruit (zie docs/backup.md), net als wat vanzelf terugkomt.
# Mislukt dit, dan blijft de database-back-up gewoon staan en eindigt het script met een fout.
mislukt=0
bestanden="$BACKUP_DIR/bestanden-$(date +%F_%H%M).tgz"
tmpb="$bestanden.tmp"
trap 'rm -f "$tmp" "$tmpb"' EXIT
find "$BACKUP_DIR" -maxdepth 1 -type f -name 'bestanden-*.tgz.tmp' -mmin +60 -delete
# tar geeft 1 als een bestand tijdens het lezen wijzigde: het archief is dan bruikbaar.
if $COMPOSE exec -T orchestrator sh -c '
        cd /app && set -- results && if [ -d config ]; then set -- config results; fi
        tar -czf - --exclude=config/geheim_sleutel --exclude=config/session_secret \
            --exclude=results/sleutel --exclude=results/rapporten --exclude=results/logs \
            --exclude="results/*.log" --exclude="results/*.xml" "$@" || [ $? -eq 1 ]' > "$tmpb" \
   && tar -tzf "$tmpb" 2>/dev/null | grep '^results/' >/dev/null; then
    mv "$tmpb" "$bestanden"
    chmod 600 "$bestanden"
    log "bestanden ok: $(basename "$bestanden") ($(du -h "$bestanden" | cut -f1))."
else
    rm -f "$tmpb"
    mislukt=1
    log "FOUT: config/ en results/ niet bewaard (draait de app-container?); de database wel."
fi

# Proefinlezing: standaard één keer per 7 dagen (BACKUP_PROEF_DAGEN, 0 = nooit).
PROEF="${BACKUP_PROEF_DAGEN:-7}"
[[ "$PROEF" =~ ^[0-9]+$ ]] || PROEF=7
merk="$BACKUP_DIR/.laatste-proef"
if (( PROEF > 0 )) && [ -z "$(find "$merk" -mmin -$((PROEF * 1440 - 720)) 2>/dev/null)" ]; then
    # shellcheck disable=SC2016  # de variabelen bestaan enkel in de db-container
    if $COMPOSE exec -T db sh -c '
            p="${POSTGRES_DB}_proef"
            wis() { psql -q -U "$POSTGRES_USER" -d template1 -c "DROP DATABASE IF EXISTS \"$p\" WITH (FORCE)"; }
            wis && psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d template1 -c "CREATE DATABASE \"$p\" TEMPLATE template0" \
                && pg_restore --exit-on-error --no-owner -U "$POSTGRES_USER" -d "$p"
            rc=$?; wis; exit $rc' < "$doel" >/dev/null 2>&1; then
        touch "$merk"
        log "proefinlezing ok: de back-up is volledig in te lezen."
    else
        mislukt=1
        log "FOUT: proefinlezing mislukt; deze back-up is niet volledig in te lezen."
    fi
fi

# Datum voor Over & updates in de app. Niet-fataal: een oudere database kent de tabel niet.
if [ "$mislukt" = 0 ]; then
    # shellcheck disable=SC2016
    $COMPOSE exec -T db sh -c 'psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null 2>&1 <<'SQL' \
        || log "LET OP: datum van de back-up niet doorgegeven aan de app."
INSERT INTO app_instellingen (sleutel, waarde, gewijzigd_door)
VALUES ('laatste_backup', 'ok', 'db-backup.sh')
ON CONFLICT (sleutel) DO UPDATE SET waarde = 'ok', gewijzigd_door = EXCLUDED.gewijzigd_door, gewijzigd_op = now();
SQL
fi

# Bewaartermijn: enkel eigen bestanden, en nooit de laatste.
weg=$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'orchestrator-*.dump' -mtime +"$BEWAAR" \
      ! -newer "$doel" ! -samefile "$doel" -print -delete | wc -l)
[ -f "$bestanden" ] && find "$BACKUP_DIR" -maxdepth 1 -type f -name 'bestanden-*.tgz' -mtime +"$BEWAAR" -delete
[ "$weg" -gt 0 ] && log "$weg back-up(s) ouder dan $BEWAAR dagen verwijderd."
[ "$mislukt" = 0 ] || exit 1
log "klaar."
