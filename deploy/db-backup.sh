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
# VEILIG: enkel LEZEN uit de DB (pg_dump). Wist enkel eigen bestanden
#        backup/orchestrator-*.dump ouder dan de termijn. Geen secrets in het log;
#        de dump zelf is vertrouwelijk (600, backup/ staat in .gitignore).
# Draaien: handmatig of via deploy/orchestrator-backup.{service,timer}.
# =============================================================================
set -euo pipefail

STACK_DIR="${STACK_DIR:-/root/orchestrator-stack}"
BACKUP_DIR="${BACKUP_DIR:-$STACK_DIR/backup}"
BEWAAR="${BACKUP_BEWAAR_DAGEN:-14}"
# Backlog M3: een niet-numerieke termijn (tikfout in de timer) liet 'find' falen ná een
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
# Backlog M3: faalt pg_dump zelf (DB-container weg, schijf vol), dan stopt set -e het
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

# Bewaartermijn: enkel eigen dumps, en nooit de laatste.
weg=$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'orchestrator-*.dump' -mtime +"$BEWAAR" \
      ! -newer "$doel" ! -samefile "$doel" -print -delete | wc -l)
[ "$weg" -gt 0 ] && log "$weg back-up(s) ouder dan $BEWAAR dagen verwijderd."
log "klaar."
