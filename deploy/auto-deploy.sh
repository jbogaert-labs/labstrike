#!/usr/bin/env bash
# =============================================================================
# deploy/auto-deploy.sh  -  Idempotente server-side deploy (git-pull -> rebuild)
# =============================================================================
# WAT:   Haalt de laatste 'main' op en herbouwt de stack ALLEEN als er iets
#        veranderd is. Zo kan de AI-box zichzelf up-to-date houden via cron/systemd,
#        zonder dat er een Claude-sessie of een Kali-Remote-Control aan hoeft.
#
# WAAROM idempotent: cron draait dit elke zoveel minuten. Is er niets nieuw op
#        origin/main, dan mag het NIETS doen (geen rebuild, geen herstart). Pas als
#        de commit op main echt wijzigt, reset het de checkout en herbouwt het enkel
#        de containers waarvan de bouwstenen veranderden:
#          - orchestrator : bij wijziging in backend/, web/, scripts/, VERSION,
#                           Dockerfile.orchestrator of docker-compose.yml
#          - attacker     : alleen bij wijziging in Dockerfile.attacker
#          - DB-schema     : bij wijziging in db/schema.sql (idempotent opnieuw laden)
#          - seeds         : bij wijziging in db/seed.sql, seed_web.sql of seed_hardening.sql
#          - tools         : scanner, wireshark en codescan, bij wijziging van hun bouwstenen
#
# VEILIG:
#   - flock: nooit twee deploys tegelijk (een trage build blokkeert de volgende tik).
#   - Pauze-sentinel (deploy/DEPLOY_PAUSE): bestaat dat bestand, dan slaat de deploy
#     over. Handig om tijdens handwerk op de box even geen auto-deploy te willen.
#   - Raakt NOOIT de scheduler-kill-switch of config/config.env aan; die blijven van
#     jou. Een live aanval wordt niet onderbroken door een no-op tik.
#   - Alles wordt getimestampt gelogd (LOG_FILE); secrets komen er niet in.
#
# Gebruik:   deploy/auto-deploy.sh            # normale (stille) run, voor cron
#            STACK_DIR=/root/orchestrator-stack deploy/auto-deploy.sh
#            FORCE=1 deploy/auto-deploy.sh    # forceer rebuild, ook zonder wijziging
# Exit-codes: 0 = klaar (met of zonder wijziging), !=0 = er ging iets mis.
# =============================================================================
set -euo pipefail

# --- Instellingen (overschrijfbaar via de omgeving) -------------------------
STACK_DIR="${STACK_DIR:-/root/orchestrator-stack}"   # git-checkout van 'pentesting'
BRANCH="${DEPLOY_BRANCH:-main}"                        # welke branch volgen we live
LOG_FILE="${LOG_FILE:-/var/log/orchestrator-deploy.log}"
LOCK_FILE="${LOCK_FILE:-/tmp/orchestrator-deploy.lock}"
PAUSE_FILE="${PAUSE_FILE:-$STACK_DIR/deploy/DEPLOY_PAUSE}"
# Backlog L4: commit van de laatst GELUKTE deploy zolang een update niet af is.
# WAAROM: de checkout wordt vóór de rebuild al gereset. Mislukte de build, dan zag de
# volgende tik HEAD == origin/main en deed hij niets meer: de box bleef op de oude
# image hangen tot iemand FORCE=1 draaide. Met dit bestand vergelijkt de volgende tik
# met de laatste gelukte commit en probeert hij de rebuild opnieuw.
STATE_FILE="${STATE_FILE:-$STACK_DIR/deploy/.deploy-onvoltooid}"
COMPOSE="${COMPOSE:-docker compose}"                   # of 'docker-compose' op oudere hosts

# --- Logging: naar LOG_FILE én stdout (cron mailt stdout desgewenst) --------
log() { printf '%s  %s\n' "$(date '+%F %T')" "$*" | tee -a "$LOG_FILE" >&2; }
# shellcheck source=deploy/gedeeld.sh
source "$(dirname "${BASH_SOURCE[0]}")/gedeeld.sh"

# Log-regel ook bij een onverwachte fout, zodat je in het logboek ziet waar het stopte.
trap 'log "FOUT: deploy afgebroken (regel $LINENO, exit $?)."' ERR

# --- Niet twee deploys tegelijk ---------------------------------------------
# flock pakt een exclusief slot; lukt dat niet (vorige deploy draait nog), dan
# stoppen we meteen i.p.v. te wachten of te stapelen.
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    log "overslaan: vorige deploy draait nog (lock bezet)."
    exit 0
fi

# --- Pauze-sentinel ----------------------------------------------------------
if [[ -e "$PAUSE_FILE" ]]; then
    log "overslaan: pauze-sentinel aanwezig ($PAUSE_FILE)."
    exit 0
fi

cd "$STACK_DIR"

# --- Release-modus (Over & updates, 13-12) -------------------------------------
# WAAROM: na een eenklik-zelfupdate staat de box op een release-tag. Deze timer volgt
# main; zonder deze rem zou hij de box binnen 5 minuten stil terug naar main trekken.
# Terug naar 'main volgen': rm deploy/.release-modus.
RELEASE_MODUS="${RELEASE_MODUS:-$STACK_DIR/deploy/.release-modus}"
if [[ -e "$RELEASE_MODUS" ]]; then
    log "overslaan: release-modus ($(head -c 40 "$RELEASE_MODUS" | tr -cd 'A-Za-z0-9.-')); updates via Over & updates."
    exit 0
fi

# Veiligheids-check: is dit wel een git-checkout? Zo niet, niets doen.
if [[ ! -d .git ]]; then
    log "FOUT: $STACK_DIR is geen git-checkout; niets gedaan."
    exit 1
fi

# --- Wat is er nieuw op de branch? ------------------------------------------
git fetch --quiet origin "$BRANCH"
LOKAAL="$(git rev-parse HEAD)"
REMOTE="$(git rev-parse "origin/$BRANCH")"

# Hangt er nog een onvoltooide update (vorige rebuild mislukt)? Dan vergelijken we met
# de laatste GELUKTE commit. Is die onleesbaar, dan alles opnieuw (zoals FORCE=1).
if [[ -s "$STATE_FILE" ]]; then
    BASIS="$(head -n1 "$STATE_FILE" | tr -dc '0-9a-f')"
    if [[ -n "$BASIS" ]] && git cat-file -e "${BASIS}^{commit}" 2>/dev/null; then
        log "vorige deploy niet afgerond -> opnieuw vanaf $BASIS."
        LOKAAL="$BASIS"
    else
        log "vorige deploy niet afgerond en basis onleesbaar -> volledige rebuild."
        FORCE=1
    fi
fi

if [[ "$LOKAAL" == "$REMOTE" && "${FORCE:-0}" != "1" ]]; then
    log "geen wijziging (HEAD=$LOKAAL) — niets te doen."
    exit 0
fi

# Nooit midden in een run of het autonome venster: hermaken stopt de orchestrator, en een
# aangevallen doel verliest dan zijn rollback. De timer probeert het vanzelf opnieuw.
if [[ "${FORCE:-0}" != "1" ]] && reden="$(bezet)"; then
    log "overslaan: $reden."
    exit 0
fi

# Vanaf hier is de update 'onvoltooid' tot de laatste stap lukt. Een bestaand bestand
# laten we staan: dat wijst naar de oudste commit die nog niet volledig uitgerold is.
[[ -s "$STATE_FILE" ]] || printf '%s\n' "$LOKAAL" > "$STATE_FILE"

# Welke bestanden veranderen door deze update? (vóór de reset bepalen)
if [[ "${FORCE:-0}" == "1" ]]; then
    GEWIJZIGD="$(git ls-files)"     # forceer: behandel alles als 'gewijzigd'
    log "FORCE=1 — volledige rebuild geforceerd."
else
    GEWIJZIGD="$(git diff --name-only "$LOKAAL" "$REMOTE")"
    log "update $LOKAAL -> $REMOTE; gewijzigde bestanden:"
    printf '%s\n' "$GEWIJZIGD" | sed 's/^/    /' | tee -a "$LOG_FILE" >&2
fi

# Checkout bijwerken naar de nieuwe commit (hard: de box is geen ontwikkelmachine).
git reset --hard "$REMOTE" >/dev/null
log "checkout nu op $(git rev-parse HEAD)."

# --- Security-bundel 13-12: dubbele sleutels in config.env melden ------------
# WAAROM: een env-merge plakte SCHEDULER_ENABLED/INCLUDE_DESTRUCTIVE er twee keer in;
# docker neemt stil de laatste. Enkel MELDEN (sleutelnamen, nooit waarden): dit script
# raakt config.env nooit aan (zie kop). Opruimen doet Jonas met --schrijf.
if command -v python3 >/dev/null 2>&1 && [[ -f config/config.env ]]; then
    python3 scripts/config_ontdubbel.py config/config.env 2>&1 | sed 's/^/    /' | grep DUBBEL \
        | tee -a "$LOG_FILE" >&2 || true
fi

# --- Helper: matcht de wijziginglijst een patroon? --------------------------
# Here-string i.p.v. pipe (shellcheck SC2337): met pipefail kan grep -q stoppen vóór
# printf klaar is (SIGPIPE) en dan faalt de hele pipe, ook bij een treffer.
raakt() { grep -Eq "$1" <<< "$GEWIJZIGD"; }

# --- 1. DB-schema opnieuw laden (idempotent) als db/schema.sql wijzigde ------
# WAAROM alleen bij wijziging: het schema is idempotent (CREATE ... IF NOT EXISTS),
# maar een psql-exec vereist een draaiende db-container; we doen het enkel als het
# nodig is. config/config.env levert POSTGRES_USER/DB (nooit in de log).
if raakt '^db/schema\.sql$'; then
    # shellcheck disable=SC1091
    set +u; source ./config/config.env 2>/dev/null || true; set -u
    log "db/schema.sql gewijzigd -> schema (idempotent) opnieuw laden."
    $COMPOSE exec -T db psql -v ON_ERROR_STOP=1 \
        -U "${POSTGRES_USER:-orchestrator}" -d "${POSTGRES_DB:-orchestrator}" \
        < db/schema.sql >/dev/null
    log "schema geladen."
fi

# --- 1b. Seeds (catalogus, web, hardening) opnieuw laden als ze wijzigden -----
# WAAROM ook seed.sql: Docker laadt hem enkel bij een lege database, dus een gewijzigde
# check kwam op een bestaande installatie nooit aan. Idempotent; enabled blijft staan.
for seed in seed seed_web seed_hardening; do
    if raakt "^db/${seed}\\.sql\$"; then
        # shellcheck disable=SC1091
        set +u; source ./config/config.env 2>/dev/null || true; set -u
        log "db/${seed}.sql gewijzigd -> opnieuw laden."
        $COMPOSE exec -T db psql -v ON_ERROR_STOP=1 \
            -U "${POSTGRES_USER:-orchestrator}" -d "${POSTGRES_DB:-orchestrator}" \
            < "db/${seed}.sql" >/dev/null
        log "db/${seed}.sql geladen."
    fi
done

# --- 2. Attacker herbouwen als zijn Dockerfile wijzigde ---------------------
# WAAROM los: de attacker-image is zwaar (Kali + tools); alleen herbouwen als het moet.
if raakt '^Dockerfile\.attacker$'; then
    log "Dockerfile.attacker gewijzigd -> attacker herbouwen."
    $COMPOSE up -d --build --force-recreate attacker >/dev/null
    log "attacker herbouwd."
fi

# --- 2b. Scanner + ZAP (profiel 'diep', logreview 13-12) ----------------------
# WAAROM los en niet-fataal: de scanner/ZAP zijn enkel nodig voor het diepe profiel.
# Een mislukte build of pull (bv. geen internet) mag de uitrol van de orchestrator
# niet tegenhouden; het diepe profiel meldt dan 'tool niet gedraaid' in de notities.
if raakt '^(Dockerfile\.scanner$|docker-compose\.yml$)'; then
    log "scanner/zap gewijzigd -> scanner bouwen en zap ophalen."
    if $COMPOSE up -d --build scanner zap >/dev/null 2>&1; then
        log "scanner/zap klaar."
    else
        log "LET OP: scanner/zap bouwen of starten mislukt — profiel 'diep' draait zonder externe tools."
    fi
fi

# --- 2c. Wireshark en codescan ----------------------------------------------
# Niet-fataal, zoals de scanner: enkel hun eigen module mist dan de nieuwe versie.
herbouw_tool() {   # herbouw_tool <service> <patroon>
    if raakt "$2" && grep -qx "$1" < <($COMPOSE config --services 2>/dev/null); then
        log "$1 gewijzigd -> $1 herbouwen."
        if $COMPOSE up -d --build "$1" >/dev/null 2>&1; then
            log "$1 klaar."
        else
            log "LET OP: $1 bouwen of starten mislukt; die module gebruikt nog de oude versie."
        fi
    fi
}
herbouw_tool wireshark '^(Dockerfile\.wireshark$|wireshark/|docker-compose\.yml$)'
herbouw_tool codescan '^(Dockerfile\.codescan$|deploy/codescan-requirements\.txt$|docker-compose\.yml$)'

# --- 3. Orchestrator herbouwen als code/UI/compose wijzigde -----------------
# GIT_COMMIT gaat als build-arg mee (docker-compose.yml), zodat het dashboard toont
# welke commit er draait. Enkel het korte commit-id, geen geheim.
# Eerst toekennen, dan exporteren (shellcheck SC2155): zo maskeert export geen fout.
GIT_COMMIT="$(git rev-parse --short HEAD)"
export GIT_COMMIT
# Over & updates: builddatum mee (UTC); geen release-label, want we volgen een branch.
BUILD_DATUM="$(date -u '+%FT%TZ')"
export BUILD_DATUM
export APP_VERSIE=""
if raakt '^(backend/|web/|scripts/|VERSION$|Dockerfile\.orchestrator$|docker-compose\.yml$)'; then
    log "orchestrator-bouwstenen gewijzigd -> orchestrator herbouwen."
    # Eerst bouwen, dan nog eens kijken: een build duurt minuten.
    $COMPOSE build orchestrator >/dev/null
    if ! wacht_tot_vrij "${RUN_WACHT:-1320}"; then
        log "er loopt nog een run: herstart uitgesteld tot de volgende keer."
        exit 0      # STATE_FILE blijft staan, dus de volgende keer gaat hij hier verder
    fi
    $COMPOSE up -d --build --force-recreate orchestrator >/dev/null
    log "orchestrator herbouwd."
else
    log "geen orchestrator-wijziging — rebuild overgeslagen."
fi

# --- 4. Gezondheid na de rebuild ---------------------------------------------
# WAT: tot 90 s wachten tot /health 200 geeft, en het resultaat loggen.
# WAAROM: zo zie je in het deploy-log meteen of de nieuwe versie echt draait. Een
# mislukte check breekt niets af en rolt niets terug: enkel een luide logregel.
HEALTH_URL="${HEALTH_URL:-$(health_url)}"
if command -v curl >/dev/null 2>&1; then
    gezond=""
    for _ in $(seq 1 18); do
        if antwoord="$(curl -fsS --max-time 5 "$HEALTH_URL" 2>/dev/null)"; then
            gezond="$antwoord"; break
        fi
        sleep 5
    done
    if [ -n "$gezond" ]; then
        log "health ok: $gezond"
    else
        log "LET OP: $HEALTH_URL gaf na 90 s nog geen 200 — controleer de orchestrator."
    fi
fi

# Alles gelukt: niets meer in te halen.
rm -f "$STATE_FILE"
log "deploy klaar."
