#!/usr/bin/env bash
# =============================================================================
# deploy/self-update.sh  -  Eenklik-zelfupdate naar een release, met back-up en rollback
# =============================================================================
# WAT:   Voert een updateverzoek uit dat de app (Beheer > Over & updates) in
#        $UPDATE_DIR/verzoek.json legde ({"tag": "v1.2.3", ...}). Stappen:
#          1. verzoek oppakken en de tag streng valideren (semver);
#          2. weigeren als deze installatie door ClusterForge beheerd wordt;
#          3. BACK-UP: pg_dump van de DB (gecontroleerd met pg_restore --list) +
#             tar van config/ + de huidige commit, in backup/update-<tijd>/ (600/700);
#          4. enkel de gevraagde tag ophalen; die moet in origin op de hoofdtak staan,
#             niet verplaatst zijn sinds deze installatie hem kende, en ondertekend zijn
#             als deploy/release-signers bestaat;
#          5. checkout van de tag, schema + seeds (idempotent), orchestrator herbouwen
#             (en attacker als zijn Dockerfile wijzigde), met APP_VERSIE/BUILD_DATUM;
#          6. HEALTHCHECK: /health moet 200 geven met de nieuwe commit;
#          7. mislukt iets na de back-up: ROLLBACK = terug naar de oude commit, DB
#             terugzetten uit de dump, opnieuw bouwen en opnieuw de healthcheck.
#        De voortgang staat in $UPDATE_DIR/status.json, de volledige uitvoer (ook die
#        van docker build) in $UPDATE_DIR/update.log: de app toont beide live (19-12).
# WAAROM: installaties zonder ClusterForge moeten zichzelf veilig kunnen
#        bijwerken met één klik. De app (container) mag zelf niets op de host doen;
#        dit script draait op de host via deploy/orchestrator-selfupdate.{path,service}.
# VEILIG: - zelfde slot als auto-deploy.sh (nooit twee uitrollen tegelijk);
#        - de tag komt uit een bestand dat de container kan schrijven: daarom regex +
#          'moet een bestaande git-tag zijn', en nooit door een shell geïnterpreteerd;
#        - na een release-update volgt de box releases: deploy/.release-modus zorgt dat
#          auto-deploy.sh hem niet stil terug naar main trekt;
#        - geen secrets in log of status: DB-gegevens komen uit de db-container zelf.
# Gebruik:  deploy/self-update.sh               (normaal: via de systemd-path-unit)
#           STACK_DIR=/pad deploy/self-update.sh
# Exit-codes: 0 = niets te doen of update gelukt, 1 = geweigerd/mislukt (teruggezet),
#             2 = update én rollback mislukt (handmatig ingrijpen).
# =============================================================================
set -euo pipefail

STACK_DIR="${STACK_DIR:-/root/orchestrator-stack}"
UPDATE_DIR="${UPDATE_DIR:-$STACK_DIR/update}"
BACKUP_DIR="${BACKUP_DIR:-$STACK_DIR/backup}"
LOG_FILE="${LOG_FILE:-/var/log/orchestrator-selfupdate.log}"
# Live updatelog voor de pagina (Beheer > Over & updates); bij elke update opnieuw begonnen.
UPDATE_LOG="${UPDATE_LOG:-$UPDATE_DIR/update.log}"
# Zelfde slot als auto-deploy.sh: een update en een auto-deploy mogen nooit samen lopen.
LOCK_FILE="${LOCK_FILE:-/tmp/orchestrator-deploy.lock}"
COMPOSE="${COMPOSE:-docker compose}"
# shellcheck source=deploy/gedeeld.sh
source "$(dirname "${BASH_SOURCE[0]}")/gedeeld.sh"
HEALTH_URL="${HEALTH_URL:-$(health_url)}"
# Zo lang wacht een update tot er geen run meer loopt; daarna gaat hij niet door.
RUN_WACHT="${RUN_WACHT:-1320}"
HEALTH_POGINGEN="${HEALTH_POGINGEN:-24}"     # x HEALTH_PAUZE s (standaard 2 minuten)
HEALTH_PAUZE="${HEALTH_PAUZE:-5}"
RELEASE_MODUS="${RELEASE_MODUS:-$STACK_DIR/deploy/.release-modus}"
# Bestaat dit bestand (formaat 'allowed signers' van ssh-keygen), dan moet elke release-tag
# met een van die sleutels ondertekend zijn. Zie docs/updaten.md.
RELEASE_SIGNERS="${RELEASE_SIGNERS:-$STACK_DIR/deploy/release-signers}"

log() {
    local regel; regel="$(printf '%s  %s' "$(date '+%F %T')" "$*")"
    # Een volle schijf of een onschrijfbaar log mag de update (en zeker de rollback) nooit
    # afbreken; de regel gaat dan nog wel naar het journaal (stderr).
    printf '%s\n' "$regel" | tee -a "$LOG_FILE" >&2 || true
    [[ -n "${LIVE:-}" ]] && printf '%s\n' "$regel" >> "$UPDATE_LOG" 2>/dev/null
    return 0
}

# schoon: enkel afdrukbare ASCII en tab doorlaten (ANSI-kleuren en \r-voortgang van
# docker build weg) en lange regels afkappen. awk met fflush: elke regel staat meteen
# in het log (tr/sed/cut bufferen in een pipe per 4 KB, dan is "live" niet live).
# De app filtert nog eens; dit houdt het bestand zelf leesbaar en klein.
schoon() {
    LC_ALL=C awk '{ gsub(/\r/, "\n"); gsub(/\033\[[0-9;?]*[A-Za-z]/, ""); gsub(/[^\t\n -~]/, "");
                   print substr($0, 1, 400); fflush() }'
}

# live <commando...>: voert het commando uit en zet zijn uitvoer (stdout + stderr)
# in het live updatelog, in plaats van ze weg te gooien. Exitcode = die van het commando.
live() {
    local rc
    "$@" 2>&1 | schoon >> "$UPDATE_LOG" 2>/dev/null
    rc="${PIPESTATUS[0]}"
    return "$rc"
}

# status <fase> <stap> : schrijft status.json atomisch (tmp + mv). Enkel veilige tekens:
# de app toont dit bestand op de pagina.
VAN=""; NAAR=""; BACKUP=""; LAATSTE_FASE=""
status() {
    local fase="$1" stap="${2:-}" tmp
    LAATSTE_FASE="$fase"
    stap="$(printf '%s' "$stap" | tr -cd 'A-Za-z0-9 ._:/()-' | cut -c1-160)"
    # Lukt schrijven niet (volle schijf), dan gaat het script door zonder nieuwe status.
    tmp="$(mktemp "$UPDATE_DIR/.status-XXXXXX" 2>/dev/null)" || { log "LET OP: status niet geschreven ($fase)."; return 0; }
    printf '{"fase":"%s","stap":"%s","van":"%s","naar":"%s","backup":"%s","tijd":"%s"}\n' \
        "$fase" "$stap" "$VAN" "$NAAR" "$BACKUP" "$(date -u '+%FT%TZ')" 2>/dev/null > "$tmp" \
        && chmod 644 "$tmp" && mv -f "$tmp" "$UPDATE_DIR/status.json" \
        || { rm -f "$tmp"; log "LET OP: status niet geschreven ($fase)."; }
    # Elke fase ook als kopregel in het live updatelog (zo leest het als een tijdlijn).
    [[ -n "${LIVE:-}" ]] && printf '%s  == %s: %s\n' "$(date '+%F %T')" "$fase" "$stap" >> "$UPDATE_LOG" 2>/dev/null
    return 0
}

# Bij elk einde: staat de status nog op 'bezig' (time-out van systemd, afsluiten van de
# host, onverwachte fout), schrijf dan een eindstatus. Anders toont de pagina eeuwig
# "bezig" en weigert ze elke nieuwe update. Was de app al gestopt, start hem dan weer.
# TOEGEPAST: leeg zolang enkel de checkout en nieuwe images klaarstaan; gezet zodra de
# app, een container of de database verandert. Pas dan is een rollback nodig.
APP_GESTOPT=""; TOEGEPAST=""
# shellcheck disable=SC2317  # wordt door de trap aangeroepen
einde() {
    local rc=$?
    trap - EXIT ERR
    [[ "$LAATSTE_FASE" == bezig ]] || exit "$rc"
    log "FOUT: de update stopte voortijdig (exit $rc)."
    [[ -n "$TOEGEPAST" || -z "${NIEUW:-}" ]] || git reset --hard "$OUD" >/dev/null 2>&1 || true
    [[ -z "$APP_GESTOPT" ]] || timeout 60 $COMPOSE up -d orchestrator >/dev/null 2>&1 || true
    status mislukt "voortijdig gestopt - controleer de installatie"
    exit "$((rc == 0 ? 1 : rc))"
}
trap einde EXIT
trap 'exit 143' TERM INT HUP

mkdir -p "$UPDATE_DIR"
VERZOEK="$UPDATE_DIR/verzoek.json"
[[ -f "$VERZOEK" ]] || { log "geen verzoek — niets te doen."; exit 0; }

# --- Slot (gedeeld met auto-deploy) -------------------------------------------
exec 9>"$LOCK_FILE"
if ! flock -w "${LOCK_WACHT:-600}" 9; then
    log "FOUT: slot bleef bezet; verzoek blijft staan voor de volgende poging."
    exit 1
fi

# --- 1. Verzoek oppakken (en meteen weghalen: een fout mag niet blijven herhalen) ---
# Geen jq nodig: we zoeken enkel het veld "tag" en laten daarna alleen semver over.
RUW="$(head -c 4096 "$VERZOEK" | tr -d '\n' | sed -n 's/.*"tag"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
rm -f "$VERZOEK"
# Nieuw live updatelog voor deze update (644: de app leest het, er staan geen geheimen in).
: > "$UPDATE_LOG" 2>/dev/null && chmod 644 "$UPDATE_LOG" 2>/dev/null && LIVE=1
if ! [[ "$RUW" =~ ^v?[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[0-9A-Za-z.-]{1,40})?$ ]]; then
    log "geweigerd: ongeldige versietag in het verzoek."
    status geweigerd "ongeldige versietag"
    exit 1
fi
TAG="$RUW"; NAAR="$TAG"
cd "$STACK_DIR"
if [[ ! -d .git ]]; then
    log "FOUT: $STACK_DIR is geen git-checkout."
    status geweigerd "geen git-checkout"
    exit 1
fi
# VAN_TAG: de release-tag van de huidige stand (leeg als de box op een branch zat);
# bij een rollback krijgt de image weer dat versielabel.
VAN_TAG="$(git describe --tags --exact-match 2>/dev/null || true)"
VAN="${VAN_TAG:-$(git rev-parse --short HEAD)}"
OUD="$(git rev-parse HEAD)"
log "zelfupdate gevraagd: $VAN -> $TAG"

# --- 2. Onder ClusterForge nooit vanuit hier -------------------------------------
BEHEER="$(sed -n 's/^[[:space:]]*UPDATE_BEHEER[[:space:]]*=[[:space:]]*//p' config/config.env 2>/dev/null | tail -n1 | tr -d '"'"'"' \r' | tr 'A-Z' 'a-z' || true)"
if [[ "$BEHEER" == "clusterforge" ]]; then
    log "geweigerd: deze installatie wordt door ClusterForge beheerd (UPDATE_BEHEER)."
    status geweigerd "beheerd door ClusterForge"
    exit 1
fi

# --- 2b. Nooit midden in een run ------------------------------------------------------
# WAAROM: hermaken stopt de orchestrator; een lopende run verliest dan zijn toezicht en
# een aangevallen doel zijn rollback.
status bezig "wachten tot er geen run meer loopt"
if ! wacht_tot_vrij "$RUN_WACHT"; then
    log "FOUT: na $((RUN_WACHT / 60)) min nog bezet ($BEZET_REDEN); niets gewijzigd."
    status mislukt "$BEZET_REDEN - niets gewijzigd"
    exit 1
fi

# --- 3. Back-up (DB + config + huidige commit) -----------------------------------
status bezig "back-up maken"
umask 077
mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
BDIR="$BACKUP_DIR/update-$(date +%F_%H%M%S)"
mkdir -p "$BDIR"
BACKUP="$(basename "$BDIR")"
printf '%s\n' "$OUD" > "$BDIR/commit.txt"
# Credentials komen uit de db-container zelf, niet van de command-line.
if ! $COMPOSE exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > "$BDIR/db.dump" \
   || ! $COMPOSE exec -T db pg_restore --list < "$BDIR/db.dump" >/dev/null 2>&1; then
    log "FOUT: back-up van de database mislukt; update NIET uitgevoerd."
    status mislukt "back-up mislukt - niets gewijzigd"
    exit 1
fi
# Zonder de sleutels: naast de databasedump zouden ze alles ontsleutelen wat erin staat.
# Een terugzetactie raakt config/ niet aan, dus ze blijven op hun plaats.
tar -czf "$BDIR/config.tgz" --exclude=config/geheim_sleutel --exclude=config/session_secret config 2>/dev/null || { log "FOUT: config-back-up mislukt; update NIET uitgevoerd."; status mislukt "config-back-up mislukt - niets gewijzigd"; exit 1; }
chmod 600 "$BDIR"/*
log "back-up klaar: $BDIR"

# --- Hulpfuncties: bouwen en gezond? ----------------------------------------------
# tools <gewijzigde bestanden>: de toolcontainers waarvan de bouwstenen wijzigden.
# WAAROM here-string i.p.v. 'printf | grep -q' (v0.10.0, shellcheck SC2337): met
# pipefail kan grep -q vroeg stoppen en printf een SIGPIPE geven -> vals 'niet gevonden'.
tools() {
    local dienst patroon aanwezig
    aanwezig="$($COMPOSE config --services 2>/dev/null || true)"
    if grep -qx 'Dockerfile.attacker' <<<"$1"; then echo attacker; fi
    while read -r dienst patroon; do
        if grep -qxE "$patroon" <<<"$1" && grep -qx "$dienst" <<<"$aanwezig"; then echo "$dienst"; fi
    done <<'LIJST'
scanner Dockerfile.scanner|docker-compose.yml
wireshark Dockerfile.wireshark|wireshark/pentest.lua|docker-compose.yml
codescan Dockerfile.codescan|deploy/codescan-requirements.txt|docker-compose.yml
LIJST
}

# bouw_images <versie-label> <tools>: enkel bouwen; alles wat draait, blijft draaien.
# De attacker en de orchestrator moeten lukken. De andere tools zijn niet-fataal: zonder
# nieuwe image draait de app gewoon door en meldt enkel hun eigen module wat ontbreekt.
bouw_images() {
    local dienst
    export GIT_COMMIT; GIT_COMMIT="$(git rev-parse --short HEAD)"
    export APP_VERSIE="$1"
    export BUILD_DATUM; BUILD_DATUM="$(date -u '+%FT%TZ')"
    for dienst in $2; do
        if ! live $COMPOSE build "$dienst"; then
            [[ "$dienst" != attacker ]] || return 1
            log "WAARSCHUWING: image van $dienst niet gebouwd; die module mist mogelijk tools."
        fi
    done
    live $COMPOSE build orchestrator
}

# bouw <versie-label> <gewijzigde bestanden>. Exitcodes: 1 = mislukt, 3 = na het bouwen
# bleef het bezet. Aan TOEGEPAST ziet de aanroeper of er al iets veranderde.
bouw() {
    # WAAROM '|| return 1' overal: binnen 'if ! bouw' staat set -e uit; zonder deze
    # checks zou een mislukte stap ongemerkt doorlopen.
    local versie="$1" lijst dienst seed
    lijst="$(tools "$2")"
    # Eerst bouwen, dan pas kijken of het nog rustig is: een build duurt minuten.
    bouw_images "$versie" "$lijst" || return 1
    if [[ -z "$APP_GESTOPT" ]]; then
        status bezig "wachten tot er geen run meer loopt"
        wacht_tot_vrij "$RUN_WACHT" || return 3
        status bezig "bijwerken naar $NAAR"
        # Meteen stoppen: anders kan er nog een run starten terwijl het schema laadt, en
        # die zou de herstart hieronder niet overleven.
        TOEGEPAST=1; APP_GESTOPT=1
        log "orchestrator stoppen (de pagina is even onbereikbaar)."
        live $COMPOSE stop orchestrator || return 1
    fi
    laad_sql db/schema.sql || return 1
    for seed in db/seed.sql db/seed_web.sql db/seed_hardening.sql; do
        if [[ -f "$seed" ]]; then
            laad_sql "$seed" || return 1
        fi
    done
    for dienst in $lijst; do
        if ! live $COMPOSE up -d --build --force-recreate "$dienst"; then
            [[ "$dienst" != attacker ]] || return 1
            log "WAARSCHUWING: container $dienst niet herbouwd; die module gebruikt de oude versie."
        fi
    done
    live $COMPOSE up -d --build --force-recreate orchestrator || return 1
    APP_GESTOPT=""
}

gezond() {   # gezond <verwachte korte commit>
    local verwacht="$1" antwoord
    for _ in $(seq 1 "$HEALTH_POGINGEN"); do
        if antwoord="$(curl -fsS --max-time 5 "$HEALTH_URL" 2>/dev/null)"; then
            # /health toont de commit als "versie"; die moet de nieuwe zijn.
            if grep -q "\"versie\"[[:space:]]*:[[:space:]]*\"$verwacht" <<<"$antwoord"; then
                return 0
            fi
        fi
        sleep "$HEALTH_PAUZE"
    done
    return 1
}

# Database terugzetten uit de dump. WAAROM via een tweede, lege database: 'pg_restore
# --clean' over de bijgewerkte database struikelt over tabellen die de oude versie niet
# kende en laat dan een half teruggezette database achter. Nu wisselen we pas als de
# dump volledig ingelezen is; mislukt het eerder, dan is er niets veranderd.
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
    ' < "$BDIR/db.dump" >/dev/null
}

# niet_doorgevoerd <reden>: er draait nog niets nieuws. Enkel de checkout gaat terug; de app
# en de database blijven zoals ze zijn. WAAROM: een volledige rollback stopt de app en zet
# de database terug naar de back-up, en een lopende run verloor zo zijn eigen rollback.
niet_doorgevoerd() {
    log "MISLUKT ($1): er draait nog niets nieuws; enkel de checkout gaat terug naar $VAN."
    if ! git reset --hard "$OUD" >/dev/null; then
        log "FOUT: checkout niet teruggezet. Handmatig herstel: zie docs/updaten.md."
        status mislukt "checkout niet teruggezet - controleer de installatie"
        exit 1
    fi
    # De images dragen al de nieuwe versie; zonder dit startte een latere 'up' die alsnog.
    bouw_images "$VAN_TAG" "$(tools "$GEWIJZIGD")" \
        || log "WAARSCHUWING: oude images niet teruggebouwd; start de app niet opnieuw vóór een geslaagde update."
    status mislukt "$1 - niets gewijzigd"
    exit 1
}

terugzetten() {   # rollback naar $OUD + DB uit de dump
    local reden="$1"
    [[ -n "$TOEGEPAST" ]] || niet_doorgevoerd "$reden"
    log "MISLUKT ($reden) -> rollback naar $VAN."
    status bezig "terugzetten naar $VAN ($reden)"
    # Eerst de app stoppen: open verbindingen houden anders sloten op de tabellen.
    APP_GESTOPT=1
    if git reset --hard "$OUD" >/dev/null \
       && $COMPOSE stop orchestrator >/dev/null \
       && db_terugzetten \
       && bouw "$VAN_TAG" "$(git ls-files)" \
       && gezond "$(git rev-parse --short "$OUD")"; then
        log "rollback gelukt: terug op $VAN."
        status teruggezet "$reden"
        exit 1
    fi
    # De app niet gestopt achterlaten: STOP, logboek en meldingen moeten blijven werken.
    $COMPOSE up -d orchestrator >/dev/null 2>&1 || true
    log "FOUT: ook de rollback mislukte. Handmatig herstel: zie docs/updaten.md (back-up $BDIR)."
    status rollback_mislukt "$reden"
    exit 2
}

# --- 4. Tag ophalen en controleren -----------------------------------------------
status bezig "versie $TAG ophalen"
# Enkel de gevraagde tag en de hoofdtak, elk in een eigen ref: andere tags doen niet mee
# en een bekende lokale tag wordt nooit stil overschreven (--no-tags, geen refs/tags/).
weiger() { log "geweigerd: $1"; status geweigerd "$2"; exit 1; }
if ! git ls-remote --exit-code origin "refs/tags/$TAG" >/dev/null 2>&1; then
    git ls-remote origin HEAD >/dev/null 2>&1 && weiger "tag $TAG bestaat niet in origin." "tag $TAG bestaat niet"
    log "FOUT: origin niet bereikbaar; niets gewijzigd."
    status mislukt "git fetch mislukt - niets gewijzigd"
    exit 1
fi
if ! git fetch --quiet --no-tags origin "+refs/tags/$TAG:refs/zelfupdate/tag" "+HEAD:refs/zelfupdate/hoofdtak" 2>/dev/null; then
    log "FOUT: git fetch mislukt; niets gewijzigd."
    status mislukt "git fetch mislukt - niets gewijzigd"
    exit 1
fi
NIEUW="$(git rev-parse --verify --quiet "refs/zelfupdate/tag^{commit}")" \
    || weiger "tag $TAG wijst niet naar een commit." "tag $TAG wijst niet naar een commit"
# Een release die deze installatie al kende, mag niet van commit veranderd zijn.
BEKEND="$(git rev-parse --verify --quiet "refs/tags/$TAG^{commit}" || true)"
[[ -z "$BEKEND" || "$BEKEND" == "$NIEUW" ]] \
    || weiger "tag $TAG is in origin verplaatst (${BEKEND:0:9} -> ${NIEUW:0:9}). Klopt dat? Wis dan de lokale tag: git tag -d $TAG" \
              "tag $TAG is in origin verplaatst (${BEKEND:0:9} - ${NIEUW:0:9})"
# Een release staat altijd op de hoofdtak: een tag op een losse commit weigeren we.
git merge-base --is-ancestor "$NIEUW" refs/zelfupdate/hoofdtak \
    || weiger "tag $TAG staat niet op de hoofdtak van origin." "tag $TAG staat niet op de hoofdtak"
# Optioneel: vertrouwde SSH-sleutels opgegeven = enkel een door hen ondertekende tag.
# De naam IN de tag moet ook kloppen: anders telt een oude, geldig ondertekende release
# onder een nieuwe naam mee.
if [[ -e "$RELEASE_SIGNERS" ]]; then
    if ! git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$RELEASE_SIGNERS" \
             verify-tag refs/zelfupdate/tag >/dev/null 2>&1 \
       || [[ "$(git cat-file tag refs/zelfupdate/tag | sed -n '1,/^$/s/^tag //p')" != "$TAG" ]]; then
        weiger "tag $TAG heeft geen geldige handtekening van een sleutel in $RELEASE_SIGNERS." \
               "tag $TAG heeft geen geldige handtekening"
    fi
    log "handtekening van $TAG gecontroleerd."
fi
[[ -n "$BEKEND" ]] || git update-ref "refs/tags/$TAG" "$(git rev-parse refs/zelfupdate/tag)"
GEWIJZIGD="$(git diff --name-only "$OUD" "$NIEUW")"

# Vanaf hier wordt er iets gewijzigd: elke fout = rollback.
trap 'terugzetten "onverwachte fout (regel $LINENO)"' ERR

# --- 5. Bijwerken ------------------------------------------------------------------
status bezig "bijwerken naar $TAG"
git reset --hard "$NIEUW" >/dev/null
log "checkout nu op $TAG ($(git rev-parse --short HEAD))."
RC=0
bouw "$TAG" "$GEWIJZIGD" || RC=$?
if (( RC != 0 )); then
    trap - ERR
    if (( RC == 3 )); then
        niet_doorgevoerd "$BEZET_REDEN"
    fi
    terugzetten "bouwen mislukt"
fi

# --- 6. Healthcheck ----------------------------------------------------------------
status bezig "healthcheck"
if ! gezond "$(git rev-parse --short HEAD)"; then
    trap - ERR
    terugzetten "healthcheck mislukt"
fi
trap - ERR

# Release-modus: auto-deploy.sh volgt vanaf nu geen main meer (zie daar).
mkdir -p "$(dirname "$RELEASE_MODUS")"
printf '%s\n' "$TAG" > "$RELEASE_MODUS"
log "zelfupdate klaar: $VAN -> $TAG (back-up $BDIR)."
# De laatste drie back-ups van updates blijven; oudere zijn volledige kopieën van de
# database en horen niet eeuwig te blijven staan. De datum in de naam geeft de volgorde.
find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'update-20[0-9][0-9]-*' 2>/dev/null \
    | sort -r | tail -n +4 | while IFS= read -r oud; do
        rm -rf -- "$oud" && log "oude back-up gewist: $(basename "$oud")"
    done || log "WAARSCHUWING: oude back-ups niet opgeruimd."
status klaar "klaar"
exit 0
