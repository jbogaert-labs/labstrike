# shellcheck shell=bash
# =============================================================================
# deploy/gedeeld.sh  -  Hulpfuncties voor auto-deploy.sh en self-update.sh
# =============================================================================
# WAT:   (1) health_url: het adres van /health met de poort uit .env;
#        (2) bezet / wacht_tot_vrij: loopt er nog een run of cyclus, of begint het
#            autonome venster bijna?
#        (3) laad_sql: schema of seed laden zonder de app te blokkeren.
# WAAROM: beide scripts hermaken de orchestrator. Met een andere WEB_PORT leek een
#        gezonde versie kapot, en een herstart midden in een run liet het doel zonder
#        rollback achter. Dit bestand wordt enkel ingelezen (source), nooit uitgevoerd;
#        de aanroeper zet STACK_DIR, COMPOSE en log().
# =============================================================================

# lees_waarde <bestand> <SLEUTEL>: de laatste waarde, zonder aanhalingstekens, spaties of
# commentaar. Leest enkel tekst: een .env-bestand wordt hier nooit als script uitgevoerd.
lees_waarde() {
    { sed -n "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*//p" "$1" 2>/dev/null || true; } \
        | tail -n1 | sed 's/[[:space:]]#.*$//' | tr -d "\"' \r"
}

health_url() {
    local poort="${WEB_PORT:-}"
    [[ -n "$poort" ]] || poort="$(lees_waarde "$STACK_DIR/.env" WEB_PORT)"
    [[ "$poort" =~ ^[0-9]{1,5}$ ]] || poort=8090
    printf 'http://127.0.0.1:%s/health\n' "$poort"
}

# In het autonome venster, of minder dan 5 minuten ervoor? Zo ja: toont het venster
# (':45-:00') en geeft 0. Enkel als de scheduler aan staat.
# WAAROM telt een breed venster niet mee: samen met de 5 minuten ervoor blijft er dan per
# uur (bijna) geen moment over en kwam geen enkele update er nog door. Een kort venster
# mijden we helemaal; bij een breed wachten we enkel op echte runs en cycli (zie bezet).
_in_venster() {
    local aan start eind nu marge=5 minst_vrij=15
    aan="$(lees_waarde "$STACK_DIR/config/config.env" SCHEDULER_ENABLED | tr 'A-Z' 'a-z')"
    [[ "$aan" =~ ^(1|true|ja|yes|y)$ ]] || return 1
    start="$(lees_waarde "$STACK_DIR/config/config.env" SCHEDULER_WINDOW_START_MIN)"
    eind="$(lees_waarde "$STACK_DIR/config/config.env" SCHEDULER_WINDOW_END_MIN)"
    [[ "$start" =~ ^[0-9]{1,2}$ ]] || start=45
    [[ "$eind" =~ ^[0-9]{1,2}$ ]] || eind=60
    start=$((10#$start)); eind=$((10#$eind))
    # Een ongeldig venster is voor de scheduler dicht: dan start er geen cyclus.
    (( start < eind && eind <= 60 )) || return 1
    (( 60 - (eind - start + marge) >= minst_vrij )) || return 1
    nu="${NU_MINUUT:-$(date -u +%M)}"; nu=$((10#$nu))
    # Een venster dat net na het hele uur begint: de marge valt in het vorige uur.
    (( (nu >= start - marge && nu < eind) || nu >= 60 + start - marge )) || return 1
    printf ':%02d-:%02d\n' "$start" "$((eind % 60))"
}

# bezet: zegt (op stdout) waarom hermaken nu niet kan en geeft 0; vrij = 1.
# Antwoordt de database niet, dan telt dat als vrij: een update moet een kapotte
# installatie kunnen herstellen, en zonder database start er geen run.
bezet() {
    local n venster
    if venster="$(_in_venster)"; then echo "het autonome venster ($venster) is open of begint bijna"; return 0; fi
    n="$($COMPOSE exec -T db sh -c 'psql -tAq -U "$POSTGRES_USER" -d "$POSTGRES_DB"' 2>/dev/null <<'SQL' || true
SELECT (SELECT count(*) FROM attack_runs WHERE status = 'bezig')
     + (SELECT count(*) FROM scheduler_log WHERE finished_at IS NULL AND started_at > now() - interval '2 hours');
SQL
)"
    n="$(tr -dc '0-9' <<<"$n")"
    if [[ -n "$n" && "$n" != 0 ]]; then echo "er loopt nog een run of cyclus"; return 0; fi
    return 1
}

# wacht_tot_vrij <seconden>: 0 = vrij, 1 = na die tijd nog bezet (reden in BEZET_REDEN).
BEZET_REDEN=""
wacht_tot_vrij() {
    local einde=$((SECONDS + $1)) gemeld=""
    while BEZET_REDEN="$(bezet)"; do
        [[ -n "$gemeld" ]] || { log "wachten: $BEZET_REDEN (hoogstens $(( $1 / 60 )) min)."; gemeld=1; }
        (( SECONDS < einde )) || return 1
        sleep "${WACHT_PAUZE:-15}"
    done
    return 0
}

# laad_sql <bestand>: schema of seed in de database laden (idempotent). WAAROM lock_timeout:
# ALTER TABLE wacht op elke lopende transactie, en al het andere wacht dan achter het
# schema. Na 5 s laten we dus los en proberen we het straks opnieuw; een andere fout stopt
# meteen.
laad_sql() {
    local poging fout
    for poging in $(seq 1 "${SQL_POGINGEN:-12}"); do
        # shellcheck disable=SC2016  # de variabelen bestaan enkel in de db-container
        if fout="$($COMPOSE exec -T db sh -c 'PGOPTIONS="-c lock_timeout=5s" psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$1" 2>&1 >/dev/null)"; then
            return 0
        fi
        grep -Eq 'lock timeout|deadlock detected' <<<"$fout" || break
        log "$1: een tabel is in gebruik, straks opnieuw (poging $poging)."
        sleep "${SQL_PAUZE:-5}"
    done
    log "FOUT bij laden van $1: $(grep -m1 ERROR <<<"$fout" || true)"
    return 1
}
