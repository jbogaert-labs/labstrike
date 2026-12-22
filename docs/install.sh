#!/usr/bin/env bash
# =============================================================================
# docs/install.sh  -  1-regel-installatie (en update) voor Linux
# =============================================================================
# GEBRUIK:  curl -fsSL https://docs.jbogaert.be/pentest/install.sh | bash
# WAT:   1. controleert CPU-architectuur (amd64/arm64), RAM en vrije schijfruimte tegen
#           de minimale vereisten (zelfde waarden als README en docs/install.md);
#        2. installeert Docker via get.docker.com als het ontbreekt (vraagt eerst via
#           /dev/tty; NONINTERACTIVE=1 slaat de vraag over) en controleert Compose v2;
#        3. haalt compose.yaml uit de repo (main) naar /opt/pentest;
#        4. maakt .env met willekeurige geheimen (600). Een bestaande .env wordt NOOIT
#           overschreven, zodat hetzelfde commando ook updatet;
#        5. docker compose pull + up -d en toont de URL en de documentatie.
# WAAROM: Jonas 14-12 (online zetten): installatie in één regel, zonder git-checkout of
#        bouwstap, met dezelfde veilige stand als de plugin (scope leeg, login verplicht).
# VEILIG: geen geheimen in de uitvoer; stopt bij de eerste fout (set -euo pipefail);
#        de hele logica zit in main() die pas op de laatste regel draait, zodat een
#        afgebroken download via 'curl | bash' nooit een half script uitvoert.
# OMGEVING (optioneel):
#        INSTALL_DIR=/opt/pentest   installatiemap
#        COMPOSE_URL=...               andere bron voor compose.yaml (bv. een fork)
#        NONINTERACTIVE=1              geen vragen (Docker wordt dan meteen geïnstalleerd)
#        IGNORE_REQUIREMENTS=1         doorgaan onder de minimale vereisten (eigen risico)
#        PORT=8090 APP_TAAL=en|nl      enkel gebruikt bij het aanmaken van een nieuwe .env
# =============================================================================
set -euo pipefail

REPO="pentest"
INSTALL_DIR="${INSTALL_DIR:-/opt/$REPO}"
COMPOSE_URL="${COMPOSE_URL:-https://raw.githubusercontent.com/jbogaert-labs/pentest/main/deploy/compose.yaml}"
DOCS_URL="https://docs.jbogaert.be/$REPO/"

# Minimale en aanbevolen vereisten. WAAROM hier als constanten: README.md en
# docs/install(.nl).md tonen exact deze waarden (tests/test_installatie_1regel.py bewaakt dat).
MIN_RAM_MB=1024
REC_RAM_MB=2048
MIN_DISK_GB=5
REC_DISK_GB=20
MIN_CPUS=1
REC_CPUS=2

# Kleur enkel als stdout een terminal is (in logbestanden geen escape-codes).
if [ -t 1 ]; then B=$'\e[1m'; R=$'\e[31m'; Y=$'\e[33m'; G=$'\e[32m'; N=$'\e[0m'; else B=""; R=""; Y=""; G=""; N=""; fi
say()  { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
warn() { printf '%sWARNING:%s %s\n' "$Y" "$N" "$*" >&2; }
fail() { printf '%sERROR:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

# Root nodig voor /opt en de Docker-installatie: sudo enkel als we geen root zijn.
SUDO=""
DOCKER=(docker)

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null 2>&1 || fail "Run as root or install sudo."
        SUDO="sudo"
    fi
}

# Vraag ja/nee via /dev/tty. WAAROM /dev/tty: bij 'curl | bash' is stdin het script zelf.
ask_yes() {
    local vraag="$1" antwoord=""
    if [ "${NONINTERACTIVE:-0}" = "1" ]; then return 0; fi
    if ! { true </dev/tty; } 2>/dev/null; then
        fail "$vraag No terminal to ask; rerun with NONINTERACTIVE=1 to accept."
    fi
    printf '%s [y/N] ' "$vraag" >/dev/tty
    read -r antwoord </dev/tty || true
    case "$antwoord" in [yYjJ]*) return 0 ;; *) return 1 ;; esac
}

# Onder het minimum stoppen (tenzij IGNORE_REQUIREMENTS=1), onder aanbevolen waarschuwen.
check_min() {  # $1 = naam, $2 = waarde, $3 = minimum, $4 = aanbevolen, $5 = eenheid
    if [ "$2" -lt "$3" ]; then
        if [ "${IGNORE_REQUIREMENTS:-0}" = "1" ]; then
            warn "$1: $2 $5 is below the minimum of $3 $5 (IGNORE_REQUIREMENTS=1, continuing)."
        else
            fail "$1: $2 $5 is below the minimum of $3 $5. Set IGNORE_REQUIREMENTS=1 to continue anyway."
        fi
    elif [ "$2" -lt "$4" ]; then
        warn "$1: $2 $5 is below the recommended $4 $5."
    else
        say "$1: $2 $5 ${G}OK${N}"
    fi
}

# Vrije ruimte (GB) op het bestandssysteem van $1; de eerste bestaande ouder telt.
free_gb() {
    local pad="$1"
    while [ ! -e "$pad" ]; do pad="$(dirname "$pad")"; done
    df -Pk "$pad" | awk 'NR==2 {print int($4 / 1048576)}'
}

check_requirements() {
    [ "$(uname -s)" = "Linux" ] || fail "This script is for Linux. On Windows use install.ps1 (see $DOCS_URL)."
    local arch
    arch="$(uname -m)"
    case "$arch" in
        x86_64 | amd64) say "CPU architecture: amd64 ${G}OK${N}" ;;
        aarch64 | arm64) say "CPU architecture: arm64 ${G}OK${N}" ;;
        *) fail "CPU architecture $arch is not supported (amd64 or arm64 required)." ;;
    esac
    check_min "CPU cores" "$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)" "$MIN_CPUS" "$REC_CPUS" "core(s)"
    local ram_mb
    ram_mb="$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)"
    check_min "RAM" "$ram_mb" "$MIN_RAM_MB" "$REC_RAM_MB" "MB"
    check_min "Free disk ($INSTALL_DIR)" "$(free_gb "$INSTALL_DIR")" "$MIN_DISK_GB" "$REC_DISK_GB" "GB"
}

ensure_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        warn "Docker is not installed."
        ask_yes "Install Docker now with the official script from get.docker.com?" \
            || fail "Docker is required. Install it (https://docs.docker.com/engine/install/) and run this command again."
        command -v curl >/dev/null 2>&1 || fail "curl is required to install Docker."
        local tmp
        tmp="$(mktemp)"
        curl -fsSL https://get.docker.com -o "$tmp"
        $SUDO sh "$tmp"
        rm -f "$tmp"
        # Op systemd-hosts start de installatie de daemon meestal al; anders hier.
        if command -v systemctl >/dev/null 2>&1; then $SUDO systemctl enable --now docker >/dev/null 2>&1 || true; fi
    fi
    # Zonder lidmaatschap van de docker-groep werkt docker enkel via sudo.
    if ! docker info >/dev/null 2>&1; then
        if [ -n "$SUDO" ] && $SUDO docker info >/dev/null 2>&1; then
            DOCKER=("$SUDO" docker)
        else
            fail "Docker is installed but not running (try: sudo systemctl start docker)."
        fi
    fi
    "${DOCKER[@]}" compose version >/dev/null 2>&1 \
        || fail "Docker Compose v2 is missing (install the docker-compose-plugin package)."
    local cv
    cv="$("${DOCKER[@]}" compose version --short 2>/dev/null || echo "?")"
    say "Docker $("${DOCKER[@]}" version --format '{{.Server.Version}}' 2>/dev/null || echo "?"), Compose $cv ${G}OK${N}"
    # Images komen in Docker's eigen map: ook daar moet genoeg ruimte zijn.
    local root
    root="$("${DOCKER[@]}" info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
    if [ -n "$root" ]; then
        check_min "Free disk ($root)" "$(free_gb "$root")" "$MIN_DISK_GB" "$REC_DISK_GB" "GB"
    fi
}

fetch_compose() {
    say "Downloading compose.yaml to $INSTALL_DIR"
    $SUDO mkdir -p "$INSTALL_DIR"
    local tmp
    tmp="$(mktemp)"
    if ! curl -fsSL "$COMPOSE_URL" -o "$tmp"; then
        rm -f "$tmp"
        fail "Could not download $COMPOSE_URL"
    fi
    # Atomisch vervangen: een afgebroken download laat de vorige compose.yaml staan.
    $SUDO install -m 0644 "$tmp" "$INSTALL_DIR/compose.yaml"
    rm -f "$tmp"
}

# Willekeurige hex (aantal bytes = $1) uit de kernel-RNG; geen openssl nodig.
rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

write_env() {
    local env="$INSTALL_DIR/.env"
    if $SUDO test -f "$env"; then
        say "Keeping existing .env (never overwritten)"
        # Wel ontbrekende geheimen aanvullen (bv. .env van een oudere versie), zonder
        # bestaande regels te wijzigen.
        local sleutel
        for sleutel in SESSION_SECRET GEHEIM_SLEUTEL; do
            if ! $SUDO grep -q "^$sleutel=" "$env"; then
                say "Adding missing $sleutel to .env"
                if [ "$sleutel" = SESSION_SECRET ]; then
                    printf '%s=%s\n' "$sleutel" "$(rand_hex 48)" | $SUDO tee -a "$env" >/dev/null
                else
                    printf '%s=%s\n' "$sleutel" "$(rand_hex 32)" | $SUDO tee -a "$env" >/dev/null
                fi
            fi
        done
        $SUDO chmod 600 "$env"
        return
    fi
    say "Creating .env with random secrets (chmod 600)"
    local tmp
    tmp="$(mktemp)"
    chmod 600 "$tmp"
    cat >"$tmp" <<EOF
# Pentest orchestrator settings. Created by install.sh on $(date -u '+%Y-%m-%d').
# Never overwritten by install.sh: edit freely, then run: docker compose up -d
# All keys: ${DOCS_URL}configuration/

# Secrets (random, keep private). SESSION_SECRET signs the login cookie,
# GEHEIM_SLEUTEL encrypts stored audit credentials (32 bytes hex).
SESSION_SECRET=$(rand_hex 48)
GEHEIM_SLEUTEL=$(rand_hex 32)

# Web UI
PORT=${PORT:-8090}
BIND_ADDRESS=0.0.0.0
APP_TAAL=${APP_TAAL:-en}

# Scope: empty = nothing in scope. Comma-separated CIDRs. SCOPE_HOST_ADDRESSES:
# LAN addresses of this host, never a target (check the detected value).
SCOPE_ALLOWED_SUBNETS=
SCOPE_HOST_ADDRESSES=$(host_addresses)
SCOPE_NEVER_TOUCH=

# Optional: local LLM (Ollama) for advisory verdicts.
AI_ENABLED=false
OLLAMA_URL=
EOF
    $SUDO install -m 0600 "$tmp" "$env"
    rm -f "$tmp"
}

# LAN addresses of this host, comma-separated (empty if they cannot be read). Docker's own
# bridges are left out: those are not addresses other machines use.
host_addresses() {
    command -v ip >/dev/null 2>&1 || return 0
    ip -o -4 addr show scope global 2>/dev/null \
        | awk '$2 !~ /^(docker|br-|veth)/ {split($4, a, "/"); print a[1]}' | sort -u | paste -sd, - || true
}

start_stack() {
    cd "$INSTALL_DIR"
    say "Pulling images"
    # Een mislukte pull is geen harde fout: staan de images al lokaal (update zonder
    # internet of registry even weg), dan draait de bestaande versie verder. Ontbreken
    # ze, dan faalt 'up' hieronder met dezelfde uitleg.
    local hint="the images could not be downloaded from ghcr.io. If this is the first release, the packages may not be public yet; see $DOCS_URL"
    if ! "${DOCKER[@]}" compose pull; then
        warn "Pull failed: $hint"
    fi
    say "Starting"
    "${DOCKER[@]}" compose up -d --remove-orphans || fail "Start failed: $hint"
}

show_result() {
    local port ip
    port="$($SUDO sed -n 's/^PORT=//p' "$INSTALL_DIR/.env" | tail -n1)"
    port="${port:-8090}"
    # Eerste IP-adres van deze host (runtime, geen vast adres in het script).
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    ip="${ip:-localhost}"
    printf '\n%sReady.%s\n' "$G" "$N"
    printf '  Web UI:         http://%s:%s\n' "$ip" "$port"
    printf '  Documentation:  %s\n' "$DOCS_URL"
    printf '  Folder:         %s (settings in .env)\n' "$INSTALL_DIR"
    printf '  First account:  cd %s && %s compose exec orchestrator python -m backend.lokale_accounts aanmaken <name>\n' \
        "$INSTALL_DIR" "${DOCKER[*]}"
    printf '  Update later:   run the same install command again.\n'
}

main() {
    command -v curl >/dev/null 2>&1 || fail "curl is required."
    need_root
    check_requirements
    ensure_docker
    fetch_compose
    write_env
    start_stack
    show_result
}

main "$@"
