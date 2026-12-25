#!/usr/bin/env bash
# =============================================================================
# LabStrike: one-line install and update for Linux
# =============================================================================
#   curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | bash
#
# Only scan systems you own, or whose owner gave you written permission.
#
# What it does:
#   1. checks CPU architecture, RAM and free disk space against the requirements
#      in the documentation;
#   2. offers to install Docker (get.docker.com) when it is missing;
#   3. downloads compose.yaml and the backup script of the latest release to
#      /opt/pentest;
#   4. creates .env with random secrets (mode 600). An existing .env is never
#      overwritten, only missing lines are added, so the same command also updates;
#   5. pulls the images, starts the app and shows the address;
#   6. on a new installation: enables a nightly database backup (systemd timer).
#
# Options (environment variables):
#   INSTALL_DIR=/opt/pentest   installation folder
#   COMPOSE_URL=...            other source for compose.yaml (for example a fork)
#   NONINTERACTIVE=1           no questions (Docker is installed right away)
#   IGNORE_REQUIREMENTS=1      continue below the minimum requirements
#   BACKUP=0|1                 skip the nightly backup, or add it to an existing installation
#   PORT=8090 APP_TAAL=en|nl   only used when a new .env is created
#
# No secrets are printed. All logic is in main(), called on the last line, so an
# interrupted download never runs half a script.
# =============================================================================
set -euo pipefail

# The folder keeps its first name, so the same command also updates older installations.
INSTALL_DIR="${INSTALL_DIR:-/opt/pentest}"
# Empty: compose.yaml of the latest release (see fetch_files).
COMPOSE_URL="${COMPOSE_URL:-}"
REPO_URL="https://github.com/jbogaert-labs/labstrike"
RAW_URL="https://raw.githubusercontent.com/jbogaert-labs/labstrike"
UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"
DOCS_URL="https://docs.jbogaert.be/labstrike/"

# Minimum and recommended requirements. README.md and docs/install(.nl).md show the same
# values (checked by tests/test_installatie_1regel.py).
MIN_RAM_MB=1024
REC_RAM_MB=2048
MIN_DISK_GB=5
REC_DISK_GB=20
MIN_CPUS=1
REC_CPUS=2

# Colour only when stdout is a terminal (no escape codes in log files).
if [ -t 1 ]; then B=$'\e[1m'; R=$'\e[31m'; Y=$'\e[33m'; G=$'\e[32m'; N=$'\e[0m'; else B=""; R=""; Y=""; G=""; N=""; fi
say()  { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
warn() { printf '%sWARNING:%s %s\n' "$Y" "$N" "$*" >&2; }
fail() { printf '%sERROR:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

# Root is needed for /opt and the Docker installation: use sudo only when not root.
SUDO=""
DOCKER=(docker)

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null 2>&1 || fail "Run as root or install sudo."
        SUDO="sudo"
    fi
}

# Ask yes/no through /dev/tty: with 'curl | bash' stdin is the script itself.
ask_yes() {
    local question="$1" answer=""
    if [ "${NONINTERACTIVE:-0}" = "1" ]; then return 0; fi
    if ! { true </dev/tty; } 2>/dev/null; then
        fail "$question No terminal to ask; rerun with NONINTERACTIVE=1 to accept."
    fi
    printf '%s [y/N] ' "$question" >/dev/tty
    read -r answer </dev/tty || true
    case "$answer" in [yYjJ]*) return 0 ;; *) return 1 ;; esac
}

# Stop below the minimum (unless IGNORE_REQUIREMENTS=1), warn below the recommendation.
check_min() {  # $1 = name, $2 = value, $3 = minimum, $4 = recommended, $5 = unit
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

# Free space (GB) on the file system of $1; the first existing parent counts.
free_gb() {
    local path="$1"
    while [ ! -e "$path" ]; do path="$(dirname "$path")"; done
    df -Pk "$path" | awk 'NR==2 {print int($4 / 1048576)}'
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
        # The official script does not know every distribution.
        if ! $SUDO sh "$tmp"; then
            rm -f "$tmp"
            fail "Docker could not be installed automatically on this system. Install Docker Engine with Compose v2 yourself (https://docs.docker.com/engine/install/) and run this command again."
        fi
        rm -f "$tmp"
        # On systemd hosts the installation usually starts the daemon already.
        if command -v systemctl >/dev/null 2>&1; then $SUDO systemctl enable --now docker >/dev/null 2>&1 || true; fi
    fi
    # Without membership of the docker group, docker only works through sudo.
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
    # Images go to Docker's own folder, which needs enough space as well.
    local root
    root="$("${DOCKER[@]}" info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
    if [ -n "$root" ]; then
        check_min "Free disk ($root)" "$(free_gb "$root")" "$MIN_DISK_GB" "$REC_DISK_GB" "GB"
    fi
}

# Tag of the latest release (vX.Y.Z): GitHub redirects /releases/latest to it.
latest_tag() {
    local url
    url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$REPO_URL/releases/latest")" || return 1
    case "$url" in
        */releases/tag/v[0-9]*) printf '%s' "${url##*/}" ;;
        *) return 1 ;;
    esac
}

# Download $1 to $INSTALL_DIR/$2 with mode $3. Replaced only after a complete download, so
# an interrupted one keeps the previous file.
fetch() {
    local tmp
    tmp="$(mktemp)"
    if ! curl -fsSL "$1" -o "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    $SUDO install -m "$3" "$tmp" "$INSTALL_DIR/$2"
    rm -f "$tmp"
}

fetch_files() {
    local tag
    if [ -z "$COMPOSE_URL" ]; then
        tag="$(latest_tag)" \
            || fail "Could not find the latest release on github.com. Check that this machine can reach github.com and raw.githubusercontent.com, then run the command again."
        say "Latest release: $tag"
        COMPOSE_URL="$RAW_URL/$tag/deploy/compose.yaml"
    fi
    say "Downloading compose.yaml to $INSTALL_DIR"
    $SUDO mkdir -p "$INSTALL_DIR"
    fetch "$COMPOSE_URL" compose.yaml 0644 || fail "Could not download $COMPOSE_URL"
    # The backup script is next to compose.yaml in the same release.
    fetch "${COMPOSE_URL%/*}/db-backup.sh" db-backup.sh 0755 \
        || warn "Could not download the backup script; the app works without it."
    fetch "${COMPOSE_URL%/*}/db-restore.sh" db-restore.sh 0755 \
        || warn "Could not download the restore script; the app works without it."
}

# Random hex ($1 = number of bytes) from the kernel; no openssl needed.
rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

NEW_INSTALL=0

# A member of the docker group runs compose without sudo, and compose must be able to read
# .env. Give the file (still mode 600) to that user; this group has root rights anyway.
own_env() {
    if [ "${DOCKER[0]}" = docker ] && [ ! -r "$1" ]; then $SUDO chown "$(id -u)" "$1"; fi
}

write_env() {
    local env="$INSTALL_DIR/.env"
    if $SUDO test -f "$env"; then
        say "Keeping existing .env (never overwritten)"
        # Only add secrets that are missing (.env of an older version); existing lines
        # stay as they are. The leading newline covers a file without one at the end.
        local key
        for key in SESSION_SECRET GEHEIM_SLEUTEL; do
            if ! $SUDO grep -q "^$key=" "$env"; then
                say "Adding missing $key to .env"
                if [ "$key" = SESSION_SECRET ]; then
                    printf '\n%s=%s\n' "$key" "$(rand_hex 48)" | $SUDO tee -a "$env" >/dev/null
                else
                    printf '\n%s=%s\n' "$key" "$(rand_hex 32)" | $SUDO tee -a "$env" >/dev/null
                fi
            fi
        done
        # Older versions looked up CVE details without a line in .env. Keep that on for an
        # existing installation; only a new one starts with it off.
        if ! $SUDO grep -Eq '^[[:space:]]*(export[[:space:]]+)?CVE_ENRICH_ENABLED[[:space:]]*=' "$env"; then
            say "Adding CVE_ENRICH_ENABLED=true to .env (keeps the current behaviour)"
            # The leading newline also covers a file without one at the end.
            printf '\n# Look up CVE details at NVD and FIRST (sends product names and versions found).\nCVE_ENRICH_ENABLED=true\n' \
                | $SUDO tee -a "$env" >/dev/null
        fi
        $SUDO chmod 600 "$env"
        own_env "$env"
        return
    fi
    NEW_INSTALL=1
    say "Creating .env with random secrets (chmod 600)"
    local tmp
    tmp="$(mktemp)"
    chmod 600 "$tmp"
    cat >"$tmp" <<EOF
# LabStrike settings. Created by install.sh on $(date -u '+%Y-%m-%d').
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
# Time zone for times, daily windows and deadlines, e.g. Europe/Paris. Empty = UTC.
TIMEZONE=$(host_timezone)

# Scope: empty = nothing in scope. Comma-separated CIDRs. SCOPE_HOST_ADDRESSES:
# LAN addresses of this host, never a target (check the detected value).
SCOPE_ALLOWED_SUBNETS=
SCOPE_HOST_ADDRESSES=$(host_addresses)
SCOPE_NEVER_TOUCH=

# What is yours. Empty = nothing can be scanned. Only add systems you own.
# Web pentest: your own host names, comma-separated, e.g. app.example.com
WEBPENTEST_ALLOWLIST=
# Web pentest: IP addresses or CIDRs of your own apps on the LAN, e.g. 10.0.0.5
WEBPENTEST_LAN_VIPS=
# Database pentest: IP addresses or CIDRs of your own database servers
DBPENTEST_ALLOWLIST=

# Optional: look up CVE details at NVD and FIRST (sends product names and versions found).
CVE_ENRICH_ENABLED=false

# Delete old history from the database after this many days (0 = never): logs and light
# scans, differences between runs, and the runs. Findings and the action log always stay.
BEWAAR_LOGS_DAGEN=90
BEWAAR_VERGELIJK_DAGEN=180
BEWAAR_RUNS_DAGEN=365

# Optional: local LLM (Ollama) for advisory verdicts.
AI_ENABLED=false
OLLAMA_URL=
EOF
    $SUDO install -m 0600 "$tmp" "$env"
    rm -f "$tmp"
    own_env "$env"
}

PULL_HINT="Could not download the images from ghcr.io. Check that this machine can reach ghcr.io and pkg-containers.githubusercontent.com (firewall, proxy, DNS), then run the command again."

# Are all images of compose.yaml already on this machine?
images_present() {
    local image images
    images="$("${DOCKER[@]}" compose config --images)" || return 1
    [ -n "$images" ] || return 1
    for image in $images; do
        "${DOCKER[@]}" image inspect "$image" >/dev/null 2>&1 || return 1
    done
}

# Time zone of this host (e.g. Europe/Paris), or empty when it cannot be read.
host_timezone() {
    local zone
    zone="$(timedatectl show --property=Timezone --value 2>/dev/null || true)"
    [ -n "$zone" ] || zone="$(cat /etc/timezone 2>/dev/null || true)"
    # Only a plain zone name goes into .env.
    if [[ "$zone" =~ ^[A-Za-z0-9_+/-]{1,64}$ ]]; then printf '%s' "$zone"; fi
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
    if ! "${DOCKER[@]}" compose pull; then
        images_present || fail "$PULL_HINT"
        warn "$PULL_HINT Continuing with the images that are already on this machine."
    fi
    say "Starting"
    "${DOCKER[@]}" compose up -d --remove-orphans \
        || fail "Start failed. See: cd $INSTALL_DIR && ${DOCKER[*]} compose logs"
}

# Nightly database backup: a systemd timer that runs db-backup.sh. Enabled on a new
# installation; an existing one only gets it with BACKUP=1.
setup_backup() {
    local docker_bin
    [ "${BACKUP:-}" = "0" ] && return 0
    $SUDO test -f "$INSTALL_DIR/db-backup.sh" || return 0
    if [ "$NEW_INSTALL" != "1" ] && [ "${BACKUP:-}" != "1" ] && [ ! -f "$UNIT_DIR/pentest-backup.timer" ]; then
        say "No nightly backup yet. Add it by running this command again with BACKUP=1 (see ${DOCS_URL}backup/)"
        return 0
    fi
    if ! systemctl show --property=Version >/dev/null 2>&1; then
        warn "No systemd on this machine: run $INSTALL_DIR/db-backup.sh from your own scheduler (see ${DOCS_URL}backup/)."
        return 0
    fi
    docker_bin="$(command -v docker)"
    $SUDO tee "$UNIT_DIR/pentest-backup.service" >/dev/null <<EOF
# Created by the LabStrike installer. One verified database backup.
[Unit]
Description=LabStrike database backup
After=docker.service

[Service]
Type=oneshot
Environment="STACK_DIR=$INSTALL_DIR"
Environment="COMPOSE=$docker_bin compose"
Environment=BACKUP_BEWAAR_DAGEN=14
Environment=BACKUP_LOG_FILE=/var/log/pentest-backup.log
Environment=BACKUP_LOCK_FILE=/run/pentest-backup.lock
ExecStart="$INSTALL_DIR/db-backup.sh"
EOF
    $SUDO tee "$UNIT_DIR/pentest-backup.timer" >/dev/null <<EOF
# Created by the LabStrike installer. Every night at 03:30.
[Unit]
Description=Nightly LabStrike database backup

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
EOF
    if $SUDO systemctl daemon-reload && $SUDO systemctl enable --now pentest-backup.timer >/dev/null 2>&1; then
        say "Nightly backup at 03:30 to $INSTALL_DIR/backup ${G}OK${N}"
    else
        warn "The nightly backup could not be enabled (see ${DOCS_URL}backup/)."
    fi
}

show_result() {
    local port ip
    port="$($SUDO sed -n 's/^PORT=//p' "$INSTALL_DIR/.env" | tail -n1)"
    port="${port:-8090}"
    # First IP address of this host. Not every distribution has 'hostname -I'.
    ip="$({ hostname -I 2>/dev/null || true; } | awk '{print $1}')"
    [ -n "$ip" ] || ip="$(host_addresses | cut -d, -f1)"
    ip="${ip:-localhost}"
    printf '\n%sReady.%s\n' "$G" "$N"
    printf '  Web UI:         http://%s:%s\n' "$ip" "$port"
    printf '  Documentation:  %s\n' "$DOCS_URL"
    printf '  Folder:         %s (settings in .env)\n' "$INSTALL_DIR"
    printf '  First account:  cd %s && %s compose exec orchestrator python -m backend.lokale_accounts create <name>\n' \
        "$INSTALL_DIR" "${DOCKER[*]}"
    printf '  Update later:   run the same install command again.\n'
    printf '\n%sOnly scan systems you own%s, or whose owner gave you written permission.\n' "$B" "$N"
}

main() {
    command -v curl >/dev/null 2>&1 || fail "curl is required (apt install curl)."
    need_root
    check_requirements
    ensure_docker
    fetch_files
    write_env
    start_stack
    setup_backup
    show_result
}

main "$@"
