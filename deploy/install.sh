#!/bin/sh
# =============================================================================
# deploy/install.sh  -  Installatie in één regel (publieke release)
# =============================================================================
# WAT:   Zet de orchestrator op een Linux-host met Docker:
#          1. controleert docker + docker compose v2;
#          2. haalt de code op (git clone van REPO_URL op de nieuwste release-tag,
#             of main als er nog geen release is) als dit script niet al in een
#             checkout draait;
#          3. maakt config/config.env uit het voorbeeld met een WILLEKEURIG DB-
#             wachtwoord, en een aparte map keys/ (700) voor de sleutels die de app maakt;
#          4. start de stack (docker compose up -d --build) en toont de URL.
#        Idempotent: een bestaande config/config.env blijft staan.
# WAAROM (publieke release): eenvoudige installatie met één regel:
#          curl -fsSL https://raw.githubusercontent.com/<org>/pentesting/main/deploy/install.sh | sh
# VEILIG: geen secrets in uitvoer of log; enkel POSIX sh; stopt bij de eerste fout.
# Omgeving: REPO_URL, INSTALL_DIR (standaard ./orchestrator), APP_TAAL (en|nl),
#           NO_START=1 (enkel klaarzetten, niet starten).
# =============================================================================
set -eu

REPO_URL="${REPO_URL:-https://github.com/jbogaert-labs/labstrike.git}"
INSTALL_DIR="${INSTALL_DIR:-orchestrator}"

say() { printf '==> %s\n' "$*"; }
fail() { printf 'FOUT/ERROR: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || fail "Docker ontbreekt / Docker is not installed (https://docs.docker.com/engine/install/)."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 ontbreekt / Docker Compose v2 is missing."

# --- 2. Code ophalen (tenzij we al in een checkout staan) -------------------------
if [ -f docker-compose.yml ] && [ -f Dockerfile.orchestrator ]; then
    say "Bestaande checkout gebruikt / using existing checkout: $(pwd)"
else
    command -v git >/dev/null 2>&1 || fail "git ontbreekt / git is not installed."
    if [ ! -d "$INSTALL_DIR/.git" ]; then
        say "Ophalen / cloning $REPO_URL -> $INSTALL_DIR"
        git clone --quiet "$REPO_URL" "$INSTALL_DIR"
    fi
    cd "$INSTALL_DIR"
    # Nieuwste semver-release-tag, anders blijven we op de standaardbranch.
    TAG="$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -v -- '-' | head -n1 || true)"
    if [ -n "$TAG" ]; then
        say "Versie / version $TAG"
        git -c advice.detachedHead=false checkout --quiet "$TAG"
    fi
fi

# --- 3. Configuratie en geheimen ------------------------------------------------
umask 077
mkdir -p config update results
geheim() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
if [ ! -f config/config.env ]; then
    say "config/config.env aanmaken / creating config/config.env"
    WW="$(geheim)"
    # Enkel het DB-wachtwoord en de taal invullen; de rest blijft het voorbeeld.
    sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$WW/" \
        -e "s/^APP_TAAL=.*/APP_TAAL=${APP_TAAL:-en}/" \
        config/config.env.example > config/config.env
    chmod 600 config/config.env
    grep -q '^DB_PASSWORD=' config/config.env && sed -i "s/^DB_PASSWORD=.*/DB_PASSWORD=$WW/" config/config.env
    unset WW
fi
# Session and vault keys: the app makes them in keys/ at its first start, apart from the
# data they protect (docs/backup.md). A key already in config/ stays in use.
mkdir -p keys
chmod 700 keys

# --- 4. Starten -------------------------------------------------------------------
if [ "${NO_START:-0}" = "1" ]; then
    say "Klaar (niet gestart) / ready (not started). Start: docker compose up -d --build"
    exit 0
fi
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo onbekend)" \
BUILD_DATUM="$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    docker compose up -d --build
POORT="$(sed -n 's/^WEB_PORT=//p' .env 2>/dev/null | tail -n1 || true)"
say "Klaar / done: http://$(hostname -I 2>/dev/null | awk '{print $1}'):${POORT:-8090}"
say "Eerste account / first account: cd $(pwd) && docker compose exec orchestrator python -m backend.lokale_accounts create <name>"
say "Scope: config/config.env. Documentatie / documentation: https://docs.jbogaert.be/labstrike/"
