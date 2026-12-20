#!/usr/bin/env bash
# =============================================================================
# scripts/publiek-scan.sh  -  lekscan van de repo zelf (geheimen + interne adressen)
# =============================================================================
# WAT:   scant elk bestand dat git kent (dus ook tests/, docs/, BACKLOG.md) op
#          (1) geheimen met gitleaks (.gitleaks.toml), als gitleaks er is;
#          (2) interne IP's/namen (PATROON hieronder), met .release-allow als
#              smalle lijst van toegelaten regels (grep -vEf, nooit een lege regel).
#          sh scripts/publiek-scan.sh
# WAAROM: Jonas 20-12: jbogaert-labs/pentest is nu de bron (publieke repo, CI gratis).
#        Er is geen aparte "schone export" meer: wat in git staat IS publiek. Deze scan
#        draait daarom in CI bij elke PR (job lekscan) en hoort vóór elke push lokaal.
#        Voorheen exporteerde dit script eerst met .publicignore (privé-bronrepo).
# VEREIST: git, grep; gitleaks optioneel (GITLEAKS=pad, anders 'gitleaks' in PATH).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
PATROON='(^|[^0-9])(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}|jbogaert\.be|pikaosz4|Jonasz1996'

GL="${GITLEAKS:-gitleaks}"
if command -v "$GL" >/dev/null 2>&1; then
    "$GL" dir . --config .gitleaks.toml --redact --no-banner --exit-code 1 \
        || { echo "FOUT: gitleaks vond mogelijke geheimen"; exit 1; }
else
    echo "LET OP: gitleaks niet gevonden, enkel de adres-/naamscan"
fi

HITS="$(mktemp)"
# .release-allow zelf niet: dat is de lijst met (geëscapete) toegelaten patronen.
# Enkel wat git kent (geen lokale bouwresten, geen .env met echte waarden).
# Uitvoer als 'pad:regel:tekst', zelfde vorm als de .release-allow-regels verwachten.
git ls-files -z -- . ":!.release-allow" | xargs -0 grep -nIHE "$PATROON" -- > "$HITS" 2>/dev/null || true
if [ -f .release-allow ]; then grep -vEf .release-allow "$HITS" > "$HITS.2" || true; mv "$HITS.2" "$HITS"; fi
if [ -s "$HITS" ]; then
    echo "FOUT: interne IP's/hostnamen gevonden ($(wc -l < "$HITS") regels):"
    head -100 "$HITS"
    rm -f "$HITS"; exit 1
fi
rm -f "$HITS"
echo "Lekscan schoon"
