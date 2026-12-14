#!/usr/bin/env bash
# =============================================================================
# scripts/publiek-scan.sh  -  lokale proef van de publieke export + lekscan
# =============================================================================
# WAT:   doet wat publish-to-public.yml (jbogaert-labs/.github) in CI doet: schone
#        export met .publicignore (+ de vaste uitsluitingen van het sjabloon), dan
#        gitleaks en de scan op interne adressen/namen, met .release-allow.
#          sh scripts/publiek-scan.sh [exportmap]     (standaard /tmp/pentest-export)
# WAAROM: Jonas 14-12: de scan eerst lokaal testen vóór de dry-run in Actions.
# VEREIST: rsync, grep; gitleaks optioneel (GITLEAKS=pad, anders 'gitleaks' in PATH).
# HOUD GELIJK met het org-sjabloon: PATROON en de vaste uitsluitingen hieronder.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
UIT="${1:-/tmp/pentest-export}"
PATROON='(^|[^0-9])(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}|jbogaert\.be|pikaosz4|Jonasz1996'

rm -rf "$UIT" && mkdir -p "$UIT"
VAST="$(mktemp)"
printf '%s\n' .git/ .claude/ CLAUDE.md .env '.env.*' '*.pem' '*.key' .github/workflows/ \
    .github/public-workflows/ .publicignore .release-allow > "$VAST"
# Eerst enkel wat git kent naar een tijdelijke map (= een verse checkout in CI, zonder
# lokale bouwresten), daarna exact zoals het sjabloon: rsync met de uitsluitlijsten.
BRON="$(mktemp -d)"
git ls-files -z | xargs -0 tar -cf - | tar -xf - -C "$BRON"
cp .publicignore "$BRON/" 2>/dev/null || true
(cd "$BRON" && rsync -a --exclude-from="$VAST" --exclude-from=.publicignore ./ "$UIT/")
rm -rf "$VAST" "$BRON"
if [ -d .github/public-workflows ]; then
    mkdir -p "$UIT/.github/workflows" && cp -a .github/public-workflows/. "$UIT/.github/workflows/"
fi
echo "export: $UIT ($(find "$UIT" -type f | wc -l) bestanden)"

GL="${GITLEAKS:-gitleaks}"
if command -v "$GL" >/dev/null 2>&1; then
    "$GL" dir "$UIT" --redact --no-banner --exit-code 1 || { echo "FOUT: gitleaks vond mogelijke geheimen"; exit 1; }
else
    echo "LET OP: gitleaks niet gevonden, enkel de adres-/naamscan"
fi
HITS="$(mktemp)"
grep -rnIE "$PATROON" "$UIT" > "$HITS" || true
if [ -f .release-allow ]; then grep -vEf .release-allow "$HITS" > "$HITS.2" || true; mv "$HITS.2" "$HITS"; fi
if [ -s "$HITS" ]; then
    echo "FOUT: interne IP's/hostnamen gevonden ($(wc -l < "$HITS") regels):"
    head -100 "$HITS"
    rm -f "$HITS"; exit 1
fi
rm -f "$HITS"
echo "Lekscan schoon"
