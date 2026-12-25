# Updaten

**Installatie met één regel:** draai het installatiecommando opnieuw. Het haalt de nieuwste release op
en herstart de app; je `.env` blijft zoals ze is. De rest van deze pagina gaat over de volledige stack.

Open **Over & updates** (rechtsboven op elke pagina). **Nu controleren** kijkt één keer
naar de releasebron (geen telemetrie) en toont de huidige en de nieuwste versie naast
elkaar, met de changelog van **elke release** daartussen. Tijdens een update toont de pagina
het **updatelog live** (back-up, bouwen, healthcheck, rollback) en herlaadt ze zichzelf als
de nieuwe versie draait.

- **Zonder ClusterForge**: een beheerder drukt op **Bijwerken naar vX.Y.Z**: back-up,
  update, healthcheck en automatische rollback bij een fout. Eenmalig op de host de
  path-unit installeren (zie [`docs/updaten.md`](https://github.com/jbogaert-labs/labstrike/blob/main/docs/updaten.md)).
- **Beheerd door ClusterForge** (enkel met `UPDATE_BEHEER=clusterforge`): de knop is geblokkeerd; werk bij in ClusterForge
  (Specificatie → Wijzigen… → Versie → Toepassen). De pagina toont de exacte stappen.

!!! danger "Onder ClusterForge nooit met de hand bijwerken"
    Geen eenklik-update, `deploy/self-update.sh` of auto-deploy op een node, en geen
    `git pull`, `git checkout`, `docker compose pull` of `docker compose up --build` zelf
    uitvoeren. ClusterForge bewaart per cluster de gewenste versie, maakt eerst een snapshot
    en werkt node per node bij; een handmatige wijziging laat de nodes verschillende versies
    draaien (drift) en twee updates tegelijk kunnen de database half gemigreerd achterlaten.
    Wijzig de versie enkel in de clusterspecificatie in ClusterForge.

## Met de hand bijwerken (volledige stack)

Enkel als je de knop niet gebruikt. Voer dit uit in de map van de checkout, terwijl er geen run
loopt. **Sla de databasestap niet over**: de nieuwe versie heeft de nieuwe tabellen en kolommen nodig.

```bash
# 1. back-up van de database
STACK_DIR="$PWD" deploy/db-backup.sh
# 2. nieuwe versie, database, starten
(
set -e   # stopt bij de eerste fout
git fetch --tags
git checkout vX.Y.Z
GIT_COMMIT="$(git rev-parse --short HEAD)" docker compose build
docker compose stop orchestrator
for f in schema seed seed_web seed_hardening; do
  docker compose exec -T db sh -c 'psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "db/$f.sql"
done
docker compose up -d
)
```

Regels met `NOTICE` zijn normaal. Na een regel met `ERROR` blijft de app gestopt: los die eerst op,
of ga terug naar de vorige versie en [zet de back-up terug](backup.md#terugzetten). Meer uitleg: [`docs/updaten.md`](https://github.com/jbogaert-labs/labstrike/blob/main/docs/updaten.md).
