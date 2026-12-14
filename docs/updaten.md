# Updaten (Beheer > Over & updates)

> English summary: open **About & updates** (link at the top right of every page). It shows
> the running version, commit and build date, checks GitHub Releases on request and shows
> the release notes. Without ClusterForge an administrator can update with one click
> (automatic backup → update → health check → automatic rollback). Installations managed
> by ClusterForge must be updated in ClusterForge; the page then shows the exact steps.

## Wat de pagina toont

- **Versie, commit en builddatum** van de draaiende image. De versie komt uit het bestand
  `VERSION` of, na een release-update, uit de release-tag (build-arg `APP_VERSIE`).
- **Releases**: enkel als je op **Nu controleren** drukt, vraagt de app één keer de
  `UPDATE_RELEASES_URL` op (standaard de GitHub-Releases-API van deze repo). Er gaat geen
  informatie over je installatie mee en er is geen telemetrie. Release-notes staan als
  platte tekst op de pagina. Drafts worden genegeerd; pre-releases enkel met
  `UPDATE_PRERELEASES=true`.
- **Documentatie** (`DOCS_URL`) en, als ingesteld, een bescheiden **Buy me a coffee**-link
  (`KOFFIE_URL` of in de UI onder "Links (beheerder)"). Geen pop-ups.

## Wie werkt bij?

`UPDATE_BEHEER` in `config/config.env`:

| Waarde | Betekenis |
|---|---|
| `auto` (standaard) | `zelf`. Een CF-koppeling voor inventaris/findings maakt het geen CF-beheer; een door ClusterForge uitgerolde installatie zet expliciet `clusterforge`. |
| `clusterforge` | Geen updateknop. De pagina toont "Niet via hier updaten" en de exacte stappen in ClusterForge, met de nieuwste release-tag en `UPDATE_BRANCH` ingevuld. |
| `zelf` | Eenklik-update vanuit de app (hieronder). |

### Met ClusterForge

1. ClusterForge → **Clusters** → het cluster van deze app.
2. Kaart **Specificatie** → **Wijzigen…**.
3. Veld **Versie van `<CLUSTERFORGE_TEMPLATE>`**: de release-tag (bv. `v1.2.0`) of de
   branch (`main`).
4. **Toepassen**. ClusterForge maakt eerst een snapshot/dump, werkt node per node bij en
   controleert de versie.
5. Volg de taak onder **Taken**. Met een branch toont **Drift** wanneer GitHub verder is.

### Zonder ClusterForge: eenklik-update

Eenmalig op de host installeren (als root):

```bash
cd /root/orchestrator-stack
cp deploy/orchestrator-selfupdate.path deploy/orchestrator-selfupdate.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now orchestrator-selfupdate.path
docker compose up -d --force-recreate orchestrator   # neemt de map ./update mee
```

Daarna in de app: **Nu controleren** → **Bijwerken naar vX.Y.Z** (enkel beheerders, met een
vinkje ter bevestiging). Wat er gebeurt (`deploy/self-update.sh`):

1. De app legt `update/verzoek.json` neer; de path-unit start het script op de host.
2. **Back-up** in `backup/update-<tijd>/`: `db.dump` (pg_dump, gecontroleerd),
   `config.tgz` en `commit.txt`. Mislukt de back-up, dan wordt er niets gewijzigd.
3. `git fetch --tags`; enkel een tag die echt in de origin staat wordt genomen.
4. Checkout van de tag, schema + seeds (idempotent), orchestrator herbouwen.
5. **Healthcheck**: `/health` moet binnen 2 minuten 200 geven met de nieuwe commit.
6. Mislukt stap 4 of 5: **automatische rollback** (oude commit, database uit de dump,
   opnieuw bouwen, opnieuw de healthcheck). De status staat op de pagina.

Na een release-update staat de box in **release-modus** (`deploy/.release-modus`): de
main-volgende `orchestrator-deploy.timer` slaat zich dan over. Terug naar main volgen:
`rm deploy/.release-modus`.

Het script deelt het slot met `auto-deploy.sh`: er loopt nooit meer dan één uitrol tegelijk.
Logboek: `/var/log/orchestrator-selfupdate.log` of `journalctl -u orchestrator-selfupdate`.

### Handmatig herstel (als ook de rollback mislukte)

```bash
cd /root/orchestrator-stack
B=backup/update-<tijd>                 # staat op de pagina en in het logboek
git reset --hard "$(cat $B/commit.txt)"
docker compose stop orchestrator
docker compose exec -T db sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < $B/db.dump
GIT_COMMIT=$(git rev-parse --short HEAD) docker compose up -d --build --force-recreate orchestrator
```

## Releases maken (voor de maintainer)

Een release is een git-tag `vMAJOR.MINOR.PATCH` (semver) met een GitHub Release erbij;
de release-tekst verschijnt als release-notes in de app. Werk `VERSION` mee bij.
