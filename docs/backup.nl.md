# Back-up en herstel

Dagelijkse back-up: `deploy/orchestrator-backup.{service,timer}` installeren (zie de
Engelse pagina voor de commando's). `deploy/db-backup.sh` schrijft een gecontroleerde
`pg_dump` naar `backup/` (600) en bewaart 14 dagen. Bewaar ook `config/`.
Elke eenklik-update maakt bovendien `backup/update-<tijd>/` (database, config zonder de
sleutels hieronder, commit).

## De sleutels: wel bewaren, maar ergens anders

Twee sleutels beschermen de data: de kluissleutel ontsleutelt de MFA-geheimen en de bewaarde
auditaccounts, de sessiesleutel ondertekent de aanmeldcookie. Wie een back-up heeft met de data én
de sleutels, kan alles lezen. Bewaar een kopie van de kluissleutel op een andere plaats, zoals een
wachtwoordbeheerder.

| Installatie | Waar de sleutels staan |
|---|---|
| Installatie met één regel | `GEHEIM_SLEUTEL` en `SESSION_SECRET` in `/opt/pentest/.env`. Laat `.env` uit de back-up waar `backup/` in zit. |
| Broncode-stack | `keys/`, of de map in `KEY_DIR` in `.env`. Een sleutelbestand dat je zelf in `config/` maakte, blijft in gebruik. |
| Plugin | het volume `keys`, apart van `results`. |

**Een installatie van vóór 0.12 bijwerken.** Maakte de app haar sleutels zelf in
`results/sleutel/`? Dan kopieert de eerste start ze naar de nieuwe plaats en blijft alles werken.
Het log noemt de oude kopieën. Controleer of je kan aanmelden en wis ze dan:
`rm -r results/sleutel` (broncode-stack). Back-ups van vroeger bevatten ze nog. Een sleutel die je
zelf in `config/` maakte, verplaats je zo: stop de app, verplaats `config/geheim_sleutel` naar
`keys/geheim_sleutel` en start ze weer.

Contactgegevens die je uit het actielogboek wist, blijven in databaseback-ups tot die verlopen.

## Terugzetten

```bash
docker compose stop orchestrator
docker compose exec -T db sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < backup/orchestrator-<datum>.dump
docker compose up -d orchestrator
```
