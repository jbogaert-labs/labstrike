# Back-up en herstel

Dagelijkse back-up: `deploy/orchestrator-backup.{service,timer}` installeren (zie de
Engelse pagina voor de commando's). `deploy/db-backup.sh` schrijft een gecontroleerde
`pg_dump` naar `backup/` (600) en bewaart 14 dagen. Bewaar ook `config/`.
De sleutel `config/geheim_sleutel` (`GEHEIM_SLEUTEL` in `.env`, of `results/sleutel/geheim_sleutel`
als de app hem zelf maakte) ontsleutelt de MFA-geheimen in de database: bewaar hem, maar niet
naast de dump.
Elke eenklik-update maakt bovendien `backup/update-<tijd>/` (database, config, commit).

Terugzetten:

```bash
docker compose stop orchestrator
docker compose exec -T db sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < backup/orchestrator-<datum>.dump
docker compose up -d orchestrator
```
