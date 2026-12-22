# Backup & restore

## Automatic daily backup

```bash
cp deploy/orchestrator-backup.service deploy/orchestrator-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now orchestrator-backup.timer
```

`deploy/db-backup.sh` writes a verified `pg_dump` to `backup/` (`600`), keeps 14 days
(`BACKUP_BEWAAR_DAGEN`). Also back up `config/` (it holds your settings and secret files). The
key `config/geheim_sleutel` (`GEHEIM_SLEUTEL` in `.env`, or `results/sleutel/geheim_sleutel` when
the app created it) decrypts the MFA secrets in the database: keep it, but not next to the dump.

Every one-click update additionally makes `backup/update-<time>/` (database, config, commit).

## Restore

```bash
docker compose stop orchestrator
docker compose exec -T db sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < backup/orchestrator-<date>.dump
docker compose up -d orchestrator
```
