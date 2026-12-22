# Backup & restore

## Automatic daily backup

**One-line install (Linux).** A new installation makes a verified backup every night at 03:30, in
`/opt/pentest/backup/`, and keeps 14 days. Add it to an existing installation by running the install
command again with `BACKUP=1`:

```bash
curl -fsSL https://docs.jbogaert.be/pentest/install.sh | BACKUP=1 bash
systemctl list-timers pentest-backup.timer   # next run
systemctl start pentest-backup.service       # make one now
```

On Windows there is no timer: run `docker compose exec -T db pg_dump -U orchestrator -Fc orchestrator`
in the install folder and keep the output.

**Full stack:**

```bash
cp deploy/orchestrator-backup.service deploy/orchestrator-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now orchestrator-backup.timer
```

`deploy/db-backup.sh` writes a verified `pg_dump` to `backup/` (`600`), keeps 14 days
(`BACKUP_BEWAAR_DAGEN`). Also back up `config/` (it holds your settings and secret files).

Every one-click update additionally makes `backup/update-<time>/` (database, config without the
keys below, commit).

## The keys: back them up, but somewhere else

Two keys protect the data: the vault key decrypts the MFA secrets and stored audit accounts, and
the session key signs the sign-in cookie. Whoever has a backup with both the data and the keys can
read everything. Keep a copy of the vault key in another place, such as a password manager.

| Installation | Where the keys are |
|---|---|
| One-line install | `GEHEIM_SLEUTEL` and `SESSION_SECRET` in `/opt/pentest/.env`. Leave `.env` out of the backup that holds `backup/`. |
| Source stack | `keys/`, or the folder in `KEY_DIR` in `.env`. A key file you made yourself in `config/` stays in use. |
| Plugin | the volume `keys`, apart from `results`. |

**Upgrading an installation from before 0.12.** Did the app make its own keys in
`results/sleutel/`? Then the first start copies them to the new place, and everything keeps
working. The log names the old copies. Check that you can sign in, then delete them:
`rm -r results/sleutel` (source stack). Backups you made earlier still hold them. To move a key you
made in `config/`, stop the app, move `config/geheim_sleutel` to `keys/geheim_sleutel` and start it.

Contact details you erased from the action log stay in database backups until those expire.

## Restore

In the install folder (`/opt/pentest`, or the checkout of the full stack):

```bash
docker compose stop orchestrator
docker compose exec -T db sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < backup/orchestrator-<date>.dump
docker compose up -d orchestrator
```
