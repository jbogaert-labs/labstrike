# Backup & restore

## Automatic daily backup

**One-line install (Linux).** A new installation makes a verified backup every night at 03:30, in
`/opt/pentest/backup/`, and keeps 14 days. Add it to an existing installation by running the install
command again with `BACKUP=1`:

```bash
curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | BACKUP=1 bash
systemctl list-timers pentest-backup.timer   # next run
systemctl start pentest-backup.service       # make one now
```

On Windows there is no timer: run `docker compose exec -T db pg_dump -U orchestrator -Fc orchestrator`
in the install folder and keep the output, together with a copy of the `results` volume.

**Full stack:**

```bash
cp deploy/orchestrator-backup.service deploy/orchestrator-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now orchestrator-backup.timer
```

Each backup is two files in `backup/` (`600`), kept for 14 days (`BACKUP_BEWAAR_DAGEN`):

| File | Contents |
|---|---|
| `orchestrator-<date>.dump` | The database, checked after writing. |
| `bestanden-<date>.tgz` | `config/` and `results/`: settings, permission documents, logos and stored audit accounts. Without the keys below, raw output of runs and generated reports. For the full stack, `config/` also holds `config.env` and the token files: treat this file as confidential. |

Once a week (`BACKUP_PROEF_DAGEN`, 0 = never) the script reads the new backup into a temporary
database and removes it again, so you know that it can be restored. *About & updates* shows the
date of the last backup. A backup on the same disk does not survive a broken disk: copy `backup/`
to another place regularly, encrypted.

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

On the host, in the install folder (`/opt/pentest`):

```bash
./db-restore.sh backup/orchestrator-<date>.dump
```

For the full stack: `deploy/db-restore.sh backup/orchestrator-<date>.dump`. An installation without
the script gets it by running the install command again.

The script saves the current database first (`backup/before-restore-<time>.dump`; delete it yourself
later). It then reads the backup into a new database and swaps that in only when everything
succeeded, loads the current schema and starts the app again. Do not run `pg_restore --clean` over
the live database: after an update that can leave a mix of old and new data.

Files, only when `results/` or `config/` is lost:

```bash
mkdir -m 700 /tmp/files && tar -xzf backup/bestanden-<date>.tgz -C /tmp/files
docker compose cp /tmp/files/results/. orchestrator:/app/results/     # one-line install
docker compose run --rm migrate          # gives the files to the user of the app
```

For the full stack, copy `results/` and `config/` from that folder over the ones in the checkout. Put
the keys back as well (see above): without the vault key the stored accounts cannot be read.
