# Updating (Admin > About & updates)

Open **About & updates** (link at the top right of every page). It shows the running
version, commit and build date, checks GitHub Releases on request and shows the release
notes. Without ClusterForge an administrator can update with one click (automatic backup →
update → health check → automatic rollback). Installations managed by ClusterForge must be
updated in ClusterForge; the page then shows the exact steps.

## What the page shows

- **Version, commit and build date** of the running image. The version comes from the
  `VERSION` file or, after a release update, from the release tag (build arg
  `APP_VERSIE`).
- **Current and latest version** side by side, and the **changelog of every release** in
  between (at most 15, newest first), so you can see what an update across several
  versions brings.
- **Releases**: only when you press **Check now** does the app request
  `UPDATE_RELEASES_URL` once (by default the GitHub Releases API of this repository), and at
  most once every two minutes: pressing it again sooner shows the previous result. No
  information about your installation is sent and there is no telemetry. Release notes are
  shown as plain text on the page. Drafts are ignored; pre-releases only with
  `UPDATE_PRERELEASES=true`.
- **Update log (live)**: `deploy/self-update.sh` writes its full output (backup,
  `docker compose up --build`, health check, rollback) to `update/update.log`. While an
  update runs, the page fetches the new lines every 2 s (`GET /api/over/updatelog`); during
  the orchestrator restart it shows that the app is restarting and then reloads.
- **Documentation** (`DOCS_URL`) and, at the top, the buttons **Sponsor on GitHub**
  (`SPONSOR_URL`) and **Buy me a coffee** (`KOFFIE_URL`); both can also be set in the UI
  under "Links (administrator)". No pop-ups.

## Who performs the update?

`UPDATE_BEHEER` in `config/config.env`:

| Value | Meaning |
|---|---|
| `auto` (default) | Behaves as `zelf`. A ClusterForge link for inventory/findings does not make it ClusterForge-managed; an installation rolled out by ClusterForge sets `clusterforge` explicitly. |
| `clusterforge` | No update button. The page shows "Do not update from here" and the exact steps in ClusterForge, with the latest release tag and `UPDATE_BRANCH` filled in. |
| `zelf` | One-click update from the app (see below). |

### With ClusterForge

1. ClusterForge → **Clusters** → the cluster of this app.
2. Card **Specification** → **Edit…**.
3. Field **Version of `<CLUSTERFORGE_TEMPLATE>`**: the release tag (e.g. `v1.2.0`) or the
   branch (`main`).
4. **Apply**. ClusterForge first takes a snapshot/dump, updates node by node and verifies
   the version.
5. Follow the job under **Jobs**. With a branch, **Drift** shows when GitHub is ahead.

**Never under ClusterForge** (the page shows this list too): no one-click update,
`self-update.sh` or `auto-deploy.sh` on the nodes; no manual `git pull`/`git checkout`/
`docker compose pull`/`docker compose up --build`; do not update nodes yourself or restore
dumps while ClusterForge has a job running; do not change the version in files on the node.
WHY: ClusterForge stores the desired version per cluster and updates node by node after a
snapshot. Manual work causes drift, and two rollouts at the same time can leave the
database half migrated (or make the ClusterForge rollback fail).

### Without ClusterForge: one-click update

Install once on the host (as root). The systemd units assume the checkout lives in
`/root/orchestrator-stack`; if yours is elsewhere, change the paths in
`orchestrator-selfupdate.path` and `.service` first.

```bash
cd /root/orchestrator-stack
cp deploy/orchestrator-selfupdate.path deploy/orchestrator-selfupdate.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now orchestrator-selfupdate.path
docker compose up -d --force-recreate orchestrator   # picks up the ./update folder
```

Then in the app: **Check now** → **Update to vX.Y.Z** (administrators only, with a
confirmation checkbox). What happens (`deploy/self-update.sh`):

1. The app writes `update/verzoek.json`; the path unit starts the script on the host.
2. **Backup** in `backup/update-<time>/`: `db.dump` (pg_dump, verified), `config.tgz` and
   `commit.txt`. If the backup fails, nothing is changed.
3. Only the requested tag is fetched. It must exist in origin, point to a commit on origin's
   default branch and, when this installation already knew the tag, still point to the same
   commit. See [Verifying releases](#verifying-releases).
4. Checkout of the tag and **build** of the new images, while the app keeps running. Then the
   update waits for up to 22 minutes until no run or cycle is in progress and the autonomous
   window is not open or about to start. Still busy, or the build failed? Then only the checkout
   goes back: the app, the database and the run in progress are left alone. A window that leaves
   less than 15 minutes per hour (for example `0`-`60`) is ignored here; the update then only
   waits for real runs and cycles.
   Once it is quiet: stop the app, schema + seeds (idempotent), start the new version.
5. **Health check**: `/health` must return 200 with the new commit within 2 minutes.
6. If something fails after the app was stopped: **automatic rollback** (old commit, database from the dump,
   rebuild, health check again). The database is only swapped after the dump was read
   completely. The status is shown on the page.

A request that the host has not picked up yet can be cancelled on the page. If the update stops
halfway (for example a reboot of the host), the page says so and a new update can be requested.

After a release update the box is in **release mode** (`deploy/.release-modus`): the
`orchestrator-deploy.timer`, which follows `main`, then skips itself. To go back to
following `main`: `rm deploy/.release-modus`.

The script shares its lock with `auto-deploy.sh`: there is never more than one rollout at a
time. Log: `/var/log/orchestrator-selfupdate.log` or `journalctl -u orchestrator-selfupdate`;
the output of the latest update is also in `update/update.log` (live on the page).

### Verifying releases

- **Moved tag**: when a tag this installation already knew now points to another commit, the
  update is refused. If the release was republished on purpose, delete the local tag
  (`git tag -d vX.Y.Z`) and request the update again.
- **Signed tags (optional)**: create `deploy/release-signers` on the host and the update only
  accepts a tag signed with one of the SSH keys in it. It uses the `allowed signers` format of
  `ssh-keygen`: one `<e-mail> <public key>` per line. Needs Git 2.34 or later and `ssh-keygen`
  on the host. Sign releases with `git tag -s` (and `git config gpg.format ssh`,
  `git config user.signingkey ~/.ssh/<key>.pub`); an unsigned or lightweight tag is refused.

### Manual recovery (if the rollback failed as well)

```bash
cd /root/orchestrator-stack
B=backup/update-<time>                 # shown on the page and in the log
git reset --hard "$(cat $B/commit.txt)"
docker compose stop orchestrator
docker compose exec -T db sh -c 'dropdb -U "$POSTGRES_USER" --force "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" -T template0 "$POSTGRES_DB"'
docker compose exec -T db sh -c 'pg_restore --exit-on-error --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < $B/db.dump
GIT_COMMIT=$(git rev-parse --short HEAD) docker compose up -d --build --force-recreate orchestrator
```

## Making releases (for the maintainer)

A release is a git tag `vMAJOR.MINOR.PATCH` (semver) with a GitHub Release; the release text
appears as release notes in the app. Update `VERSION` along with it.
