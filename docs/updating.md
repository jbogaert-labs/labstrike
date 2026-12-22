# Updating

**One-line install:** run the install command again. It downloads the newest release and restarts the
app; your `.env` stays as it is. The rest of this page is about the full stack.

Open **About & updates** (top right of every page).

- **Check now** asks the release source once (no telemetry). The page then shows the current
  and the newest version side by side, and the changelog of **every release** between them.
- **Update log (live)**: while an update runs, the page streams the output of the host
  updater (backup, docker build, health check, rollback) from `update/update.log` and reloads
  itself when the new version is up.
- **Without ClusterForge**: an administrator presses **Update to vX.Y.Z**. The host makes
  a backup (database + config), updates, runs a health check and **rolls back
  automatically** if it fails. One-time setup on the host:

  ```bash
  cp deploy/orchestrator-selfupdate.path deploy/orchestrator-selfupdate.service /etc/systemd/system/
  systemctl daemon-reload && systemctl enable --now orchestrator-selfupdate.path
  ```

- **Managed by ClusterForge** (only when `UPDATE_BEHEER=clusterforge` is set): the button is blocked. Update in ClusterForge: Clusters →
  your cluster → Specification → Edit… → "Version of pentesting" = the release tag → Apply.

!!! danger "Under ClusterForge, never update by hand"
    Do not use the one-click update, `deploy/self-update.sh` or auto-deploy on a node, and do
    not run `git pull`, `git checkout`, `docker compose pull` or `docker compose up --build`
    there yourself. ClusterForge keeps the desired version per cluster, snapshots first and
    updates node by node; a manual change leaves the nodes on different versions (drift),
    and two updates at once can leave the database half migrated. Change the version only in
    the cluster specification in ClusterForge.

Manual update: `git fetch --tags && git checkout vX.Y.Z && docker compose up -d --build`.
Details (Dutch): [`docs/updaten.md`](https://github.com/jbogaert-labs/pentest/blob/main/docs/updaten.md).
