# Updating

Open **About & updates** (top right of every page).

- **Check now** asks the release source once (no telemetry) and shows the release notes.
- **Without ClusterForge**: an administrator presses **Update to vX.Y.Z**. The host makes
  a backup (database + config), updates, runs a health check and **rolls back
  automatically** if it fails. One-time setup on the host:

  ```bash
  cp deploy/orchestrator-selfupdate.path deploy/orchestrator-selfupdate.service /etc/systemd/system/
  systemctl daemon-reload && systemctl enable --now orchestrator-selfupdate.path
  ```

- **Managed by ClusterForge** (only when `UPDATE_BEHEER=clusterforge` is set): the button is blocked. Update in ClusterForge: Clusters →
  your cluster → Specification → Edit… → "Version of pentesting" = the release tag → Apply.

Manual update: `git fetch --tags && git checkout vX.Y.Z && docker compose up -d --build`.
Details (Dutch): [`docs/updaten.md`](https://github.com/jbogaert-labs/pentest/blob/main/docs/updaten.md).
