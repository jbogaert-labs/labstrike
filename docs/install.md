# Install

## One line

**Linux** (amd64 or arm64):

```bash
curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | bash
```

On a minimal Debian: `apt install curl` first; as root, leave out `sudo`.

The script checks CPU, RAM and free disk space against the requirements below, offers to
install Docker (via get.docker.com) when it is missing, downloads `compose.yaml` to
`/opt/pentest`, creates `.env` with random secrets (`chmod 600`), pulls the images and
starts the app. Options: `NONINTERACTIVE=1` (no questions, Docker is installed right away),
`INSTALL_DIR=...`, `PORT=...` and `APP_TAAL=nl` (only used for a new `.env`).

**Windows** (PowerShell, Docker Desktop):

```powershell
irm https://docs.jbogaert.be/labstrike/install.ps1 | iex
```

The script checks RAM and disk space, offers `winget install -e --id Docker.DockerDesktop`
when Docker Desktop is missing (start it and run the command again afterwards), installs in
`%USERPROFILE%\pentest`, creates `.env` with random secrets readable only by you, starts
the app and opens your browser.

**Updating:** run the same command again. It fetches the latest `compose.yaml` (new image
version) and restarts; an existing `.env` is **never** overwritten.

## Requirements

<!-- Same values as docs/install.sh and docs/install.ps1 (tests/test_installatie_1regel.py). -->
| | Minimum | Recommended |
|---|---|---|
| CPU | 1 core, amd64 or arm64 | 2 cores |
| RAM (Linux) | 1 GB | 2 GB |
| RAM (Windows, Docker Desktop) | 4 GB | 8 GB |
| Free disk | 5 GB | 20 GB |
| Software (Linux) | Docker Engine with Compose v2 (the script offers to install it) | Latest Docker Engine |
| Software (Windows) | Windows 10/11 64-bit with Docker Desktop (WSL 2) | Latest Docker Desktop |
| Proxmox LXC | unprivileged, with nesting and keyctl enabled | |

A local LLM (Ollama) for AI verdicts is optional and not included: it needs its own RAM/GPU.
Point `OLLAMA_URL` in `.env` to it and set `AI_ENABLED=true`.

## First steps

1. Open `http://<host>:8090`. Create the first local account (with MFA) in the install folder:
   `docker compose exec orchestrator python -m backend.lokale_accounts create <name>`.
2. **Tell it what is yours.** Edit `/opt/pentest/.env` and add
   `WEBPENTEST_ALLOWLIST=app.example.com` (your own host names, comma-separated). For an app on a
   LAN address use `WEBPENTEST_LAN_VIPS=10.0.0.5`. Apply with `docker compose up -d`.
3. **Run your first scan.** Open **Web pentest of your own apps**, enter the URL, confirm that it is
   your own server, type the host name and press **Start web pentest**. The light profile only
   reads.

The scan catalogue on the dashboard, the scheduler and snapshots are part of the full stack: see
[From source](#from-source-full-stack).

## What is in which edition

| | One-line install | Full stack ([from source](#from-source-full-stack)) |
|---|---|---|
| Web pentest of your own apps, light and heavy profile | yes | yes |
| Database pentest (PostgreSQL, MariaDB) | yes | yes |
| Infra modules (segmentation, Docker, SSH, Proxmox, Authentik, Nginx Proxy Manager) | yes | yes |
| Reports, action log, MFA sign-in | yes | yes |
| Scan catalogue on the dashboard (23 scans) and retest | no | yes |
| Web pentest, deep profile (nmap, testssl.sh, nuclei, ZAP) | no | yes |
| Traffic module (Wireshark) | no | yes |
| Code scan of your repositories and images | no | yes |
| Scheduler and Proxmox snapshots | no | yes |

All settings of the one-line install: [configuration](configuration.md#one-line-install).

## From source (full stack)

The full stack (attack catalogue, scheduler, Proxmox snapshots) builds from a git checkout
and listens on port 8090:

```bash
git clone https://github.com/jbogaert-labs/labstrike.git orchestrator && cd orchestrator
sh deploy/install.sh   # creates config/config.env + secrets (600) and starts the stack
```

Or by hand: `cp config/config.env.example config/config.env`, set `POSTGRES_PASSWORD` and
the scope, then `docker compose up -d --build`.

## Image tags

Every release is published as `ghcr.io/jbogaert-labs/pentest-orchestrator` and `pentest-db` with the
version in the tag. `compose.yaml` uses the tag without `v` (`0.11.0`). Releases after 0.11.0 also
have the same tag with `v`; both point to the same image. `latest` is the newest release.

## Uninstall

!!! warning "This deletes everything"
    All data is gone afterwards: findings, reports, the action log, accounts and the keys in `.env`.
    Copy `backup/` and the reports you want to keep to another machine first.

```bash
cd /opt/pentest && docker compose down -v --rmi all
systemctl disable --now pentest-backup.timer
rm -f /etc/systemd/system/pentest-backup.service /etc/systemd/system/pentest-backup.timer /var/log/pentest-backup.log
systemctl daemon-reload
cd / && rm -rf /opt/pentest
```

Without root, put `sudo` in front of each command. On Windows, run the first command in
`%USERPROFILE%\pentest` and delete that folder. Docker itself stays installed.

What stays behind on the systems you tested, because only you can remove it:

- lines in their web server, firewall and authentication logs;
- audit accounts you created for the database and infra modules, API tokens (Proxmox, Authentik,
  Nginx Proxy Manager) and SSH keys;
- the address of this machine on allowlists of CrowdSec, fail2ban or a firewall;
- full stack only: Proxmox snapshots with the prefix `preattack-` that were not cleaned up yet.
