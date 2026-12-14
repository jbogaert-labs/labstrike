# Install

## One line

**Linux** (amd64 or arm64):

```bash
curl -fsSL https://docs.jbogaert.be/pentest/install.sh | bash
```

The script checks CPU, RAM and free disk space against the requirements below, offers to
install Docker (via get.docker.com) when it is missing, downloads `compose.yaml` to
`/opt/pentest`, creates `.env` with random secrets (`chmod 600`), pulls the images and
starts the app. Options: `NONINTERACTIVE=1` (no questions, Docker is installed right away),
`INSTALL_DIR=...`, `PORT=...` and `APP_TAAL=nl` (only used for a new `.env`).

**Windows** (PowerShell, Docker Desktop):

```powershell
irm https://docs.jbogaert.be/pentest/install.ps1 | iex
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

A local LLM (Ollama) for AI verdicts is optional and not included: it needs its own RAM/GPU.
Point `OLLAMA_URL` in `.env` to it and set `AI_ENABLED=true`.

## First steps

1. Open `http://<host>:8090`. Create the first local account (with MFA) in the install folder:
   `docker compose exec orchestrator python -m backend.lokale_accounts aanmaken <name>`.
2. Set the **scope** in `.env` (`SCOPE_ALLOWED_SUBNETS`, `SCOPE_NEVER_TOUCH`): empty means
   nothing is in scope. Always put the host itself on the never-touch list. Apply with
   `docker compose up -d`.
3. Add a target and run a read-only scan.

The one-line install is the safe edition: read-only modules only, no scheduler, nothing
destructive. All keys: [configuration](configuration.md).

## From source (full stack)

The full stack (attack catalogue, scheduler, Proxmox snapshots) builds from a git checkout
and listens on port 8090:

```bash
git clone https://github.com/jbogaert-labs/pentest.git orchestrator && cd orchestrator
sh deploy/install.sh   # creates config/config.env + secrets (600) and starts the stack
```

Or by hand: `cp config/config.env.example config/config.env`, set `POSTGRES_PASSWORD` and
the scope, then `docker compose up -d --build`.
