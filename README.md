<!-- GitHub start page. Screenshots: demo data only
     (db/seed_demo.sql + demo containers in 10.20.30.0/24, *.demo.example), see docs/demo.md. -->
<p align="center">
  <img src="docs/assets/logo.svg" alt="LabStrike" width="96">
</p>

<h1 align="center">LabStrike</h1>

<p align="center">
  <b>Security testing for your own homelab: web, infrastructure and database checks with clear reports.</b><br>
  English · <a href="README.nl.md">Nederlands</a>
</p>

<p align="center">
  <a href="https://github.com/jbogaert-labs/labstrike/releases"><img src="https://img.shields.io/github/v/release/jbogaert-labs/labstrike?include_prereleases" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/jbogaert-labs/labstrike" alt="License"></a>
  <!-- Activated after the security test round:
  <a href="https://scorecard.dev/viewer/?uri=github.com/jbogaert-labs/labstrike"><img src="https://api.scorecard.dev/projects/github.com/jbogaert-labs/labstrike/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/jbogaert-labs/labstrike/actions/workflows/codeql.yml"><img src="https://github.com/jbogaert-labs/labstrike/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://www.bestpractices.dev/projects/PROJECT_ID"><img src="https://www.bestpractices.dev/projects/PROJECT_ID/badge" alt="OpenSSF Best Practices"></a>
  -->
</p>

<p align="center">
  <a href="https://docs.jbogaert.be/labstrike/"><b>📖 Documentation</b></a> ·
  <a href="https://github.com/orgs/jbogaert-labs/discussions">💬 Questions &amp; ideas</a> ·
  <a href="https://github.com/sponsors/Jonasz1996">💖 Sponsor</a> ·
  <a href="https://buymeacoffee.com/jbogaertlabs">☕ Buy me a coffee</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/dashboard.png" alt="LabStrike dashboard" width="900">
</p>

<details>
<summary>More screenshots</summary>

| | |
|---|---|
| ![Web pentest](docs/assets/screenshots/web-pentest.png) | ![Infrastructure](docs/assets/screenshots/infra.png) |
| ![Database pentest](docs/assets/screenshots/db-pentest.png) | ![Report](docs/assets/screenshots/report.png) |

</details>

> [!WARNING]
> **Experimental, and for authorised testing only.** Only use this tool against systems you are allowed to test: your own servers, or systems whose owner gave you written permission, and only within the scope you set up. Scanning other systems is illegal in most countries, and you are responsible for what you scan. Destructive tests are off by default and need an explicit go per run. Use at your own risk.

## Key features

- **Strict scope**: targets, time windows and a never-touch list are enforced for every action.
- **Web, infrastructure and database modules** built on proven open-source tools.
- **Scheduler** for recon-only runs in a fixed time window, with a kill switch (dashboard STOP).
- **Tamper-evident action log** (hash chain) of every command that ran.
- **Findings with SLA**, retests and a report per assignment, plus a weekly overview.
- **Optional AI review** of findings with a local model via [HomeNeuron](https://github.com/jbogaert-labs/homeneuron).
- English and Dutch interface, built-in **About &amp; updates**.

## Quick start

**Linux** (Debian, Ubuntu, Proxmox LXC, … with or without Docker installed):
```bash
curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | bash
```

**Windows** (PowerShell, with Docker Desktop):
```powershell
irm https://docs.jbogaert.be/labstrike/install.ps1 | iex
```

The script checks your system, offers to install Docker, creates a `.env` with random secrets and starts LabStrike.
Running the same command again updates it; your `.env` is never overwritten.
Then open the URL it prints and create the first admin account with the command it shows.
On a minimal Debian: `apt install curl` first; as root, leave out `sudo`.

The one-line install is the read-only edition:

| | One-line install | Full stack ([from source](https://docs.jbogaert.be/labstrike/install/#from-source-full-stack)) |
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

First scan in three steps: [First steps](https://docs.jbogaert.be/labstrike/install/#first-steps).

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
| Network | a separate test network (VLAN) is strongly advised | |

## Other ways to install

- **Docker Compose by hand**: download [`deploy/compose.yaml`](deploy/compose.yaml) and [`deploy/env.example`](deploy/env.example) (save it as `.env`), fill in the secrets and your scope, `docker compose up -d`. See [Installation](https://docs.jbogaert.be/labstrike/install/).
- **From source (full stack** with attack catalogue, scheduler and Proxmox snapshots): `git clone` this repository and run `sh deploy/install.sh`, see [Installation](https://docs.jbogaert.be/labstrike/install/).

## Documentation

[Installation](https://docs.jbogaert.be/labstrike/install/) ·
[Configuration](https://docs.jbogaert.be/labstrike/configuration/) ·
[Backup & restore](https://docs.jbogaert.be/labstrike/backup/) ·
[Updating](https://docs.jbogaert.be/labstrike/updating/) ·
[Security](https://docs.jbogaert.be/labstrike/security/) ·
[FAQ](https://docs.jbogaert.be/labstrike/faq/)

## Security

Found a vulnerability? Please **do not** open a public issue. Report it privately as described in [SECURITY.md](SECURITY.md).

## Support the project

LabStrike is free. If it helps you, you can [💖 sponsor me on GitHub](https://github.com/sponsors/Jonasz1996) or [☕ buy me a coffee](https://buymeacoffee.com/jbogaertlabs). It keeps the updates coming.

## About this project

Built by a sysadmin as a homelab hobby, developed with the help of AI (Claude) and tested daily on a multi-node Proxmox cluster.
The code is largely "vibe-coded" with Claude: I design, test and run it, the AI writes most of the code. Review it like you would any young project before trusting it with important data.

## License

[GNU AGPL-3.0](LICENSE). You may use, change and share it; if you offer a modified version as a service, you must share your changes too.
