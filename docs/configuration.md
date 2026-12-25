# Configuration

## One-line install

Settings are in `/opt/pentest/.env`. Edit the file, then run `docker compose up -d` in that folder.
Only these variables work there; other keys are ignored:

| Variable | Meaning |
|---|---|
| `PORT`, `BIND_ADDRESS` | Port (8090) and address of the web UI. `127.0.0.1` keeps it on this machine. |
| `APP_TAAL` | Default language: `en` or `nl`. |
| `TIMEZONE` | Time zone for times, daily windows and deadlines, for example `Europe/Paris`. Empty is UTC; an installation from before this setting keeps `Europe/Brussels`. |
| `WEBPENTEST_ALLOWLIST`, `WEBPENTEST_LAN_VIPS` | Web pentest: your own host names, and LAN addresses of your own apps. |
| `DBPENTEST_ALLOWLIST` | Database pentest: addresses or CIDRs of your own database servers. |
| `SEGMENT_ALLOWLIST`, `DOCKER_ALLOWLIST`, `SSH_ALLOWLIST`, `PROXMOX_ALLOWLIST`, `AUTHENTIK_ALLOWLIST`, `NPM_ALLOWLIST`, `VERKEER_ALLOWLIST` | Infra modules: addresses or CIDRs of your own hosts, one list per module. |
| `SCOPE_ALLOWED_SUBNETS`, `SCOPE_NEVER_TOUCH`, `SCOPE_HOST_ADDRESSES` | Subnets that can be a target at all, addresses that never are, and the addresses of this host. |
| `LICHTE_SCANS_ENABLED` | `true`: repeat the light scans of saved targets automatically. |
| `CVE_ENRICH_ENABLED` | `true`: look up CVE details at NVD and FIRST. Off by default. |
| `BEWAAR_LOGS_DAGEN`, `BEWAAR_VERGELIJK_DAGEN`, `BEWAAR_RUNS_DAGEN` | Delete old history from the database after this many days: logs and light scans, differences between runs, and the runs. `0` = never, the default for an existing installation; a new one starts with 90, 180 and 365. Less than 30 counts as 30. Findings, engagements and the action log always stay, and so do the last successful run per target and check and every run a finding refers to. |
| `AI_ENABLED`, `OLLAMA_URL`, `AI_MODEL_TRIAGE`, `AI_MODEL_ANALYSE` | Optional AI verdicts through your own Ollama server. |
| `NTFY_URL`, `NTFY_TOPIC`, `NTFY_TOKEN`, `ORCHESTRATOR_UI_URL` | Optional notifications through ntfy, and the address used in their links. |
| `WEB_PROXY_IPS`, `WEB_TOEGELATEN_HOSTS`, `WEB_TOEGELATEN_ORIGINS` | Behind a reverse proxy: its address, and the host names and origins you use. |
| `DB_MEM_LIMIT`, `DB_PIDS_LIMIT`, `ORCH_MEM_LIMIT`, `ORCH_PIDS_LIMIT`, `NOFILE_LIMIT` | Limits on memory, processes and open files per container. |
| `SESSION_SECRET`, `GEHEIM_SLEUTEL` | Keys made by the installer. Do not change them. |

Scheduler, destructive tests and the ClusterForge connection are off in this edition and cannot be
switched on in `.env`.

## Appearance

Every user chooses dark, light or system at the top of the page. An administrator sets the rest
under *About & updates* → *Appearance*, for everyone:

- **Accent colour** for buttons, links and borders. Links and borders are adjusted per mode where
  needed, so they stay readable.
- **Background**: one picture (PNG, JPEG or WebP, up to 5 MB). It can be turned off without losing it.
- **Logo** at the top of each page and on the sign-in page (PNG, JPEG or WebP, up to 1 MB).

These are stored in the database, so they are part of a backup. The style of client reports is
separate and is set per engagement.

## Full stack

All settings are environment variables in `config/config.env`. Secrets are never put
there: only the path to a `600` file (keys ending in `_FILE`).

The full, generated reference (every key, default and explanation) is in
[`docs/configuratie.md`](https://github.com/jbogaert-labs/labstrike/blob/main/docs/configuratie.md)
(Dutch, generated from the code).

| Key | Meaning |
|---|---|
| `APP_TAAL` | Default language (`en`, `nl`); every user can pick their own. |
| `SCOPE_ALLOWED_SUBNETS` | Only these subnets can ever be a target. |
| `SCOPE_HOST_ADDRESSES` | LAN addresses of the host the orchestrator runs on; never a target for any module. The dashboard warns while none is inside the scope. |
| `SCOPE_NEVER_TOUCH` | Never attack these IPs/CIDRs. |
| `AUTH_ENABLED` | `auto` (default), `true`, `false`. Local accounts always work. |
| `UPDATE_BEHEER` | `auto`, `zelf` (one-click update) or `clusterforge`. |
| `UPDATE_RELEASES_URL` | Where to look for new releases (GitHub Releases API). |
| `DOCS_URL`, `KOFFIE_URL` | Documentation and "Buy me a coffee" links (also settable in the UI). |
