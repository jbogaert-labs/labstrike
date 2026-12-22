# LabStrike as a plugin (published images)

*Nederlands: zie onderaan.*

This folder ships the orchestrator as **pinned images on GHCR plus one `compose.yml`**, so a
host can install it without a git checkout or a build — for example as a plugin in
[Lokale AI](https://github.com/jbogaert-labs/lokale-ai) (catalog format: `lokale-ai/pentest/`).

| Image | Contents |
|---|---|
| `ghcr.io/jbogaert-labs/pentest-orchestrator:<version>` | web UI + API (`Dockerfile.orchestrator`) |
| `ghcr.io/jbogaert-labs/pentest-db:<version>` | PostgreSQL 16 with the schema and generic seeds (`Dockerfile.db`) |

Both are built and pushed by `.github/workflows/release.yml` when a tag `vX.Y.Z` is pushed;
the tag in `compose.yml` always equals `VERSION` (checked by `tests/test_plugin_release.py`).
The workflow prints the image digests (`sha256:...`) in the run summary.

## What the plugin does and does not do

- **Non-destructive only.** No Docker socket and no attacker/Kali container: only the
  built-in read-only modules (web, infra, database checks), findings, reports and AI triage.
  Exploit-catalog runs need the full stack from the repository root (`docker-compose.yml`).
- **Fixed safety settings** (in `compose.yml`, not changeable via `.env`): scheduler off,
  destructive off, destructive subnets empty, ClusterForge off, private ranges only,
  login required (`AUTH_ENABLED=auto`), no proxy-header login.
- **Scope is empty** until you fill in `SCOPE_ALLOWED_SUBNETS`: no target is accepted before.
- **No secrets or addresses in defaults.** The database listens on a unix socket only (no
  TCP, no network), so there is no database password to choose. The session key and the
  key for stored audit credentials are generated on first start in the `results` volume.
- Updates: a new catalog version with a new image tag. The in-app update button stays
  disabled (no update folder is mounted).

## First account

There is no default account. Create one with MFA (the TOTP secret is shown once):

```sh
docker exec -it lai-pentest-orchestrator-1 python -m backend.lokale_accounts aanmaken <name>
```

(Outside Lokale AI the container name depends on your compose project name.)
OIDC login via Authentik needs a client-secret file and is therefore only available in the
full stack.

## Environment variables (`.env`)

| Key | Default | Meaning |
|---|---|---|
| `PORT` | `8091` | Web port (host network) |
| `BIND_ADDRESS` | `0.0.0.0` | Listen address; `127.0.0.1` = this host only |
| `APP_TAAL` | `en` | Interface language, `en` or `nl` |
| `TIMEZONE` | empty | Time zone of the app, for example `Europe/Paris`; empty is UTC |
| `ORCHESTRATOR_UI_URL` | *(empty)* | Public dashboard URL, for links in notifications |
| `WEB_TOEGELATEN_ORIGINS` | *(empty)* | Extra origins (comma-separated) when behind a reverse proxy |
| `WEB_TOEGELATEN_HOSTS` | *(empty)* | Extra host names (comma-separated, `*.domain` allowed) for opening the dashboard by a public DNS name; IP addresses and private names (.lan, .local, ...) always work |
| `SCOPE_ALLOWED_SUBNETS` | *(empty)* | Subnets in scope, comma-separated CIDR. Empty = nothing in scope |
| `SCOPE_HOST_ADDRESSES` | *(empty)* | LAN addresses of this host, never a target |
| `WEB_PROXY_IPS` | *(empty)* | Address of your reverse proxy; only its `X-Forwarded-For` is trusted |
| `SCOPE_NEVER_TOUCH` | *(empty)* | IPs/subnets never touched, e.g. this host |
| `WEBPENTEST_ALLOWLIST` | *(empty)* | Host names/IPs the web pentest may test |
| `WEBPENTEST_LAN_VIPS` | *(empty)* | Own LAN VIPs allowed as web targets |
| `DBPENTEST_ALLOWLIST` | *(empty)* | IPs/subnets the database pentest may test |
| `LICHTE_SCANS_ENABLED` | `false` | Autonomous light (read-only) scans |
| `AI_ENABLED` | `true` | AI triage via Ollama (backs off and pauses if Ollama is down) |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama on the same host |
| `AI_MODEL_TRIAGE` / `AI_MODEL_ANALYSE` | `qwen3.5:9b` | Must exist in `ollama list` |
| `NTFY_URL` / `NTFY_TOPIC` / `NTFY_TOKEN` | *(empty)* / `pentest` / *(empty)* | Optional ntfy notifications (no IPs in messages) |

Standalone (without Lokale AI): put `compose.yml` in a folder, add a `.env` with the keys
you need, and run `docker compose up -d`.

---

## Nederlands (kort)

Deze map levert de orchestrator als **vastgezette GHCR-images + één `compose.yml`**, zodat
Lokale AI hem als plugin op een andere host kan installeren (`lokale-ai/pentest/` =
catalogusmap). Enkel niet-destructief: geen Docker-socket, geen Kali-container, scheduler
en destructief vast uit, scope leeg tot je hem invult, login verplicht zonder
standaardaccount. De database luistert enkel op een unix-socket (geen wachtwoord nodig);
sessie- en geheimkluissleutel worden bij de eerste start in het `results`-volume gemaakt.
Images worden gebouwd en gepusht door `release.yml` bij een tag `vX.Y.Z`.
