# Installatie

## In één regel

**Linux** (amd64 of arm64):

```bash
curl -fsSL https://docs.jbogaert.be/pentest/install.sh | bash
```

Het script controleert CPU, RAM en vrije schijfruimte tegen de vereisten hieronder, biedt
aan om Docker te installeren (via get.docker.com) als het ontbreekt, haalt `compose.yaml`
naar `/opt/pentest`, maakt `.env` met willekeurige geheimen (`chmod 600`), haalt de
images op en start de app. Opties: `NONINTERACTIVE=1` (geen vragen, Docker wordt meteen
geïnstalleerd), `INSTALL_DIR=...`, `PORT=...` en `APP_TAAL=nl` (enkel voor een nieuwe `.env`).

**Windows** (PowerShell, Docker Desktop):

```powershell
irm https://docs.jbogaert.be/pentest/install.ps1 | iex
```

Het script controleert RAM en schijfruimte, biedt `winget install -e --id Docker.DockerDesktop`
aan als Docker Desktop ontbreekt (start het daarna en draai het commando opnieuw), installeert
in `%USERPROFILE%\pentest`, maakt `.env` met willekeurige geheimen die enkel jij kan lezen,
start de app en opent de browser.

**Updaten:** draai hetzelfde commando opnieuw. Het haalt de nieuwste `compose.yaml` (nieuwe
imageversie) en herstart; een bestaande `.env` wordt **nooit** overschreven.

## Vereisten

<!-- Zelfde waarden als docs/install.sh en docs/install.ps1 (tests/test_installatie_1regel.py). -->
| | Minimum | Aanbevolen |
|---|---|---|
| CPU | 1 core, amd64 of arm64 | 2 cores |
| RAM (Linux) | 1 GB | 2 GB |
| RAM (Windows, Docker Desktop) | 4 GB | 8 GB |
| Vrije schijfruimte | 5 GB | 20 GB |
| Software (Linux) | Docker Engine met Compose v2 (het script biedt de installatie aan) | Nieuwste Docker Engine |
| Software (Windows) | Windows 10/11 64-bit met Docker Desktop (WSL 2) | Nieuwste Docker Desktop |

Een lokale LLM (Ollama) voor AI-oordelen is optioneel en zit er niet bij: die heeft eigen
RAM/GPU nodig. Zet `OLLAMA_URL` in `.env` en `AI_ENABLED=true`.

## Eerste stappen

1. Open `http://<host>:8090`. Maak het eerste lokale account (met MFA) in de installatiemap:
   `docker compose exec orchestrator python -m backend.lokale_accounts aanmaken <naam>`.
2. Zet de **scope** in `.env` (`SCOPE_ALLOWED_SUBNETS`, `SCOPE_NEVER_TOUCH`): leeg betekent
   dat niets in scope is. Zet de host zelf altijd op de nooit-aanraken-lijst. Toepassen met
   `docker compose up -d`.
3. Voeg een doel toe en draai een read-only scan.

De installatie in één regel is de veilige editie: enkel read-only modules, geen planner,
niets destructiefs. Alle sleutels: [configuratie](configuration.md).

## Vanaf de broncode (volledige stack)

De volledige stack (aanvalscatalogus, planner, Proxmox-snapshots) bouw je uit een
git-checkout en luistert op poort 8090:

```bash
git clone https://github.com/jbogaert-labs/pentest.git orchestrator && cd orchestrator
sh deploy/install.sh   # maakt config/config.env + geheimen (600) en start de stack
```

Of met de hand: `cp config/config.env.example config/config.env`, `POSTGRES_PASSWORD` en de
scope invullen, daarna `docker compose up -d --build`.
