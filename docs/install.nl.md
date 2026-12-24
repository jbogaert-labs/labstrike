# Installatie

## In één regel

**Linux** (amd64 of arm64):

```bash
curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | bash
```

Op een minimale Debian: eerst `apt install curl`; als root laat je `sudo` weg.

Het script controleert CPU, RAM en vrije schijfruimte tegen de vereisten hieronder, biedt
aan om Docker te installeren (via get.docker.com) als het ontbreekt, haalt `compose.yaml`
naar `/opt/pentest`, maakt `.env` met willekeurige geheimen (`chmod 600`), haalt de
images op en start de app. Opties: `NONINTERACTIVE=1` (geen vragen, Docker wordt meteen
geïnstalleerd), `INSTALL_DIR=...`, `PORT=...` en `APP_TAAL=nl` (enkel voor een nieuwe `.env`).

**Windows** (PowerShell, Docker Desktop):

```powershell
irm https://docs.jbogaert.be/labstrike/install.ps1 | iex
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
| Proxmox LXC | unprivileged, met nesting en keyctl aan | |

Een lokale LLM (Ollama) voor AI-oordelen is optioneel en zit er niet bij: die heeft eigen
RAM/GPU nodig. Zet `OLLAMA_URL` in `.env` en `AI_ENABLED=true`.

## Eerste stappen

1. Open `http://<host>:8090`. Maak het eerste lokale account (met MFA) in de installatiemap:
   `docker compose exec orchestrator python -m backend.lokale_accounts create <naam>`.
2. **Zeg wat van jou is.** Open `/opt/pentest/.env` en zet er
   `WEBPENTEST_ALLOWLIST=app.example.com` in (je eigen hostnamen, gescheiden door komma's). Voor een
   app op een LAN-adres gebruik je `WEBPENTEST_LAN_VIPS=10.0.0.5`. Toepassen met
   `docker compose up -d`.
3. **Draai je eerste scan.** Open **Web-pentest eigen apps**, vul de URL in, bevestig dat het je eigen
   server is, typ de hostnaam over en druk op **Web-pentest starten**. Het lichte profiel leest
   alleen.

De scancatalogus op het dashboard, de planner en snapshots horen bij de volledige stack: zie
[Vanaf de broncode](#vanaf-de-broncode-volledige-stack).

## Wat zit in welke editie

| | Installatie met één regel | Volledige stack ([vanaf de broncode](#vanaf-de-broncode-volledige-stack)) |
|---|---|---|
| Webpentest van je eigen apps, licht en zwaar profiel | ja | ja |
| Databasepentest (PostgreSQL, MariaDB) | ja | ja |
| Infra-modules (segmentatie, Docker, SSH, Proxmox, Authentik, Nginx Proxy Manager) | ja | ja |
| Rapporten, actielogboek, aanmelden met MFA | ja | ja |
| Scancatalogus op het dashboard (23 scans) en hertest | nee | ja |
| Webpentest, diep profiel (nmap, testssl.sh, nuclei, ZAP) | nee | ja |
| Verkeersmodule (Wireshark) | nee | ja |
| Codescan van je repositories en images | nee | ja |
| Planner en Proxmox-snapshots | nee | ja |

Alle instellingen van de installatie met één regel: [configuratie](configuration.md#installatie-met-een-regel).

## Vanaf de broncode (volledige stack)

De volledige stack (aanvalscatalogus, planner, Proxmox-snapshots) bouw je uit een
git-checkout en luistert op poort 8090:

```bash
git clone https://github.com/jbogaert-labs/labstrike.git orchestrator && cd orchestrator
sh deploy/install.sh   # maakt config/config.env + geheimen (600) en start de stack
```

Of met de hand: `cp config/config.env.example config/config.env`, `POSTGRES_PASSWORD` en de
scope invullen, daarna `docker compose up -d --build`.

## Imagetags

Elke release verschijnt als `ghcr.io/jbogaert-labs/pentest-orchestrator` en `pentest-db`, met de
versie in de tag. `compose.yaml` gebruikt de tag zonder `v` (`0.11.0`). Releases na 0.11.0 hebben
ook dezelfde tag met `v`; beide wijzen naar dezelfde image. `latest` is de nieuwste release.

## Verwijderen

!!! warning "Dit wist alles"
    Alle gegevens zijn daarna weg: bevindingen, rapporten, het actielogboek, accounts en de sleutels
    in `.env`. Kopieer `backup/` en de rapporten die je wil houden eerst naar een andere machine.

```bash
cd /opt/pentest && docker compose down -v --rmi all
systemctl disable --now pentest-backup.timer
rm -f /etc/systemd/system/pentest-backup.service /etc/systemd/system/pentest-backup.timer /var/log/pentest-backup.log
systemctl daemon-reload
cd / && rm -rf /opt/pentest
```

Ben je geen root, zet dan `sudo` voor elk commando. Op Windows draai je het eerste commando in
`%USERPROFILE%\pentest` en verwijder je die map. Docker zelf blijft geïnstalleerd.

Wat achterblijft op de systemen die je testte, omdat enkel jij het kan weghalen:

- regels in de logs van hun webserver, firewall en aanmelding;
- auditaccounts die je aanmaakte voor de database- en infra-modules, API-tokens (Proxmox, Authentik,
  Nginx Proxy Manager) en SSH-sleutels;
- het adres van deze machine op toelatingslijsten van CrowdSec, fail2ban of een firewall;
- enkel volledige stack: Proxmox-snapshots met de prefix `preattack-` die nog niet opgeruimd zijn.
