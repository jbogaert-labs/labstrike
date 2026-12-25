<!-- GitHub-startpagina, Nederlands (zelfde opbouw als README.md).
     Screenshots: enkel demodata, zie docs/demo.md. -->
<p align="center">
  <img src="docs/assets/logo.svg" alt="LabStrike" width="96">
</p>

<h1 align="center">LabStrike</h1>

<p align="center">
  <b>Beveiligingstests voor je eigen homelab: controles van web, infrastructuur en databases, met duidelijke rapporten.</b><br>
  <a href="README.md">English</a> · Nederlands
</p>

<p align="center">
  <a href="https://github.com/jbogaert-labs/labstrike/releases"><img src="https://img.shields.io/github/v/release/jbogaert-labs/labstrike?include_prereleases" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/jbogaert-labs/labstrike" alt="Licentie"></a>
  <!-- Geactiveerd na de beveiligingstestronde:
  <a href="https://scorecard.dev/viewer/?uri=github.com/jbogaert-labs/labstrike"><img src="https://api.scorecard.dev/projects/github.com/jbogaert-labs/labstrike/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/jbogaert-labs/labstrike/actions/workflows/codeql.yml"><img src="https://github.com/jbogaert-labs/labstrike/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://www.bestpractices.dev/projects/PROJECT_ID"><img src="https://www.bestpractices.dev/projects/PROJECT_ID/badge" alt="OpenSSF Best Practices"></a>
  -->
</p>

<p align="center">
  <a href="https://docs.jbogaert.be/labstrike/nl/"><b>📖 Documentatie</b></a> ·
  <a href="https://github.com/orgs/jbogaert-labs/discussions">💬 Vragen &amp; ideeën</a> ·
  <a href="https://github.com/sponsors/Jonasz1996">💖 Sponsor</a> ·
  <a href="https://buymeacoffee.com/jbogaertlabs">☕ Buy me a coffee</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/dashboard.png" alt="Dashboard van LabStrike" width="900">
</p>

<details>
<summary>Meer screenshots</summary>

| | |
|---|---|
| ![Webpentest](docs/assets/screenshots/web-pentest.png) | ![Infrastructuur](docs/assets/screenshots/infra.png) |
| ![Databasepentest](docs/assets/screenshots/db-pentest.png) | ![Rapport](docs/assets/screenshots/report.png) |

</details>

> [!WARNING]
> **Experimenteel, en enkel voor toegelaten tests.** Gebruik deze tool alleen tegen systemen die je mag testen: je eigen servers, of systemen waarvan de eigenaar je schriftelijk toestemming gaf, en alleen binnen de scope die je instelt. Andere systemen scannen is in de meeste landen strafbaar, en jij bent verantwoordelijk voor wat je scant. Destructieve tests staan standaard uit en vragen per run een uitdrukkelijke go. Gebruik op eigen risico.

## Belangrijkste functies

- **Strikte scope**: doelen, testvensters en een nooit-aanraken-lijst worden bij elke actie afgedwongen.
- **Web-, infrastructuur- en databasemodules** op basis van beproefde opensourcetools.
- **Planner** voor enkel-verkenningsruns in een vast tijdvenster, met een noodstop (STOP op het dashboard).
- **Manipulatiebestendig actielogboek** (hash-keten) van elk uitgevoerd commando.
- **Bevindingen met SLA**, hertests en een rapport per opdracht, plus een weekoverzicht.
- **Optionele AI-beoordeling** van bevindingen met een lokaal model via [HomeNeuron](https://github.com/jbogaert-labs/homeneuron).
- Interface in het Engels en het Nederlands, ingebouwd **Over &amp; updates**.

## Snel starten

**Linux** (Debian, Ubuntu, Proxmox LXC, … met of zonder Docker):
```bash
curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | bash
```

**Windows** (PowerShell, met Docker Desktop):
```powershell
irm https://docs.jbogaert.be/labstrike/install.ps1 | iex
```

Het script controleert je systeem, biedt aan om Docker te installeren, maakt een `.env` met willekeurige geheimen en start LabStrike.
Hetzelfde commando opnieuw draaien werkt het bij; je `.env` wordt nooit overschreven.
Open daarna de URL die het toont en maak het eerste beheerdersaccount aan met het commando dat het toont.
Op een minimale Debian: eerst `apt install curl`; als root laat je `sudo` weg.

De installatie met één regel is de editie die enkel leest:

| | Installatie met één regel | Volledige stack ([vanaf de broncode](https://docs.jbogaert.be/labstrike/nl/install/#vanaf-de-broncode-volledige-stack)) |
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

Je eerste scan in drie stappen: [Eerste stappen](https://docs.jbogaert.be/labstrike/nl/install/#eerste-stappen).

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
| Netwerk | een apart testnetwerk (VLAN) is sterk aangeraden | |

## Andere manieren om te installeren

- **Docker Compose met de hand**: download [`deploy/compose.yaml`](deploy/compose.yaml) en [`deploy/env.example`](deploy/env.example) (bewaar als `.env`), vul de geheimen en je scope in, `docker compose up -d`. Zie [Installatie](https://docs.jbogaert.be/labstrike/nl/install/).
- **Vanaf de broncode (volledige stack** met aanvalscatalogus, planner en Proxmox-snapshots): `git clone` deze repository en draai `sh deploy/install.sh`, zie [Installatie](https://docs.jbogaert.be/labstrike/nl/install/).

## Documentatie

[Installatie](https://docs.jbogaert.be/labstrike/nl/install/) ·
[Configuratie](https://docs.jbogaert.be/labstrike/nl/configuration/) ·
[Back-up en herstel](https://docs.jbogaert.be/labstrike/nl/backup/) ·
[Updaten](https://docs.jbogaert.be/labstrike/nl/updating/) ·
[Beveiliging](https://docs.jbogaert.be/labstrike/nl/security/) ·
[FAQ](https://docs.jbogaert.be/labstrike/nl/faq/)

## Beveiliging

Een kwetsbaarheid gevonden? Open **geen** publiek issue. Meld het privé zoals beschreven in [SECURITY.md](SECURITY.md).

## Het project steunen

LabStrike is gratis. Heb je er iets aan, dan kun je me [💖 sponsoren op GitHub](https://github.com/sponsors/Jonasz1996) of [☕ een koffie kopen](https://buymeacoffee.com/jbogaertlabs). Zo blijven de updates komen.

## Over dit project

Built by a sysadmin as a homelab hobby, developed with the help of AI (Claude) and tested daily on a multi-node Proxmox cluster.
The code is largely "vibe-coded" with Claude: I design, test and run it, the AI writes most of the code. Review it like you would any young project before trusting it with important data.

*Vertaling:* gebouwd door een sysadmin als homelab-hobby, ontwikkeld met hulp van AI (Claude) en dagelijks getest op een Proxmox-cluster met meerdere nodes. De code is grotendeels "gevibecodeerd" met Claude: ik ontwerp, test en draai het, de AI schrijft het meeste van de code. Bekijk het zoals je elk jong project zou bekijken voor je het met belangrijke gegevens vertrouwt.

## Licentie

[GNU AGPL-3.0](LICENSE). Je mag het gebruiken, aanpassen en delen; bied je een aangepaste versie aan als dienst, dan moet je je wijzigingen ook delen.
