# Autonoom server-side draaien (zonder Kali / Remote Control)

Dit laat de orchestrator op de AI-box (de AI-server, `10.0.0.5`) **zelf** draaien:
hij houdt zichzelf up-to-date via git-pull en draait de pentests op een vast ritme.
Kali/Remote-Control en een openstaande Claude-sessie zijn niet langer nodig.

Twee stukken: **(1) auto-deploy** en **(2) de autonome scheduler**. Alle commando's
hieronder voer je zelf op de box uit (`root@ai-box`).

---

## 1. Auto-deploy via git-pull (geen Claude-sessie meer nodig)

De box heeft een git-checkout van `pentesting` in `/root/orchestrator-stack`. Het
script [`deploy/auto-deploy.sh`](auto-deploy.sh) doet precies de bestaande
deploy-stappen, maar **idempotent** — het herbouwt alleen als er écht iets wijzigde:

| Wijziging op `main`                         | Wat de deploy doet                       |
|---------------------------------------------|------------------------------------------|
| niets nieuw                                 | niets (no-op, stil)                      |
| `backend/`, `web/`, `Dockerfile.orchestrator`, `docker-compose.yml` | orchestrator herbouwen |
| `Dockerfile.attacker`                       | attacker herbouwen (zware image, enkel als nodig) |
| `Dockerfile.scanner`, `docker-compose.yml` | scanner bouwen + zap ophalen (profiel diep; niet-fataal) |
| `db/schema.sql`                             | schema idempotent opnieuw laden          |
| `db/seed_web.sql`                           | web-seed idempotent opnieuw laden        |

Remmen: `flock` (nooit twee deploys tegelijk), een pauze-sentinel, en getimestampte
logging in `/var/log/orchestrator-deploy.log`. `config/config.env` en de
scheduler-kill-switch worden nooit aangeraakt.

### Installeren (systemd-timer, aanbevolen)

```bash
cd /root/orchestrator-stack
git fetch origin main && git reset --hard origin/main   # eenmalig deze branch binnenhalen
chmod +x deploy/auto-deploy.sh

sudo cp deploy/orchestrator-deploy.service /etc/systemd/system/
sudo cp deploy/orchestrator-deploy.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now orchestrator-deploy.timer

systemctl list-timers orchestrator-deploy.timer   # zie wanneer de volgende tik is
journalctl -u orchestrator-deploy.service -f      # meekijken
```

Staat je checkout ergens anders? Pas `Environment=STACK_DIR=...` in het
`.service`-bestand aan. Ritme bijstellen: `OnUnitActiveSec=` in de `.timer`
(standaard 5 min).

### Alternatief: kale cron

```bash
chmod +x /root/orchestrator-stack/deploy/auto-deploy.sh
sudo crontab -e
# elke 5 minuten een idempotente deploy-tik:
*/5 * * * * STACK_DIR=/root/orchestrator-stack /root/orchestrator-stack/deploy/auto-deploy.sh >/dev/null 2>&1
```

### Handig

```bash
# Eén deploy nu forceren (ook zonder wijziging), bv. om te testen:
FORCE=1 /root/orchestrator-stack/deploy/auto-deploy.sh

# Auto-deploy even pauzeren tijdens handwerk (en weer hervatten):
touch /root/orchestrator-stack/deploy/DEPLOY_PAUSE
rm    /root/orchestrator-stack/deploy/DEPLOY_PAUSE
```

**Mislukte rebuild:** de checkout staat dan al op de nieuwe commit. Het bestand
`deploy/.deploy-onvoltooid` onthoudt de laatst gelukte commit. De volgende tik probeert
de rebuild dus vanzelf opnieuw, met de juiste lijst gewijzigde bestanden. Na een
gelukte deploy verdwijnt het bestand. Je hoeft er niets mee te doen; een `FORCE=1` is
niet meer nodig.

---

## 2. De autonome scheduler veilig aanzetten

De scheduler (`backend/scheduler.py`) draait de cyclus **alleen in het
:45–:00-venster** (uurschema box: 00–15 ai-verslag, 20–40 media-upscaling, 45–00
pentesting) en staat standaard **uit**. Aanzetten gebeurt in `config/config.env`:

```ini
# config/config.env  (op de box, 600-rechten; staat in .gitignore)
SCHEDULER_ENABLED=true
# Destructief blijft UIT tot jij expliciet 'go' geeft:
SCHEDULER_INCLUDE_DESTRUCTIVE=false
# Autonoom destructief kan sowieso enkel binnen dit wegwerp-VLAN:
SCHEDULER_DESTRUCTIVE_SUBNETS="10.0.250.0/24"
```

Daarna de orchestrator herstarten (of gewoon de volgende auto-deploy laten pakken):

```bash
cd /root/orchestrator-stack
docker compose up -d --force-recreate orchestrator
docker compose logs -f orchestrator | grep -i scheduler   # 'scheduler gestart ...'
```

### Wat draait autonoom, en wat is geblokkeerd?

Per in-scope doel draait de cyclus de ingeschakelde exploits. De **bestaande poorten
blijven volledig gelden** (scope → doeltype → pentest_allowed → snapshot → rollback).
Voor **autonoom destructief** komt daar een extra VLAN-poort bovenop. Destructief
draait autonoom **alleen** als álle vier waar zijn:

1. `SCHEDULER_INCLUDE_DESTRUCTIVE=true` (jouw expliciete go), **én**
2. het doel is `wegwerp` **met** `pentest_allowed` (UI-toggles per doel), **én**
3. het doel-IP zit in `SCHEDULER_DESTRUCTIVE_SUBNETS` (het wegwerp-VLAN 250), **én**
4. we zitten in het :45–:00-venster.

Mist er één, dan krijgt dat doel autonoom **hooguit read-only recon** — nooit iets
destructiefs. Productienodes (bv. je clusternodes) en alles wat
`unknown`/`productie` is, vallen hier dus altijd buiten. De snapshot-poort in de
runner blijft hoe dan ook: geen geslaagde Proxmox-snapshot = geen destructieve run.

> **INCLUDE_DESTRUCTIVE pas na jouw go.** Laat punt 1 op `false` tot je autonome
> destructieve runs écht wil. Met `false` draait autonoom enkel recon; alle
> destructieve exploits kun je dan nog steeds handmatig per doel starten.

### Kill-switch — de scheduler per direct stilleggen

Twee onafhankelijke paden (één van beide actief = **alle** autonome runs stoppen
meteen; een lopende cyclus breekt af vóór de volgende run):

```bash
# A) Hands-on op de box (werkt altijd, ook als UI/DB vastzit):
touch /root/orchestrator-stack/config/SCHEDULER_STOP     # STOP
rm    /root/orchestrator-stack/config/SCHEDULER_STOP     # vrijgeven

# B) In de web-UI (:8090): knop '■ STOP scheduler' / '▶ Vrijgeven'
#    (zet een DB-vlag, want het config-volume is read-only in de container).
```

De kill-switch heeft voorrang op het venster én op 'Cyclus nu draaien': zolang hij
aanstaat, draait er niets autonoom.

---

## Samengevat — Kali valt weg

- **Deploy**: systemd-timer draait `auto-deploy.sh` → pullt `main` en herbouwt enkel
  wat veranderde. Geen Claude-sessie, geen Remote-Control.
- **Draaien**: de scheduler draait zelf in het :45–:00-venster tegen in-scope doelen,
  met snapshot→aanval→rollback via de bestaande runner-poorten.
- **Veilig**: destructief-autonoom enkel in VLAN 250 op wegwerp-klonen met
  toestemming, `INCLUDE_DESTRUCTIVE` default uit, en een kill-switch (bestand + knop)
  die alles per direct stillegt.
- **Lichte scans** (13-12): de box draait daarnaast zelf het lichte, read-only profiel
  van de web- en infra-modules op een vast ritme (standaard wekelijks, in het
  :45–:00-venster), los van `SCHEDULER_ENABLED`. Handmatig zonder login:
  `docker compose exec orchestrator python -m backend.scan --licht --module alle`.
  Zie [`docs/lichte-scans.md`](../docs/lichte-scans.md).
- **Dubbele sleutels in config.env** (13-12): de orchestrator en auto-deploy melden ze
  (enkel de naam). Opruimen: `python3 scripts/config_ontdubbel.py config/config.env --schrijf`
  (back-up `config.env.bak-<tijd>`; de laatste regel blijft gelden, zoals bij docker).
