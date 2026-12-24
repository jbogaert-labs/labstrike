# Back-up en herstel

## Automatische dagelijkse back-up

**Installatie met één regel (Linux).** Een nieuwe installatie maakt elke nacht om 03:30 een
gecontroleerde back-up in `/opt/pentest/backup/` en bewaart 14 dagen. Voeg dat toe aan een bestaande
installatie door het installatiecommando opnieuw te draaien met `BACKUP=1`:

```bash
curl -fsSL https://docs.jbogaert.be/labstrike/install.sh | BACKUP=1 bash
systemctl list-timers pentest-backup.timer   # volgende keer
systemctl start pentest-backup.service       # maak er nu een
```

Op Windows is er geen timer: draai `docker compose exec -T db pg_dump -U orchestrator -Fc orchestrator`
in de installatiemap en bewaar de uitvoer, samen met een kopie van het volume `results`.

**Volledige stack:**

```bash
cp deploy/orchestrator-backup.service deploy/orchestrator-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now orchestrator-backup.timer
```

Elke back-up bestaat uit twee bestanden in `backup/` (600), die 14 dagen blijven
(`BACKUP_BEWAAR_DAGEN`):

| Bestand | Inhoud |
|---|---|
| `orchestrator-<datum>.dump` | De database, gecontroleerd na het schrijven. |
| `bestanden-<datum>.tgz` | `config/` en `results/`: instellingen, toestemmingsdocumenten, logo's en bewaarde auditaccounts. Zonder de sleutels hieronder, ruwe output van runs en gemaakte rapporten. Bij de volledige stack staan in `config/` ook `config.env` en de tokenbestanden: behandel dit bestand als vertrouwelijk. |

Eén keer per week (`BACKUP_PROEF_DAGEN`, 0 = nooit) leest het script de nieuwe back-up in een
tijdelijke database in en wist die weer, zodat je weet dat ze terug te zetten is. *Over & updates*
toont de datum van de laatste back-up. Een back-up op dezelfde schijf overleeft geen kapotte schijf:
kopieer `backup/` regelmatig versleuteld naar een andere plaats.

Elke eenklik-update maakt bovendien `backup/update-<tijd>/` (database, config zonder de
sleutels hieronder, commit).

## De sleutels: wel bewaren, maar ergens anders

Twee sleutels beschermen de data: de kluissleutel ontsleutelt de MFA-geheimen en de bewaarde
auditaccounts, de sessiesleutel ondertekent de aanmeldcookie. Wie een back-up heeft met de data én
de sleutels, kan alles lezen. Bewaar een kopie van de kluissleutel op een andere plaats, zoals een
wachtwoordbeheerder.

| Installatie | Waar de sleutels staan |
|---|---|
| Installatie met één regel | `GEHEIM_SLEUTEL` en `SESSION_SECRET` in `/opt/pentest/.env`. Laat `.env` uit de back-up waar `backup/` in zit. |
| Broncode-stack | `keys/`, of de map in `KEY_DIR` in `.env`. Een sleutelbestand dat je zelf in `config/` maakte, blijft in gebruik. |
| Plugin | het volume `keys`, apart van `results`. |

**Een installatie van vóór 0.12 bijwerken.** Maakte de app haar sleutels zelf in
`results/sleutel/`? Dan kopieert de eerste start ze naar de nieuwe plaats en blijft alles werken.
Het log noemt de oude kopieën. Controleer of je kan aanmelden en wis ze dan:
`rm -r results/sleutel` (broncode-stack). Back-ups van vroeger bevatten ze nog. Een sleutel die je
zelf in `config/` maakte, verplaats je zo: stop de app, verplaats `config/geheim_sleutel` naar
`keys/geheim_sleutel` en start ze weer.

Contactgegevens die je uit het actielogboek wist, blijven in databaseback-ups tot die verlopen.

## Terugzetten

Op de host, in de installatiemap (`/opt/pentest`):

```bash
./db-restore.sh backup/orchestrator-<datum>.dump
```

Voor de volledige stack: `deploy/db-restore.sh backup/orchestrator-<datum>.dump`. Een installatie
zonder het script krijgt het door het installatiecommando opnieuw te draaien.

Het script bewaart eerst de huidige database (`backup/before-restore-<tijd>.dump`; wis die later
zelf). Daarna leest het de back-up in een nieuwe database in en wisselt pas om als alles gelukt is.
Tot slot laadt het het huidige schema en start het de app weer. Draai geen `pg_restore --clean` over
de draaiende database: na een update kan dat oude en nieuwe gegevens door elkaar achterlaten.

Bestanden, enkel als `results/` of `config/` verloren is:

```bash
mkdir -m 700 /tmp/files && tar -xzf backup/bestanden-<datum>.tgz -C /tmp/files
docker compose cp /tmp/files/results/. orchestrator:/app/results/     # installatie met één regel
docker compose run --rm migrate          # geeft de bestanden aan de gebruiker van de app
```

Voor de volledige stack kopieer je `results/` en `config/` uit die map over die in de checkout. Zet
ook de sleutels terug (zie hierboven): zonder de kluissleutel zijn de bewaarde accounts onleesbaar.
