# Configuratie

## Installatie met een regel

De instellingen staan in `/opt/pentest/.env`. Pas het bestand aan en draai `docker compose up -d` in
die map. Enkel deze variabelen werken daar; andere sleutels worden genegeerd:

| Variabele | Betekenis |
|---|---|
| `PORT`, `BIND_ADDRESS` | Poort (8090) en adres van de web-UI. `127.0.0.1` houdt ze op deze machine. |
| `APP_TAAL` | Standaardtaal: `en` of `nl`. |
| `TIMEZONE` | Tijdzone voor tijden, dagvensters en termijnen, bijvoorbeeld `Europe/Paris`. Leeg is UTC; een installatie van vóór deze instelling houdt `Europe/Brussels`. |
| `WEBPENTEST_ALLOWLIST`, `WEBPENTEST_LAN_VIPS` | Webpentest: je eigen hostnamen, en LAN-adressen van je eigen apps. |
| `DBPENTEST_ALLOWLIST` | Databasepentest: adressen of CIDR's van je eigen databaseservers. |
| `SEGMENT_ALLOWLIST`, `DOCKER_ALLOWLIST`, `SSH_ALLOWLIST`, `PROXMOX_ALLOWLIST`, `AUTHENTIK_ALLOWLIST`, `NPM_ALLOWLIST`, `VERKEER_ALLOWLIST` | Infra-modules: adressen of CIDR's van je eigen hosts, één lijst per module. |
| `SCOPE_ALLOWED_SUBNETS`, `SCOPE_NEVER_TOUCH`, `SCOPE_HOST_ADDRESSES` | Subnetten die überhaupt doel kunnen zijn, adressen die dat nooit zijn, en de adressen van deze host. |
| `LICHTE_SCANS_ENABLED` | `true`: herhaal de lichte scans van bewaarde doelen automatisch. |
| `CVE_ENRICH_ENABLED` | `true`: zoek CVE-details op bij NVD en FIRST. Standaard uit. |
| `BEWAAR_LOGS_DAGEN`, `BEWAAR_VERGELIJK_DAGEN`, `BEWAAR_RUNS_DAGEN` | Oude historiek na zoveel dagen uit de database wissen: logs en lichte scans, verschillen tussen runs, en de runs zelf. `0` = nooit, de standaard voor een bestaande installatie; een nieuwe start met 90, 180 en 365. Minder dan 30 telt als 30. Bevindingen, opdrachten en het actielogboek blijven altijd, net als de laatste geslaagde run per doel en check en elke run waar een bevinding naar verwijst. |
| `AI_ENABLED`, `OLLAMA_URL`, `AI_MODEL_TRIAGE`, `AI_MODEL_ANALYSE` | Optionele AI-oordelen via je eigen Ollama-server. |
| `NTFY_URL`, `NTFY_TOPIC`, `NTFY_TOKEN`, `ORCHESTRATOR_UI_URL` | Optionele meldingen via ntfy, en het adres voor de links erin. |
| `WEB_PROXY_IPS`, `WEB_TOEGELATEN_HOSTS`, `WEB_TOEGELATEN_ORIGINS` | Achter een reverse proxy: het adres ervan, en de hostnamen en origins die je gebruikt. |
| `DB_MEM_LIMIT`, `DB_PIDS_LIMIT`, `ORCH_MEM_LIMIT`, `ORCH_PIDS_LIMIT`, `NOFILE_LIMIT` | Grenzen op geheugen, processen en open bestanden per container. |
| `SESSION_SECRET`, `GEHEIM_SLEUTEL` | Sleutels die de installer maakte. Niet wijzigen. |

De planner, destructieve tests en de koppeling met ClusterForge staan uit in deze editie en zijn niet
aan te zetten in `.env`.

## Huisstijl

Elke gebruiker kiest bovenaan de pagina donker, licht of volgens het systeem. De rest stelt een
beheerder in onder *Over & updates* → *Huisstijl*, voor iedereen:

- **Accentkleur** voor knoppen, links en randen. Links en randen worden per modus aangepast waar
  dat nodig is, zodat ze leesbaar blijven.
- **Achtergrond**: één foto (PNG, JPEG of WebP, tot 5 MB). Je kunt ze uitzetten zonder ze te verliezen.
- **Logo** bovenaan elke pagina en op de loginpagina (PNG, JPEG of WebP, tot 1 MB).

Dit staat in de database en zit dus in een back-up. De stijl van de klantrapporten staat hier los
van; die stel je in per opdracht.

## Volledige stack

Alle instellingen staan als omgevingsvariabelen in `config/config.env`. Geheimen nooit
daar: enkel het pad naar een 600-bestand (sleutels die eindigen op `_FILE`).

De volledige referentie, gegenereerd uit de code, staat in
[`docs/configuratie.md`](https://github.com/jbogaert-labs/labstrike/blob/main/docs/configuratie.md).
De belangrijkste: `APP_TAAL`, `SCOPE_ALLOWED_SUBNETS`, `SCOPE_NEVER_TOUCH`, `AUTH_ENABLED`,
`UPDATE_BEHEER`, `UPDATE_RELEASES_URL`, `DOCS_URL`, `KOFFIE_URL`.
