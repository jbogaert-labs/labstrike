# Configuratiereferentie

<!-- GEGENEREERD door scripts/configref.py — niet met de hand bewerken. -->
<!-- Uitleg aanpassen = het commentaar boven de sleutel in de code aanpassen, -->
<!-- daarna: python scripts/configref.py. De CI controleert dat dit klopt. -->

Elke sleutel die de orchestrator uit de omgeving leest (op de box: `config/config.env`).
Secrets staan **nooit** in `config.env`: daar staat enkel het pad naar een 600-bestand
(sleutels die eindigen op `_FILE`).

Aantal sleutels: **211**.

## Database

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `DB_HOST` | `"db"` | Host van PostgreSQL (in docker compose de service 'db'). Meerdere, met komma's = de app zoekt zelf de node die mag schrijven. |
| `DB_PORT` | `"5432"` | Poort van PostgreSQL. |
| `POSTGRES_DB` | `"orchestrator"` | Naam van de database. |
| `POSTGRES_USER` | `"orchestrator"` | Databasegebruiker. |
| `POSTGRES_PASSWORD` | `""` | Databasewachtwoord (in config/config.env; dat bestand hoort 600 te zijn en staat nooit in git). |
| `DB_CONNECT_TIMEOUT` | `"5"` | Seconden wachten op een verbinding met PostgreSQL (min. 2). Zonder grens hangt elke request minutenlang als de DB-host wegvalt. |
| `DB_STATEMENT_TIMEOUT` | `"120"` | Seconden die één vraag aan de database mag duren (0 = geen grens). Vangt een vraag die blijft hangen en zo een verbinding bezet houdt. |

## Scope (vangnet; de harde check zit in scope.py)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `SCOPE_ALLOWED_SUBNETS` | `""` | Subnetten (CIDR, spatie- of komma-gescheiden) waarbinnen een doel mag liggen. Buiten = geweigerd. Plugin-image (13-12): ook komma's, omdat de Lokale-AI-catalogus geen spaties in een waarde toelaat. Leeg = geen enkel doel in scope (fail-closed, zo levert de plugin-compose). |
| `SCOPE_NEVER_TOUCH` | `""` | IP's/subnetten (komma-gescheiden) die NOOIT aangevallen worden, ook niet binnen de scope (bv. de AI-box). Een foute regel blokkeert alle aanvallen (fail-closed, N3). |
| `SCOPE_HOST_ADDRESSES` | `""` | Adressen van de HOST waarop de orchestrator draait (IP's of CIDR's, komma's of spaties). In een container ziet de app enkel zijn eigen containeradres; deze adressen komen in dezelfde harde lijst: nooit een doel, voor geen enkele module. Een foute regel blokkeert alles (fail-closed). |
| `ONLY_PRIVATE_RANGES` | `True` | Enkel privé-adressen (RFC 1918) toelaten als doel; vangnet tegen een typfout naar een publiek IP. |
| `SCOPE_EIGEN_ADRESSEN_BLOKKEREN` | `True` | De eigen adressen van de orchestrator-machine zijn nooit een doel (harde lijst, samen met de AI-server uit OLLAMA_URL). Enkel uitzetten om te testen. |
| `SCOPE_CONFIRMED_BY` | `""` | Naam van wie de scope bevestigde; komt in de homelab-opdracht en het rapport. |

## Aanval-engine (fase 1: Kali-docker-container)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `ATTACKER_CONTAINER` | `"pentest-attacker"` | Naam van de Kali-container waarin aanvallen draaien (docker exec). |
| `ATTACK_TIMEOUT` | `"900"` | Maximale duur van één aanval-commando in seconden (coreutils timeout in de container). |

## Watchdog voor vastgelopen runs

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `RUN_WATCHDOG_MIN` | `"30"` | Na hoeveel minuten ZONDER VOORTGANG een run op 'bezig' wordt afgebroken (status 'afgebroken' + reden). 0 = watchdog uit. WAAROM instelbaar: een klantopdracht kan tragere scans hebben dan de homelab. De watchdog dwingt zelf een ondergrens af van ATTACK_TIMEOUT + 5 min (zie watchdog.py): tijdens het aanval-commando zelf is er geen tussentijdse hartslag, dus een kortere drempel zou een gezonde, lange scan ten onrechte afbreken. |
| `RUN_WATCHDOG_INTERVAL_SEC` | `"60"` | Hoe vaak (seconden) de watchdog kijkt. Licht: één SELECT op 'bezig'-runs. |

## Proxmox (fase 2: snapshots vóór een destructieve aanval)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `PROXMOX_HOST` | `""` | Proxmox-host voor snapshots/rollback. Leeg = geen snapshots, dus geen destructieve runs. |
| `PROXMOX_PORT` | `"8006"` | Poort van de Proxmox-API. |
| `PROXMOX_NODE` | `""` | standaard-node als target er geen heeft |
| `PROXMOX_TOKEN_ID` | `""` | bv. 'orchestrator@pve!snap' |
| `PROXMOX_TOKEN_SECRET_FILE` | `"/app/config/proxmox_token"` | 600-bestand met het geheim van het Proxmox-API-token. |
| `PROXMOX_VERIFY_TLS` | `"true"` | True \| False \| pad-naar-CA-bundle |
| `PROXMOX_TIMEOUT` | `"30"` | per HTTP-call |
| `PROXMOX_TASK_TIMEOUT` | `"120"` | wachten op een snapshot-taak |
| `PROXMOX_VMID_RANGE` | `""` | Bereik van vm_id's (bv. 9100-9199) waarop snapshot, start, rollback en verwijderen mogen; leeg = geen bereik (enkel de adrescontrole). Aanbevolen: enkel de wegwerp-klonen. |
| `ROLLBACK_POLICY` | `"always"` | Rollback-beleid na een destructieve aanval: always \| never \| ask. Bij ask gaat het doel op slot en blijft de snapshot bewaard tot je het op de doelpagina als nagekeken markeert. |
| `SNAPSHOT_CLEANUP_ENABLED` | `True` | Snapshot-opruiming (fase 5): verlaten orchestrator-snapshots (naam 'preattack-*') ouder dan X uur opruimen. WAAROM: als een rollback faalde blijft er een snapshot staan; die stapelen anders op en vreten schijfruimte. We raken ALLEEN onze eigen 'preattack-*'-snapshots aan, nooit die van jou. |
| `SNAPSHOT_MAX_AGE_HOURS` | `"24"` | Verlaten 'preattack-*'-snapshots ouder dan zoveel uur worden opgeruimd. |
| `SNAPSHOT_PREFIX` | `"preattack-"` | Naamprefix van onze eigen snapshots; enkel die (en oudere met 'preattack-') worden ooit opgeruimd. Letter, 4 tot 25 tekens, eindigt op '-'; anders wordt 'preattack-' gebruikt. |

## ClusterForge (scan-resultaten doorsturen voor auto-patch)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `CLUSTERFORGE_ENABLED` | `False` | nmap-XML na een run doorsturen naar ClusterForge (import-ingang). Standaard uit. |
| `CLUSTERFORGE_URL` | `""` | import-endpoint (nmap) |
| `CLUSTERFORGE_TOKEN_FILE` | `"/app/config/clusterforge_token"` | 600-bestand met de cfi_-importsleutel van ClusterForge. |
| `CLUSTERFORGE_TIMEOUT` | `"30"` | Time-out per HTTP-call naar ClusterForge (s). |
| `CLUSTERFORGE_HTTP_TOESTAAN` | `False` | ClusterForge-URL's over gewoon http:// toestaan (de sleutel gaat dan leesbaar over het netwerk). Standaard uit: enkel https://. |
| `CLUSTERFORGE_RUN_STATUS_URL` | `""` | Patch-status / terug-lezen. ClusterForge kent GÉÉN apart enrollment-endpoint: de importsleutel (cfi_…, in het token-bestand) IS de aanmelding. Na een import geeft CF een run_id terug; met die id lezen we later terug wat CF automatisch gefixt heeft, via GET op deze URL ({id} wordt ingevuld). Dezelfde sleutel. WAAROM configureerbaar: dit endpoint wordt nog opgeleverd — laat leeg om het terug-lezen uit te zetten (de hertest-lus werkt óók zonder, via zelf-herscan). Auth-stijl: 'bearer' (Authorization: Bearer cfi_…) of 'apikey' (X-API-Key). Publieke release (13-12): geen eigen adres meer als standaard; leeg = uit. |
| `CLUSTERFORGE_AUTH_STYLE` | `"bearer"` | Hoe de sleutel meegaat: 'bearer' (Authorization: Bearer) of 'apikey' (X-API-Key). |
| `CLUSTERFORGE_INVENTORY_URL` | `""` | Inventaris-sync. CF levert de cluster-topologie op de IMPORT-ingang: GET /api/import/v1/nodes, achter de cfi_-importsleutel die de orchestrator al heeft. Zet deze URL om de doelen + doeltype + pentest/rollback eruit bij te werken. WAAROM standaard LEEG: aanzetten is een bewuste stap. Leeg = sync uit. Zie /mnt/project-files/clusterforge-integratie/integratie-ontwerp.md. |
| `CF_SYNC_INTERVAL_MIN` | `"60"` | Elke hoeveel minuten de inventaris automatisch syncen (0 = enkel via de knop). WAAROM standaard 60: zonder klik werd er nooit gesynct (testronde 30/11). |
| `SLA_DAGEN` | `"KRITIEK=7,HOOG=30,MIDDEL=90,LAAG=180"` | SLA per ernst: open bevindingen zonder handmatige deadline krijgen als termijn "eerst gezien + zoveel dagen". Formaat 'ERNST=dagen,...'; leeg = geen SLA (enkel handmatige deadlines). INFO staat er bewust niet in. |
| `RISICO_MAX_DAGEN` | `"365"` | Risico-acceptatie: zoveel dagen geldt een 'Geaccepteerd risico' standaard, en langer mag niet. Daarna gaat de bevinding terug naar 'Te verifiëren'. |
| `OPDRACHT_WAARSCHUW_UUR` | `"24"` | Zoveel uur vóór het einde van het tijdvenster van de actieve opdracht komt er één ntfy-melding (plus één als ze verlopen is maar nog actief staat). 0 = enkel de "verlopen"-melding. Wordt elk uur nagekeken (risico-lus). |
| `WEEKOVERZICHT_ENABLED` | `"true"` | Wekelijkse hardening-samenvatting: op dag WEEKOVERZICHT_DAG (0 = maandag) vanaf WEEKOVERZICHT_UUR (tijdzone TIMEZONE). Enkel lezen en één ntfy-melding (als ntfy aan staat), dus standaard aan. |
| `WEEKOVERZICHT_DAG` | `"0"` | Dag van het weekoverzicht: 0 = maandag ... 6 = zondag. Het gaat altijd over de laatste volledige week, van maandag tot en met zondag. |
| `WEEKOVERZICHT_UUR` | `"8"` | Uur (tijdzone TIMEZONE) vanaf wanneer het weekoverzicht gemaakt wordt. |
| `RESULTS_BEWAAR_DAGEN` | `"180"` | Ruwe run-output (*.log/*.xml in RESULTS_DIR) ouder dan zoveel dagen opruimen . 0 = nooit. Runs met een open bevinding blijven altijd bewaard. |
| `BEWAAR_LOGS_DAGEN` | `"0"` | Oude historiek in de database na zoveel dagen wissen (backend/bewaren.py). 0 = nooit, zo blijft een bestaande installatie alles houden; minder dan 30 telt als 30. Cycluslog, sync-log en lichte scans; de laatste per doel blijft. |
| `BEWAAR_VERGELIJK_DAGEN` | `"0"` | Waarnemingen per run en verschillen tussen runs, na zoveel dagen (0 = nooit). |
| `BEWAAR_RUNS_DAGEN` | `"0"` | Runs zelf, na zoveel dagen (0 = nooit). De laatste geslaagde per doel en check blijft, en elke run waar een bevinding, fix of lopende opdracht naar verwijst. |
| `SCHIJF_MIN_VRIJ_PROCENT` | `"10"` | Onder dit percentage vrije ruimte op de schijf van RESULTS_DIR meldt /health "schijf": {"laag": true} en /metrics orch_schijf_laag 1. 0 = geen drempel. WAAROM: /health is een SELECT 1 en bleef groen bij een volle schijf, terwijl Postgres al niet meer kon schrijven (zie draaiboek §15). |
| `ARCHIEF_PDF_MAX_BEVINDINGEN` | `"2000"` | Boven zoveel bevindingen komen de PDF's NIET in het archief (de HTML-rapporten wel). WAAROM: het archief wordt in de web-request gebouwd, en WeasyPrint deed over twee PDF's van 10.000 bevindingen vele minuten. Een grote PDF maak je apart via "Rapport" (achtergrondtaak). 0 = nooit een PDF erin. |
| `CLUSTERFORGE_INVENTORY_TOKEN_FILE` | `"/app/config/clusterforge_inventory_token"` | OPTIONEEL apart leestoken. CF's inventaris zit op de import-ingang (cfi_), dus standaard gebruikt de sync die importsleutel (CLUSTERFORGE_TOKEN_FILE) en is dit niet nodig. Zet je dit tóch (bv. voor een latere /api/v1-route met een CF read-api-token), dan stuurt de sync dit als 'Authorization: Bearer <token>'. 600-bestand op de box, nooit in git/logs. |
| `CLUSTERFORGE_FINDINGS_URL` | `""` | Gestructureerde findings-push (nieuw, naast de nmap-XML). De orchestrator pusht zijn eigen tracker-findings als JSON (met de CF-node-id), zodat CF per node/host gericht kan patchen; de ruwe nmap-XML gaat als bijlage mee. CF-endpoint: POST /api/import/v1/findings (cfi_). Leeg = findings-push uit; de nmap-XML-push (CLUSTERFORGE_URL) blijft ongewijzigd werken. |

## AI (fase 4: lokale Ollama vult per bevinding een oordeel + score in)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `AI_ENABLED` | `True` | AI-oordeel via de lokale Ollama aan/uit. |
| `OLLAMA_URL` | `"http://host.docker.internal:11434"` | Basis-URL van Ollama op de AI-box. |
| `AI_MODEL_TRIAGE` | `"qwen3.5:9b"` | Standaard-modelnamen = de exacte Ollama-tags op de AI-box (zie 'ollama list'). Let op het dubbelpunt in de tag; een foute naam -> Ollama 404 -> geen oordeel. |
| `AI_MODEL_ANALYSE` | `"bonsai-2:27b"` | Groter model voor diepere analyse (trager); exacte tag uit 'ollama list'. |
| `AI_MODEL_OORDEEL` | `AI_MODEL_TRIAGE` | Welk model het per-bevinding-oordeel geeft. Standaard het snelle triage-model; zet op het analyse-model voor een diepere (tragere) beoordeling. |
| `AI_TIMEOUT` | `"120"` | read-timeout per Ollama-call |
| `AI_CONNECT_TIMEOUT` | `"5"` | Korte connect-timeout: een onbereikbare Ollama (verkeerde binding/firewall) faalt zo in seconden i.p.v. de volle AI_TIMEOUT af te wachten. |
| `AI_SWEEP_INTERVAL_MIN` | `"15"` | Periodieke, ONTKOPPELDE AI-sweep: elke N minuten de nog-niet-beoordeelde bevindingen alsnog door Ollama halen, los van een aanval-run of de scheduler. WAAROM: bevindingen die het aparte pentesting-project rechtstreeks in de DB pusht krijgen zo hands-off een oordeel, ook als er geen aanval of cyclus draait. 0 = UIT. Standaard 15 min (was 0/uit, op de box liep het veel te vaak en overbelastte Ollama). Minimum 5 min wordt in ai.py afgedwongen. |
| `AI_SWEEP_BACKOFF_MAX_MIN` | `"240"` | Exponentiële backoff: na elke mislukte sweep verdubbelt de wachttijd tot de volgende automatische poging (interval x2, x4, ...), maximaal dit aantal min. |
| `AI_SWEEP_MAX_FOUTEN` | `"5"` | Na zoveel mislukte sweeps OP RIJ pauzeert de automatische sweep volledig tot 'Hervat' in de UI (of een herstart). WAAROM: nooit eindeloos blijven proberen. |
| `AI_SWEEP_MAX_FOUTEN_PER_RONDE` | `"3"` | Binnen één sweep: na zoveel per-bevinding-fouten op rij (time-out, HTTP 500) stoppen i.p.v. de rest van de lijst er nog achteraan te jagen. |

## Scheduler (fase 5: autonome runs in het :45-:00-venster)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `SCHEDULER_ENABLED` | `False` | WAAROM standaard UIT: autonoom aanvallen is zwaar; de beheerder zet dit zelf aan. Het uurschema is: 00-15 ai verslag, 20-40 media upscaling, 45-00 pentesting. De scheduler start daarom ALLEEN in het pentest-venster (minuut 45-59). |
| `SCHEDULER_WINDOW_START_MIN` | `"45"` | Begin van het pentest-venster (minuut van het uur). |
| `SCHEDULER_WINDOW_END_MIN` | `"60"` | Einde van het venster (60 = :00); een lopende cyclus breekt hier af. |
| `SCHEDULER_LAATSTE_START_MIN` | `"50"` | Laatste minuut waarop een AUTONOME cyclus nog mag BEGINNEN (standaard :50). WAAROM: na een herstart om bv. :57 startte de lus meteen een 'inhaalcyclus' (01:58 op 30/11) die tot ver na :00 doorliep, in het AI-verslag-slot. |
| `SCHEDULER_MIN_REST_MIN` | `"3"` | Minder dan zoveel minuten over in het venster -> geen nieuwe run meer starten. |
| `SCHEDULER_INCLUDE_DESTRUCTIVE` | `False` | Mogen autonome runs OOK destructieve exploits draaien? Standaard nee: autonoom draait dan enkel read-only recon. De snapshot-poort blijft sowieso afgedwongen; dit is een extra rem zodat destructief-autonoom een bewuste keuze van de beheerder is. |
| `SCHEDULER_HERTEST` | `True` | Na een autonome cyclus de hertest-lus draaien (verdwenen bevinding = opgelost)? |
| `SCHEDULER_POLL_SECONDS` | `"60"` | Hoe vaak (seconden) de achtergrond-lus kijkt of het venster open is. Minstens 5: met 0 controleerde de lus onafgebroken. |
| `SCHEDULER_DESTRUCTIVE_SUBNETS` | `""` | VLAN-250-poort voor AUTONOOM destructief. WAAROM: autonoom (zonder dat een mens meekijkt) mag een destructieve exploit ALLEEN los op een wegwerp-kloon in het wegwerp-VLAN. Bovenop de bestaande poorten in de runner (wegwerp-doeltype + pentest_allowed + snapshot) eist de scheduler dat het doel-IP óók binnen een van deze subnetten valt. Fail-safe: valt het IP buiten dit bereik, dan draait autonoom hooguit read-only recon op dat doel, nooit iets destructiefs — ook niet als het per ongeluk als wegwerp + pentest_allowed gemarkeerd staat. Productie- nodes en 'unknown' vallen hier dus buiten. Een subnet breder dan één VLAN (IPv4 kleiner dan /24, IPv6 kleiner dan /64) of met een SCOPE_NEVER_TOUCH-adres wordt genegeerd (met een foutmelding). Publieke release (13-12): standaard LEEG = nooit autonoom destructief (fail-safe); zet je wegwerp-VLAN expliciet in config.env (bv. "10.0.250.0/24"). |
| `SCHEDULER_KILLSWITCH_FILE` | `"/app/config/SCHEDULER_STOP"` | Kill-switch: pad naar een sentinel-bestand. Bestaat dit bestand, dan STOPT de scheduler per direct — hij start geen nieuwe cyclus en een lopende cyclus breekt af vóór de volgende run. WAAROM een bestand: zo kan de beheerder de autonome aanvallen ogenblikkelijk stilleggen met één commando op de box ('touch <pad>'), zonder de web-UI of een herstart nodig te hebben — werkt zelfs als de DB of UI vastzit. Het ./config-volume is read-only in de container, dus de UI-knop zet de kill- switch via de DB (scheduler_control); dit bestand is het losse, hands-on pad. Beide worden gecontroleerd: één van de twee actief = scheduler ligt stil. |

## Login op het dashboard via Authentik (OIDC en/of forward-auth)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `AUTH_ENABLED` | `"auto"` | AUTH_ENABLED heeft drie standen (zie auth.py): auto  (STANDAARD, ook als de sleutel ontbreekt): login is verplicht. Is de Authentik-config compleet, dan log je in. Is ze NIET compleet, dan is het dashboard VERGRENDELD: kijken mag, niets wijzigen. STOP blijft werken. true  : login verplicht; onvolledige config = alles dicht (503), behalve STOP. false : GEEN login, iedereen op het LAN mag alles (enkel als noodklep). WAAROM auto als standaard: tot 30/11 stond de standaard op 'uit' en kon iedereen op het LAN 'Cyclus nu draaien', triage of de kill-switch bedienen. Volledig dichtzetten bij een onvolledige config zou ook STOP blokkeren; de vergrendeling houdt het dashboard leesbaar en de noodrem bruikbaar. |
| `AUTH_PROXY_IPS` | `""` | Forward-auth: een reverse proxy (NPM + Authentik-outpost) logt in en geeft de gebruikersnaam door in een header. ENKEL vertrouwd als de request rechtstreeks van één van deze IP's/subnetten komt (komma-gescheiden), anders kan elke client die header zelf zetten. Leeg = forward-auth uit. |
| `WEB_PROXY_IPS` | `""` | Reverse proxy('s) waarvan het doorgestuurde client-adres (X-Forwarded-For) vertrouwd wordt, komma-gescheiden IP's/subnetten. Dat adres telt voor de rem op aanmelden en staat in het actielogboek. AUTH_PROXY_IPS telt vanzelf mee. Van elk ander adres wordt de header genegeerd. Geeft geen login-rechten (dat doet enkel AUTH_PROXY_IPS). |
| `AUTH_PROXY_USER_HEADER` | `"X-authentik-username"` | Forward-auth: header met de gebruikersnaam (enkel vertrouwd van AUTH_PROXY_IPS). |
| `AUTH_PROXY_GROUPS_HEADER` | `"X-authentik-groups"` | Forward-auth: header met de groepen ('a\|b\|c'). |
| `AUTH_PROXY_EMAIL_HEADER` | `"X-authentik-email"` | Forward-auth: header met het e-mailadres. |
| `AUTH_OIDC_ISSUER` | `""` | Issuer-URL van de Authentik-provider, bv. https://auth.voorbeeld.lan/application/o/pentest-orchestrator/ |
| `AUTH_OIDC_CLIENT_ID` | `""` | Client-ID van de OAuth2-provider in Authentik. |
| `AUTH_OIDC_CLIENT_SECRET_FILE` | `"/app/config/authentik_client_secret"` | Client-secret in een 600-bestand, nooit in config.env of git. |
| `AUTH_REDIRECT_URL` | `""` | Volledige callback-URL zoals de BROWSER het dashboard ziet, bv. http://10.0.0.5:8090/auth/callback. Moet exact in Authentik als 'Redirect URI' staan. Vast in de config (niet uit de Host-header afgeleid). |
| `AUTH_OIDC_SCOPES` | `"openid profile email"` | Gevraagde OIDC-scopes; voeg 'groups' toe als Authentik de groepen enkel zo meegeeft. |
| `AUTH_OIDC_VERIFY_TLS` | `"true"` | TLS naar Authentik: true \| false \| pad naar eigen CA (zoals PROXMOX_VERIFY_TLS). |
| `AUTH_OIDC_TIMEOUT` | `"10"` | Time-out per HTTP-call naar Authentik (s). |
| `AUTH_ALLOWED_GROUPS` | `""` | Optionele extra poort bovenop de Authentik-policy: enkel leden van één van deze groepen (komma-gescheiden) mogen binnen. Leeg = wie Authentik doorlaat. |
| `AUTH_BEHEER_GROUPS` | `""` | ROLLEN: leeg = elke ingelogde gebruiker mag alles (zoals voorheen). Gevuld = enkel leden van één van deze groepen mogen iets WIJZIGEN (POST/PUT/PATCH/ DELETE); de anderen kijken alleen-lezen mee (bv. een klant of collega die het dashboard en rapport mag zien). WAAROM: least privilege bij echte opdrachten. De STOP-knop (kill-switch AAN) blijft voor iedereen: stilleggen mag altijd. |
| `ORCH_VERSIE` | `"onbekend"` | Git-commit van de draaiende image (build-arg GIT_COMMIT, zie Dockerfile). |
| `WEB_CSRF_CHECK` | `True` | Wijzigende requests (POST/...) van een ANDERE website weigeren (CSRF). WAAROM standaard aan: met AUTH_ENABLED=false is er geen cookie en dus geen SameSite-bescherming; elke webpagina kon anders een aanval laten starten. Enkel uitzetten als een vreemde reverse proxy de Host-header herschrijft. PT-10: typfout = niet starten |
| `WEB_MAX_BODY_BYTES` | `str(25 * 1024 * 1024)` | Grootste request-body (bytes) die de webserver aanneemt. Groter = 413 vóór er iets geparst of op schijf gezet wordt. WAAROM: Starlette zet een upload eerst volledig in een tijdelijk bestand; zonder grens vult één upload (bewust of per ongeluk) de schijf van de box. De grootste echte upload is een toestemmingsdocument van max. 20 MB; 25 MB laat daar ruimte voor. |
| `WEB_TOEGELATEN_ORIGINS` | `""` | Extra adressen waarvan het dashboard gebruikt wordt (komma-gescheiden, bv. "https://pentest.thuis.lan"). Host-header en AUTH_REDIRECT_URL tellen al mee. |
| `WEB_TOEGELATEN_HOSTS` | `""` | Deep scan 20-12 (DNS rebinding): extra host names under which the dashboard is opened (comma-separated, e.g. "pentest.example.org,*.lab.example.org"). IP addresses, localhost, single-label names and private suffixes (.lan, .local, .home.arpa, .internal, ...) always work, and so do the hosts of AUTH_REDIRECT_URL, ORCHESTRATOR_UI_URL and WEB_TOEGELATEN_ORIGINS. Any other name gets HTTP 421. "*" switches the check off (not recommended). |
| `AUTH_SESSION_SECRET_FILE` | `"/app/config/session_secret"` | Sleutel die de sessie-cookie ondertekent (600-bestand, min. 32 tekens). Ontbreekt hij, dan een tijdelijke sleutel per herstart (opnieuw inloggen). |
| `AUTH_SESSION_MAX_UUR` | `"12"` | Maximale duur van één login (uren), ongeacht activiteit. |
| `LOKAAL_SLOT_POGINGEN` | `"5"` | Lokale login: na zoveel mislukte pogingen op rij (fout wachtwoord of foute MFA-code) gaat het account tijdelijk op slot. |
| `LOKAAL_SLOT_MIN` | `"15"` | Hoe lang dat slot duurt (minuten). Een beheerder kan het meteen opheffen met 'python -m backend.lokale_accounts password <naam>'. |
| `LOKAAL_IP_POGINGEN` | `"10"` | Lokale aanmeldpogingen per client-adres binnen LOKAAL_SLOT_MIN minuten (lopende pogingen tellen mee, een geslaagde login niet). Daarna antwoordt de loginpagina dat adres met HTTP 429, zonder het wachtwoord te controleren. |
| `LOKAAL_MAX_HASHES` | `"2"` | Hoeveel wachtwoordcontroles tegelijk mogen rekenen (elk ~32 MB geheugen en ~0,1 s CPU). Meer gelijktijdige aanmeldingen wachten even of krijgen "probeer opnieuw". |
| `AUTH_COOKIE_SECURE` | `False` | Cookie enkel over HTTPS sturen. Zet op true zodra het dashboard achter HTTPS (bv. de reverse proxy) staat; op plain http :8090 moet dit false blijven. True zet ook de HSTS-header aan (zie webbeveiliging.py). Niet ingevuld = true als AUTH_REDIRECT_URL met https:// begint. WAAROM: dan staat het dashboard al achter HTTPS (de login landt daar), en een vergeten instelling liet de sessiecookie anders ook over plain http meegaan. Leeg ('AUTH_COOKIE_SECURE=' in config.env) telt als niet ingevuld. |

## Meldingen via ntfy (ntfy.py; gebruikt door rundiff, weekoverzicht, opdrachtwacht)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `NTFY_URL` | `""` | WAT: centrale ntfy-server van ClusterForge (bv. 10.0.0.20), topic 'pentest'. Er wordt ALLEEN gemeld als een run iets veranderde (nieuw / weg / erger), nooit 'niets veranderd'. WAAROM token = de schakelaar: de server staat op deny-all. Zonder NTFY_TOKEN (of tokenbestand) sturen we niets; zo blijft 'leeg = uit' gelden ondanks de standaard-URL en -topic (handleiding ntfy 8/12/2026). NTFY_URL   : basis-URL van de ntfy-server (liefst een intern adres, zodat melden blijft werken als de reverse proxy plat ligt). Leeg = meldingen uit. Publieke release (13-12): geen eigen adres meer als standaard. |
| `NTFY_TOPIC` | `"pentest"` | Het ntfy-topic (token van app-pentest mag enkel 'pentest' en 'pentest-*'). Leeg = standaard. |
| `NTFY_TOKEN` | `""` | Schrijftoken (tk_...) zoals ClusterForge het in de omgeving zet. GEHEIM: nooit in git, chat of logs. Gaat voor op NTFY_TOKEN_FILE. Leeg + geen bestand = meldingen uit. |
| `NTFY_TOKEN_FILE` | `"/app/config/ntfy_token"` | Alternatief: het token in een 600-bestand op de box (orchestrator loopt niet via CF: de beheerder haalt het token met 'ntfy-token tonen' en zet het in dit bestand). |
| `NTFY_TIMEOUT` | `"5"` | Time-out per ntfy-melding (s). Hooguit 5 (handleiding): langer wordt afgekapt. |
| `NTFY_VERIFY_TLS` | `"true"` | True \| False \| pad-naar-CA-bundle |
| `NTFY_MIN_SEVERITY` | `"INFO"` | Ondergrens: verschillen onder deze severity tellen niet mee voor de melding (ze worden wél bewaard in run_diffs). KRITIEK\|HOOG\|MIDDEL\|LAAG\|INFO. Standaard INFO = elk verschil telt; de prioriteit (hieronder) houdt de ruis weg. |
| `NTFY_MIN_PRIORITEIT` | `"3"` | Minimale ntfy-prioriteit (1=min .. 5=urgent) om een melding echt te versturen. Standaard 3: meldingen met prioriteit low/min (enkel LAAG/INFO-verschillen) gaan niet los naar de gsm; ze staan wel in run_diffs en het weekoverzicht. |
| `NTFY_DEDUP_MIN` | `"60"` | Hetzelfde probleem hooguit één keer per zoveel minuten melden (ontdubbelen). |
| `ORCHESTRATOR_UI_URL` | `""` | Basis-URL van deze UI voor de klik-link in een melding (bv. https://pentest.lan). Leeg = afgeleid uit AUTH_REDIRECT_URL; is ook die leeg, dan geen klik-link. |
| `ORCHESTRATOR_BRON_IP` | `""` | IP('s) waarmee de box naar de doelen verbindt (komma-gescheiden), enkel om te tonen in het whitelist-advies (CrowdSec/fail2ban) vóór een zware of diepe run. Leeg = algemene tekst. |

## Web-pentestmodule eigen servers (backend/webpentest.py, 13-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `WEBPENTEST_ALLOWLIST` | `""` | WAAROM: De beheerder test zijn eigen webapps (media, Vault-X, homepage, cssthema) vóór ze via Cloudflare online gaan. Dat werkt op URL/hostnaam, niet op een doel-IP, dus heeft het een EIGEN allowlist naast SCOPE_ALLOWED_SUBNETS. Fail-safe: wat niet op de lijst staat wordt geweigerd, en SCOPE_NEVER_TOUCH + de AI-box winnen altijd. Toegelaten domeinen (komma-gescheiden): 'example.com' = exact, '*.example.com' = elk subdomein. Standaard leeg = geen enkel web-doel toegelaten (fail-safe). |
| `WEBPENTEST_LAN_VIPS` | `""` | Eigen LAN-VIP's/subnetten (komma-gescheiden IP of CIDR) die als web-doel mogen. Leeg = geen enkel IP-doel en geen privé-DNS-antwoord buiten deze lijst. |
| `WEBPENTEST_MAX_VERZOEKEN` | `"400"` | Maximaal aantal HTTP-verzoeken per web-pentest (vangnet tegen een op hol geslagen run). |
| `WEBPENTEST_TIMEOUT` | `"10"` | Time-out per HTTP-verzoek in seconden. |
| `WEBPENTEST_PAUZE_MS` | `"150"` | Pauze tussen twee verzoeken in milliseconden (licht voor de eigen server, ook in productie). |

## Versleutelde auditgeheimen (backend/geheimkluis.py, logreview 13-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `GEHEIM_SLEUTEL_FILE` | `"/app/config/geheim_sleutel"` | WAAROM: tokens/wachtwoorden van de read-only auditaccounts "versleuteld bewaren, nooit loggen, alleen laatste 4 tekens tonen". De sleutel staat apart van de results-map, zodat een back-up of kopie van results/ alleen niets ontsleutelt. Pad naar de 32-byte sleutel (hex of base64, 600). Ontbreekt hij: automatische sleutel in RESULTS_DIR/sleutel/ + waarschuwing. |
| `SLEUTEL_DIR` | `""` | Map waarin de app zelf haar sleutels bewaart (geheimkluis en sessie) als er geen sleutelbestand is ingesteld. Kies een map buiten RESULTS_DIR, zodat een back-up van de resultaten de sleutels niet bevat. Leeg = RESULTS_DIR/sleutel (zoals vroeger). Bestaande sleutels worden bij de start overgenomen. |

## Profiel "diep (niet-destructief)" van de web-pentest (backend/scanner.py, 13-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `SCANNER_CONTAINER` | `"pentest-scanner"` | WAAROM: De beheerder wil dieper scannen (nmap -p-, testssl, nuclei, ZAP baseline) zonder Kali-image en zonder iets kapot te maken. De tools draaien in een eigen lichte scannercontainer en een ZAP-container (docker-compose.yml). Enkel handmatig met extra bevestiging; nooit autonoom. Naam van de container met nmap, testssl.sh en nuclei. |
| `ZAP_CONTAINER` | `"pentest-zap"` | Naam van de container met OWASP ZAP (enkel de passieve baseline-scan). |
| `DIEP_TOOLS` | `"nmap,testssl,nuclei,zap,dns,whatweb"` | Welke tools het diepe profiel draait (komma-gescheiden): nmap, testssl, nuclei, zap, dns (SPF/DMARC/CAA/DNSSEC via dig), whatweb (technologie en versies). |
| `DIEP_TIMEOUT_MIN` | `"20"` | Maximale duur per tool in minuten (daarna stopt 'timeout' de tool). |
| `DIEP_NMAP_RATE` | `"200"` | nmap: maximaal aantal pakketten per seconde voor de scan van alle TCP-poorten. |
| `DIEP_NUCLEI_RATE` | `"10"` | nuclei: maximaal aantal verzoeken per seconde naar het doel. |
| `DIEP_NUCLEI_TAGS` | `"tech,misconfig,exposure,ssl,tls,panel,config,disclosure,headers,cors,takeover"` | nuclei: template-tags die mogen (komma-gescheiden). Aanvallende tags (intrusive, dos, fuzz, bruteforce, default-login, rce, sqli, xss, lfi, ssrf, oast, ...) blijven altijd uitgesloten. |
| `DIEP_ZAP_MINUTEN` | `"2"` | ZAP baseline: hoeveel minuten de spider hooguit rondkijkt. |
| `DIEP_ZAP_GEHEUGEN_MB` | `"1024"` | Geheugen (MB) voor Java in de ZAP-container. Hou het ruim onder ZAP_MEM_LIMIT (.env): zonder vaste waarde neemt ZAP een kwart van het geheugen van de host en kan het de containergrens raken. |

## Database-pentestmodule eigen clusters (backend/dbpentest.py, 13-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `DBPENTEST_ALLOWLIST` | `""` | WAAROM: De beheerder controleert zijn eigen PostgreSQL- (Patroni) en MariaDB-clusters (Galera): auth, pg_hba/bind, TLS, rechten, versies, replicatiepoorten en back-up-exposure. Eigen allowlist, fail-safe leeg: zonder lijst geen enkel doel. SCOPE_NEVER_TOUCH en de AI-box winnen altijd (hard in backend/dbscope.py). Toegelaten DB-hosts (komma-gescheiden IP of CIDR, enkel privé-adressen). Leeg = alles geweigerd. |
| `DBPENTEST_TIMEOUT` | `"6"` | Time-out per verbinding/verzoek in seconden. |
| `DBPENTEST_PG_SSLMODE` | `"require"` | TLS voor de PostgreSQL-auditlogin (psycopg sslmode): require (standaard: enkel versleuteld), verify-ca/verify-full (ook het certificaat controleren) of prefer (ook zonder TLS; het auditwachtwoord kan dan leesbaar over het netwerk). |
| `DBPENTEST_PAUZE_MS` | `"200"` | Pauze tussen twee verbindingen in milliseconden (spaart de clusters, ook in productie). |
| `DBPENTEST_MAX_VERBINDINGEN` | `"250"` | Maximaal aantal verbindingen per run (vangnet; MariaDB blokkeert een host na max_connect_errors). |

## Code-scan module (backend/codescan.py, 20-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `CODESCAN_CONTAINER` | `"pentest-codescan"` | WHY: run the public security scanners (Semgrep, gitleaks, Trivy, Grype, pip-audit, npm audit, govulncheck, OpenSSF Scorecard) against our OWN repositories and container images and bundle the results per project. These scans read a git clone and query registries/advisory databases; they never connect to a server of ours. Name of the container with the code scanners (Dockerfile.codescan). |
| `CODESCAN_TOOLS` | `"gitleaks,semgrep,trivy,grype,pip-audit,npm-audit,govulncheck,scorecard"` | Which scanners a code-scan run uses (comma-separated): gitleaks, semgrep, trivy, grype, pip-audit, npm-audit, govulncheck, scorecard. |
| `CODESCAN_EIGENAARS` | `"jbogaert-labs"` | GitHub owners (users/organisations, comma-separated) whose repositories may be scanned. Any other repository is refused. |
| `CODESCAN_IMAGE_PREFIXEN` | `"ghcr.io/jbogaert-labs/"` | Image prefixes (comma-separated) that may be scanned, e.g. ghcr.io/<owner>/. Any other image is refused. |
| `CODESCAN_PLATFORM_REPO` | `"https://github.com/jbogaert-labs/labstrike"` | Repository of this platform itself, scanned as project 'pentest' (empty = leave the platform out). |
| `CODESCAN_PLATFORM_IMAGES` | `"ghcr.io/jbogaert-labs/pentest-orchestrator:latest,ghcr.io/jbogaert-labs/pentest-db:latest," "ghcr.io/jbogaert-labs/pentest-scanner:latest"` | Published images of this platform (comma-separated), scanned with project 'pentest'. |
| `CODESCAN_TIMEOUT_MIN` | `"20"` | Maximum duration per scanner in minutes (then 'timeout' stops it). |
| `CODESCAN_SEMGREP_CONFIG` | `"p/default"` | Semgrep rule set (registry name such as p/default, or a path inside the container). Fetched from semgrep.dev at scan time. |
| `CODESCAN_GIT_DIEPTE` | `"0"` | Git history depth of the clone; 0 = full history (gitleaks then checks every commit). |
| `CODESCAN_GITHUB_TOKEN_FILE` | `""` | File (mode 600) with a read-only GitHub token: needed for OpenSSF Scorecard and for cloning private repositories. Empty = Scorecard is skipped. |

## Infra-pentestmodules (backend/infrakern.py + backend/infra_*.py, 13-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `INFRA_TIMEOUT` | `"5"` | WAAROM: je eigen infrastructuur (segmentatie, Docker, SSH, Proxmox, Authentik, NPM) controleren met dezelfde regels als de web- en databasemodule. Elke module heeft een EIGEN allowlist, standaard leeg = niets toegelaten; enkel privé-IP's, SCOPE_NEVER_TOUCH en de AI-box winnen altijd. Time-out per verbinding/verzoek in seconden (alle infra-modules). |
| `INFRA_NPM_HTTP_LOGIN` | `False` | De NPM-login (e-mail:wachtwoord) mag over gewoon http naar de beheerpoort (NPM :81 is standaard http). Standaard uit: dan slaat de NPM-module de API-checks met login over. |
| `INFRA_PAUZE_MS` | `"50"` | Pauze tussen twee verbindingen in milliseconden (spaart de eigen hosts en firewall). |
| `INFRA_MAX_VERBINDINGEN` | `"2000"` | Maximaal aantal verbindingen per infra-run (vangnet). |
| `SEGMENT_ALLOWLIST` | `""` | Netwerksegmentatie: proefhosts die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets. |
| `DOCKER_ALLOWLIST` | `""` | Docker/containers: Docker-hosts die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets. |
| `SSH_ALLOWLIST` | `""` | SSH/hosts: Linux-hosts die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets. |
| `PROXMOX_ALLOWLIST` | `""` | Proxmox-API: Proxmox VE-nodes die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets. |
| `AUTHENTIK_ALLOWLIST` | `""` | Authentik/SSO: IP van Authentik of de proxy ervoor (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets. |
| `NPM_ALLOWLIST` | `""` | NPM/TLS: Nginx Proxy Manager-server (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets. |

## Verkeer (Wireshark): passieve verkeersanalyse (backend/infra_verkeer.py, 18-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `VERKEER_ALLOWLIST` | `""` | WAAROM: De beheerder wil een Wireshark-plugin met eigen container en pentest-scans rond verkeer. De module VANGT enkel (dumpcap, niets versturen) in de container pentest-wireshark en ontleedt met wireshark/pentest.lua. Eigen allowlist, standaard leeg = niets; de vangst blijft op de tmpfs van de container en wordt altijd gewist. Verkeer (Wireshark): hosts waarvan het verkeer gevangen mag worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets. |
| `VERKEER_CONTAINER` | `"pentest-wireshark"` | Naam van de container met dumpcap/tshark en de Wireshark-plugin. |
| `VERKEER_INTERFACE` | `"any"` | Standaard netwerkinterface om op te luisteren ('any' = alle; bv. de mirror-/SPAN-poort). Per doel te overschrijven. |
| `VERKEER_DUUR_SEC` | `"60"` | Hoe lang het lichte profiel luistert, in seconden (10-900). |
| `VERKEER_DUUR_ZWAAR_SEC` | `"600"` | Hoe lang het zware profiel luistert, in seconden (10-3600). |
| `VERKEER_MAX_PAKKETTEN` | `"200000"` | Maximaal aantal pakketten per vangst (daarna stopt dumpcap). |
| `VERKEER_MAX_MB` | `"100"` | Maximale grootte van een vangst in MB (de tmpfs in docker-compose.yml is 256 MB). |
| `VERKEER_SNAPLEN` | `"2048"` | Bytes per pakket die bewaard worden (snaplen): genoeg voor logins en handshakes, niet voor hele bestanden. |

## Autonome lichte scans (backend/lichtescans.py, 13-12)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `LICHTE_SCANS_ENABLED` | `True` | WAAROM: De beheerder wil dat de box de lichte, read-only profielen van de web- en infra-modules zelf draait, zonder dashboardlogin of Kali-pc. Enkel het LICHTE profiel, enkel op doelen die de beheerder zelf opsloeg (web: web_url uit het manifest; infra: opgeslagen doelen) en altijd langs dezelfde scope-poort. Zwaar of destructief gebeurt nooit autonoom. Allowlists standaard leeg = niets te doen. |
| `LICHTE_SCANS_INTERVAL_UUR` | `"168"` | Ritme in uren: elk doel krijgt hooguit één geslaagde autonome lichte scan per periode (168 = wekelijks). |
| `LICHTE_SCANS_HERPROBEER_UUR` | `"24"` | Na een mislukte of geweigerde scan zoveel uren wachten voor een nieuwe poging (spaart doel en meldingen). |
| `LICHTE_SCANS_VENSTERS` | `"45-60"` | Vensters (minuut van het uur, begin-einde, komma-gescheiden) waarin autonome lichte scans mogen lopen. Standaard het pentestvenster van het uurschema (45-60 = :45-:00); ongeldig = dicht. |
| `LICHTE_SCANS_MIN_REST_MIN` | `"5"` | Minder dan zoveel minuten over in het venster: geen nieuwe lichte scan meer starten. |
| `LICHTE_SCANS_EXTRA_WEB` | `""` | Extra web-doelen voor de lichte scans buiten het manifest (komma-gescheiden URL's, bv. de ntfy-server). Scope-poort (WEBPENTEST_ALLOWLIST/LAN_VIPS) geldt gewoon. |
| `LICHTE_SCANS_MODULES` | `"web,segmentatie,docker,ssh,proxmox,authentik,npm,verkeer"` | Welke modules autonoom mogen (komma-gescheiden): web, segmentatie, docker, ssh, proxmox, authentik, npm, verkeer. |

## CVE- en EPSS-verrijking (backend/cve.py)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `CVE_ENRICH_ENABLED` | `True` | WAAROM: nmap -sV ziet softwareversies; met de publieke NVD-CVE-lijst en de FIRST-EPSS-kans zie je welke versie echt urgent is. Draait in een eigen achtergrond-thread, los van de runs: een NVD/FIRST-storing blokkeert nooit een aanval of scan. Naar buiten gaat ENKEL product/versie (als CPE) en CVE-id's. |
| `CVE_ENRICH_INTERVAL_MIN` | `"60"` | Hoe vaak de achtergrond-thread nieuwe/verouderde CPE's opzoekt (min). 0 = uit. |
| `CVE_CACHE_TTL_UUR` | `"72"` | Hoe lang een NVD-resultaat per CPE geldig blijft voor we het opnieuw vragen. |
| `EPSS_CACHE_TTL_UUR` | `"24"` | EPSS wordt dagelijks herberekend door FIRST -> standaard dagelijks verversen. |
| `CVE_MAX_CPE_PER_RONDE` | `"20"` | Maximaal zoveel CPE's per ronde (begrenst de duur door de NVD-rate-limit). |
| `CVE_MAX_FOUTEN_PER_RONDE` | `"3"` | Na zoveel mislukte externe calls op rij stopt de ronde (dienst ligt plat). |
| `CVE_HTTP_TIMEOUT` | `"20"` | Time-out per HTTP-call (s). Kort: het is achtergrondwerk, nooit wachten op hangers. |
| `NVD_API_URL` | `"https://services.nvd.nist.gov/rest/json/cves/2.0"` | NVD-API voor CVE's per CPE (uitgaand HTTPS, enkel als CVE_ENRICH_ENABLED aan staat). |
| `EPSS_API_URL` | `"https://api.first.org/data/v1/epss"` | FIRST-EPSS-API voor de kans op misbruik per CVE. |
| `NVD_API_KEY_FILE` | `"/app/config/nvd_api_key"` | Optionele NVD-API-sleutel (600-bestand op de box, nooit in git). Zonder sleutel mag je 5 vragen per 30 s; met sleutel 50. Ontbreekt het bestand: zonder sleutel. |

## Actielogboek: wie-bepaling

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `ACTIELOG_PROXY_HEADERS` | `False` | Enkel op true zetten als er een Authentik-PROXY-outpost vóór de orchestrator staat die X-authentik-username zet én de poort niet rechtstreeks bereikbaar is. WAAROM standaard uit: anders kan elke client die header zelf meesturen en een valse naam in het logboek zetten. Met de OIDC-login (AUTH_ENABLED) is dit niet nodig: dan komt de naam uit de ondertekende sessie-cookie. |

## Monitoring

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `METRICS_TOKEN_FILE` | `"/app/config/metrics_token"` | 600-bestand met het bearer-token voor GET /metrics (Prometheus), minstens 16 tekens. Ontbreekt het, dan staat /metrics uit (404). Los van de login. |

## Tijdzone (zie backend/tijdzone.py)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `TIMEZONE` | `""` | Tijdzone voor getoonde tijden, dagvensters, termijnen en het weekoverzicht, bv. Europe/Paris. Leeg = TZ van de container, en anders UTC. Een installatie van vóór deze instelling houdt Europe/Brussels tot hier iets staat. |

## Taal (zie backend/i18n.py)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `APP_TAAL` | `"en"` | Standaardtaal van deze installatie (code van een bestand in web/locales, bv. en of nl). Elke gebruiker kan zelf een andere taal kiezen (taalkiezer bovenaan). Engels is de standaard voor de publieke release. |

## Over & updates (Beheer, zie backend/over.py)

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `ORCH_APP_VERSIE` | `""` | WAAROM deze sectie: de pagina Beheer > Over & updates toont de versie, zoekt nieuwe releases en kan (zonder ClusterForge) de app zelf bijwerken. Alles is instelbaar: de app gaat later naar een publieke GitHub-organisatie. Semver-versie van deze build (build-arg APP_VERSIE, gezet door auto-deploy.sh of self-update.sh). Leeg = de versie uit het bestand VERSION in de image. |
| `ORCH_BUILD_DATUM` | `""` | Builddatum (UTC, ISO 8601) van de image (build-arg BUILD_DATUM). Leeg = onbekend. |
| `UPDATE_RELEASES_URL` | `"https://api.github.com/repos/jbogaert-labs/labstrike/releases"` | GitHub-Releases-API waar de app nieuwe versies zoekt (lijst of /releases/latest). Enkel https. Bij een verhuis naar de publieke organisatie: hier de nieuwe repo. |
| `UPDATE_PRERELEASES` | `False` | Ook pre-releases (bv. v1.2.0-rc.1) als update aanbieden. Standaard enkel stabiele. |
| `UPDATE_TIMEOUT` | `"10"` | Time-out (s) van de release-check naar GitHub. |
| `UPDATE_BEHEER` | `"auto"` | Wie werkt deze installatie bij: auto \| clusterforge \| zelf. auto = 'zelf'; een door ClusterForge uitgerolde installatie zet expliciet UPDATE_BEHEER=clusterforge. Een CF-koppeling voor inventaris/findings (CLUSTERFORGE_*_URL) telt niet mee. Met 'clusterforge' is er geen updateknop: ClusterForge werkt de app bij (Updates-pagina in ClusterForge). |
| `CLUSTERFORGE_UI_URL` | `""` | Adres van de ClusterForge-webinterface voor de link "Beheerd door ClusterForge". Leeg = afgeleid uit CLUSTERFORGE_INVENTORY_URL (enkel schema + host). |
| `CLUSTERFORGE_TEMPLATE` | `"pentesting"` | Naam van de ClusterForge-template van deze app, voor de exacte stappen op de pagina ("Versie van <template>" in Specificatie > Wijzigen). |
| `UPDATE_BRANCH` | `"main"` | Branch die deze installatie volgt als er (nog) geen release-tag is; staat ook in de ClusterForge-stappen (een branch laat Drift herstellen de laatste commit bouwen). |
| `UPDATE_DIR` | `"/app/update"` | Map (gedeeld met de host via docker-compose) waarin de app een updateverzoek zet en de host-updater (deploy/self-update.sh) de voortgang schrijft. |
| `DOCS_URL` | `"https://docs.jbogaert.be/labstrike/"` | Link naar de documentatie (Beheer > Over & updates). Enkel https; een beheerder kan hem in de UI overschrijven. Standaard de publieke documentatiesite (14-12, docs.jbogaert.be/<repo>/). |
| `KOFFIE_URL` | `"https://buymeacoffee.com/jbogaertlabs"` | Vrijblijvende "Buy me a coffee"-knop. WAAROM standaard ingevuld: de beheerder wil de knop in elke installatie (zelfde link als de README). Leeg = geen knop. Enkel https; een beheerder kan hem in de UI wijzigen of leegmaken (gaat voor deze waarde). |
| `SPONSOR_URL` | `"https://github.com/sponsors/Jonasz1996"` | "Sponsor on GitHub"-knop naast de koffieknop (14-12). Leeg = geen knop. |
| `BRONCODE_URL` | `"https://github.com/jbogaert-labs/labstrike"` | Link naar de broncode in de balk onderaan elke pagina. WAAROM: de AGPL-3.0 (§13) vraagt dat wie de app via het netwerk gebruikt de broncode kan krijgen. Wie een aangepaste versie draait, zet hier de URL van zijn eigen fork. Leeg = geen link. |
| `API_DOCS` | `False` | Swagger (/docs, /redoc) en /openapi.json aanzetten. Standaard UIT (webcheck 13-12 punt 5): zonder login waren ze openbaar en tonen ze elke route. Zet enkel aan voor ontwikkeling; met login aan vallen ze dan wel onder de login-middleware. |
| `SECURITY_CONTACT` | `""` | Contact in /.well-known/security.txt (RFC 9116, webcheck 13-12 punt 12): een https-URL of mailto:. Leeg = de GitHub-pagina voor privé-meldingen van BRONCODE_URL. |
| `CRASH_RAPPORT` | `True` | Crashreporter (Beheer > Crashrapporten): onverwachte fouten (traceback, geredigeerd) lokaal bewaren zodat een beheerder ze kan exporteren en als bug melden. Er gaat NIETS automatisch naar buiten. Standaard aan; een beheerder kan het in de UI uitzetten. |
| `CRASH_MAX` | `"50"` | Hoeveel verschillende crashes (per vingerafdruk) bewaard blijven; de oudste valt weg. |
| `CRASH_ISSUE_URL` | `""` | Waar "Bug melden op GitHub" naartoe gaat (nieuw issue met het bug-formulier). Leeg = <BRONCODE_URL>/issues/new. Enkel https. |

## Output

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `RESULTS_DIR` | `"/app/results"` | Map voor ruwe run-output (logs, nmap-XML) en opdrachtbestanden. |

## Overig

| Sleutel | Standaard | Uitleg |
|---|---|---|
| `ACTIELOG_STRENG` | `"true"` | Fail-closed aan/uit. WAAROM configureerbaar: standaard AAN (geen aanval zonder logregel). Enkel als noodklep bij een migratieprobleem uit te zetten via ACTIELOG_STRENG=false in config.env; dan wordt een logfout enkel een waarschuwing. _(in `backend/actielog.py`)_ |
| `LOG_BESTAND` | `os.path.join(config.RESULTS_DIR, "logs", "orchestrator.log")` | Pad van het blijvende logbestand (zelfde sleutel als logging_setup); leeg = geen logstaart. _(in `backend/crashrapport.py`)_ |
| `DOCKER_PROXY_UPSTREAM` | `"/var/run/docker.sock"` | The real Docker socket, mounted in the proxy container only. _(in `backend/dockerproxy.py`)_ |
| `DOCKER_PROXY_LISTEN` | `"/run/docker-proxy/docker.sock"` | The restricted socket in the volume the orchestrator shares with the proxy. _(in `backend/dockerproxy.py`)_ |
| `LOG_BESTAND_MB` | `"20"` | Maximale grootte van één logbestand in MB vóór het roteert. _(in `backend/logging_setup.py`)_ |
| `LOG_BESTAND_AANTAL` | `"10"` | Aantal oude logbestanden dat bewaard blijft (orchestrator.log.1 ... .N). _(in `backend/logging_setup.py`)_ |
| `LOG_LEVEL` | `"INFO"` | Logniveau van de containerlog: DEBUG, INFO (standaard), WARNING of ERROR. _(in `backend/logging_setup.py`)_ |
| `DOCKER_HOST` | `""` | Address of the Docker socket or proxy (standard Docker variable; the source stack sets it). _(in `backend/startscherm.py`)_ |
| `TZ` | `""` | TZ van de container (Linux-standaard), enkel als TIMEZONE leeg is. _(in `backend/tijdzone.py`)_ |
