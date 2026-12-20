<!--
WAT:    Draaiboek voor de bediening van de pentest-orchestrator: wat doe je als er iets
        misloopt, en hoe doe je de terugkerende beheertaken.
WAAROM: tot nu toe zat die kennis verspreid over chats, PR's en INSTALL.md. Bij een
        incident om 23:00 wil je één pagina met de stappen in de juiste volgorde.
REGELS: de uitrol (git pull + rebuild) doet de orchestrator-sessie of de
        deploy-timer, niet dit draaiboek. Commando's hier zijn bediening (stoppen,
        herstarten, back-up) en draai je op de AI-box in /root/orchestrator-stack.
        Secrets komen nooit in een commando, chat of log: enkel in 600-bestanden.
-->
# Draaiboek pentest-orchestrator

Alle paden zijn relatief tegenover `/root/orchestrator-stack` op de AI-box (CT 100, 10.0.0.5). Het dashboard staat op `:8090`. De AI-box zelf is **nooit** een doel.

| Situatie | Ga naar |
|---|---|
| Er moet nu alles stoppen | [1. Noodstop](#1-noodstop) |
| Na een run is er iets stuk | [2. Incident na een aanval](#2-incident-na-een-aanval) |
| Een run blijft op "bezig" staan | [3. Hangende run](#3-hangende-run) |
| Niemand komt nog binnen op het dashboard | [4. Login stuk of buitengesloten](#4-login-stuk-of-buitengesloten) |
| Een token of wachtwoord is gelekt of moet vervangen worden | [5. Secrets roteren](#5-secrets-roteren) |
| `/logboek/verifieer` meldt een breuk | [6. Actielogboek-keten gebroken](#6-actielogboek-keten-gebroken) |
| Back-up maken of terugzetten | [7. Database-back-up](#7-database-back-up) |
| AI-oordelen blijven uit | [8. AI-sweep gepauzeerd](#8-ai-sweep-gepauzeerd) |
| Een klantopdracht starten of afsluiten | [9. Opdracht van begin tot einde](#9-opdracht-van-begin-tot-einde) |
| Draait de box wel? (monitoring) | [10. Gezondheidscheck](#10-gezondheidscheck) |
| Een nieuwe aanval of scan in de catalogus zetten | [11. Nieuwe exploit toevoegen](#11-nieuwe-exploit-toevoegen) |
| Elk doel staat op "geen runs" met "foute regel in SCOPE_NEVER_TOUCH" | [12. Scope-poort blokkeert alles](#12-scope-poort-blokkeert-alles) |
| Het rapport (PDF) komt niet, of de wachtpagina toont "Mislukt" | [13. Rapport faalt](#13-rapport-faalt) |
| De box of de orchestrator herstartte terwijl een run liep | [14. Herstart midden in een run](#14-herstart-midden-in-een-run) |
| `No space left on device`, of de schijf van de AI-box zit (bijna) vol | [15. Schijf vol](#15-schijf-vol) |
| Het CF-paneel kleurt rood, of de doelen kloppen niet meer met ClusterForge | [16. ClusterForge onbereikbaar of rare inventaris](#16-clusterforge-onbereikbaar-of-rare-inventaris) |
| Proxmox staat rood op het dashboard, runs worden geblokkeerd met "snapshot mislukt", of een doel toont "Rollback mislukt" | [17. Proxmox onbereikbaar of snapshot mislukt](#17-proxmox-onbereikbaar-of-snapshot-mislukt) |

---

## 1. Noodstop

Kies de eerste die lukt. Ze vullen elkaar aan.

1. **Dashboard:** de grote rode **STOP** bovenaan. Mag iedereen, ook zonder login of met een alleen-lezen-account. De scheduler start dan niets nieuws.
2. **Zonder dashboard:** `touch config/SCHEDULER_STOP`. Dat is hetzelfde slot als de knop, als bestand.
3. **Ook de lopende aanval afbreken:** `docker compose stop attacker`. De aanvalscontainer stopt; de orchestrator ziet de run mislukken en de watchdog zet hem op `afgebroken`.
4. **Geen automatische uitrol meer:** `touch deploy/DEPLOY_PAUSE`. De deploy-timer slaat dan elke ronde over.

Terug aanzetten pas als de oorzaak gekend is: STOP vrijgeven in het dashboard (enkel een beheerder), of `rm config/SCHEDULER_STOP`, `docker compose start attacker` en `rm deploy/DEPLOY_PAUSE`.

## 2. Incident na een aanval

Doel: de schade beperken en bewijs bewaren. Niets opruimen voor het bekeken is.

1. **Noodstop** zoals in stap 1 (STOP + `config/SCHEDULER_STOP`).
2. **Welke run?** Open `/` → recente runs, of `/logboek` en zoek het doel. Noteer run-id, doel, exploit en tijdstip. Op de runpagina staat ook de snapshot die vóór de aanval genomen is.
3. **Bewijs bewaren:** download `/logboek/export.jsonl` en, als de run bij een opdracht hoort, `/opdrachten` → **archief (zip)**. Beide bevatten hashes, zodat je later kan aantonen dat er niets aangepast is.
4. **Herstellen:** een wegwerp-kloon zet je terug op de snapshot van die run in Proxmox (node pve1). Een productiedoel had nooit aangevallen mogen worden: dan is er een poort lek, en dat moet eerst onderzocht worden voor er iets terug aangaat.
5. **Snapshots en hangende runs niet met de hand opruimen** zolang het onderzoek loopt. Ze zijn het bewijs.

## 3. Hangende run

- De **watchdog** breekt een run af die `RUN_WATCHDOG_MIN` minuten (standaard 30) geen voortgang toont. De run krijgt dan status `afgebroken` met een reden, en er komt een regel `watchdog.afgebroken` in het logboek.
- De watchdog verandert **enkel de status**. Snapshots, containers en doelen blijven onaangeroerd.
- Wil je dat een bepaalde run blijft staan (bv. voor onderzoek), zet `RUN_WATCHDOG_MIN=0` vóór de herstart en zet het daarna terug.

## 4. Login stuk of buitengesloten

De login heeft drie standen (`AUTH_ENABLED` in `config/config.env`):

| Stand | Gedrag |
|---|---|
| `auto` (standaard) | Login verplicht. Zolang Authentik niet ingesteld is én er geen lokaal account bestaat: **vergrendeld**, dus kijken mag, knoppen werken niet, STOP werkt wel (amberen balk bovenaan). Met een lokaal account: gewoon inloggen op `/auth/aanmelden`. |
| `true` | Login verplicht. Authentik onvolledig én geen lokaal account = alles dicht (503), STOP werkt wel. |
| `false` | Geen login. Enkel als noodklep: iedereen op het LAN mag alles (rode balk). |

**STOP werkt in elke stand zonder login** (`POST /scheduler/stop`, de knop op het dashboard en op de foutpagina's). Vrijgeven vraagt wel een login.

Drie manieren om in te loggen, ook samen te gebruiken. **Authentik is een toevoeging, geen vervanging** (principe Jonas 1-12): de lokale login blijft altijd werken, ook als Authentik of NPM plat ligt.

0. **Lokaal account** (gebruiker + wachtwoord + MFA), zie [4a](#4a-lokale-accounts-en-noodtoegang). Werkt rechtstreeks op `http://10.0.0.5:8090/auth/aanmelden`, zonder Authentik.
1. **OIDC** (in de app zelf): provider + app in Authentik en de `AUTH_OIDC_*`-waarden, zie de merge- en testlijst §2.
2. **Forward-auth via Nginx Proxy Manager** (NPM):
   - Authentik: maak een *Proxy Provider* in modus *Forward auth (single application)* met als externe host de URL waarlangs je het dashboard opent, koppel er een applicatie aan en voeg die toe aan de embedded outpost.
   - NPM: proxy host naar `http://10.0.0.5:8090`, met in *Advanced* de nginx-snippet die Authentik bij de provider toont (`auth_request /outpost.goauthentik.io/auth/nginx;` en de `auth_request_set`/`proxy_set_header`-regels voor `X-authentik-username` en `X-authentik-groups`).
   - Orchestrator: `AUTH_PROXY_IPS=<IP van NPM>`. Enkel requests die rechtstreeks van dat IP komen, mogen de gebruikersnaam doorgeven. Rechtstreeks op `:8090` werkt de lokale login (`/auth/aanmelden`), ook als Authentik of NPM plat ligt.
   - Zet **nooit** een Docker-adres (172.16.0.0/12) in `AUTH_PROXY_IPS`: als Docker het bron-IP niet doorgeeft, lijkt elke client van daar te komen. De orchestrator logt dan een fout bij het opstarten. In de containerlog (`uvicorn`-regels) zie je welk bron-IP binnenkomt; dat moet het LAN-IP van NPM zijn.
   - Controle: via de NPM-URL staat je naam rechtsboven; via `http://10.0.0.5:8090` zie je de amberen balk.

| Wat je ziet | Oorzaak | Oplossing |
|---|---|---|
| Amberen balk "Dashboard vergrendeld" | Stand `auto`, Authentik niet ingesteld en geen lokaal account | Lokaal account aanmaken (`python -m backend.lokale_accounts aanmaken <naam>` in de container) of OIDC/forward-auth instellen (hierboven) |
| 503 "Login niet geconfigureerd" | `AUTH_ENABLED=true` maar issuer, client-id, redirect-URL of `config/authentik_client_secret` ontbreekt, en er is geen lokaal account | Ontbrekende waarde aanvullen en de orchestrator herstarten, of een lokaal account aanmaken |
| Na inloggen "Geen toegang" | Je zit niet in `AUTH_ALLOWED_GROUPS`, of de Authentik-app heeft geen groepsbinding voor jou | Groep in Authentik toevoegen |
| Ingelogd maar "alleen-lezen" | `AUTH_BEHEER_GROUPS` is gezet en je zit niet in die groep | Groep in Authentik toevoegen, uit- en weer inloggen |
| Na elke herstart opnieuw inloggen | `config/session_secret` ontbreekt | Aanmaken, zie [5](#5-secrets-roteren) |
| "Authentik onbereikbaar", of Authentik ligt plat | Authentik-server down of onbereikbaar vanuit de container | STOP werkt nog. Knoppen nodig: log in met een **lokaal account** op `http://10.0.0.5:8090/auth/aanmelden` (de 502-pagina linkt er ook naar). Enkel als er geen lokaal account is: noodklep `AUTH_ENABLED=false` en herstarten; dan staat het dashboard open voor iedereen op het LAN, dus meteen terug op `auto` en eerst een lokaal account aanmaken. |
| NPM/nginx ligt plat | Proxy down; forward-auth werkt niet | Rechtstreeks naar `:8090` en lokaal inloggen. |
| Lokale login: "klopt niet" ook met de juiste gegevens | Account tijdelijk op slot na `LOKAAL_SLOT_POGINGEN` fouten, of de klok van je telefoon loopt meer dan 30 s af | `LOKAAL_SLOT_MIN` minuten wachten, of `wachtwoord <naam>` (heft het slot op); telefoonklok op automatisch zetten |
| Telefoon met de authenticator kwijt | MFA-geheim weg | `mfa-opnieuw <naam>` en het nieuwe geheim in de app zetten; ook je API-tokens nakijken |

STOP blijft altijd werken via `config/SCHEDULER_STOP`, ook zonder login.

## 4a. Lokale accounts en noodtoegang

Beheer in de orchestrator-container (Jonas typt dit zelf op de box; elke wijziging komt in het actielogboek, nooit het wachtwoord of het geheim):

```
python -m backend.lokale_accounts aanmaken <naam> [--rol beheer|lezen]
python -m backend.lokale_accounts lijst
python -m backend.lokale_accounts wachtwoord <naam>       # ook: slot opheffen
python -m backend.lokale_accounts mfa-opnieuw <naam>      # nieuw MFA-geheim
python -m backend.lokale_accounts uitschakelen|inschakelen <naam>
python -m backend.lokale_accounts ontkoppelen <naam>      # koppeling met Authentik weg
python -m backend.lokale_accounts token-maken <naam> [--label x] | tokens <naam> | token-intrekken <naam> <id>
```

- **Geen standaardaccount.** Maak bij de eerste uitrol minstens één `beheer`-account aan: dat is je noodtoegang als Authentik of NPM plat ligt. Zolang er geen lokaal account is, gedraagt de login zich zoals vroeger.
- **Wachtwoord** minstens 12 tekens, opgeslagen als scrypt-hash. **MFA is verplicht**: bij `aanmaken` en `mfa-opnieuw` verschijnt één keer een geheim en een `otpauth://`-link voor je authenticator-app (Aegis, Google Authenticator, 1Password, ...). Elke code werkt maar één keer.
- **Slot**: na `LOKAAL_SLOT_POGINGEN` (standaard 5) mislukte pogingen gaat het account `LOKAAL_SLOT_MIN` (standaard 15) minuten op slot.
- **Rol** komt uit het account (`beheer` of `lezen`), niet uit Authentik-groepen. Uitschakelen beëindigt een lopende sessie binnen 15 s.
- **Koppelen met Authentik** gebeurt nooit vanzelf, ook niet als de namen gelijk zijn. Wie het wil: inloggen via Authentik, dan op "Wie ben ik" het wachtwoord en een verse code van het lokale account ingeven. Koppelen geeft geen extra rechten; in het logboek blijven `ui:<naam>` (Authentik) en `ui:lokaal:<naam>` (lokaal) apart.
- **API-tokens** voor extensies en scripts: `Authorization: Bearer orl_...`. Aanmaken op "Wie ben ik" (lokaal ingelogd, met wachtwoord + code) of met `token-maken`. Het token wordt één keer getoond, heeft de rol van het account en verschijnt in het logboek als `api:lokaal:<naam>`. Gelekt: meteen `token-intrekken` (of de knop op "Wie ben ik").
- **Uitloggen** met een lokaal account gaat niet langs Authentik.

## 5. Secrets roteren

Alle secrets staan als één-regel-bestanden in `config/`, eigenaar root, rechten 600. Ze staan nooit in `config.env`, git, chat of logs.

| Bestand | Wat | Waar maak je een nieuw aan |
|---|---|---|
| `config/proxmox_token` | Proxmox-API-token (`PROXMOX_TOKEN_ID` in config.env) | Proxmox → Datacenter → Permissions → API Tokens |
| `config/clusterforge_token` | `cfi_…`-importsleutel | ClusterForge → Kwetsbaarheden → Scans → Rapport importeren |
| `config/clusterforge_inventory_token` | `cfa_…`-leestoken voor de inventaris | ClusterForge → API-tokens |
| `config/authentik_client_secret` | client-secret van de OAuth2-provider | Authentik → Providers → pentest-orchestrator |
| `config/session_secret` | ondertekent de login-cookie | zelf maken (zie hieronder) |
| `config/ntfy_token` | optioneel `tk_…` | ntfy → Account → Tokens |
| `config/nvd_api_key` | optioneel NVD-sleutel | nvd.nist.gov → API key |
| `config/metrics_token` | optioneel bearer-token voor `/metrics` (D4) | zelf maken: `(umask 077; head -c 32 /dev/urandom \| base64 > config/metrics_token)` |

Werkwijze, telkens hetzelfde:

1. Nieuw secret aanmaken in de bron (tabel hierboven). Het oude nog **niet** intrekken.
2. Op de box wegschrijven zonder dat het in de shell-geschiedenis komt: `install -m 600 /dev/null config/<bestand>` en daarna het secret met een editor in het bestand plakken. Een nieuw `session_secret`: `(umask 077; head -c 48 /dev/urandom | base64 > config/session_secret)` (met umask is het bestand meteen 600, ook geen seconde leesbaar) (iedereen moet daarna opnieuw inloggen).
3. Orchestrator herstarten: `docker compose restart orchestrator`.
4. Controleren dat het werkt: Proxmox-health op het dashboard, `/proxmox/test`, een CF-sync, of een login, afhankelijk van het secret.
5. Pas dan het oude secret intrekken in de bron.

Nog open: het Proxmox-token en het GitHub-token stonden ooit in een chat. Die moeten via deze stappen vervangen worden.

## 6. Actielogboek-keten gebroken

`/logboek/verifieer` rekent de hele hash-keten na. Bij een breuk toont het de eerste rij die niet klopt.

1. **Niet repareren en niets verwijderen.** De databank weigert UPDATE en DELETE op `action_log`; een breuk betekent dus dat iemand met DB-rechten de bescherming omzeild heeft, of dat er een back-up teruggezet is.
2. Download meteen `/logboek/export.jsonl` als bewijs van de huidige toestand.
3. Zet STOP aan. Met `ACTIELOG_STRENG=true` (standaard) draaien er geen aanvallen meer als het loggen mislukt; een breuk zelf stopt niets, dus doe dat met de hand.
4. Vergelijk met de laatste back-up (zie [7](#7-database-back-up)): staat de rij daar wel goed, dan is ze nadien aangepast.
5. Een opdracht met een breuk in haar periode: vermeld het in het rapport. Het rapport toont het logboek-anker en of de keten intact was.

## 7. Database-back-up

**Back-up maken** (leest enkel, kan altijd):

```
mkdir -p backup && chmod 700 backup
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > backup/orchestrator-$(date +%F).dump
chmod 600 backup/orchestrator-*.dump
```

**Automatisch elke nacht** (03:30, bewaartermijn 14 dagen): `deploy/db-backup.sh` via `deploy/orchestrator-backup.timer`. Het script maakt de dump, controleert hem met `pg_restore --list`, zet hem op 600 en wist enkel eigen dumps ouder dan `BACKUP_BEWAAR_DAGEN`. Aanzetten gebeurt op de box, net als de deploy-timer: de twee bestanden naar `/etc/systemd/system/` kopiëren en `orchestrator-backup.timer` enablen. Volgen in `/var/log/orchestrator-backup.log`. Een back-up op dezelfde schijf beschermt niet tegen een kapotte schijf: kopieer `backup/` geregeld naar een andere plek (versleuteld).

De back-up bevat bevindingen en het actielogboek, dus behandel ze als vertrouwelijk: niet in git (`backup/` hoort in `.gitignore`), niet op een gedeelde schijf zonder versleuteling.

**Terugzetten** (overschrijft de huidige DB, dus eerst een back-up van de huidige toestand maken):

1. STOP aan en `docker compose stop orchestrator`.
2. `docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < backup/<bestand>.dump`
3. `db/schema.sql` opnieuw laden (idempotent), zodat kolommen van na de back-up er terug bij komen.
4. `docker compose start orchestrator` en `/logboek/verifieer` openen: de keten moet intact zijn.

## 8. AI-sweep gepauzeerd

- Na 5 mislukte sweeps op rij pauzeert de AI-sweep zichzelf. Het dashboard toont dat, met de knop **Hervat AI-sweep**.
- Meestal is Ollama traag of weg (GPU-probleem), of klopt de modelnaam niet. Vergelijk `AI_MODEL_OORDEEL` en `AI_MODEL_TRIAGE` met `ollama list` op de box. Een 404 van Ollama betekent een verkeerde modelnaam.
- Eerst de oorzaak oplossen, dan pas hervatten. Elke mislukte sweep verdubbelt de wachttijd (15 → 30 → … → 240 min), zodat Ollama niet overbelast raakt.

## 9. Opdracht van begin tot einde

Korte versie. De volledige handleiding, met de activeervoorwaarden en een tabel "waarom draait mijn run niet?", staat in [`docs/klantopdracht.md`](klantopdracht.md).

1. **Aanmaken:** `/opdrachten` → nieuwe opdracht met klant, scope (CIDR), venster, contactpersoon en regels. Upload het ondertekende toestemmingsdocument.
2. **Doelen koppelen:** voeg de doelen toe. Alles is standaard **productie** (enkel scans). Een doel mag pas aangevallen worden als het een wegwerp-kloon is én CF `pentest_allowed` geeft.
3. **Activeren:** er kan maar één opdracht tegelijk actief zijn. Zonder actieve opdracht draait er niets.
4. **Tijdens de opdracht:** bevindingen opvolgen (eigenaar, deadline), gericht hertesten, dubbels samenvoegen op de doelpagina.
5. **Afsluiten:** opdracht **stoppen**, dan rapport (NL/EN, PDF) en **archief (zip)** downloaden. Het archief bevat een `MANIFEST.sha256` en het logboek van de opdracht; bewaar het samen met het toestemmingsdocument. De PDF wordt in de achtergrond gemaakt: je krijgt een wachtpagina die zichzelf ververst, met een downloadlink zodra hij klaar is. Het bestand blijft 24 uur op de box (`results/rapporten/`, rechten 600) en wordt daarna gewist. Voor een script: `?formaat=pdf&direct=1` geeft de PDF meteen.

## 10. Gezondheidscheck

`GET /health` werkt zonder login en geeft JSON met `ok`, `database`, de achtergrond-threads (`scheduler`, `watchdog`, `ai_sweep`, `cf_sync`), `killswitch`, `ai_gepauzeerd` en `versie`. Er staan geen IP's of secrets in.

- **HTTP 200**: de database werkt. Kijk naar `ok`: `false` betekent dat een gestarte thread gestorven is (staat in `dode_threads`). Herstart dan de orchestrator.
- **HTTP 503**: de database is onbereikbaar. Kijk eerst of de postgres-container draait.
- Een thread met `null` is bewust niet gestart (bv. `SCHEDULER_ENABLED=false`). Dat is geen fout.
- Monitor (bv. Uptime Kuma): HTTP(s)-keyword op `http://10.0.0.5:8090/health` met keyword `"ok":true`.
- De deploy-timer wacht na een rebuild tot 90 s op `/health` en schrijft het resultaat in het deploy-log.

**Prometheus (`/metrics`)**: enkel tellers, geen IP's of hostnamen: open bevindingen per ernst, over termijn, runs per status, doelen per doeltype, threads, kill-switch en AI-pauze.
- Aanzetten: `(umask 077; head -c 32 /dev/urandom | base64 > config/metrics_token)`. Geen herstart nodig: het token wordt per request gelezen (ook bij roteren). Zonder dat bestand geeft `/metrics` 404.
- Scrape-config: `authorization: { type: Bearer, credentials_file: <pad naar een kopie van het token> }` op `http://10.0.0.5:8090/metrics`.
- Alarm-ideeën: `orch_up == 0`, `orch_thread_up == 0`, `orch_killswitch == 1` (iemand drukte STOP), `orch_over_termijn > 0`, `orch_cf_sync_leeftijd_seconden > 10800` (drie keer `CF_SYNC_INTERVAL_MIN` zonder geslaagde sync, #267), `orch_cf_sync_laatste_ok == 0`.

## 11. Nieuwe exploit toevoegen

Een exploit is één rij in `exploit_catalog`. De poorten beslissen op basis van de **destructiviteit** die je hier kiest; een verkeerd label is dus een gat dat geen poort ziet. `tests/test_catalogus.py` controleert de regels hieronder voor elke exploit in de seed-bestanden.

1. **Kies de destructiviteit eerlijk.**
   - `read-only`: enkel kijken (poortscan, versies, banners, certificaten). Draait ook op **productie** en zonder snapshot. Dus nooit brute-force, `vuln`/`exploit`/`dos`-scripts, nikto, sqlmap of hydra.
   - `intrusive`: probeert iets, maar wijzigt normaal niets (nikto, `http-vuln-*`, `smb-vuln-*`). Enkel op een wegwerp-kloon met toestemming en snapshot.
   - `exploit`: kan iets wijzigen of uitbuiten (brute-force, sqlmap). Idem, en de opdracht moet `exploit` toelaten.
   Bij twijfel: het zwaardere label.
2. **Schrijf het sjabloon.** Eén commando, met enkel `{ip}` als plaatshouder (zet de poort vast in het commando; `{port}` niet gebruiken). Geen `;`, `&&`, `|`, `>` of `$(...)`. Voor nmap geen `-oX`: de engine voegt die zelf toe en leest de XML. De engine zet er `timeout ATTACK_TIMEOUT` voor.
3. **Redactie van de uitvoer.**
   - nmap: voeg voor een nieuw NSE-script een regel toe aan `RULES` in `backend/findings.py` (vaste titel, ernst, waarom). Voor een webscript ook `web_redact: True`, zodat er enkel type + pad bewaard wordt.
   - nikto/sqlmap: categorie **`web`**, dan gaat de uitvoer door `parse_web_text_findings` met dezelfde redactie. sqlmap nooit met `--dump`, `--os-*`, `--file-*` of `--passwords`.
   - Een ander tool zonder parser levert geen bevindingen op; voeg dan eerst een parser toe.
4. **Zet het in een seed-bestand** (`db/seed.sql`, `db/seed_web.sql` of `db/seed_hardening.sql`) met `ON CONFLICT (id) DO NOTHING`, id `EXP-<groep>-<naam>`, een naam, een beschrijving (wat, waarom gevaarlijk, fix) en een score van 0 tot 10. Ontbreekt het tool in de attacker-container, voeg het toe aan `Dockerfile.attacker`.
5. **Test.** `pytest tests/test_catalogus.py` lokaal met de seeds geladen. Na de uitrol (door de orchestrator-sessie): eerst op een wegwerp-kloon in VLAN 250, handmatig vanaf de doelpagina, en kijk of de bevinding geredigeerd binnenkomt. Een exploit die je nog niet vertrouwt, zet je met `enabled = FALSE` in de seed; dan neemt de scheduler hem niet mee.

Wat de poorten ermee doen: scope en opdracht gelden altijd; vanaf `intrusive` komen doeltype (`wegwerp`), `pentest_allowed` en de snapshot erbij, en autonoom enkel met `SCHEDULER_INCLUDE_DESTRUCTIVE` in het wegwerp-VLAN. Zie `docs/architectuur.md` §3.

## 12. Scope-poort blokkeert alles

Sinds #187 is de scope-poort fail-closed: één regel in `SCOPE_NEVER_TOUCH` die geen geldig IP of subnet is, blokkeert **alle** aanvallen en scans. Een tikfout mag het beschermde toestel (de AI-box) nooit vrijgeven. Je ziet het zo:

- Op het dashboard staat elk doel op "⊘ geen runs" met de reden "foute regel in SCOPE_NEVER_TOUCH ('…'): alles geblokkeerd".
- In de containerlog staat bij het opstarten een `SCOPE-MISMATCH`-regel per doel dat `in_scope` staat:
  `docker logs pentest-orchestrator 2>&1 | grep SCOPE-MISMATCH | tail -3`

Wat je doet:

1. **Laat het zo tot de regel klopt.** Er draait niets, en dat is veilig. Zet STOP niet uit en verander geen doelen om "er toch door te raken".
2. **Zoek de foute regel.** De reden toont hem tussen aanhalingstekens. Of bekijk de lijst zelf (alleen lezen):
   `grep SCOPE_NEVER_TOUCH config/config.env`
   De lijst is komma-gescheiden. Elke waarde moet een IP (`10.0.0.5`) of een subnet (`10.0.10.0/24`) zijn. Vaak gaat het om een spatie in een IP, een `/33`, een hostnaam in plaats van een IP, of een puntkomma in plaats van een komma.
3. **Verbeter enkel die regel.** Haal nooit een geldige regel weg, en zeker niet het IP van de AI-box (10.0.0.5). Daarna moet de container herstarten om de nieuwe waarde te lezen. Dat doe je zelf of de uitrol-sessie, zoals elke wijziging in `config.env`.
4. **Controleer.** Het dashboard toont de doelen weer met hun gewone poortketen. De AI-box staat nog steeds op "nooit-aanraken". `docker logs pentest-orchestrator 2>&1 | grep -c "foute regel in SCOPE_NEVER_TOUCH"` geeft na de herstart geen nieuwe treffers.

Wat je **niet** doet: `SCOPE_NEVER_TOUCH` leegmaken "om te testen", of `SCOPE_ALLOWED_SUBNETS` verbreden. Een foute regel in `SCOPE_ALLOWED_SUBNETS` blokkeert niets extra: die regel wordt overgeslagen, omdat hij de scope enkel kleiner maakt.

## 13. Rapport faalt

Een PDF-rapport wordt in de achtergrond gemaakt: je krijgt eerst een wachtpagina (`/rapporten/…`), die zichzelf ververst tot het rapport klaar is. Gaat dat mis, dan zie je één van deze meldingen. Het HTML-rapport (`/opdrachten/<id>/rapport`) werkt los van de PDF-motor: als de PDF niet lukt, kan je het HTML-rapport in de browser openen en als PDF afdrukken.

| Wat je ziet | Oorzaak | Wat je doet |
|---|---|---|
| "✗ Mislukt: PDF-motor niet beschikbaar" | WeasyPrint of zijn bibliotheken (Pango) ontbreken in de container | Laat de uitrol-sessie het image opnieuw bouwen. Tot dan: HTML-rapport afdrukken. |
| "✗ Mislukt: duurde langer dan 15 min; start het rapport opnieuw" | De render hing (zeer grote opdracht of een vastgelopen WeasyPrint) | Start het rapport opnieuw vanaf de opdracht. Er komt een nieuwe werkthread. Gebeurt het telkens, kijk dan in de log (hieronder). |
| "✗ Mislukt: niet gelukt (…); details in de log van de orchestrator" | Een andere fout (DB, schijf, rechten) | Zoek de echte fout in de log (hieronder). De wachtpagina toont bewust geen details. |
| "wachtrij vol (5 rapporten); probeer zo meteen opnieuw" | Er wachten al 5 rapporten | Even wachten. Dezelfde opdracht en taal twee keer aanvragen geeft dezelfde job, dus herladen helpt niet. |
| "Onbekend of verlopen rapport" | De orchestrator is herstart (jobs leven in het geheugen), of het rapport is ouder dan 24 uur | Start het rapport opnieuw vanaf de opdracht. Een PDF blijft hooguit 24 uur op de box. |

De echte fout vind je in de containerlog (alleen lezen):

`docker logs pentest-orchestrator 2>&1 | grep "rapport-PDF mislukt" | tail -3`

Hangen alle werkthreads, dan toont `/health` `"rapport_pdf": false` (zie [10](#10-gezondheidscheck)). Nieuwe rapporten wachten dan tot de container herstart. Dat doet de uitrol-sessie. STOP, scans en de rest van het dashboard werken intussen gewoon.

Wat je **niet** doet: PDF-bestanden met de hand uit `results/rapporten/` halen of daar neerzetten. Ze worden na 24 uur opgeruimd, en het downloaden via de knop zet een regel in het actielogboek (wie nam welk klantrapport mee).

## 14. Herstart midden in een run

Een herstart (stroom, update, `docker compose up --force-recreate`, crash) breekt een lopende run af: de aanval in de attacker-container stopt, en de run blijft in de DB op `bezig` staan. Er rolt **niets automatisch terug**. Wat er daarna vanzelf gebeurt:

| Wanneer | Wat | Waar je het ziet |
|---|---|---|
| Meteen na de herstart | De run staat nog op `bezig`. Het dashboard toont ze als hangend. Een gekoppelde snapshot is beschermd: de snapshot-opruiming raakt geen snapshot van een run die `bezig` is. | Dashboard, doelpagina |
| Na `RUN_WATCHDOG_MIN` minuten (standaard 30) zonder voortgang | De watchdog zet de run op `afgebroken`. De reden zegt welke stap het laatst liep, en of er een snapshot aan hangt ("is NIET aangeraakt (niet teruggerold, niet verwijderd); beslis zelf"). | Runpagina, logboek `watchdog.afgebroken` |
| Na `SNAPSHOT_MAX_AGE_HOURS` uur (standaard 24) | De snapshot is niet meer beschermd en de opruiming **wist** hem. Daarna kan je het doel niet meer terugrollen. | Log: "verlaten snapshot opgeruimd" |

Wat je zelf nakijkt, liefst meteen:

1. **Welke run liep?** Op het dashboard staat ze als hangend (`bezig`) of, na de watchdog, op `afgebroken` met reden "Afgebroken door watchdog". Was ze read-only (recon), dan is er niets te herstellen: start ze gewoon opnieuw.
2. **Was ze destructief?** Dan hoort er een snapshot bij (doelpagina, blok snapshots: niet teruggerold). In `/logboek` staat een `proxmox.snapshot.einde` voor dat doel, maar geen `proxmox.rollback.start`. Het doel staat mogelijk half aangevallen.
3. **Terugrollen of niet?** Dat beslis jij, binnen 24 uur. Terugrollen doe je in Proxmox op de snapshot met naam `preattack-…`. Heb je meer tijd nodig, zet dan tijdelijk `SNAPSHOT_CLEANUP_ENABLED=false` in config.env (via de uitrol-sessie) en daarna weer terug.
4. **Draait de rest weer?** `/health` toont `"database": "ok"` en elke thread `true` (zie [10](#10-gezondheidscheck)). De scheduler start pas weer in het volgende venster (:45).

Wat je **niet** doet: de run zelf op `geslaagd` of `afgebroken` zetten in de DB (de watchdog doet dat, met reden en logregel), of de `preattack-`-snapshot wissen vóór je weet of het doel terug moet. Een productie-doel kan nooit een snapshot of destructieve run hebben (doeltype-poort), dus daar is na een herstart enkel de scan opnieuw te starten.

## 15. Schijf vol

Alles van de orchestrator staat op de schijf van de AI-box: de database (Docker-volume `pgdata`), de ruwe run-output (`results/`), de back-ups (`backup/`), de Docker-images en de build-cache. Elke uitrol bouwt opnieuw, dus de build-cache groeit mee.

**Wat er eerst faalt, en waarom dat veilig is:**

| Volgorde | Wat | Gevolg |
|---|---|---|
| 1 | Postgres kan niet meer schrijven | Elke INSERT faalt. Het actielogboek kan dan niets vastleggen, en een aanval-commando, snapshot of rollback logt **streng**: zonder logregel gaat de handeling **niet** door (fail-closed). Er start dus geen aanval meer. |
| 2 | Ruwe output van een run (`results/*.log`, `*.xml`) | De run mislukt of blijft zonder output; er komen geen nieuwe bevindingen. |
| 3 | Rapport, archief, back-up | Het rapport toont "Mislukt" (zie [13](#13-rapport-faalt)), de nachtelijke back-up faalt (log `/var/log/orchestrator-backup.log`). |
| 4 | Uitrol (rebuild) | De deploy-timer kan het nieuwe image niet bouwen; de oude versie blijft draaien. |

Let op: `/health` blijft 200 zolang de database nog kan **lezen** (de check is een `SELECT 1`). Sinds #251 staat er wel `"schijf": {"vrij_procent": …, "laag": true}` in zodra de vrije ruimte onder `SCHIJF_MIN_VRIJ_PROCENT` (standaard 10) zakt, en `/metrics` geeft `orch_schijf_laag 1`. Dat meet de schijf van `results/`; staat het Docker-volume op een andere schijf, kijk dan ook zelf met `df -h /` en `docker system df`.

**Wat je veilig mag opruimen**, in deze volgorde (meeste ruimte, minste risico eerst):

1. Docker-build-cache: `docker builder prune`. Wordt bij de volgende uitrol opnieuw opgebouwd.
2. Oude, ongebruikte images: `docker image prune` (zonder `-a`: enkel images zonder tag).
3. Oude ruwe run-output: zet `RESULTS_BEWAAR_DAGEN` lager (standaard 180) via de uitrol-sessie. De dagelijkse opruiming (`backend/opruimen.py`) wist dan enkel `*.log`/`*.xml` direct in `results/`, en nooit de output van runs met een open of aanvaarde bevinding.
4. Systeemlogboek: `journalctl --vacuum-size=200M`.
5. Back-ups ouder dan de laatste **twee** geslaagde: pas nadat je die twee naar een andere plek gekopieerd hebt (zie [7](#7-database-back-up)).

**Wat je nooit wist:**

- Het volume `pgdata`, en dus nooit `docker volume prune` of `docker system prune --volumes`. Staat de database-container even stil, dan ziet Docker `pgdata` als ongebruikt en wist het hem mee: alle bevindingen en het actielogboek zijn dan weg.
- Rijen uit `action_log`. Dat kan ook niet: de DB weigert DELETE en TRUNCATE. Probeer het niet met een uitgeschakelde trigger; de keten breekt dan zichtbaar (zie [6](#6-actielogboek-keten-gebroken)).
- `results/opdrachten/`: daar staan de toestemmingsdocumenten en de logo's van de klanten. Zonder toestemmingsdocument is een opdracht niet meer aantoonbaar.
- `config/`: de 600-bestanden met secrets.
- De nieuwste back-up.

**Daarna:**

1. Controleer dat Postgres weer schrijft: maak een klein item aan of kijk of `/logboek` een nieuwe regel toont na een klik.
2. Kijk in `/logboek/verifieer` of de keten nog in orde is.
3. Kijk of er runs op `bezig` hangen. Een run die tijdens het volle-schijf-moment liep, volgt [14](#14-herstart-midden-in-een-run).

## 16. ClusterForge onbereikbaar of rare inventaris

De orchestrator haalt zijn doelen elke `CF_SYNC_INTERVAL_MIN` minuten (standaard 60) uit ClusterForge, of meteen met **⟳ Sync uit ClusterForge** op het dashboard. Elke poging komt als regel in het CF-paneel (tabel `cf_sync_log`). Kort samengevat: bij twijfel verandert er niets, of wordt het strenger. Een CF-storing zet nooit een doel open.

**Wat de orchestrator doet, per geval:**

| Wat je ziet in het CF-paneel | Oorzaak | Wat de orchestrator doet |
|---|---|---|
| `geen sleutelbestand gevonden (token-file)` | `CLUSTERFORGE_INVENTORY_URL` staat, maar het leestoken (`CLUSTERFORGE_INVENTORY_TOKEN_FILE`) ontbreekt | Er wordt niets opgehaald. De doelen blijven zoals ze waren. |
| `CF-leestoken niet leesbaar: …` | Het tokenbestand bestaat maar kan niet gelezen worden (rechten) | Zelfde: niets opgehaald, niets gewijzigd. |
| `CF-inventaris gaf HTTP 401` (of 403) | Token fout, ingetrokken of zonder rechten | Zelfde. |
| `CF-inventaris gaf HTTP 5xx` of `CF-inventaris ophalen mislukt: …` | ClusterForge ligt plat, of het netwerk ernaartoe (time-out na `CLUSTERFORGE_TIMEOUT`, standaard 30 s) | Zelfde. De volgende poging volgt vanzelf bij het volgende interval. |
| `geweigerd: CF levert nog geen node_type` | Het antwoord mist het veld `node_type` (oude CF-versie of verkeerde URL) | De **hele** sync wordt geweigerd: liever niets zetten dan het doeltype raden. |
| Groen, maar `0 opgehaald` | Lege inventaris | Niets wordt als verdwenen gemarkeerd: een lege lijst is eerder een CF-storing dan "alles is weg". |
| Groen, met `N niet meer in CF` | Een node staat niet meer in ClusterForge | Het doel krijgt enkel een markering. Het dashboard stelt archiveren voor; er wordt nooit iets automatisch gewist. |

**Altijd fail-safe, ook bij een geslaagde sync:**

- Een **nieuw** doel komt er altijd met `in_scope` op FALSE (buiten scope). Scope aanzetten blijft jouw keuze; een bestaand doel houdt zijn scope.
- Enkel een node die ClusterForge uitdrukkelijk als kloon markeert (`template-clone` of een synoniem uit `_CF_KLOON_WOORDEN` in `backend/clusterforge.py`) wordt **wegwerp**. `production`, `unknown`, een ontbrekend of onbekend `node_type`: allemaal **productie**, en productie krijgt enkel scans.
- `pentest_allowed` en `rollback_allowed` worden bij elke sync overschreven met wat ClusterForge **nu** zegt. Wat onduidelijk is, telt als nee. Op een productiedoel staan ze altijd uit, wat CF ook stuurt. Een node die van kloon naar productie gaat, verliest zijn aanvalsrecht dus bij de volgende sync.

**Wat je nakijkt:**

1. Het CF-paneel: welke melding staat er bij de laatste poging? Zoek die op in de tabel hierboven. Monitoring ziet hetzelfde in `/metrics`: `orch_cf_sync_laatste_ok` en `orch_cf_sync_leeftijd_seconden` (sinds de laatste geslaagde sync; staat de sync uit, dan ontbreken beide).
2. Bij een sleutel- of 401-melding: staat het tokenbestand in `config/` op **600**, en is het het `cfa_`-leestoken (niet het `cfi_`-importtoken)? Vervangen gaat zoals in [5](#5-secrets-roteren).
3. Bij een netwerkmelding: komt de box (CT 100) aan ClusterForge? Kijk of de CF-webinterface zelf werkt.
4. Bij `geweigerd: CF levert nog geen node_type`: wijst `CLUSTERFORGE_INVENTORY_URL` naar `…/api/v1/pentest/nodes`? Een ander pad levert dat veld niet.
5. Kloppen de doeltypes niet (een kloon als productie)? Dan ligt het aan het `node_type` in ClusterForge, niet aan de orchestrator. Pas het daar aan en klik **⟳ Sync uit ClusterForge**.
6. Zet een doel nooit met de hand op wegwerp om een CF-fout te omzeilen. De volgende sync zet het toch terug naar wat ClusterForge zegt, en tot dan kan een productiedoel aangevallen worden.

## 17. Proxmox onbereikbaar of snapshot mislukt

Een destructieve aanval draait enkel na een geslaagde Proxmox-snapshot (de snapshot-poort). Read-only scans hebben Proxmox niet nodig en draaien gewoon door. Kort samengevat: als Proxmox hapert, gebeurt er **geen** aanval. De enige plek waar jij iets moet doen, is een mislukte **rollback**.

**Wat je ziet en wat de orchestrator doet:**

| Wat je ziet | Oorzaak | Wat de orchestrator doet |
|---|---|---|
| Dashboard: "Proxmox (snapshot-poort): ● onbereikbaar" | De leescontrole (`GET /version`, in de achtergrond bij het openen van het dashboard, hooguit elke minuut) faalt | Enkel informatief. Elke destructieve run probeert zelf een snapshot en wordt geblokkeerd als dat faalt. |
| Run `geblokkeerd`: `GEBLOKKEERD: snapshot mislukt (Proxmox-token-bestand niet leesbaar …)` | Het tokenbestand (`PROXMOX_TOKEN_SECRET_FILE`) ontbreekt of is niet leesbaar | Er gaat geen enkele call naar Proxmox; geen aanval. |
| Run `geblokkeerd`: `snapshot mislukt (… HTTP 401 …)` of `403` | Token fout, verlopen of zonder rechten | Geen aanval. |
| Run `geblokkeerd`: `snapshot mislukt (… timed out …)` of `Connection refused` | Proxmox of het netwerk ernaartoe hapert (`PROXMOX_TIMEOUT`, standaard 30 s per call) | Geen aanval. |
| Run `geblokkeerd`: `Proxmox-taak … duurde te lang` | De snapshot-taak was niet klaar binnen `PROXMOX_TASK_TIMEOUT` (standaard 120 s) | Geen aanval. De taak kan op Proxmox toch nog afronden: dan blijft er een `preattack-`-snapshot staan, die de opruiming later wist. |
| Run `geblokkeerd`: `Proxmox-taak eindigde met fout: …` | Proxmox weigerde de snapshot (schijf van de node vol, lock, …) | Geen aanval. |
| Run `geblokkeerd`: `vorige rollback op dit doel mislukte …` | Zie de rode balk op de doelpagina | Geen destructieve run op dit doel tot "Nagekeken" (#263). Read-only mag wel. |
| Doelpagina: rode balk **⚠ Rollback mislukt** | Na de aanval lukte het terugrollen niet | Het doel staat mogelijk nog half aangevallen. Het terugrolpunt blijft staan; de opruiming slaat het over. |

Elke snapshot-poging, geslaagd of niet, staat in `/logboek` als `proxmox.snapshot.start` en `proxmox.snapshot.einde`. Bij een fout staat het resultaat op `FOUT: …`. Het token staat nooit in een melding; je ziet hooguit `***`.

**Wat je nakijkt:**

1. Open `/proxmox/test`. Krijg je `"ok": true` en een lijst met VM's, dan werkt de verbinding weer. Bij `"ok": false` staat de reden in `fout`.
2. Is de melding over het token: staat `config/proxmox_token` op **600**, en hoort het bij `PROXMOX_TOKEN_ID`? Vervangen gaat zoals in [5](#5-secrets-roteren).
3. Is de melding over het netwerk: werkt de Proxmox-webinterface zelf (node pve1)?
4. Is de melding van Proxmox zelf (taak met fout): kijk in Proxmox bij de node onder **Tasks**. Een volle schijf op de node is de meest voorkomende oorzaak.

**Bij "Rollback mislukt":**

1. Ga naar het doel in Proxmox. Onder **Snapshots** staat het terugrolpunt met de naam uit de rode balk.
2. Rol daar met de hand terug en start het doel opnieuw. Of gooi de kloon weg en kloon opnieuw uit de template.
3. Klik op de doelpagina op **Nagekeken**. De oude foutmelding gaat mee in `/logboek` (`doel.rollback_nagekeken`). Daarna mogen destructieve runs weer, en mag de opruiming het terugrolpunt na `SNAPSHOT_MAX_AGE_HOURS` wissen.
4. Klik nooit op **Nagekeken** zonder te kijken. Het doel kan dan opnieuw aangevallen worden terwijl het nog half kapot staat.

**Niet verwarren met:**

- **"● staat nog" bij een run, met Rollback uit op het doel:** dat is geen fout. Zonder `rollback_allowed` rolt de orchestrator bewust niet terug; de snapshot blijft staan voor jou.
- **Een run die de watchdog afbrak:** de snapshot wordt dan bewust **niet** aangeraakt. Zie [3](#3-hangende-run).
- **"herstarten na rollback mislukt" in de containerlog:** het terugrollen zelf lukte, maar het doel staat nog uit. Start het in Proxmox.
