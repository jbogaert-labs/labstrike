# Architectuur en vertrouwensgrenzen

Dit document beschrijft hoe de orchestrator in elkaar zit, langs welke weg data loopt,
waar secrets staan en welke poort wat tegenhoudt. Het is bedoeld voor wie de code
reviewt, een klant die vraagt "hoe weten jullie dat er niets misloopt", en voor jezelf
over een half jaar.

De verwijzingen naar bestanden (tussen backticks) worden in CI nagekeken
(`tests/test_architectuur_doc.py`). Verdwijnt of verhuist een bestand, dan faalt die test
en weet je dat dit document bijgewerkt moet worden.

## 1. Componenten

Alles draait op de AI-box (CT 100) als drie containers uit `docker-compose.yml`.

| Component | Wat | Netwerk | Vertrouwen |
|---|---|---|---|
| `db` (PostgreSQL 16) | Doelen, catalogus, runs, bevindingen, opdrachten, actielogboek | Enkel het compose-netwerk, geen poort naar buiten | Bevat de laatste verdedigingslijn (triggers) |
| `orchestrator` (FastAPI) | Web-UI, API, alle poorten, achtergrond-threads | Poort 8090 op het LAN (`WEB_PORT` in compose) | Beslist of iets mag. Heeft de docker-socket |
| `attacker` (Kali) | Voert enkel de commando's uit die de orchestrator hem geeft | `network_mode: host`, `NET_RAW`/`NET_ADMIN` | Niet vertrouwd met beslissingen. Kent geen secrets |

Buiten de box:

| Systeem | Richting | Waarvoor | Code |
|---|---|---|---|
| Proxmox (node pve1) | uit | Snapshot maken, terugrollen, opruimen | `backend/proxmox.py` |
| ClusterForge | uit | Inventaris lezen, bevindingen en runs terugmelden | `backend/clusterforge.py` |
| Ollama (zelfde box) | uit | Advies per bevinding (oordeel + score) | `backend/ai.py` |
| Authentik | uit + browser | OIDC-login of forward-auth | `backend/auth.py` |
| NVD / FIRST (EPSS) | uit (HTTPS) | CVE-gegevens verrijken | `backend/cve.py` |
| ntfy | uit | Meldingen naar Jonas | `backend/ntfy.py` |
| Prometheus (optioneel) | in | `/metrics` met bearer-token | `backend/metrics.py` |

### Achtergrond-threads in de orchestrator

Elke thread staat in `/health` (levend, dood, of niet gestart), zodat een stilgevallen
thread opvalt. Ook de rapport-PDF-thread (`backend/rapportjob.py`), die pas bij de eerste
PDF start.

- Scheduler (`backend/scheduler.py`): autonome cyclus, enkel in het venster :45 tot :00.
- Watchdog (`backend/watchdog.py`): breekt runs af die te lang stil zijn.
- AI-sweep (`backend/ai.py`): beoordeelt open bevindingen, met backoff en pauze.
- CF-sync (`backend/clusterforge.py`): haalt de inventaris op.
- CVE-verrijking (`backend/cve.py`), risico-heropening (`backend/risico.py`, die in
  hetzelfde uurritme ook meldt als de actieve opdracht afloopt: `backend/opdrachtwacht.py`),
  opruimen van ruwe output (`backend/opruimen.py`), weekoverzicht (`backend/weekoverzicht.py`).

## 2. Dataflow van één run

```
UI-knop / scheduler / hertest
        |
        v
backend/runner.py  execute_run()
   1  scope-poort ........ backend/scope.py + targets.in_scope
   1b opdracht-poort ..... backend/engagements.py  check_run()
   1c doeltype-poort ..... enkel 'wegwerp' mag destructief
   1d toestemming-poort .. pentest_allowed moet aan staan
   1e rollback-poort ..... geen open mislukte rollback op het doel (#263)
   2  snapshot-poort ..... backend/proxmox.py  create_snapshot()
        |
        v  INSERT attack_runs (status 'bezig')  -> DB-triggers kijken opnieuw na
        |
        v
backend/engine.py  docker exec in de attacker-container
        |
        v  ruwe output -> results/ (bewaard RESULTS_BEWAAR_DAGEN)
        |
backend/findings.py  parsen + redigeren (type + pad, nooit body of dump)
        |
        +--> findings-tabel --> AI-advies (backend/ai.py), CVE-verrijking
        +--> ClusterForge terugmelding (backend/clusterforge.py)
        +--> rollback indien ROLLBACK_POLICY en rollback_allowed
```

Read-only scans (nmap-recon, http-enum) slaan poorten 1c, 1d en 2 over. Ze moeten wel
door de scope-poort en de opdracht-poort.

## 3. Wie mag wat: de poorten

Elke poort is fail-safe: bij twijfel, ontbrekende data of een fout wordt de run
**geblokkeerd** en komt de reden in de run zelf en in het actielogboek.

| # | Poort | Houdt tegen | Waar in code | Vangnet in DB |
|---|---|---|---|---|
| 1 | Scope | IP buiten `SCOPE_ALLOWED_SUBNETS`, op `SCOPE_NEVER_TOUCH`, publiek IP, doel niet `in_scope` | `backend/scope.py` | nee |
| 1b | Opdracht | Geen actieve opdracht, buiten tijd- of dagvenster, doel hoort niet bij de opdracht of valt buiten haar scope, destructiever dan toegestaan | `backend/engagements.py` | `trg_runs_engagement` |
| 1c | Doeltype | Destructieve run op alles wat niet expliciet `wegwerp` is. Na de snapshot worden doeltype, scope en toestemming opnieuw uit de DB gelezen; is er intussen iets veranderd, dan geen aanval en de snapshot weer weg (`runner._poorten_na_snapshot`, #221) | `backend/runner.py` | `trg_snapshot_required` |
| 1d | Toestemming | Destructieve run zonder `pentest_allowed` | `backend/runner.py` | `trg_snapshot_required` |
| 1e | Rollback | Destructieve run op een doel waarvan de vorige rollback mislukte (`targets.rollback_fout`), tot iemand op de doelpagina "Nagekeken" klikt. Ook na de snapshot opnieuw gelezen. De snapshot-cleanup laat het terugrolpunt (`rollback_fout_snap`) tot dan staan (#263) | `backend/runner.py` | nee (de scheduler slaat zo'n doel ook over) |
| 2 | Snapshot | Destructieve run zonder geslaagde Proxmox-snapshot | `backend/runner.py` | `trg_snapshot_required` |
| A | Autonoom | De scheduler draait destructief enkel als `SCHEDULER_INCLUDE_DESTRUCTIVE` aan staat **en** het doel wegwerp + `pentest_allowed` + in het wegwerp-VLAN (10.0.250.0/24) is. Anders hooguit read-only. Het venster wordt in UTC gerekend; een onzinnige vensterinstelling houdt het venster dicht (`scheduler._venster`, #225) | `backend/scheduler.py` | via 1c tot 2 |
| S | Slot | Een tweede cyclus terwijl er al één loopt (dubbele klik, of een klik tijdens de autonome cyclus), en een tweede destructieve run op hetzelfde doel (hertestknop tijdens een cyclus). Weigeren, niet wachten (#266) | `backend/scheduler.py`, `backend/runner.py` | nee (één uvicorn-worker) |
| K | Kill-switch | Elke nieuwe cyclus zolang `config/SCHEDULER_STOP` bestaat of STOP in de UI gedrukt is | `backend/scheduler.py` | nee |
| W | Web-pentest | Web-pentestmodule (eigen webapps op URL, 13-12): host niet op `WEBPENTEST_ALLOWLIST` of geen eigen VIP uit `WEBPENTEST_LAN_VIPS`, een (opgelost) adres op de AI-box of `SCOPE_NEVER_TOUCH`, een DNS-antwoord naar een vreemd LAN-adres, een redirect buiten scope (niet gevolgd), geen doelbevestiging per run (vinkje + host overtypen), zwaar profiel zonder extra bevestiging, een tweede web-pentest tegelijk. STOP/kill-switch stopt een lopende run bij het volgende verzoek. Elke HTTP-hop gaat opnieuw door de poort | `backend/webscope.py`, `backend/webpentest.py` | CHECK op `webpentest_runs` (zwaar vergt `zwaar_bevestigd`) |
| D | DB-pentest | Database-pentestmodule (eigen PostgreSQL-/MariaDB-clusters, 13-12): host geen IP, geen privé-adres, niet in `DBPENTEST_ALLOWLIST`, op de AI-box of `SCOPE_NEVER_TOUCH`; geen doelbevestiging per run (vinkje + clusternaam overtypen), zwaar profiel zonder extra bevestiging, een tweede DB-pentest tegelijk, meer dan `DBPENTEST_MAX_VERBINDINGEN` verbindingen. Elke verbinding (TCP, TLS, HTTP, SQL) gaat opnieuw door de poort; STOP/kill-switch stopt bij de volgende verbinding. Nooit schrijvende verzoeken of SQL (READ ONLY-sessie) | `backend/dbscope.py`, `backend/dbpentest.py` | CHECK op `dbpentest_runs` (zwaar vergt `zwaar_bevestigd`) |
| I | Infra-pentest | Infra-modules (segmentatie, Docker, SSH, Proxmox, Authentik, NPM, 13-12): adres geen privé-IP of niet in de allowlist van de module (standaard leeg), op de AI-box of `SCOPE_NEVER_TOUCH`; geen doelbevestiging per run, zwaar zonder extra bevestiging, een tweede infra-run tegelijk, meer dan `INFRA_MAX_VERBINDINGEN` verbindingen. Elke verbinding gaat opnieuw door de poort; STOP/kill-switch stopt bij de volgende verbinding. Enkel lezende verzoeken | `backend/infrakern.py` | CHECK op `infra_runs` (zwaar vergt `zwaar_bevestigd`) |

Waarom de triggers in `db/schema.sql` dubbel op de code zitten: een fout in de Python-code
of een rechtstreekse insert (bv. door het pentesting-project) mag nooit volstaan om een
destructieve run op productie te starten. De DB weigert zelf.

### Wat de AI níet kan

De AI (Ollama) krijgt enkel geredigeerde bevindingen en schrijft enkel advies terug
(`ai_oordeel`, `ai_score`, `ai_toelichting`). Ze kiest geen doelen, start geen runs en
raakt geen enkele poort. Valt Ollama weg, dan blijft alles werken zonder advies.

### Wat ClusterForge kan

De CF-sync mag doelen toevoegen en `doeltype`, `pentest_allowed` en `rollback_allowed`
bijwerken, maar fail-safe: enkel een node met `node_type = template-clone` wordt
`wegwerp`, al de rest `productie` met toestemming uit. Een nieuw doel komt nooit
automatisch `in_scope`. CF kan de scope-poort en de opdracht-poort dus niet openzetten.

## 4. Wie mag wat: de web-UI

De lagen, van buiten naar binnen (zie de `add_middleware`-volgorde in `backend/main.py`):

1. `backend/webbeveiliging.py`: cross-site POST weigeren (Origin/Referer), CSP
   `script-src 'self'`, `X-Frame-Options`, `nosniff`.
2. Sessie-cookie (`HttpOnly`, `SameSite=Lax`, ondertekend met `config/session_secret`).
   `Secure` volgt `AUTH_COOKIE_SECURE`; leeg = automatisch aan als `AUTH_REDIRECT_URL`
   met `https://` begint. Een verlopen, ingetrokken, vervalste of vreemd gevulde
   sessie betekent opnieuw inloggen, nooit een 500 (#245).
3. `backend/auth.py`: login via Authentik. `AUTH_ENABLED=auto` (standaard) betekent:
   zonder volledige Authentik-config is het dashboard vergrendeld (kijken mag, wijzigen
   niet, STOP werkt wel). Beheer-acties vragen een groep uit `AUTH_BEHEER_GROUPS`.
   Sessies kunnen in één keer ingetrokken worden (tabel `auth_status`).
   Naast Authentik bestaan **lokale accounts** (tabel `lokale_gebruikers`, beheer met
   `backend/lokale_accounts.py` in de container): wachtwoord enkel als scrypt-hash, elk
   account een verplicht TOTP-geheim, geen standaardaccount. Principe van Jonas (1-12):
   SSO is een toevoeging, lokale login met MFA blijft altijd werken; een koppeling met
   Authentik gebeurt nooit automatisch op naam of e-mail (#272).
   Aanmelden kan op `/auth/lokaal` (open pad): wachtwoord én zescijferige code samen,
   elke code werkt maar één keer, na `LOKAAL_SLOT_POGINGEN` fouten gaat het account
   `LOKAAL_SLOT_MIN` minuten op slot; een fout geeft altijd dezelfde melding. De rol van
   het account (`beheer`/`lezen`) bepaalt of wijzigen mag, en uitschakelen beëindigt
   een lopende sessie binnen 15 s (#273).
   Met minstens één actief lokaal account is er altijd een login: dan is het dashboard
   nooit vergrendeld of dicht (503) door een ontbrekende Authentik-config, en een
   niet-ingelogde browser komt op de keuzepagina `/auth/aanmelden` (Authentik-knop als
   die ingesteld is, plus het lokale formulier). Authentik plat geeft een 502 met de
   lokale login als uitweg. Zonder lokaal account blijft alles zoals voorheen (#274).
   Een SSO-login maakt of koppelt nooit vanzelf een lokaal account: lokaal en SSO
   zijn aparte identiteiten (actor `ui:lokaal:<naam>` tegenover `ui:<naam>`). Koppelen
   kan enkel op "Wie ben ik" vanuit een Authentik-sessie, met het wachtwoord en een
   verse MFA-code van het lokale account; de koppeling staat op de Authentik-`sub`
   (nooit op naam of e-mail) en geeft geen extra rechten (#275).
   Extensies en API-clients gebruiken een **API-token per lokaal account**
   (`Authorization: Bearer orl_...`, tabel `lokale_api_tokens`): enkel de sha256 wordt
   bewaard, het token krijgt de rol van het account, stopt bij uitschakelen of
   intrekken, en geldt enkel voor die request (geen cookie). Een vals token is altijd
   401. Aanmaken in "Wie ben ik" vraagt opnieuw wachtwoord + MFA; een token kan zelf
   geen token maken (#276).
   Uitloggen met een lokaal account gaat terug naar `/auth/aanmelden`, zonder
   Authentik's end-session of zelfs maar Authentik te vragen (#277).
   Beheer en noodtoegang: `docs/runbook.md` §4a (#278).
4. `backend/actielog.py`: elke wijzigende request komt in `action_log`.
   De logboekpagina controleert de hash-keten volledig om de 10 minuten en daartussen
   enkel de nieuwe rijen (#242). Vindt eender welke controle een breuk (ook
   `/logboek/verifieer`, het rapport of het archief), dan vergeet de pagina haar
   onthouden stand meteen en toont ze de breuk bij de volgende lading (#257).

Open paden zonder login: `/auth/login`, `/auth/callback`, `/auth/logout`, `/health` en
`/metrics` (die laatste vraagt zelf een bearer-token en geeft 404 zonder tokenbestand).
`/health` en `/metrics` geven enkel vaste sleutels, vaste woorden, getallen en de versie als
één woord van `[A-Za-z0-9._-]`; een fout verschijnt hooguit als fouttype, nooit met tekst,
pad of IP (#253).

## 5. Waar secrets staan

Secrets staan **nooit** in git, in `config.env`, in de DB of in logs. Ze staan elk in een
eigen bestand met rechten 600 in `config/` op de box, dat read-only in de orchestrator
gemount wordt. De code leest ze pas bij gebruik.

| Secret | Bestand (config-sleutel) |
|---|---|
| Proxmox API-token | `PROXMOX_TOKEN_SECRET_FILE` |
| ClusterForge importsleutel (`cfi_`) | `CLUSTERFORGE_TOKEN_FILE` |
| ClusterForge leestoken (`cfa_`) | `CLUSTERFORGE_INVENTORY_TOKEN_FILE` |
| Authentik client secret | `AUTH_OIDC_CLIENT_SECRET_FILE` |
| Sessie-sleutel | `AUTH_SESSION_SECRET_FILE` |
| ntfy-token | `NTFY_TOKEN_FILE` (600-bestand) of env `NTFY_TOKEN` (door ClusterForge gezet) |
| NVD API-sleutel | `NVD_API_KEY_FILE` |
| Metrics-token | `METRICS_TOKEN_FILE` |
| Sleutel voor de versleutelde auditgeheimen (infra/db-modules) | `GEHEIM_SLEUTEL_FILE` (32 bytes hex/base64; zonder bestand: automatische sleutel in `RESULTS_DIR/sleutel/` + waarschuwing) |

Uitzondering: het DB-wachtwoord (`POSTGRES_PASSWORD`) staat in `config.env`, omdat de
officiële postgres-image het enkel zo inleest. `config.env` staat niet in git.

Extra slot: `backend/actielog.py` haalt alles wat op een token of wachtwoord lijkt uit een
logregel vóór die in de append-only tabel belandt, en `backend/findings.py` bewaart van
web-bevindingen enkel type en pad.

## 6. Vertrouwensgrenzen samengevat

| Grens | Wat erover mag | Wat de grens bewaakt |
|---|---|---|
| LAN -> dashboard | HTTP-requests | Login, rollen, CSRF-check, actielogboek |
| Orchestrator -> attacker | Een ingevuld commando uit de catalogus | De poorten vooraf; de attacker kent geen secrets |
| Attacker -> doelnetwerk | Scans en aanvallen | Scope + opdracht + doeltype + toestemming + snapshot |
| Orchestrator -> Proxmox | Snapshot, rollback, snapshot wissen | Enkel na poorten 1 tot 1d, dus enkel voor wegwerp-doelen met toestemming |
| ClusterForge -> orchestrator | Inventaris en toestemmingen | Fail-safe vertaling, nooit `in_scope` |
| Orchestrator -> Ollama | Geredigeerde bevindingen | AI is enkel advies |
| Orchestrator -> internet | NVD/FIRST-opvragingen (CVE-id's) | Geen doelgegevens, enkel CVE-nummers |

### Invoer die van buiten komt en waar ze gecontroleerd wordt

Wat uit de URL, een formulier, een upload, de DB of een ander systeem komt, wordt
gecontroleerd vóór het in een pad, een SQL-query of een commando belandt. De
waarden uit de DB staan er ook in: ze kwamen er ooit van buiten in (CF-sync, een
formulier, een vorig antwoord van CF).

| Invoer | Van waar | Gaat naar | Controle (bestand) |
|---|---|---|---|
| DB-pentestdoel + auditaccount | formulier op `/dbpentest` | TCP/TLS/HTTP-verbindingen en SQL-auditsessie van de database-pentestmodule | `dbscope.controleer_hosts`: enkel IP's (geen DNS), privé, allowlist, nooit AI-box; naam/gebruiker/database met een strikte regex (`dbpentest.bewaar_doel`). Het wachtwoord gaat rechtstreeks naar een 600-bestand onder `RESULTS_DIR/dbpentest/geheimen/`, nooit in DB, logs of pagina (enkel de laatste 4 tekens). Queries zijn vaste teksten zonder invoer; hashes, `wsrep_sst_auth` en `archive_command`-tekst worden nooit bewaard |
| Infra-doel + geheim | formulier op `/infra/{module}` | verbindingen van de infra-modules | `infrakern.controleer_ip` (enkel IP's, privé, allowlist per module, nooit AI-box) via de `valideer` van de module; bij elke start opnieuw. Geheim rechtstreeks naar een 600-bestand onder `RESULTS_DIR/infra/geheimen/`. Een extern segmentatieresultaat wordt enkel aanvaard voor hosts en poorten uit het plan (`infra_segmentatie.verwerk_extern`) |
| Web-pentest-URL | formulier op `/webpentest` | HTTP-verzoeken van de web-pentestmodule | `webscope.controleer_url`: enkel http/https, geen gebruikersnaam in de URL, strikte hostnaam, allowlist/LAN-VIP en elk opgelost adres gecontroleerd. Antwoorden worden enkel in het geheugen bekeken (max 64 KB); opgeslagen wordt enkel type + pad, nooit inhoud of cookie-waarden (`backend/webpentest.py`) |
| Doel-IP | formulier, CF-inventaris, CSV-import | aanvalscommando | IP-vorm + scope-netwerken (`backend/scope.py`), sjabloon kent enkel `{ip}` (`tests/test_catalogus.py`). IPv4-in-IPv6 (`::ffff:…`) telt als het IPv4-adres; een foute nooit-aanraken-regel blokkeert alles (#187) |
| Proxmox-node, vm_id, snapshotnaam | DB (CF-sync, doelpagina), URL bij `/proxmox/test` | Proxmox-API-pad | `_controleer_pad` in `backend/proxmox.py` (#125) |
| CF-run-id | eerder CF-antwoord, bewaard in de DB | CF-run-status-URL | vaste vorm in `backend/clusterforge.py` (#128) |
| Pad van ruwe output | DB (`attack_runs.raw_output_path`) | bestand lezen voor de runpagina | enkel `.log`/`.xml` rechtstreeks in `RESULTS_DIR` (`backend/main.py`, #119) |
| Toestemmingsdocument | upload | schijf onder `RESULTS_DIR/opdrachten/` | extensie + inhoud (magic bytes), vaste bestandsnaam, rechten 600 (`backend/engagements.py`) |
| `terug`-parameter | formulier | redirect | enkel `/targets/<getal>`, nooit een andere site (`backend/main.py`) |
| Filters (status, doel, pagina, limiet) | URL | SQL | vaste lijst of getal, altijd als parameter, nooit in de SQL-tekst |
| Tooluitvoer (nmap, nikto, sqlmap) | attacker | bevinding, rapport | redactie: enkel type + pad, nooit body of wachtwoord (`backend/findings.py`, `tests/test_redactie.py`) |
| Host-IP in de tooluitvoer | het doel (XML, `Target IP:`, redirect, link) | bevinding onder een doel | nooit gebruikt voor nikto/sqlmap: het IP van het doel gaat mee (#152); een bevinding voor een ander IP wordt niet onder het doel bewaard (`runner._enkel_doel`, #154) |
| Tekst die een tool "bevestigd" noemt | het doel (antwoorden op sqlmap/nikto) | ernst van een bevinding | enkel de eigen samenvatting van sqlmap, geen vermoeden dat sqlmap afwees; nikto-referenties zijn geen pad (#155). Elke regel getest tegen echte uitvoer (`docs/detectieregels.md`) |
| Titel, hostname, dienst, bewijs | het doel (banners, paden), CF, CSV-import | HTML (dashboard, rapport), CSV, ntfy | Jinja-autoescape zonder `\|safe` (`tests/test_xss_scaninhoud.py`, #157); CSV-cellen nooit als formule (`export._cel`, #158); ntfy enkel ernst/titel/poort en het opdrachtnummer (#159) |
| Bevinding (titel, bewijs) | het doel, via de tooluitvoer | prompt voor Ollama | afgebakend blok, de markers in de tekst onschadelijk gemaakt (`ai._onvertrouwd`, #163); het antwoord moet een JSON-object zijn, rare getallen worden leeg (`ai._normaliseer`, #164). De AI blijft enkel advies |
| nmap-XML | het doel, via de attacker | parser | geen DOCTYPE of ENTITY: geen entity-bom of extern bestand (`findings.veilig_xml`, #174) |
| Tekst in de containerlog | elke logregel, ook uit bibliotheken | `docker logs` | redactiefilter op de stdout-handler (`logging_setup.RedactieFilter`, #165) |
| Proxmox-foutmelding | Proxmox of een proxy ervoor (kan de `Authorization`-header echoën) | `/proxmox/test`, Proxmox-status op het dashboard, reden van een geblokkeerde run | de `ProxmoxError` redigeert zijn tekst al bij het maken; de lijst met eigen geheimen leest een token-bestand opnieuw zodra het verandert, dus ook na een rotatie zonder herstart (#264) |
| Request-body (upload, formulier) | LAN | geheugen, schijf | maximaal `WEB_MAX_BODY_BYTES`, anders 413 vóór de route (`backend/webbeveiliging.py`, #181) |
| Bestandsnaam van een download | opdrachtnaam (formulier) | `Content-Disposition`-header | ASCII-naam plus ge-escapete Unicode-naam, geen `"`, regeleinde of `/` (`webbeveiliging.bijlage`, #177) |
| Proxmox-antwoord (taak-id, JSON) | Proxmox of een proxy ervoor | volgend API-pad, rollback-stap | taak-id moet `UPID:` + veilige tekens zijn (#185); geen JSON-object = Proxmox-fout, geen crash (`proxmox._data`, #186) |
| Snapshot-lijst bij de opruiming | Proxmox | snapshot wissen | enkel een naam met onze prefix (een lege of te algemene `SNAPSHOT_PREFIX` = niets opruimen); een snaptime die geen eindig, positief getal is = beschermd; minstens 1 uur oud (`cleanup._snaptime`, #232) |
| CF-run-status | ClusterForge | doelpagina, hertest | moet een object zijn (#191); een status met een ontkenning (`unfixed`, `not_patched`) telt nooit als gefixt (`clusterforge._status_gefixt`, #191) |
| Tekst in het klantrapport en in ntfy | het doel, formulieren | HTML/PDF voor de klant, meldingen | autoescape plus geen stuurtekens, ANSI-kleurcodes of bidi-overrides (`stuurtekens.zonder_stuurtekens`, #192, #199). ntfy-titel en -tekst worden op bytes afgekapt, niet midden in een teken (`ntfy._knip_bytes`, #220) |
| Doel-id in de URL | URL (`/targets/<id>/…`) | DB, actielogboek | onbekend, 0, negatief of te groot = 404 of melding, geen spook-logregel (`main._doel_bestaat`, #196) |
| CSV-import van doelen | upload | DB | BOM, `;` of `,`, dubbele IP's, lege regels en NUL-tekens; maximum aantal regels (#198) |
| Login-callback | Authentik via de browser (`state`, `code`, `error`) | sessie | ontbrekend, dubbel of te lang = weigeren zonder ruwe fout (`backend/auth.py`, #203) |
| Logboekfilter | URL | SQL | onbekende actie, datum, pagina en limiet worden begrensd (#204) |
| Namen in de archief-zip | opdrachtnaam (formulier) | bestandsnamen in de zip | vaste namen, geen `../` of serverpad (#201) |
| Huisstijl (kleur, label, opsteller, logo) | formulier, upload | rapport-CSS, HTML/PDF, schijf | kleur enkel `#rrggbb`; label en opdrachtnaam veilig in een CSS-string (`huisstijl.css_tekst`, #207); logo enkel PNG/JPEG op magische bytes, rechten 600; een vervangen logo wordt verwijderd (`huisstijl.ruim_oude_logos`, #226) |
| CVSS en EPSS | NVD en FIRST (internet) | score, rapport, export | enkel een eindig getal binnen het bereik, anders leeg (`cve._getal_in`, #211); JSON-export nooit met `NaN` (`jsonveilig.dumps`, #218) |
| Details in het actielogboek | elke handeling (ook rare types, NUL, recursie) | `action_log` | altijd een schrijfbare tekst, nooit een uitzondering die een strenge handeling tegenhoudt (`actielog._details_tekst`, #219) |
| Labels op `/metrics` | DB, versie, threadnamen | Prometheus-scrape | één regel, `\` en `"` ge-escaped (`metrics._esc`, #223); een kapot DB-deel breekt de scrape niet |
| Reguliere expressies op onvertrouwde tekst | tooluitvoer, formulieren | redactie, parsers | lineair in de lengte van de invoer, getest met 40.000 tekens (`tests/test_regex_lineair.py`, #219) |

Elk antwoord van het dashboard draagt de beveiligingsheaders, ook een onverwachte 500
(#178). `/health` geeft bij een weggevallen DB binnen `DB_CONNECT_TIMEOUT` seconden een
503 met enkel het soort fout, nooit een DSN of wachtwoord (#214).

Gelijktijdigheid: twee runs die dezelfde bevinding wegschrijven, maken er één (slot per
bevinding); een oudere run overschrijft de ernst of het bewijs van een nieuwere niet, en
een hertest zet niets op opgelost als een nieuwere run of een mens intussen anders zag
(#222). Ontdubbelen verbergt nooit een open bevinding onder een gesloten hoofdbevinding
(#209). De watchdog negeert tijdstempels in de toekomst in plaats van nooit af te gaan
(#210). Een verlopen risico-acceptatie gaat enkel terug open samen met haar audit-regel
(één transactie), en nooit als een mens de status intussen wijzigde (#237). Een fout in de melding naar ntfy laat een hertest of cyclus nooit vallen (#189).

Klantgegevens die naar buiten gaan, komen in het actielogboek, ook bij een GET (die de
middleware niet logt): rapport bekijken of downloaden, bevindingen-export, archief,
toestemmingsdocument en de export van het logboek zelf.

Tooluitvoer is **onvertrouwde invoer**: het doel bepaalt wat erin staat. Een fout bij
het verwerken ervan (parsen, opslaan, hertest-vergelijken) laat de run nooit vallen vóór
de rollback van het wegwerp-doel, en leidt nooit tot "opgelost" op basis van een
onvolledige lijst (`runner.execute_run`, #153).

### Bekende restrisico's

- De orchestrator heeft de docker-socket en is dus feitelijk root op de AI-box. Dat is
  aanvaard omdat de box hiervoor toegewijd is; wie de orchestrator overneemt, heeft de box.
- De attacker draait met `network_mode: host` en kan dus alles bereiken wat de box kan.
  Enkel de poorten in de orchestrator houden hem binnen scope.
- `AUTH_ENABLED=false` zet de login volledig uit. Gebruik dat enkel als noodklep.
