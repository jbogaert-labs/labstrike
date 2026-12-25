# =============================================================================
# backend/config.py  -  Instellingen inlezen uit de omgeving (config.env)
# =============================================================================
# WAT:   Leest alle parameters uit environment-variabelen (docker-compose zet
#        die uit config/config.env) en zet ze in één overzichtelijk object.
# WAAROM: Eén plek waar de rest van de code zijn instellingen vandaan haalt;
#        geen os.environ-aanroepen verspreid door de code.
# =============================================================================
import os


# U8: getallen uit config.env. WAAROM: een kale int() op de omgeving gaf bij een lege
# waarde ("RUN_WATCHDOG_MIN=" in config.env), een tikfout ("30min", "dertig") of een
# kommagetal een ValueError tijdens het importeren: de container kwam niet meer op,
# met enkel een traceback in de log, en dan werkt ook de STOP-knop niet. Nu: de
# standaardwaarde, en een duidelijke waarschuwing die bij het opstarten in de log
# komt (main.py) en in /health staat. De standaardwaarden zijn de veilige.
ONGELDIGE_WAARDEN: list[str] = []


def _getal(naam: str, default: str, soort):
    ruw = os.environ.get(naam)
    if ruw is None or not ruw.strip():
        return soort(default)
    try:
        return soort(ruw.strip())
    except ValueError:
        # De ruwe waarde niet herhalen: het kan een verkeerd geplakt geheim zijn.
        ONGELDIGE_WAARDEN.append(f"{naam}: geen {'geheel ' if soort is int else ''}getal, "
                                 f"standaard {default} gebruikt")
        return soort(default)


def _int(naam: str, default: str) -> int:
    """Geheel getal uit de omgeving; leeg of ongeldig = default (zie hierboven)."""
    return _getal(naam, default, int)


def _float(naam: str, default: str) -> float:
    """Kommagetal (met punt) uit de omgeving; leeg of ongeldig = default."""
    return _getal(naam, default, float)


def _bool(naam: str, default: bool) -> bool:
    """'true/ja/1' -> True. Zo kan je in config.env zowel 'true' als 'ja' zetten."""
    val = os.environ.get(naam, str(default)).strip().lower()
    aan = val in ("1", "true", "ja", "yes", "y")
    # Leeg of onbekend telt als uit. Dat blijft zo (geen functie gaat vanzelf aan door een
    # update), maar het staat nu in de log in plaats van stil te gebeuren.
    if not aan and default and val not in ("0", "false", "nee", "no", "n", "off", "uit"):
        ONGELDIGE_WAARDEN.append(f"{naam}: leeg of onleesbaar, telt als uit (standaard aan); zet true of false")
    return aan


def _bool_veilig(naam: str, default: bool) -> bool:
    """PT-10 (security review 21-12): voor VEILIGHEIDSschakelaars. Een lege, getypte
    of onbekende waarde ('ture', 'on ', '') viel bij _bool stil terug op False en zette
    zo het vangnet uit. Hier: niet gezet = default, leesbaar = die waarde, al het
    andere = weigeren te starten (met een duidelijke melding)."""
    ruw = os.environ.get(naam)
    if ruw is None:
        return default
    val = ruw.strip().lower()
    if val in ("1", "true", "ja", "yes", "y", "on", "aan"):
        return True
    if val in ("0", "false", "nee", "no", "n", "off", "uit"):
        return False
    raise SystemExit(f"{naam}: onleesbare waarde {ruw!r}; gebruik true of false "
                     "(veiligheidsschakelaar, de orchestrator start niet met een twijfelwaarde)")


def _tls_verify(naam: str):
    """PROXMOX_VERIFY_TLS mag drie dingen zijn:
       - 'true/ja/1'   -> True  (volledige verificatie tegen de standaard trust-store)
       - 'false/nee/0' -> False (geen verificatie; enkel verantwoord op eigen LAN)
       - een PAD        -> dat bestand wordt als CA-bundle gebruikt (optie B: je eigen
                           Proxmox-CA vertrouwen met behoud van volledige verificatie).
       httpx accepteert zowel een bool als een pad voor 'verify', dus we geven het
       door zoals het is."""
    val = os.environ.get(naam, "true").strip()
    low = val.lower()
    if low in ("1", "true", "ja", "yes", "y"):
        return True
    if low in ("0", "false", "nee", "no", "n"):
        return False
    return val  # een pad naar een CA-bundle (PEM)


class Config:
    # --- Database ---
    # Host van PostgreSQL (in docker compose de service 'db'). Meerdere, met komma's = de app zoekt zelf de node die mag schrijven.
    DB_HOST = os.environ.get("DB_HOST", "db")
    # Poort van PostgreSQL.
    DB_PORT = _int("DB_PORT", "5432")
    # Naam van de database.
    DB_NAME = os.environ.get("POSTGRES_DB", "orchestrator")
    # Databasegebruiker.
    DB_USER = os.environ.get("POSTGRES_USER", "orchestrator")
    # Databasewachtwoord (in config/config.env; dat bestand hoort 600 te zijn en staat nooit in git).
    DB_PASSWORD = os.environ.get("POSTGRES_PASSWORD", "")
    # Seconden wachten op een verbinding met PostgreSQL (min. 2). Zonder grens hangt elke request minutenlang als de DB-host wegvalt.
    DB_CONNECT_TIMEOUT = max(2, _int("DB_CONNECT_TIMEOUT", "5"))
    # Seconden die één vraag aan de database mag duren (0 = geen grens). Vangt een vraag die blijft hangen en zo een verbinding bezet houdt.
    DB_STATEMENT_TIMEOUT = max(0, _int("DB_STATEMENT_TIMEOUT", "120"))

    # --- Scope (vangnet; de harde check zit in scope.py) ---
    # Subnetten (CIDR, spatie- of komma-gescheiden) waarbinnen een doel mag liggen. Buiten = geweigerd.
    # Plugin-image (13-12): ook komma's, omdat de Lokale-AI-catalogus geen spaties in een
    # waarde toelaat. Leeg = geen enkel doel in scope (fail-closed, zo levert de plugin-compose).
    SCOPE_ALLOWED_SUBNETS = [
        s for s in os.environ.get("SCOPE_ALLOWED_SUBNETS", "").replace(",", " ").split() if s
    ]
    # IP's/subnetten (komma-gescheiden) die NOOIT aangevallen worden, ook niet binnen de scope (bv. de AI-box). Een foute regel blokkeert alle aanvallen (fail-closed, N3).
    SCOPE_NEVER_TOUCH = [
        s.strip() for s in os.environ.get("SCOPE_NEVER_TOUCH", "").split(",") if s.strip()
    ]
    # Adressen van de HOST waarop de orchestrator draait (IP's of CIDR's, komma's of spaties). In een container ziet de app enkel zijn eigen containeradres; deze adressen komen in dezelfde harde lijst: nooit een doel, voor geen enkele module. Een foute regel blokkeert alles (fail-closed).
    SCOPE_HOST_ADDRESSES = [
        s for s in os.environ.get("SCOPE_HOST_ADDRESSES", "").replace(",", " ").split() if s
    ]
    # Enkel privé-adressen (RFC 1918) toelaten als doel; vangnet tegen een typfout naar een publiek IP.
    ONLY_PRIVATE_RANGES = _bool_veilig("ONLY_PRIVATE_RANGES", True)
    # De eigen adressen van de orchestrator-machine zijn nooit een doel (harde lijst, samen met de AI-server uit OLLAMA_URL). Enkel uitzetten om te testen.
    SCOPE_EIGEN_ADRESSEN_BLOKKEREN = _bool_veilig("SCOPE_EIGEN_ADRESSEN_BLOKKEREN", True)
    # Naam van wie de scope bevestigde; komt in de homelab-opdracht en het rapport.
    SCOPE_CONFIRMED_BY = os.environ.get("SCOPE_CONFIRMED_BY", "")

    # --- Aanval-engine (fase 1: Kali-docker-container) ---
    # Naam van de Kali-container waarin aanvallen draaien (docker exec).
    ATTACKER_CONTAINER = os.environ.get("ATTACKER_CONTAINER", "pentest-attacker")
    # Maximale duur van één aanval-commando in seconden (coreutils timeout in de container).
    ATTACK_TIMEOUT = _int("ATTACK_TIMEOUT", "900")

    # --- Watchdog voor vastgelopen runs ---
    # Na hoeveel minuten ZONDER VOORTGANG een run op 'bezig' wordt afgebroken
    # (status 'afgebroken' + reden). 0 = watchdog uit. WAAROM instelbaar: een
    # klantopdracht kan tragere scans hebben dan de homelab. De watchdog dwingt
    # zelf een ondergrens af van ATTACK_TIMEOUT + 5 min (zie watchdog.py): tijdens
    # het aanval-commando zelf is er geen tussentijdse hartslag, dus een kortere
    # drempel zou een gezonde, lange scan ten onrechte afbreken.
    RUN_WATCHDOG_MIN = _int("RUN_WATCHDOG_MIN", "30")
    # Hoe vaak (seconden) de watchdog kijkt. Licht: één SELECT op 'bezig'-runs.
    RUN_WATCHDOG_INTERVAL_SEC = _int("RUN_WATCHDOG_INTERVAL_SEC", "60")

    # --- Proxmox (fase 2: snapshots vóór een destructieve aanval) ---
    # Proxmox-host voor snapshots/rollback. Leeg = geen snapshots, dus geen destructieve runs.
    PROXMOX_HOST = os.environ.get("PROXMOX_HOST", "")
    # Poort van de Proxmox-API.
    PROXMOX_PORT = _int("PROXMOX_PORT", "8006")
    PROXMOX_NODE = os.environ.get("PROXMOX_NODE", "")           # standaard-node als target er geen heeft
    PROXMOX_TOKEN_ID = os.environ.get("PROXMOX_TOKEN_ID", "")   # bv. 'orchestrator@pve!snap'
    # 600-bestand met het geheim van het Proxmox-API-token.
    PROXMOX_TOKEN_SECRET_FILE = os.environ.get("PROXMOX_TOKEN_SECRET_FILE", "/app/config/proxmox_token")
    PROXMOX_VERIFY_TLS = _tls_verify("PROXMOX_VERIFY_TLS")  # True | False | pad-naar-CA-bundle
    PROXMOX_TIMEOUT = _int("PROXMOX_TIMEOUT", "30")        # per HTTP-call
    PROXMOX_TASK_TIMEOUT = _int("PROXMOX_TASK_TIMEOUT", "120")  # wachten op een snapshot-taak
    # Bereik van vm_id's (bv. 9100-9199) waarop snapshot, start, rollback en verwijderen mogen; leeg = geen bereik (enkel de adrescontrole). Aanbevolen: enkel de wegwerp-klonen.
    PROXMOX_VMID_RANGE = os.environ.get("PROXMOX_VMID_RANGE", "")
    # Rollback-beleid na een destructieve aanval: always | never | ask. Bij ask gaat het doel
    # op slot en blijft de snapshot bewaard tot je het op de doelpagina als nagekeken markeert.
    ROLLBACK_POLICY = os.environ.get("ROLLBACK_POLICY", "always").strip().lower()
    # Snapshot-opruiming (fase 5): verlaten orchestrator-snapshots (naam 'preattack-*')
    # ouder dan X uur opruimen. WAAROM: als een rollback faalde blijft er een snapshot
    # staan; die stapelen anders op en vreten schijfruimte. We raken ALLEEN onze eigen
    # 'preattack-*'-snapshots aan, nooit die van jou.
    SNAPSHOT_CLEANUP_ENABLED = _bool("SNAPSHOT_CLEANUP_ENABLED", True)
    # Verlaten 'preattack-*'-snapshots ouder dan zoveel uur worden opgeruimd.
    SNAPSHOT_MAX_AGE_HOURS = _int("SNAPSHOT_MAX_AGE_HOURS", "24")
    # Naamprefix van onze eigen snapshots; enkel die (en oudere met 'preattack-') worden ooit
    # opgeruimd. Letter, 4 tot 25 tekens, eindigt op '-'; anders wordt 'preattack-' gebruikt.
    SNAPSHOT_PREFIX = os.environ.get("SNAPSHOT_PREFIX", "preattack-")

    # --- ClusterForge (scan-resultaten doorsturen voor auto-patch) ---
    # nmap-XML na een run doorsturen naar ClusterForge (import-ingang). Standaard uit.
    CLUSTERFORGE_ENABLED = _bool("CLUSTERFORGE_ENABLED", False)
    CLUSTERFORGE_URL = os.environ.get("CLUSTERFORGE_URL", "")  # import-endpoint (nmap)
    # 600-bestand met de cfi_-importsleutel van ClusterForge.
    CLUSTERFORGE_TOKEN_FILE = os.environ.get("CLUSTERFORGE_TOKEN_FILE", "/app/config/clusterforge_token")
    # Time-out per HTTP-call naar ClusterForge (s).
    CLUSTERFORGE_TIMEOUT = _int("CLUSTERFORGE_TIMEOUT", "30")
    # ClusterForge-URL's over gewoon http:// toestaan (de sleutel gaat dan leesbaar over het netwerk). Standaard uit: enkel https://.
    CLUSTERFORGE_HTTP_TOESTAAN = _bool("CLUSTERFORGE_HTTP_TOESTAAN", False)
    # Patch-status / terug-lezen. ClusterForge kent GÉÉN apart enrollment-endpoint:
    # de importsleutel (cfi_…, in het token-bestand) IS de aanmelding. Na een import
    # geeft CF een run_id terug; met die id lezen we later terug wat CF automatisch
    # gefixt heeft, via GET op deze URL ({id} wordt ingevuld). Dezelfde sleutel.
    # WAAROM configureerbaar: dit endpoint wordt nog opgeleverd — laat leeg om het
    # terug-lezen uit te zetten (de hertest-lus werkt óók zonder, via zelf-herscan).
    # Auth-stijl: 'bearer' (Authorization: Bearer cfi_…) of 'apikey' (X-API-Key).
    # Publieke release (13-12): geen eigen adres meer als standaard; leeg = uit.
    CLUSTERFORGE_RUN_STATUS_URL = os.environ.get("CLUSTERFORGE_RUN_STATUS_URL", "")
    # Hoe de sleutel meegaat: 'bearer' (Authorization: Bearer) of 'apikey' (X-API-Key).
    CLUSTERFORGE_AUTH_STYLE = os.environ.get("CLUSTERFORGE_AUTH_STYLE", "bearer").strip().lower()
    # Inventaris-sync. CF levert de cluster-topologie op de IMPORT-ingang:
    # GET /api/import/v1/nodes, achter de cfi_-importsleutel die de orchestrator al
    # heeft. Zet deze URL om de doelen + doeltype + pentest/rollback eruit bij te
    # werken. WAAROM standaard LEEG: aanzetten is een bewuste stap. Leeg = sync uit.
    # Zie /mnt/project-files/clusterforge-integratie/integratie-ontwerp.md.
    CLUSTERFORGE_INVENTORY_URL = os.environ.get("CLUSTERFORGE_INVENTORY_URL", "")
    # Elke hoeveel minuten de inventaris automatisch syncen (0 = enkel via de knop).
    # WAAROM standaard 60: zonder klik werd er nooit gesynct (testronde 30/11).
    CF_SYNC_INTERVAL_MIN = _int("CF_SYNC_INTERVAL_MIN", "60")
    # SLA per ernst: open bevindingen zonder handmatige deadline krijgen
    # als termijn "eerst gezien + zoveel dagen". Formaat 'ERNST=dagen,...'; leeg = geen
    # SLA (enkel handmatige deadlines). INFO staat er bewust niet in.
    SLA_DAGEN = os.environ.get("SLA_DAGEN", "KRITIEK=7,HOOG=30,MIDDEL=90,LAAG=180")
    # Risico-acceptatie: zoveel dagen geldt een 'Geaccepteerd risico'
    # standaard, en langer mag niet. Daarna gaat de bevinding terug naar 'Te verifiëren'.
    RISICO_MAX_DAGEN = max(1, _int("RISICO_MAX_DAGEN", "365"))
    # Zoveel uur vóór het einde van het tijdvenster van de actieve opdracht
    # komt er één ntfy-melding (plus één als ze verlopen is maar nog actief staat).
    # 0 = enkel de "verlopen"-melding. Wordt elk uur nagekeken (risico-lus).
    OPDRACHT_WAARSCHUW_UUR = max(0, _int("OPDRACHT_WAARSCHUW_UUR", "24"))
    # Wekelijkse hardening-samenvatting: op dag WEEKOVERZICHT_DAG
    # (0 = maandag) vanaf WEEKOVERZICHT_UUR (tijdzone TIMEZONE). Enkel lezen en één
    # ntfy-melding (als ntfy aan staat), dus standaard aan.
    WEEKOVERZICHT_ENABLED = os.environ.get("WEEKOVERZICHT_ENABLED", "true").strip().lower() in ("1", "true", "ja", "aan")
    # Dag van het weekoverzicht: 0 = maandag ... 6 = zondag. Het gaat altijd over de laatste
    # volledige week, van maandag tot en met zondag.
    WEEKOVERZICHT_DAG = min(6, max(0, _int("WEEKOVERZICHT_DAG", "0")))
    # Uur (tijdzone TIMEZONE) vanaf wanneer het weekoverzicht gemaakt wordt.
    WEEKOVERZICHT_UUR = min(23, max(0, _int("WEEKOVERZICHT_UUR", "8")))
    # Ruwe run-output (*.log/*.xml in RESULTS_DIR) ouder dan zoveel dagen opruimen
    #. 0 = nooit. Runs met een open bevinding blijven altijd bewaard.
    RESULTS_BEWAAR_DAGEN = max(0, _int("RESULTS_BEWAAR_DAGEN", "180"))
    # Oude historiek in de database na zoveel dagen wissen (backend/bewaren.py). 0 = nooit,
    # zo blijft een bestaande installatie alles houden; minder dan 30 telt als 30.
    # Cycluslog, sync-log en lichte scans; de laatste per doel blijft.
    BEWAAR_LOGS_DAGEN = max(0, _int("BEWAAR_LOGS_DAGEN", "0"))
    # Waarnemingen per run en verschillen tussen runs, na zoveel dagen (0 = nooit).
    BEWAAR_VERGELIJK_DAGEN = max(0, _int("BEWAAR_VERGELIJK_DAGEN", "0"))
    # Runs zelf, na zoveel dagen (0 = nooit). De laatste geslaagde per doel en check blijft, en
    # elke run waar een bevinding, fix of lopende opdracht naar verwijst.
    BEWAAR_RUNS_DAGEN = max(0, _int("BEWAAR_RUNS_DAGEN", "0"))
    # Onder dit percentage vrije ruimte op de schijf van RESULTS_DIR meldt
    # /health "schijf": {"laag": true} en /metrics orch_schijf_laag 1. 0 = geen drempel.
    # WAAROM: /health is een SELECT 1 en bleef groen bij een volle schijf, terwijl
    # Postgres al niet meer kon schrijven (zie draaiboek §15).
    SCHIJF_MIN_VRIJ_PROCENT = max(0.0, min(100.0, _float("SCHIJF_MIN_VRIJ_PROCENT", "10")))
    # Boven zoveel bevindingen komen de PDF's NIET in het archief (de
    # HTML-rapporten wel). WAAROM: het archief wordt in de web-request gebouwd, en
    # WeasyPrint deed over twee PDF's van 10.000 bevindingen vele minuten. Een grote
    # PDF maak je apart via "Rapport" (achtergrondtaak). 0 = nooit een PDF erin.
    ARCHIEF_PDF_MAX_BEVINDINGEN = max(0, _int("ARCHIEF_PDF_MAX_BEVINDINGEN", "2000"))
    # OPTIONEEL apart leestoken. CF's inventaris zit op de import-ingang (cfi_), dus
    # standaard gebruikt de sync die importsleutel (CLUSTERFORGE_TOKEN_FILE) en is dit
    # niet nodig. Zet je dit tóch (bv. voor een latere /api/v1-route met een CF
    # read-api-token), dan stuurt de sync dit als 'Authorization: Bearer <token>'.
    # 600-bestand op de box, nooit in git/logs.
    CLUSTERFORGE_INVENTORY_TOKEN_FILE = os.environ.get(
        "CLUSTERFORGE_INVENTORY_TOKEN_FILE", "/app/config/clusterforge_inventory_token"
    )
    # Gestructureerde findings-push (nieuw, naast de nmap-XML). De orchestrator pusht
    # zijn eigen tracker-findings als JSON (met de CF-node-id), zodat CF per node/host
    # gericht kan patchen; de ruwe nmap-XML gaat als bijlage mee. CF-endpoint:
    # POST /api/import/v1/findings (cfi_). Leeg = findings-push uit; de nmap-XML-push
    # (CLUSTERFORGE_URL) blijft ongewijzigd werken.
    CLUSTERFORGE_FINDINGS_URL = os.environ.get("CLUSTERFORGE_FINDINGS_URL", "")

    # --- AI (fase 4: lokale Ollama vult per bevinding een oordeel + score in) ---
    # AI-oordeel via de lokale Ollama aan/uit.
    AI_ENABLED = _bool("AI_ENABLED", True)
    # Basis-URL van Ollama op de AI-box.
    OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://host.docker.internal:11434")
    # Standaard-modelnamen = de exacte Ollama-tags op de AI-box (zie 'ollama list').
    # Let op het dubbelpunt in de tag; een foute naam -> Ollama 404 -> geen oordeel.
    AI_MODEL_TRIAGE = os.environ.get("AI_MODEL_TRIAGE", "qwen3.5:9b")
    # Groter model voor diepere analyse (trager); exacte tag uit 'ollama list'.
    AI_MODEL_ANALYSE = os.environ.get("AI_MODEL_ANALYSE", "bonsai-2:27b")
    # Welk model het per-bevinding-oordeel geeft. Standaard het snelle triage-model;
    # zet op het analyse-model voor een diepere (tragere) beoordeling.
    AI_MODEL_OORDEEL = os.environ.get("AI_MODEL_OORDEEL", AI_MODEL_TRIAGE)
    AI_TIMEOUT = _int("AI_TIMEOUT", "120")  # read-timeout per Ollama-call
    # Korte connect-timeout: een onbereikbare Ollama (verkeerde binding/firewall)
    # faalt zo in seconden i.p.v. de volle AI_TIMEOUT af te wachten.
    AI_CONNECT_TIMEOUT = _int("AI_CONNECT_TIMEOUT", "5")
    # Periodieke, ONTKOPPELDE AI-sweep: elke N minuten de nog-niet-beoordeelde
    # bevindingen alsnog door Ollama halen, los van een aanval-run of de scheduler.
    # WAAROM: bevindingen die het aparte pentesting-project rechtstreeks in de DB
    # pusht krijgen zo hands-off een oordeel, ook als er geen aanval of cyclus
    # draait. 0 = UIT. Standaard 15 min (was 0/uit, op de box liep het veel te vaak
    # en overbelastte Ollama). Minimum 5 min wordt in ai.py afgedwongen.
    AI_SWEEP_INTERVAL_MIN = _int("AI_SWEEP_INTERVAL_MIN", "15")
    # Exponentiële backoff: na elke mislukte sweep verdubbelt de wachttijd tot de
    # volgende automatische poging (interval x2, x4, ...), maximaal dit aantal min.
    AI_SWEEP_BACKOFF_MAX_MIN = _int("AI_SWEEP_BACKOFF_MAX_MIN", "240")
    # Na zoveel mislukte sweeps OP RIJ pauzeert de automatische sweep volledig tot
    # 'Hervat' in de UI (of een herstart). WAAROM: nooit eindeloos blijven proberen.
    AI_SWEEP_MAX_FOUTEN = _int("AI_SWEEP_MAX_FOUTEN", "5")
    # Binnen één sweep: na zoveel per-bevinding-fouten op rij (time-out, HTTP 500)
    # stoppen i.p.v. de rest van de lijst er nog achteraan te jagen.
    AI_SWEEP_MAX_FOUTEN_PER_RONDE = _int("AI_SWEEP_MAX_FOUTEN_PER_RONDE", "3")

    # --- Scheduler (fase 5: autonome runs in het :45-:00-venster) ---
    # WAAROM standaard UIT: autonoom aanvallen is zwaar; de beheerder zet dit zelf aan.
    # Het uurschema is: 00-15 ai verslag, 20-40 media upscaling, 45-00 pentesting.
    # De scheduler start daarom ALLEEN in het pentest-venster (minuut 45-59).
    SCHEDULER_ENABLED = _bool("SCHEDULER_ENABLED", False)
    # Begin van het pentest-venster (minuut van het uur).
    SCHEDULER_WINDOW_START_MIN = _int("SCHEDULER_WINDOW_START_MIN", "45")
    # Einde van het venster (60 = :00); een lopende cyclus breekt hier af.
    SCHEDULER_WINDOW_END_MIN = _int("SCHEDULER_WINDOW_END_MIN", "60")
    # Laatste minuut waarop een AUTONOME cyclus nog mag BEGINNEN (standaard :50).
    # WAAROM: na een herstart om bv. :57 startte de lus meteen een 'inhaalcyclus'
    # (01:58 op 30/11) die tot ver na :00 doorliep, in het AI-verslag-slot.
    SCHEDULER_LAATSTE_START_MIN = _int("SCHEDULER_LAATSTE_START_MIN", "50")
    # Minder dan zoveel minuten over in het venster -> geen nieuwe run meer starten.
    SCHEDULER_MIN_REST_MIN = _int("SCHEDULER_MIN_REST_MIN", "3")
    # Mogen autonome runs OOK destructieve exploits draaien? Standaard nee: autonoom
    # draait dan enkel read-only recon. De snapshot-poort blijft sowieso afgedwongen;
    # dit is een extra rem zodat destructief-autonoom een bewuste keuze van de beheerder is.
    SCHEDULER_INCLUDE_DESTRUCTIVE = _bool("SCHEDULER_INCLUDE_DESTRUCTIVE", False)
    # Na een autonome cyclus de hertest-lus draaien (verdwenen bevinding = opgelost)?
    SCHEDULER_HERTEST = _bool("SCHEDULER_HERTEST", True)
    # Hoe vaak (seconden) de achtergrond-lus kijkt of het venster open is.
    # Minstens 5: met 0 controleerde de lus onafgebroken.
    SCHEDULER_POLL_SECONDS = max(5, _int("SCHEDULER_POLL_SECONDS", "60"))
    # VLAN-250-poort voor AUTONOOM destructief. WAAROM: autonoom (zonder dat een
    # mens meekijkt) mag een destructieve exploit ALLEEN los op een wegwerp-kloon in
    # het wegwerp-VLAN. Bovenop de bestaande poorten in de runner (wegwerp-doeltype +
    # pentest_allowed + snapshot) eist de scheduler dat het doel-IP óók binnen een van
    # deze subnetten valt. Fail-safe: valt het IP buiten dit bereik, dan draait
    # autonoom hooguit read-only recon op dat doel, nooit iets destructiefs — ook niet
    # als het per ongeluk als wegwerp + pentest_allowed gemarkeerd staat. Productie-
    # nodes en 'unknown' vallen hier dus buiten.
    # Een subnet breder dan één VLAN (IPv4 kleiner dan /24, IPv6 kleiner
    # dan /64) of met een SCOPE_NEVER_TOUCH-adres wordt genegeerd (met een foutmelding).
    # Publieke release (13-12): standaard LEEG = nooit autonoom destructief (fail-safe);
    # zet je wegwerp-VLAN expliciet in config.env (bv. "10.0.250.0/24").
    SCHEDULER_DESTRUCTIVE_SUBNETS = os.environ.get("SCHEDULER_DESTRUCTIVE_SUBNETS", "").split()
    # Kill-switch: pad naar een sentinel-bestand. Bestaat dit bestand, dan STOPT de
    # scheduler per direct — hij start geen nieuwe cyclus en een lopende cyclus breekt
    # af vóór de volgende run. WAAROM een bestand: zo kan de beheerder de autonome aanvallen
    # ogenblikkelijk stilleggen met één commando op de box ('touch <pad>'), zonder de
    # web-UI of een herstart nodig te hebben — werkt zelfs als de DB of UI vastzit.
    # Het ./config-volume is read-only in de container, dus de UI-knop zet de kill-
    # switch via de DB (scheduler_control); dit bestand is het losse, hands-on pad.
    # Beide worden gecontroleerd: één van de twee actief = scheduler ligt stil.
    SCHEDULER_KILLSWITCH_FILE = os.environ.get(
        "SCHEDULER_KILLSWITCH_FILE", "/app/config/SCHEDULER_STOP"
    )

    # --- Login op het dashboard via Authentik (OIDC en/of forward-auth) ---
    # AUTH_ENABLED heeft drie standen (zie auth.py):
    #   auto  (STANDAARD, ook als de sleutel ontbreekt): login is verplicht. Is de
    #         Authentik-config compleet, dan log je in. Is ze NIET compleet, dan is
    #         het dashboard VERGRENDELD: kijken mag, niets wijzigen. STOP blijft werken.
    #   true  : login verplicht; onvolledige config = alles dicht (503), behalve STOP.
    #   false : GEEN login, iedereen op het LAN mag alles (enkel als noodklep).
    # WAAROM auto als standaard: tot 30/11 stond de standaard op 'uit' en kon
    # iedereen op het LAN 'Cyclus nu draaien', triage of de kill-switch bedienen.
    # Volledig dichtzetten bij een onvolledige config zou ook STOP blokkeren; de
    # vergrendeling houdt het dashboard leesbaar en de noodrem bruikbaar.
    _auth_ruw = os.environ.get("AUTH_ENABLED", "auto").strip().lower()
    AUTH_MODUS = ("uit" if _auth_ruw in ("0", "false", "nee", "no", "n", "uit", "off")
                  else "aan" if _auth_ruw in ("1", "true", "ja", "yes", "y", "aan", "on")
                  else "auto")
    # True = de login-logica draait (auto of aan). Bestaande code blijft hierop testen.
    AUTH_ENABLED = AUTH_MODUS != "uit"
    # Forward-auth: een reverse proxy (NPM + Authentik-outpost) logt in en geeft de
    # gebruikersnaam door in een header. ENKEL vertrouwd als de request rechtstreeks
    # van één van deze IP's/subnetten komt (komma-gescheiden), anders kan elke client
    # die header zelf zetten. Leeg = forward-auth uit.
    AUTH_PROXY_IPS = [
        p.strip() for p in os.environ.get("AUTH_PROXY_IPS", "").split(",") if p.strip()
    ]
    # Reverse proxy('s) waarvan het doorgestuurde client-adres (X-Forwarded-For) vertrouwd
    # wordt, komma-gescheiden IP's/subnetten. Dat adres telt voor de rem op aanmelden en
    # staat in het actielogboek. AUTH_PROXY_IPS telt vanzelf mee. Van elk ander adres
    # wordt de header genegeerd. Geeft geen login-rechten (dat doet enkel AUTH_PROXY_IPS).
    WEB_PROXY_IPS = [
        p.strip() for p in os.environ.get("WEB_PROXY_IPS", "").split(",") if p.strip()
    ]
    # Forward-auth: header met de gebruikersnaam (enkel vertrouwd van AUTH_PROXY_IPS).
    AUTH_PROXY_USER_HEADER = os.environ.get("AUTH_PROXY_USER_HEADER", "X-authentik-username").strip().lower()
    # Forward-auth: header met de groepen ('a|b|c').
    AUTH_PROXY_GROUPS_HEADER = os.environ.get("AUTH_PROXY_GROUPS_HEADER", "X-authentik-groups").strip().lower()
    # Forward-auth: header met het e-mailadres.
    AUTH_PROXY_EMAIL_HEADER = os.environ.get("AUTH_PROXY_EMAIL_HEADER", "X-authentik-email").strip().lower()
    # Issuer-URL van de Authentik-provider, bv.
    # https://auth.voorbeeld.lan/application/o/pentest-orchestrator/
    AUTH_OIDC_ISSUER = os.environ.get("AUTH_OIDC_ISSUER", "").strip()
    # Client-ID van de OAuth2-provider in Authentik.
    AUTH_OIDC_CLIENT_ID = os.environ.get("AUTH_OIDC_CLIENT_ID", "").strip()
    # Client-secret in een 600-bestand, nooit in config.env of git.
    AUTH_OIDC_CLIENT_SECRET_FILE = os.environ.get(
        "AUTH_OIDC_CLIENT_SECRET_FILE", "/app/config/authentik_client_secret"
    )
    # Volledige callback-URL zoals de BROWSER het dashboard ziet, bv.
    # http://10.0.0.5:8090/auth/callback. Moet exact in Authentik als
    # 'Redirect URI' staan. Vast in de config (niet uit de Host-header afgeleid).
    AUTH_REDIRECT_URL = os.environ.get("AUTH_REDIRECT_URL", "").strip()
    # Gevraagde OIDC-scopes; voeg 'groups' toe als Authentik de groepen enkel zo meegeeft.
    AUTH_OIDC_SCOPES = os.environ.get("AUTH_OIDC_SCOPES", "openid profile email")
    # TLS naar Authentik: true | false | pad naar eigen CA (zoals PROXMOX_VERIFY_TLS).
    AUTH_OIDC_VERIFY_TLS = _tls_verify("AUTH_OIDC_VERIFY_TLS")
    # Time-out per HTTP-call naar Authentik (s).
    AUTH_OIDC_TIMEOUT = _int("AUTH_OIDC_TIMEOUT", "10")
    # Optionele extra poort bovenop de Authentik-policy: enkel leden van één van
    # deze groepen (komma-gescheiden) mogen binnen. Leeg = wie Authentik doorlaat.
    AUTH_ALLOWED_GROUPS = [
        g.strip() for g in os.environ.get("AUTH_ALLOWED_GROUPS", "").split(",") if g.strip()
    ]
    # ROLLEN: leeg = elke ingelogde gebruiker mag alles (zoals voorheen). Gevuld =
    # enkel leden van één van deze groepen mogen iets WIJZIGEN (POST/PUT/PATCH/
    # DELETE); de anderen kijken alleen-lezen mee (bv. een klant of collega die het
    # dashboard en rapport mag zien). WAAROM: least privilege bij echte opdrachten.
    # De STOP-knop (kill-switch AAN) blijft voor iedereen: stilleggen mag altijd.
    AUTH_BEHEER_GROUPS = [
        g.strip() for g in os.environ.get("AUTH_BEHEER_GROUPS", "").split(",") if g.strip()
    ]
    # Git-commit van de draaiende image (build-arg GIT_COMMIT, zie Dockerfile).
    ORCH_VERSIE = os.environ.get("ORCH_VERSIE", "onbekend").strip() or "onbekend"
    # ---- Webbeveiliging (zie backend/webbeveiliging.py) ----
    # Wijzigende requests (POST/...) van een ANDERE website weigeren (CSRF).
    # WAAROM standaard aan: met AUTH_ENABLED=false is er geen cookie en dus geen
    # SameSite-bescherming; elke webpagina kon anders een aanval laten starten.
    # Enkel uitzetten als een vreemde reverse proxy de Host-header herschrijft.
    WEB_CSRF_CHECK = _bool_veilig("WEB_CSRF_CHECK", True)   # PT-10: typfout = niet starten
    # Grootste request-body (bytes) die de webserver aanneemt. Groter =
    # 413 vóór er iets geparst of op schijf gezet wordt. WAAROM: Starlette zet een
    # upload eerst volledig in een tijdelijk bestand; zonder grens vult één upload
    # (bewust of per ongeluk) de schijf van de box. De grootste echte upload is een
    # toestemmingsdocument van max. 20 MB; 25 MB laat daar ruimte voor.
    WEB_MAX_BODY_BYTES = _int("WEB_MAX_BODY_BYTES", str(25 * 1024 * 1024))
    # Extra adressen waarvan het dashboard gebruikt wordt (komma-gescheiden, bv.
    # "https://pentest.thuis.lan"). Host-header en AUTH_REDIRECT_URL tellen al mee.
    WEB_TOEGELATEN_ORIGINS = [
        o.strip() for o in os.environ.get("WEB_TOEGELATEN_ORIGINS", "").split(",") if o.strip()
    ]
    # Deep scan 20-12 (DNS rebinding): extra host names under which the dashboard is
    # opened (comma-separated, e.g. "pentest.example.org,*.lab.example.org"). IP
    # addresses, localhost, single-label names and private suffixes (.lan, .local,
    # .home.arpa, .internal, ...) always work, and so do the hosts of
    # AUTH_REDIRECT_URL, ORCHESTRATOR_UI_URL and WEB_TOEGELATEN_ORIGINS. Any other
    # name gets HTTP 421. "*" switches the check off (not recommended).
    WEB_TOEGELATEN_HOSTS = [
        h.strip().lower() for h in os.environ.get("WEB_TOEGELATEN_HOSTS", "").split(",") if h.strip()
    ]
    # Sleutel die de sessie-cookie ondertekent (600-bestand, min. 32 tekens).
    # Ontbreekt hij, dan een tijdelijke sleutel per herstart (opnieuw inloggen).
    AUTH_SESSION_SECRET_FILE = os.environ.get(
        "AUTH_SESSION_SECRET_FILE", "/app/config/session_secret"
    )
    # Maximale duur van één login (uren), ongeacht activiteit.
    AUTH_SESSION_MAX_UUR = _int("AUTH_SESSION_MAX_UUR", "12")
    # Lokale login: na zoveel mislukte pogingen op rij (fout wachtwoord
    # of foute MFA-code) gaat het account tijdelijk op slot.
    LOKAAL_SLOT_POGINGEN = max(1, _int("LOKAAL_SLOT_POGINGEN", "5"))
    # Hoe lang dat slot duurt (minuten). Een beheerder kan het meteen opheffen met
    # 'python -m backend.lokale_accounts password <naam>'.
    LOKAAL_SLOT_MIN = max(1, _int("LOKAAL_SLOT_MIN", "15"))
    # Lokale aanmeldpogingen per client-adres binnen LOKAAL_SLOT_MIN minuten (lopende
    # pogingen tellen mee, een geslaagde login niet). Daarna antwoordt de loginpagina dat
    # adres met HTTP 429, zonder het wachtwoord te controleren.
    LOKAAL_IP_POGINGEN = max(1, _int("LOKAAL_IP_POGINGEN", "10"))
    # Hoeveel wachtwoordcontroles tegelijk mogen rekenen (elk ~32 MB geheugen en ~0,1 s
    # CPU). Meer gelijktijdige aanmeldingen wachten even of krijgen "probeer opnieuw".
    LOKAAL_MAX_HASHES = max(1, _int("LOKAAL_MAX_HASHES", "2"))
    # Cookie enkel over HTTPS sturen. Zet op true zodra het dashboard achter HTTPS
    # (bv. de reverse proxy) staat; op plain http :8090 moet dit false blijven.
    # True zet ook de HSTS-header aan (zie webbeveiliging.py).
    # Niet ingevuld = true als AUTH_REDIRECT_URL met https:// begint.
    # WAAROM: dan staat het dashboard al achter HTTPS (de login landt daar), en een
    # vergeten instelling liet de sessiecookie anders ook over plain http meegaan.
    # Leeg ('AUTH_COOKIE_SECURE=' in config.env) telt als niet ingevuld.
    AUTH_COOKIE_SECURE = (_bool("AUTH_COOKIE_SECURE", False)
                          if os.environ.get("AUTH_COOKIE_SECURE", "").strip()
                          else AUTH_REDIRECT_URL.lower().startswith("https://"))
    # --- Meldingen via ntfy (ntfy.py; gebruikt door rundiff, weekoverzicht, opdrachtwacht) ---
    # WAT: centrale ntfy-server van ClusterForge (bv. 10.0.0.20),
    #      topic 'pentest'. Er wordt ALLEEN gemeld als een run iets veranderde (nieuw /
    #      weg / erger), nooit 'niets veranderd'.
    # WAAROM token = de schakelaar: de server staat op deny-all. Zonder NTFY_TOKEN (of
    #      tokenbestand) sturen we niets; zo blijft 'leeg = uit' gelden ondanks de
    #      standaard-URL en -topic (handleiding ntfy 8/12/2026).
    # NTFY_URL   : basis-URL van de ntfy-server (liefst een intern adres, zodat melden
    #              blijft werken als de reverse proxy plat ligt). Leeg = meldingen uit.
    #              Publieke release (13-12): geen eigen adres meer als standaard.
    NTFY_URL = os.environ.get("NTFY_URL", "").strip()
    # Het ntfy-topic (token van app-pentest mag enkel 'pentest' en 'pentest-*'). Leeg = standaard.
    NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "pentest").strip() or "pentest"
    # Schrijftoken (tk_...) zoals ClusterForge het in de omgeving zet. GEHEIM: nooit in
    # git, chat of logs. Gaat voor op NTFY_TOKEN_FILE. Leeg + geen bestand = meldingen uit.
    NTFY_TOKEN = os.environ.get("NTFY_TOKEN", "").strip()
    # Alternatief: het token in een 600-bestand op de box (orchestrator loopt niet via
    # CF: de beheerder haalt het token met 'ntfy-token tonen' en zet het in dit bestand).
    NTFY_TOKEN_FILE = os.environ.get("NTFY_TOKEN_FILE", "/app/config/ntfy_token")
    # Time-out per ntfy-melding (s). Hooguit 5 (handleiding): langer wordt afgekapt.
    NTFY_TIMEOUT = _int("NTFY_TIMEOUT", "5")
    NTFY_VERIFY_TLS = _tls_verify("NTFY_VERIFY_TLS")  # True | False | pad-naar-CA-bundle
    # Ondergrens: verschillen onder deze severity tellen niet mee voor de melding
    # (ze worden wél bewaard in run_diffs). KRITIEK|HOOG|MIDDEL|LAAG|INFO.
    # Standaard INFO = elk verschil telt; de prioriteit (hieronder) houdt de ruis weg.
    NTFY_MIN_SEVERITY = os.environ.get("NTFY_MIN_SEVERITY", "INFO").strip().upper()
    # Minimale ntfy-prioriteit (1=min .. 5=urgent) om een melding echt te versturen.
    # Standaard 3: meldingen met prioriteit low/min (enkel LAAG/INFO-verschillen) gaan
    # niet los naar de gsm; ze staan wel in run_diffs en het weekoverzicht.
    NTFY_MIN_PRIORITEIT = _int("NTFY_MIN_PRIORITEIT", "3")
    # Hetzelfde probleem hooguit één keer per zoveel minuten melden (ontdubbelen).
    NTFY_DEDUP_MIN = _int("NTFY_DEDUP_MIN", "60")
    # Basis-URL van deze UI voor de klik-link in een melding (bv. https://pentest.lan).
    # Leeg = afgeleid uit AUTH_REDIRECT_URL; is ook die leeg, dan geen klik-link.
    ORCHESTRATOR_UI_URL = os.environ.get("ORCHESTRATOR_UI_URL", "").strip()
    # IP('s) waarmee de box naar de doelen verbindt (komma-gescheiden), enkel om te tonen in het whitelist-advies (CrowdSec/fail2ban) vóór een zware of diepe run. Leeg = algemene tekst.
    ORCHESTRATOR_BRON_IP = os.environ.get("ORCHESTRATOR_BRON_IP", "").strip()

    # --- Web-pentestmodule eigen servers (backend/webpentest.py, 13-12) ---
    # WAAROM: De beheerder test zijn eigen webapps (media, Vault-X, homepage, cssthema) vóór
    # ze via Cloudflare online gaan. Dat werkt op URL/hostnaam, niet op een doel-IP,
    # dus heeft het een EIGEN allowlist naast SCOPE_ALLOWED_SUBNETS. Fail-safe: wat
    # niet op de lijst staat wordt geweigerd, en SCOPE_NEVER_TOUCH + de AI-box winnen altijd.
    # Toegelaten domeinen (komma-gescheiden): 'example.com' = exact, '*.example.com' = elk
    # subdomein. Standaard leeg = geen enkel web-doel toegelaten (fail-safe).
    WEBPENTEST_ALLOWLIST = [
        s.strip().lower().rstrip(".") for s in
        os.environ.get("WEBPENTEST_ALLOWLIST", "").split(",") if s.strip()
    ]
    # Eigen LAN-VIP's/subnetten (komma-gescheiden IP of CIDR) die als web-doel mogen. Leeg = geen enkel IP-doel en geen privé-DNS-antwoord buiten deze lijst.
    WEBPENTEST_LAN_VIPS = [
        s.strip() for s in os.environ.get("WEBPENTEST_LAN_VIPS", "").split(",") if s.strip()
    ]
    # Maximaal aantal HTTP-verzoeken per web-pentest (vangnet tegen een op hol geslagen run).
    WEBPENTEST_MAX_VERZOEKEN = max(10, _int("WEBPENTEST_MAX_VERZOEKEN", "400"))
    # Time-out per HTTP-verzoek in seconden.
    WEBPENTEST_TIMEOUT = max(2, _int("WEBPENTEST_TIMEOUT", "10"))
    # Pauze tussen twee verzoeken in milliseconden (licht voor de eigen server, ook in productie).
    WEBPENTEST_PAUZE_MS = max(0, _int("WEBPENTEST_PAUZE_MS", "150"))
    # --- Versleutelde auditgeheimen (backend/geheimkluis.py, logreview 13-12) ---
    # WAAROM: tokens/wachtwoorden van de read-only auditaccounts "versleuteld
    # bewaren, nooit loggen, alleen laatste 4 tekens tonen". De sleutel staat apart van
    # de results-map, zodat een back-up of kopie van results/ alleen niets ontsleutelt.
    # Pad naar de 32-byte sleutel (hex of base64, 600). Ontbreekt hij: automatische sleutel in RESULTS_DIR/sleutel/ + waarschuwing.
    GEHEIM_SLEUTEL_FILE = os.environ.get("GEHEIM_SLEUTEL_FILE", "/app/config/geheim_sleutel")
    # Map waarin de app zelf haar sleutels bewaart (geheimkluis en sessie) als er geen sleutelbestand is ingesteld. Kies een map buiten RESULTS_DIR, zodat een back-up van de resultaten de sleutels niet bevat. Leeg = RESULTS_DIR/sleutel (zoals vroeger). Bestaande sleutels worden bij de start overgenomen.
    SLEUTEL_DIR = os.environ.get("SLEUTEL_DIR", "").strip()
    # --- Profiel "diep (niet-destructief)" van de web-pentest (backend/scanner.py, 13-12) ---
    # WAAROM: De beheerder wil dieper scannen (nmap -p-, testssl, nuclei, ZAP
    # baseline) zonder Kali-image en zonder iets kapot te maken. De tools draaien in een
    # eigen lichte scannercontainer en een ZAP-container (docker-compose.yml). Enkel
    # handmatig met extra bevestiging; nooit autonoom.
    # Naam van de container met nmap, testssl.sh en nuclei.
    SCANNER_CONTAINER = os.environ.get("SCANNER_CONTAINER", "pentest-scanner")
    # Naam van de container met OWASP ZAP (enkel de passieve baseline-scan).
    ZAP_CONTAINER = os.environ.get("ZAP_CONTAINER", "pentest-zap")
    # Welke tools het diepe profiel draait (komma-gescheiden): nmap, testssl, nuclei, zap, dns (SPF/DMARC/CAA/DNSSEC via dig), whatweb (technologie en versies).
    DIEP_TOOLS = [
        s.strip().lower() for s in os.environ.get("DIEP_TOOLS", "nmap,testssl,nuclei,zap,dns,whatweb").split(",")
        if s.strip()
    ]
    # Maximale duur per tool in minuten (daarna stopt 'timeout' de tool).
    DIEP_TIMEOUT_MIN = max(1, _int("DIEP_TIMEOUT_MIN", "20"))
    # nmap: maximaal aantal pakketten per seconde voor de scan van alle TCP-poorten.
    DIEP_NMAP_RATE = max(10, _int("DIEP_NMAP_RATE", "200"))
    # nuclei: maximaal aantal verzoeken per seconde naar het doel.
    DIEP_NUCLEI_RATE = max(1, _int("DIEP_NUCLEI_RATE", "10"))
    # nuclei: template-tags die mogen (komma-gescheiden). Aanvallende tags (intrusive, dos, fuzz, bruteforce, default-login, rce, sqli, xss, lfi, ssrf, oast, ...) blijven altijd uitgesloten.
    DIEP_NUCLEI_TAGS = os.environ.get(
        "DIEP_NUCLEI_TAGS", "tech,misconfig,exposure,ssl,tls,panel,config,disclosure,headers,cors,takeover")
    # ZAP baseline: hoeveel minuten de spider hooguit rondkijkt.
    DIEP_ZAP_MINUTEN = max(1, _int("DIEP_ZAP_MINUTEN", "2"))
    # Geheugen (MB) voor Java in de ZAP-container. Hou het ruim onder ZAP_MEM_LIMIT (.env): zonder vaste waarde neemt ZAP een kwart van het geheugen van de host en kan het de containergrens raken.
    DIEP_ZAP_GEHEUGEN_MB = max(512, _int("DIEP_ZAP_GEHEUGEN_MB", "1024"))
    # --- Database-pentestmodule eigen clusters (backend/dbpentest.py, 13-12) ---
    # WAAROM: De beheerder controleert zijn eigen PostgreSQL- (Patroni) en MariaDB-clusters
    # (Galera): auth, pg_hba/bind, TLS, rechten, versies, replicatiepoorten en
    # back-up-exposure. Eigen allowlist, fail-safe leeg: zonder lijst geen enkel doel.
    # SCOPE_NEVER_TOUCH en de AI-box winnen altijd (hard in backend/dbscope.py).
    # Toegelaten DB-hosts (komma-gescheiden IP of CIDR, enkel privé-adressen). Leeg = alles geweigerd.
    DBPENTEST_ALLOWLIST = [
        s.strip() for s in os.environ.get("DBPENTEST_ALLOWLIST", "").split(",") if s.strip()
    ]
    # Time-out per verbinding/verzoek in seconden.
    DBPENTEST_TIMEOUT = max(2, _int("DBPENTEST_TIMEOUT", "6"))
    # TLS voor de PostgreSQL-auditlogin (psycopg sslmode): require (standaard: enkel versleuteld), verify-ca/verify-full (ook het certificaat controleren) of prefer (ook zonder TLS; het auditwachtwoord kan dan leesbaar over het netwerk).
    DBPENTEST_PG_SSLMODE = os.environ.get("DBPENTEST_PG_SSLMODE", "require").strip() or "require"
    # Pauze tussen twee verbindingen in milliseconden (spaart de clusters, ook in productie).
    DBPENTEST_PAUZE_MS = max(0, _int("DBPENTEST_PAUZE_MS", "200"))
    # Maximaal aantal verbindingen per run (vangnet; MariaDB blokkeert een host na max_connect_errors).
    DBPENTEST_MAX_VERBINDINGEN = max(20, _int("DBPENTEST_MAX_VERBINDINGEN", "250"))
    # --- Code-scan module (backend/codescan.py, 20-12) ---
    # WHY: run the public security scanners (Semgrep, gitleaks, Trivy, Grype, pip-audit,
    # npm audit, govulncheck, OpenSSF Scorecard) against our OWN repositories and
    # container images and bundle the results per project. These scans read a git clone
    # and query registries/advisory databases; they never connect to a server of ours.
    # Name of the container with the code scanners (Dockerfile.codescan).
    CODESCAN_CONTAINER = os.environ.get("CODESCAN_CONTAINER", "pentest-codescan")
    # Which scanners a code-scan run uses (comma-separated): gitleaks, semgrep, trivy, grype, pip-audit, npm-audit, govulncheck, scorecard.
    CODESCAN_TOOLS = [
        s.strip().lower() for s in os.environ.get(
            "CODESCAN_TOOLS", "gitleaks,semgrep,trivy,grype,pip-audit,npm-audit,govulncheck,scorecard").split(",")
        if s.strip()
    ]
    # GitHub owners (users/organisations, comma-separated) whose repositories may be scanned. Any other repository is refused.
    CODESCAN_EIGENAARS = [
        s.strip().lower() for s in os.environ.get("CODESCAN_EIGENAARS", "jbogaert-labs").split(",") if s.strip()
    ]
    # Image prefixes (comma-separated) that may be scanned, e.g. ghcr.io/<owner>/. Any other image is refused.
    CODESCAN_IMAGE_PREFIXEN = [
        s.strip().lower() for s in os.environ.get("CODESCAN_IMAGE_PREFIXEN", "ghcr.io/jbogaert-labs/").split(",")
        if s.strip()
    ]
    # Repository of this platform itself, scanned as project 'pentest' (empty = leave the platform out).
    CODESCAN_PLATFORM_REPO = os.environ.get("CODESCAN_PLATFORM_REPO", "https://github.com/jbogaert-labs/labstrike").strip()
    # Published images of this platform (comma-separated), scanned with project 'pentest'.
    CODESCAN_PLATFORM_IMAGES = [
        s.strip() for s in os.environ.get(
            "CODESCAN_PLATFORM_IMAGES",
            "ghcr.io/jbogaert-labs/pentest-orchestrator:latest,ghcr.io/jbogaert-labs/pentest-db:latest,"
            "ghcr.io/jbogaert-labs/pentest-scanner:latest").split(",")
        if s.strip()
    ]
    # Maximum duration per scanner in minutes (then 'timeout' stops it).
    CODESCAN_TIMEOUT_MIN = max(1, _int("CODESCAN_TIMEOUT_MIN", "20"))
    # Semgrep rule set (registry name such as p/default, or a path inside the container). Fetched from semgrep.dev at scan time.
    CODESCAN_SEMGREP_CONFIG = os.environ.get("CODESCAN_SEMGREP_CONFIG", "p/default").strip() or "p/default"
    # Git history depth of the clone; 0 = full history (gitleaks then checks every commit).
    CODESCAN_GIT_DIEPTE = max(0, _int("CODESCAN_GIT_DIEPTE", "0"))
    # File (mode 600) with a read-only GitHub token: needed for OpenSSF Scorecard and for cloning private repositories. Empty = Scorecard is skipped.
    CODESCAN_GITHUB_TOKEN_FILE = os.environ.get("CODESCAN_GITHUB_TOKEN_FILE", "").strip()
    # --- Infra-pentestmodules (backend/infrakern.py + backend/infra_*.py, 13-12) ---
    # WAAROM: je eigen infrastructuur (segmentatie, Docker, SSH, Proxmox, Authentik,
    # NPM) controleren met dezelfde regels als de web- en databasemodule. Elke module
    # heeft een EIGEN allowlist, standaard leeg = niets toegelaten; enkel privé-IP's,
    # SCOPE_NEVER_TOUCH en de AI-box winnen altijd.
    # Time-out per verbinding/verzoek in seconden (alle infra-modules).
    INFRA_TIMEOUT = max(2, _int("INFRA_TIMEOUT", "5"))
    # De NPM-login (e-mail:wachtwoord) mag over gewoon http naar de beheerpoort (NPM :81 is standaard http). Standaard uit: dan slaat de NPM-module de API-checks met login over.
    INFRA_NPM_HTTP_LOGIN = _bool("INFRA_NPM_HTTP_LOGIN", False)
    # Pauze tussen twee verbindingen in milliseconden (spaart de eigen hosts en firewall).
    INFRA_PAUZE_MS = max(0, _int("INFRA_PAUZE_MS", "50"))
    # Maximaal aantal verbindingen per infra-run (vangnet).
    INFRA_MAX_VERBINDINGEN = max(20, _int("INFRA_MAX_VERBINDINGEN", "2000"))
    # Netwerksegmentatie: proefhosts die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets.
    SEGMENT_ALLOWLIST = [
        s.strip() for s in os.environ.get("SEGMENT_ALLOWLIST", "").split(",") if s.strip()
    ]
    # Docker/containers: Docker-hosts die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets.
    DOCKER_ALLOWLIST = [
        s.strip() for s in os.environ.get("DOCKER_ALLOWLIST", "").split(",") if s.strip()
    ]
    # SSH/hosts: Linux-hosts die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets.
    SSH_ALLOWLIST = [
        s.strip() for s in os.environ.get("SSH_ALLOWLIST", "").split(",") if s.strip()
    ]
    # Proxmox-API: Proxmox VE-nodes die getest mogen worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets.
    PROXMOX_ALLOWLIST = [
        s.strip() for s in os.environ.get("PROXMOX_ALLOWLIST", "").split(",") if s.strip()
    ]
    # Authentik/SSO: IP van Authentik of de proxy ervoor (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets.
    AUTHENTIK_ALLOWLIST = [
        s.strip() for s in os.environ.get("AUTHENTIK_ALLOWLIST", "").split(",") if s.strip()
    ]
    # NPM/TLS: Nginx Proxy Manager-server (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets.
    NPM_ALLOWLIST = [
        s.strip() for s in os.environ.get("NPM_ALLOWLIST", "").split(",") if s.strip()
    ]
    # --- Verkeer (Wireshark): passieve verkeersanalyse (backend/infra_verkeer.py, 18-12) ---
    # WAAROM: De beheerder wil een Wireshark-plugin met eigen container en pentest-scans
    # rond verkeer. De module VANGT enkel (dumpcap, niets versturen) in de container
    # pentest-wireshark en ontleedt met wireshark/pentest.lua. Eigen allowlist, standaard
    # leeg = niets; de vangst blijft op de tmpfs van de container en wordt altijd gewist.
    # Verkeer (Wireshark): hosts waarvan het verkeer gevangen mag worden (komma-gescheiden IP/CIDR, enkel privé). Leeg = niets.
    VERKEER_ALLOWLIST = [
        s.strip() for s in os.environ.get("VERKEER_ALLOWLIST", "").split(",") if s.strip()
    ]
    # Naam van de container met dumpcap/tshark en de Wireshark-plugin.
    VERKEER_CONTAINER = os.environ.get("VERKEER_CONTAINER", "pentest-wireshark")
    # Standaard netwerkinterface om op te luisteren ('any' = alle; bv. de mirror-/SPAN-poort). Per doel te overschrijven.
    VERKEER_INTERFACE = os.environ.get("VERKEER_INTERFACE", "any")
    # Hoe lang het lichte profiel luistert, in seconden (10-900).
    VERKEER_DUUR_SEC = min(900, max(10, _int("VERKEER_DUUR_SEC", "60")))
    # Hoe lang het zware profiel luistert, in seconden (10-3600).
    VERKEER_DUUR_ZWAAR_SEC = min(3600, max(10, _int("VERKEER_DUUR_ZWAAR_SEC", "600")))
    # Maximaal aantal pakketten per vangst (daarna stopt dumpcap).
    VERKEER_MAX_PAKKETTEN = min(5_000_000, max(1000, _int("VERKEER_MAX_PAKKETTEN", "200000")))
    # Maximale grootte van een vangst in MB (de tmpfs in docker-compose.yml is 256 MB).
    VERKEER_MAX_MB = min(200, max(1, _int("VERKEER_MAX_MB", "100")))
    # Bytes per pakket die bewaard worden (snaplen): genoeg voor logins en handshakes, niet voor hele bestanden.
    VERKEER_SNAPLEN = min(65535, max(256, _int("VERKEER_SNAPLEN", "2048")))
    # --- Autonome lichte scans (backend/lichtescans.py, 13-12) ---
    # WAAROM: De beheerder wil dat de box de lichte, read-only profielen van de web-
    # en infra-modules zelf draait, zonder dashboardlogin of Kali-pc. Enkel
    # het LICHTE profiel, enkel op doelen die de beheerder zelf opsloeg (web: web_url uit het
    # manifest; infra: opgeslagen doelen) en altijd langs dezelfde scope-poort. Zwaar
    # of destructief gebeurt nooit autonoom. Allowlists standaard leeg = niets te doen.
    LICHTE_SCANS_ENABLED = _bool("LICHTE_SCANS_ENABLED", True)
    # Ritme in uren: elk doel krijgt hooguit één geslaagde autonome lichte scan per periode (168 = wekelijks).
    LICHTE_SCANS_INTERVAL_UUR = max(1, _int("LICHTE_SCANS_INTERVAL_UUR", "168"))
    # Na een mislukte of geweigerde scan zoveel uren wachten voor een nieuwe poging (spaart doel en meldingen).
    LICHTE_SCANS_HERPROBEER_UUR = max(1, _int("LICHTE_SCANS_HERPROBEER_UUR", "24"))
    # Vensters (minuut van het uur, begin-einde, komma-gescheiden) waarin autonome lichte scans mogen lopen.
    # Standaard het pentestvenster van het uurschema (45-60 = :45-:00); ongeldig = dicht.
    LICHTE_SCANS_VENSTERS = os.environ.get("LICHTE_SCANS_VENSTERS", "45-60")
    # Minder dan zoveel minuten over in het venster: geen nieuwe lichte scan meer starten.
    LICHTE_SCANS_MIN_REST_MIN = max(1, _int("LICHTE_SCANS_MIN_REST_MIN", "5"))
    # Extra web-doelen voor de lichte scans buiten het manifest (komma-gescheiden URL's, bv. de ntfy-server). Scope-poort (WEBPENTEST_ALLOWLIST/LAN_VIPS) geldt gewoon.
    LICHTE_SCANS_EXTRA_WEB = [
        s.strip() for s in os.environ.get("LICHTE_SCANS_EXTRA_WEB", "").split(",") if s.strip()
    ]
    # Welke modules autonoom mogen (komma-gescheiden): web, segmentatie, docker, ssh, proxmox, authentik, npm, verkeer.
    LICHTE_SCANS_MODULES = [
        s.strip().lower() for s in os.environ.get(
            "LICHTE_SCANS_MODULES", "web,segmentatie,docker,ssh,proxmox,authentik,npm,verkeer").split(",")
        if s.strip()
    ]

    # --- CVE- en EPSS-verrijking (backend/cve.py) ---
    # WAAROM: nmap -sV ziet softwareversies; met de publieke NVD-CVE-lijst en de
    # FIRST-EPSS-kans zie je welke versie echt urgent is. Draait in een eigen
    # achtergrond-thread, los van de runs: een NVD/FIRST-storing blokkeert nooit
    # een aanval of scan. Naar buiten gaat ENKEL product/versie (als CPE) en CVE-id's.
    CVE_ENRICH_ENABLED = _bool("CVE_ENRICH_ENABLED", True)
    # Hoe vaak de achtergrond-thread nieuwe/verouderde CPE's opzoekt (min). 0 = uit.
    CVE_ENRICH_INTERVAL_MIN = _int("CVE_ENRICH_INTERVAL_MIN", "60")
    # Hoe lang een NVD-resultaat per CPE geldig blijft voor we het opnieuw vragen.
    CVE_CACHE_TTL_UUR = _int("CVE_CACHE_TTL_UUR", "72")
    # EPSS wordt dagelijks herberekend door FIRST -> standaard dagelijks verversen.
    EPSS_CACHE_TTL_UUR = _int("EPSS_CACHE_TTL_UUR", "24")
    # Maximaal zoveel CPE's per ronde (begrenst de duur door de NVD-rate-limit).
    CVE_MAX_CPE_PER_RONDE = _int("CVE_MAX_CPE_PER_RONDE", "20")
    # Na zoveel mislukte externe calls op rij stopt de ronde (dienst ligt plat).
    CVE_MAX_FOUTEN_PER_RONDE = _int("CVE_MAX_FOUTEN_PER_RONDE", "3")
    # Time-out per HTTP-call (s). Kort: het is achtergrondwerk, nooit wachten op hangers.
    CVE_HTTP_TIMEOUT = _int("CVE_HTTP_TIMEOUT", "20")
    # NVD-API voor CVE's per CPE (uitgaand HTTPS, enkel als CVE_ENRICH_ENABLED aan staat).
    NVD_API_URL = os.environ.get("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
    # FIRST-EPSS-API voor de kans op misbruik per CVE.
    EPSS_API_URL = os.environ.get("EPSS_API_URL", "https://api.first.org/data/v1/epss")
    # Optionele NVD-API-sleutel (600-bestand op de box, nooit in git). Zonder sleutel
    # mag je 5 vragen per 30 s; met sleutel 50. Ontbreekt het bestand: zonder sleutel.
    NVD_API_KEY_FILE = os.environ.get("NVD_API_KEY_FILE", "/app/config/nvd_api_key")

    # --- Actielogboek: wie-bepaling ---
    # Enkel op true zetten als er een Authentik-PROXY-outpost vóór de orchestrator
    # staat die X-authentik-username zet én de poort niet rechtstreeks bereikbaar is.
    # WAAROM standaard uit: anders kan elke client die header zelf meesturen en een
    # valse naam in het logboek zetten. Met de OIDC-login (AUTH_ENABLED) is dit niet
    # nodig: dan komt de naam uit de ondertekende sessie-cookie.
    ACTIELOG_PROXY_HEADERS = _bool("ACTIELOG_PROXY_HEADERS", False)

    # --- Monitoring ---
    # 600-bestand met het bearer-token voor GET /metrics (Prometheus), minstens 16
    # tekens. Ontbreekt het, dan staat /metrics uit (404). Los van de login.
    METRICS_TOKEN_FILE = os.environ.get("METRICS_TOKEN_FILE", "/app/config/metrics_token")

    # --- Tijdzone (zie backend/tijdzone.py) ---
    # Tijdzone voor getoonde tijden, dagvensters, termijnen en het weekoverzicht, bv.
    # Europe/Paris. Leeg = TZ van de container, en anders UTC. Een installatie van vóór
    # deze instelling houdt Europe/Brussels tot hier iets staat.
    TIMEZONE = os.environ.get("TIMEZONE", "").strip()

    # --- Taal (zie backend/i18n.py) ---
    # Standaardtaal van deze installatie (code van een bestand in web/locales, bv. en
    # of nl). Elke gebruiker kan zelf een andere taal kiezen (taalkiezer bovenaan).
    # Engels is de standaard voor de publieke release.
    APP_TAAL = os.environ.get("APP_TAAL", "en").strip().lower()

    # --- Over & updates (Beheer, zie backend/over.py) ---
    # WAAROM deze sectie: de pagina Beheer > Over & updates toont de versie, zoekt
    # nieuwe releases en kan (zonder ClusterForge) de app zelf bijwerken. Alles is
    # instelbaar: de app gaat later naar een publieke GitHub-organisatie.
    # Semver-versie van deze build (build-arg APP_VERSIE, gezet door auto-deploy.sh of
    # self-update.sh). Leeg = de versie uit het bestand VERSION in de image.
    ORCH_APP_VERSIE = os.environ.get("ORCH_APP_VERSIE", "").strip()
    # Builddatum (UTC, ISO 8601) van de image (build-arg BUILD_DATUM). Leeg = onbekend.
    ORCH_BUILD_DATUM = os.environ.get("ORCH_BUILD_DATUM", "").strip()
    # GitHub-Releases-API waar de app nieuwe versies zoekt (lijst of /releases/latest).
    # Enkel https. Bij een verhuis naar de publieke organisatie: hier de nieuwe repo.
    UPDATE_RELEASES_URL = os.environ.get(
        "UPDATE_RELEASES_URL", "https://api.github.com/repos/jbogaert-labs/labstrike/releases").strip()
    # Ook pre-releases (bv. v1.2.0-rc.1) als update aanbieden. Standaard enkel stabiele.
    UPDATE_PRERELEASES = _bool("UPDATE_PRERELEASES", False)
    # Time-out (s) van de release-check naar GitHub.
    UPDATE_TIMEOUT = _int("UPDATE_TIMEOUT", "10")
    # Wie werkt deze installatie bij: auto | clusterforge | zelf. auto = 'zelf'; een
    # door ClusterForge uitgerolde installatie zet expliciet UPDATE_BEHEER=clusterforge.
    # Een CF-koppeling voor inventaris/findings (CLUSTERFORGE_*_URL) telt niet mee. Met 'clusterforge' is er geen updateknop:
    # ClusterForge werkt de app bij (Updates-pagina in ClusterForge).
    UPDATE_BEHEER = os.environ.get("UPDATE_BEHEER", "auto").strip().lower()
    # Adres van de ClusterForge-webinterface voor de link "Beheerd door ClusterForge".
    # Leeg = afgeleid uit CLUSTERFORGE_INVENTORY_URL (enkel schema + host).
    CLUSTERFORGE_UI_URL = os.environ.get("CLUSTERFORGE_UI_URL", "").strip()
    # Naam van de ClusterForge-template van deze app, voor de exacte stappen op de
    # pagina ("Versie van <template>" in Specificatie > Wijzigen).
    CLUSTERFORGE_TEMPLATE = os.environ.get("CLUSTERFORGE_TEMPLATE", "pentesting").strip()
    # Branch die deze installatie volgt als er (nog) geen release-tag is; staat ook
    # in de ClusterForge-stappen (een branch laat Drift herstellen de laatste commit bouwen).
    UPDATE_BRANCH = os.environ.get("UPDATE_BRANCH", "main").strip()
    # Map (gedeeld met de host via docker-compose) waarin de app een updateverzoek
    # zet en de host-updater (deploy/self-update.sh) de voortgang schrijft.
    UPDATE_DIR = os.environ.get("UPDATE_DIR", "/app/update")
    # Link naar de documentatie (Beheer > Over & updates). Enkel https; een beheerder
    # kan hem in de UI overschrijven.
    # Standaard de publieke documentatiesite (14-12, docs.jbogaert.be/<repo>/).
    DOCS_URL = os.environ.get("DOCS_URL", "https://docs.jbogaert.be/labstrike/").strip()
    # Vrijblijvende "Buy me a coffee"-knop. WAAROM standaard ingevuld: de beheerder wil
    # de knop in elke installatie (zelfde link als de README). Leeg = geen knop. Enkel
    # https; een beheerder kan hem in de UI wijzigen of leegmaken (gaat voor deze waarde).
    KOFFIE_URL = os.environ.get("KOFFIE_URL", "https://buymeacoffee.com/jbogaertlabs").strip()
    # "Sponsor on GitHub"-knop naast de koffieknop (14-12). Leeg = geen knop.
    SPONSOR_URL = os.environ.get("SPONSOR_URL", "https://github.com/sponsors/Jonasz1996").strip()
    # Link naar de broncode in de balk onderaan elke pagina. WAAROM: de AGPL-3.0 (§13)
    # vraagt dat wie de app via het netwerk gebruikt de broncode kan krijgen. Wie een
    # aangepaste versie draait, zet hier de URL van zijn eigen fork. Leeg = geen link.
    BRONCODE_URL = os.environ.get("BRONCODE_URL", "https://github.com/jbogaert-labs/labstrike").strip()
    # Swagger (/docs, /redoc) en /openapi.json aanzetten. Standaard UIT (webcheck 13-12
    # punt 5): zonder login waren ze openbaar en tonen ze elke route. Zet enkel aan
    # voor ontwikkeling; met login aan vallen ze dan wel onder de login-middleware.
    API_DOCS = _bool("API_DOCS", False)
    # Contact in /.well-known/security.txt (RFC 9116, webcheck 13-12 punt 12): een
    # https-URL of mailto:. Leeg = de GitHub-pagina voor privé-meldingen van BRONCODE_URL.
    SECURITY_CONTACT = os.environ.get("SECURITY_CONTACT", "").strip()

    # Crashreporter (Beheer > Crashrapporten): onverwachte fouten (traceback, geredigeerd)
    # lokaal bewaren zodat een beheerder ze kan exporteren en als bug melden. Er gaat
    # NIETS automatisch naar buiten. Standaard aan; een beheerder kan het in de UI uitzetten.
    CRASH_RAPPORT = _bool("CRASH_RAPPORT", True)
    # Hoeveel verschillende crashes (per vingerafdruk) bewaard blijven; de oudste valt weg.
    CRASH_MAX = _int("CRASH_MAX", "50")
    # Waar "Bug melden op GitHub" naartoe gaat (nieuw issue met het bug-formulier).
    # Leeg = <BRONCODE_URL>/issues/new. Enkel https.
    CRASH_ISSUE_URL = os.environ.get("CRASH_ISSUE_URL", "").strip()

    # --- Output ---
    # Map voor ruwe run-output (logs, nmap-XML) en opdrachtbestanden.
    RESULTS_DIR = os.environ.get("RESULTS_DIR", "/app/results")

    def dsn(self) -> str:
        """Verbindingsstring voor psycopg.
        P8: via make_conninfo, dat elke waarde correct quote. WAAROM: met een f-string
        brak een wachtwoord met een spatie, ' of \\ de verbindingsstring (de rest
        werd als losse, ongeldige parameter gelezen). connect_timeout: zonder grens
        hing elke request (ook /health) minutenlang als de DB-host wegviel, i.p.v.
        snel een 503 te geven.
        target_session_attrs: na een overname door een andere node nooit blijven hangen aan
        een node die enkel mag lezen. keepalives: een node die wegvalt zonder af te sluiten,
        merkt de app na ongeveer een minuut in plaats van na uren.
        tcp_keepalives_* in options: hetzelfde aan de kant van PostgreSQL. Zonder die drie
        houdt de server de sessie van een weggevallen node ruim twee uur open, en haar
        sloten (clusterslot.py) dus ook: de andere node kon zolang niets overnemen."""
        from psycopg.conninfo import make_conninfo
        return make_conninfo(host=self.DB_HOST, port=self.DB_PORT, dbname=self.DB_NAME,
                             user=self.DB_USER, password=self.DB_PASSWORD,
                             connect_timeout=self.DB_CONNECT_TIMEOUT,
                             target_session_attrs="read-write", application_name="orchestrator",
                             keepalives_idle=30, keepalives_interval=10, keepalives_count=3,
                             tcp_user_timeout=60000,
                             options=f"-c statement_timeout={self.DB_STATEMENT_TIMEOUT}s "
                                     "-c idle_in_transaction_session_timeout=300s "
                                     "-c tcp_keepalives_idle=30 -c tcp_keepalives_interval=10 "
                                     "-c tcp_keepalives_count=3")


config = Config()
