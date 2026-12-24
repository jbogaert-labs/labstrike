-- =============================================================================
-- db/schema.sql  -  Databaseschema voor de AI-pentest-orchestrator (PostgreSQL)
-- =============================================================================
-- WAT:   Alle tabellen voor de exploit-tracker: doelen, exploit-catalogus,
--        aanval-runs, bevindingen, fixes en snapshots. Plus een paar views die
--        "gedekt / open / score" rechtstreeks uit de data afleiden.
-- WAAROM: Het hart van je wens "bijhouden wat gedekt is, wat de fix was, wat nog
--        openstaat, scores". Bewust compatibel met de bestaande read-only toolkit:
--        dezelfde finding-id-stijl (F-xxxxxxxx), dezelfde severity- en statusset,
--        zodat scan-bevindingen en aanval-bevindingen in één tracker landen.
--
-- Laden:  psql -U orchestrator -d orchestrator -f db/schema.sql
-- Veilig opnieuw te draaien: alles staat als CREATE ... IF NOT EXISTS / idempotent.
-- =============================================================================

-- Eén lading tegelijk (23-12). WAAROM: twee nodes of diensten die samen starten, liepen
-- elkaar voor de voeten ("duplicate key ... pg_type", "tuple concurrently updated") en één
-- ervan startte dan niet. De tweede wacht nu en vindt alles al in orde. Vrijgegeven op het
-- einde van dit bestand, of vanzelf als de sessie stopt.
SELECT pg_advisory_lock(hashtextextended('orchestrator_schema', 0));

-- -----------------------------------------------------------------------------
-- Vaste waardenlijsten (enums). WAAROM enums: de database bewaakt zelf dat er
-- geen onzin-status of onbekende severity in belandt (i.p.v. losse tekst).
-- -----------------------------------------------------------------------------
DO $$ BEGIN
    CREATE TYPE severity_t AS ENUM ('KRITIEK','HOOG','MIDDEL','LAAG','INFO');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    -- Zelfde statusset als het rapport/findings.json van de scan-toolkit.
    CREATE TYPE finding_status_t AS ENUM
        ('Te verifiëren','Bevestigd','Vals positief','In behandeling',
         'Gefixt','Opgelost','Geaccepteerd risico','Buiten scope');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
-- Idempotente upgrade (bevindingen opvolgen): 'Buiten scope' toevoegen aan een al
-- bestaande enum. WAAROM: jouw opvolgstatussen zijn open / aanvaard risico /
-- opgelost / buiten scope; die laatste bestond nog niet. Een bevinding op een host of
-- dienst die niet tot de opdracht hoort, wordt zo bewust (en gelogd) uit de werklijst
-- gehaald i.p.v. ze als 'Vals positief' te misbruiken. ADD VALUE IF NOT EXISTS is
-- veilig opnieuw te draaien; psql draait elk statement apart (autocommit), dus de
-- views verderop mogen de nieuwe waarde meteen gebruiken.
ALTER TYPE finding_status_t ADD VALUE IF NOT EXISTS 'Buiten scope';
-- Ontdubbelen (backend/ontdubbel.py): 'Dubbel' = kopie van een andere bevinding.
-- WAAROM een status i.p.v. verwijderen: bewijs en audit-trail blijven bestaan, en
-- de dubbel valt toch uit werklijst, score en rapport.
ALTER TYPE finding_status_t ADD VALUE IF NOT EXISTS 'Dubbel';

DO $$ BEGIN
    -- Bepaalt of een snapshot verplicht is vóór de aanval (zie orchestrator §5).
    CREATE TYPE destructiveness_t AS ENUM ('read-only','intrusive','exploit');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE engine_t AS ENUM ('kali-ssh','docker');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE run_status_t AS ENUM
        ('gepland','bezig','geslaagd','mislukt','geblokkeerd');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE ai_oordeel_t AS ENUM ('kwetsbaar','niet-kwetsbaar','onzeker','nog-niet-beoordeeld');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    -- Doeltype: bepaalt of een doel destructief aangevallen mag worden.
    --   'wegwerp'  = een gekloonde template-VM; mag intrusive/exploit (met snapshot).
    --   'productie' = een echte productie-node; krijgt UITSLUITEND read-only scans.
    CREATE TYPE doeltype_t AS ENUM ('wegwerp','productie');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;


-- -----------------------------------------------------------------------------
-- targets  -  je eigen toestellen / doelen
-- WAAROM in_scope als harde kolom: de orchestrator weigert in code elke aanval
-- op een target waar in_scope = false. De AI kan dit niet omzeilen.
-- WAAROM vm_id: nodig om via de Proxmox-API een snapshot te maken. NULL = geen
-- snapshot mogelijk (bv. fysieke IoT) -> dan standaard alleen read-only toegestaan.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS targets (
    id          SERIAL PRIMARY KEY,
    ip          INET NOT NULL,
    hostname    TEXT,
    vlan        INT,                       -- 3e octet = VLAN-nummer (jouw conventie)
    rol         TEXT,                       -- bv. 'clusterforge-agent', 'proxmox', 'adguard'
    proxmox_node TEXT,                      -- op welke Proxmox-node de VM/CT staat
    vm_id       INT,                        -- Proxmox VMID/CTID; NULL = niet snapshot-baar
    vm_type     TEXT NOT NULL DEFAULT 'qemu', -- 'qemu' (VM) of 'lxc' (container); bepaalt het API-pad
    in_scope    BOOLEAN NOT NULL DEFAULT FALSE,
    notes       TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (ip)
);

-- Idempotente upgrade: voegt vm_type toe aan een al bestaande targets-tabel
-- (CREATE TABLE IF NOT EXISTS raakt een bestaande tabel niet aan). WAAROM: zo kan
-- je dit schema opnieuw draaien op een draaiende DB zonder data te verliezen.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS vm_type TEXT NOT NULL DEFAULT 'qemu';

-- Twijfeldoelen: doelen die de beheerder eerst expliciet als wegwerp moet BEVESTIGEN voor
-- ze aangevallen mogen worden (bv. doelen in het beheer-VLAN 10, waar de AI-box en
-- de nooit-aanraken-hosts staan). Zolang bevestiging_vereist = TRUE houden we
-- in_scope bewust op FALSE; de UI toont ze apart met een expliciete 'bevestig'-knop
-- die de beheerder zélf indrukt (zijn getypte go), die in_scope op TRUE zet.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS bevestiging_vereist BOOLEAN NOT NULL DEFAULT FALSE;

-- Doeltype: HARDE grens tussen aanvalbaar en scan-only. WAAROM default 'productie':
-- fail-safe. Een doel krijgt nooit per ongeluk een destructieve aanval; pas als
-- De beheerder het expliciet op 'wegwerp' (gekloonde template-VM) zet, laten de runner,
-- de scheduler én de DB-trigger intrusive/exploit toe. Productie-nodes blijven
-- read-only scans, hoe dan ook. De AI kan dit niet omzeilen.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS doeltype doeltype_t NOT NULL DEFAULT 'productie';

-- CF-gestuurde aanval-toestemming (fase CF-integratie). Twee extra, HARDE remmen
-- bovenop doeltype. WAAROM beide default FALSE = fail-safe: zelfs een wegwerp-doel
-- wordt niet destructief aangevallen tenzij de beheerder (lokaal of via ClusterForge)
-- pentest_allowed aanzet; en er wordt alleen teruggerold als rollback_allowed aan
-- staat (terugrollen stopt+herstart de VM/CT, dus dat mag enkel op wegwerpklonen).
--   pentest_allowed  : mag dit doel überhaupt destructief aangevallen worden?
--   pentest_venster  : vrij tekstveld met het toegestane venster (bv. ':45-:00'),
--                      informatief + door de scheduler gerespecteerd (zie onder).
--   rollback_allowed : mag de orchestrator dit doel na een aanval terugrollen?
ALTER TABLE targets ADD COLUMN IF NOT EXISTS pentest_allowed  BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS pentest_venster  TEXT;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS rollback_allowed BOOLEAN NOT NULL DEFAULT FALSE;
-- ClusterForge-node-id: de herkomst-id die CF per node levert. WAAROM bewaren: om
-- bevindingen later met de CF-node-id te kunnen pushen (findings-ingest, JSON).
ALTER TABLE targets ADD COLUMN IF NOT EXISTS cf_node_id TEXT;

-- Eigen-projecten-plugin (backend/eigenprojecten.py): koppelt een target aan een
-- van je eigen software-projecten uit config/eigen-projecten.json (slug, bv.
-- 'homepage' of 'vaultx'). WAAROM een aparte kolom i.p.v. 'notes': het is
-- queryable (status-telling per project) en los van de vrije notitie. NULL = niet
-- aan een eigen project gekoppeld. Verandert NIETS aan de veiligheid: doeltype,
-- in_scope en de pentest/rollback-toestemmingen blijven de harde remmen.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS eigen_project TEXT;

-- -----------------------------------------------------------------------------
-- exploit_catalog  -  de aanvallen die het systeem KENT (nagekeken modules)
-- WAAROM een catalogus i.p.v. vrije commando's: de AI kiest alleen uit deze
-- lijst. Elk item heeft een vast, nagekeken commando-sjabloon ('tool_template')
-- met plaatshouders zoals {ip}. Zo blijft elke aanval verdedigbaar en loggbaar.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS exploit_catalog (
    id             TEXT PRIMARY KEY,        -- stabiele sleutel, bv. 'EXP-ssh-weakkex'
    naam           TEXT NOT NULL,
    categorie      TEXT NOT NULL,           -- network / web / smb / iot / ...
    beschrijving   TEXT,                    -- wat + waarom gevaarlijk
    cve            TEXT,
    tool_template  TEXT NOT NULL,           -- commando met plaatshouders, draait op de engine
    destructiveness destructiveness_t NOT NULL DEFAULT 'read-only',
    default_score  NUMERIC(4,1),            -- CVSS-achtig basisgetal 0.0-10.0
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- snapshots  -  administratie van de Proxmox-snapshots die we zelf maakten
-- WAAROM apart bijhouden: zodat je elke aanval kan koppelen aan de exacte
-- snapshot die ervoor gemaakt is, en later weet wat nog teruggerold kan worden.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snapshots (
    id               SERIAL PRIMARY KEY,
    target_id        INT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    proxmox_snapname TEXT NOT NULL,         -- naam in Proxmox, bv. 'preattack-run-...'
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    rolled_back      BOOLEAN NOT NULL DEFAULT FALSE,
    rolled_back_at   TIMESTAMPTZ
);
-- Verwijderd zonder terugrollen (cleanup van een verlaten snapshot, of een run die niet
-- aan de aanval toekwam). Apart van rolled_back: het doel zelf is dan niet hersteld.
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS opgeruimd_at TIMESTAMPTZ;

-- U2: een MISLUKTE rollback blijft op het doel staan tot iemand het nakijkt.
-- WAAROM op targets en niet op snapshots: de runner, de scheduler en het dashboard
-- lezen de doelrij al; zo kost de poort geen extra query per doel. Zolang
-- rollback_fout gezet is: geen destructieve run op dit doel, en de snapshot-cleanup
-- laat rollback_fout_snap (het terugrolpunt) staan. Enkel toevoegen: de oude
-- versie negeert deze kolommen.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS rollback_fout      TEXT;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS rollback_fout_snap TEXT;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS rollback_fout_at   TIMESTAMPTZ;

-- -----------------------------------------------------------------------------
-- attack_runs  -  elke keer dat een aanval draait
-- WAAROM snapshot_id hier: bij een intrusive/exploit-run MOET dit ingevuld zijn
-- (afgedwongen in de orchestrator-code én met de CHECK hieronder als vangnet).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS attack_runs (
    id              BIGSERIAL PRIMARY KEY,
    target_id       INT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    exploit_id      TEXT NOT NULL REFERENCES exploit_catalog(id),
    engine          engine_t NOT NULL DEFAULT 'kali-ssh',
    snapshot_id     INT REFERENCES snapshots(id),
    status          run_status_t NOT NULL DEFAULT 'gepland',
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    command         TEXT,                   -- het exact uitgevoerde commando (voor het rapport)
    raw_output_path TEXT,                   -- pad naar ruwe output in results/
    ai_oordeel      ai_oordeel_t NOT NULL DEFAULT 'nog-niet-beoordeeld',
    score           NUMERIC(4,1),           -- ernst van DIT concrete resultaat
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Idempotente upgrades voor de patch->hertest-lus (fase/stap 1). WAAROM los van
-- CREATE TABLE: zo kan je dit schema opnieuw draaien op een bestaande DB zonder
-- data te verliezen (CREATE TABLE IF NOT EXISTS raakt een bestaande tabel niet aan).
--   is_hertest : was dit een hertest-run (om een eerdere fix te bevestigen)?
--   cf_run_id  : het run-id dat ClusterForge bij de import teruggaf, zodat we later
--                met GET /api/import/v1/runs/{id} de auto-patch-status kunnen lezen.
ALTER TABLE attack_runs ADD COLUMN IF NOT EXISTS is_hertest BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE attack_runs ADD COLUMN IF NOT EXISTS cf_run_id TEXT;

-- Watchdog voor vastgelopen runs (idempotent, veilig om opnieuw te draaien).
-- WAAROM: een run die op 'bezig' blijft staan (orchestrator herstart tijdens een
-- run, docker-socket hangt, ...) bleef voor altijd 'live' lijken (bv. run #122).
-- De watchdog (backend/watchdog.py) breekt zo'n run af na een instelbaar aantal
-- minuten zonder voortgang en legt de REDEN vast, zichtbaar in de UI.
--   'afgebroken'      : nieuwe eindstatus, los van 'mislukt'. WAAROM apart: (1) in
--                       de UI is het verschil tussen 'aanval faalde' en 'run hing'
--                       belangrijk, en (2) de snapshot-trigger hieronder controleert
--                       enkel 'bezig/geslaagd/mislukt', zodat het afsluiten van een
--                       oude destructieve run nooit op die (terechte) poort botst.
--   laatste_voortgang : hartslag; de runner zet die bij elke stap die hij haalt.
--   voortgang_fase    : de laatst bereikte stap (voor de reden: 'waar hing hij?').
--   afbreek_reden     : waarom de watchdog de run afbrak (tekst voor de UI).
-- ADD VALUE kan niet in een DO-blok met CREATE TYPE; IF NOT EXISTS maakt 'm idempotent.
ALTER TYPE run_status_t ADD VALUE IF NOT EXISTS 'afgebroken';
ALTER TABLE attack_runs ADD COLUMN IF NOT EXISTS laatste_voortgang TIMESTAMPTZ;
ALTER TABLE attack_runs ADD COLUMN IF NOT EXISTS voortgang_fase TEXT;
ALTER TABLE attack_runs ADD COLUMN IF NOT EXISTS afbreek_reden TEXT;
-- Snelle lookup voor de watchdog-ronde (die elke minuut 'bezig'-runs zoekt).
CREATE INDEX IF NOT EXISTS idx_attack_runs_bezig ON attack_runs (status) WHERE status = 'bezig';

-- Vangnet: een destructieve run (intrusive/exploit) die écht draait moet (1) op een
-- 'wegwerp'-doel staan en (2) een snapshot hebben. De orchestrator checkt beide
-- vóóraf; deze trigger is de laatste verdedigingslijn in de DB zelf.
CREATE OR REPLACE FUNCTION check_snapshot_required() RETURNS trigger AS $$
DECLARE d destructiveness_t; dt doeltype_t; pa BOOLEAN;
BEGIN
    -- Logreview 13-12 (bug 1): bij een UPDATE die enkel oordeel-/administratievelden raakt
    -- (ai_oordeel, score, cf_run_id, ...) niets opnieuw controleren. WAAROM: de AI-sweep
    -- zet in één UPDATE het oordeel van alle afgeronde runs; één oude destructieve run op
    -- een doel dat intussen productie is (22-23/11) liet die hele UPDATE elke 15 min
    -- falen, waardoor 301 runs nooit een oordeel kregen. De poort blijft HARD bij INSERT
    -- en bij elke wijziging van status, doel, aanval of snapshot.
    IF TG_OP = 'UPDATE'
       AND NEW.status IS NOT DISTINCT FROM OLD.status
       AND NEW.target_id IS NOT DISTINCT FROM OLD.target_id
       AND NEW.exploit_id IS NOT DISTINCT FROM OLD.exploit_id
       AND NEW.snapshot_id IS NOT DISTINCT FROM OLD.snapshot_id THEN
        RETURN NEW;
    END IF;
    -- Een lopende run afronden start niets: die run kwam al door deze poort. WAAROM:
    -- wie tijdens een aanval de toestemming introk (of het doel op productie zette),
    -- liet de afronding falen, waardoor het resultaat en het herstel wegvielen.
    -- Enkel als doel, aanval en snapshot gelijk blijven.
    IF TG_OP = 'UPDATE'
       AND OLD.status = 'bezig' AND NEW.status IN ('geslaagd','mislukt')
       AND NEW.target_id IS NOT DISTINCT FROM OLD.target_id
       AND NEW.exploit_id IS NOT DISTINCT FROM OLD.exploit_id
       AND NEW.snapshot_id IS NOT DISTINCT FROM OLD.snapshot_id THEN
        RETURN NEW;
    END IF;
    SELECT destructiveness INTO d FROM exploit_catalog WHERE id = NEW.exploit_id;
    IF d IN ('intrusive','exploit')
       AND NEW.status IN ('bezig','geslaagd','mislukt') THEN
        SELECT doeltype, pentest_allowed INTO dt, pa FROM targets WHERE id = NEW.target_id;
        -- (1) Doeltype-poort: enkel gekloonde wegwerp-doelen mogen destructief.
        IF dt IS DISTINCT FROM 'wegwerp' THEN
            RAISE EXCEPTION
              'Destructieve run op niet-wegwerp doel (target %, doeltype %) geweigerd',
              NEW.target_id, dt;
        END IF;
        -- (1b) Aanval-toestemming: ook een wegwerp-doel moet expliciet pentest_allowed
        --      hebben (CF/de beheerder zet dit aan). Fail-safe: default FALSE = geweigerd.
        IF pa IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION
              'Destructieve run op doel % zonder pentest_allowed geweigerd', NEW.target_id;
        END IF;
        -- (2) Snapshot-poort: geen snapshot = geen destructieve aanval.
        IF NEW.snapshot_id IS NULL THEN
            RAISE EXCEPTION
              'Destructieve run (%, %) zonder snapshot geweigerd', NEW.exploit_id, d;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- CREATE OR REPLACE, nooit DROP + CREATE: daartussen (of als het laden daar stopt) laat de
-- database een destructieve run zonder snapshot door.
CREATE OR REPLACE TRIGGER trg_snapshot_required
    BEFORE INSERT OR UPDATE ON attack_runs
    FOR EACH ROW EXECUTE FUNCTION check_snapshot_required();

-- -----------------------------------------------------------------------------
-- findings  -  bevestigde kwetsbaarheden (de tracker)
-- WAAROM id als TEXT in F-xxxxxxxx-stijl: exact zoals emit_finding.py in de
-- scan-toolkit (sha1 van host|port|proto|title). Zo is een bevinding uit de scan
-- en dezelfde uit een aanval hetzelfde item, en werken herscans/heraanvallen
-- (verdwenen = gefixt) over beide heen.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS findings (
    id            TEXT PRIMARY KEY,         -- 'F-' || substr(sha1(host|port|proto|title),1,8)
    target_id     INT REFERENCES targets(id) ON DELETE SET NULL,
    host          INET NOT NULL,
    port          INT NOT NULL DEFAULT 0,
    proto         TEXT NOT NULL DEFAULT 'tcp',
    service       TEXT,
    severity      severity_t NOT NULL DEFAULT 'INFO',
    title         TEXT NOT NULL,
    why           TEXT,                     -- waarom dit een probleem is
    evidence      TEXT,                     -- bewijs (afgekapt), geen secrets
    refs          TEXT,
    status        finding_status_t NOT NULL DEFAULT 'Te verifiëren',
    exploit_id    TEXT REFERENCES exploit_catalog(id),  -- welke aanval het aantoonde
    first_run_id  BIGINT REFERENCES attack_runs(id),
    last_seen_run BIGINT REFERENCES attack_runs(id),     -- laatste run waarin het nog voorkwam
    -- AI-oordeel per bevinding (fase 4): de lokale Ollama beoordeelt of de bevinding
    -- echt uitbuitbaar is, geeft een score (0-10) en een korte toelichting.
    ai_oordeel    ai_oordeel_t NOT NULL DEFAULT 'nog-niet-beoordeeld',
    ai_score      NUMERIC(4,1),
    ai_toelichting TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Idempotente upgrade: AI-kolommen toevoegen aan een al bestaande findings-tabel.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ai_oordeel ai_oordeel_t NOT NULL DEFAULT 'nog-niet-beoordeeld';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ai_score NUMERIC(4,1);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ai_toelichting TEXT;

-- -----------------------------------------------------------------------------
-- fixes  -  wat je deed om een finding op te lossen
-- WAAROM apart van findings: één finding kan meerdere fix-pogingen hebben, en je
-- wil de geschiedenis zien (wat werkte, wat niet, neveneffecten).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fixes (
    id                 SERIAL PRIMARY KEY,
    finding_id         TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    beschrijving       TEXT NOT NULL,       -- wat je veranderde
    applied_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_run_id    BIGINT REFERENCES attack_runs(id),  -- heraanval die het bevestigt
    resultaat          TEXT,                -- 'opgelost' / 'nog aanwezig' / 'nieuw neveneffect'
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- finding_events  -  audit-trail van HANDMATIGE triage-beslissingen op bevindingen
-- WAT:   Eén rij per keer dat een mens de status van een bevinding wijzigt via de
--        UI (bv. 'Vals positief', 'Geaccepteerd risico', heropenen): oud -> nieuw,
--        wie, wanneer en een optionele notitie (reden).
-- WAAROM: het platform leidt bevindingen naar closure, maar tot nu toe kon een mens
--        in de UI een bevinding NIET afhandelen — status veranderde enkel automatisch
--        (hertest -> 'Opgelost') of rechtstreeks in de DB. Een vals-positief of een
--        bewust geaccepteerd risico was dus niet weg te zetten, en zo'n beslissing
--        hoort gelogd te zijn (accountability: alles gelogd). Deze tabel is puur
--        administratief; ze raakt geen enkele aanval- of veiligheidspoort aan.
--        Automatische statusovergangen (hertest, parser) loggen hier NIET — dit is
--        bewust alleen de menselijke triage, zodat de audit-trail leesbaar blijft.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS finding_events (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    oud_status  finding_status_t,            -- status vóór de wijziging (NULL = onbekend)
    nieuw_status finding_status_t NOT NULL,  -- status ná de wijziging
    notitie     TEXT,                        -- optionele reden/toelichting (geen secrets)
    door        TEXT NOT NULL DEFAULT 'ui',  -- wie de wijziging deed (nu altijd 'ui')
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_events_fid ON finding_events(finding_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- Bevindingen OPVOLGEN: eigenaar, deadline en het laatste hertest-resultaat.
-- WAT:   - eigenaar  : wie moet dit oplossen (vrije tekst: naam/team, geen e-mail nodig)
--        - deadline  : tegen wanneer (datum); verlopen + nog open = rood in de UI
--        - hertest_* : de uitkomst van de laatste hertest van ENKEL deze bevinding
--                      (knop per bevinding): wanneer, welke run, en het resultaat
--                      ('opgelost' / 'nog aanwezig' / 'onbeslist' / 'geblokkeerd' /
--                      'mislukt') + korte reden.
-- WAAROM op findings zelf: het is de actuele toestand van één bevinding (voedt de UI
--        en straks het rapport: "hertestresultaat"); de volledige geschiedenis staat in
--        finding_events. Puur administratief — raakt geen enkele aanvalspoort aan.
-- -----------------------------------------------------------------------------
ALTER TABLE findings ADD COLUMN IF NOT EXISTS eigenaar          TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS deadline          DATE;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS hertest_at        TIMESTAMPTZ;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS hertest_run_id    BIGINT REFERENCES attack_runs(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS hertest_resultaat TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS hertest_detail    TEXT;

-- finding_events uitbreiden: naast statuswijzigingen nu ook eigenaar/deadline-
-- wijzigingen en gerichte hertests loggen (wie, wat, wanneer, met welke run).
--   soort : 'status' (bestaande rijen), 'opvolging' (eigenaar/deadline), 'hertest'
--   detail: leesbare samenvatting, bv. "eigenaar: — → alice; deadline: — → 2026-12-15"
--   run_id: de hertest-run (enkel bij soort 'hertest')
-- WAAROM in dezelfde tabel: één audit-trail per bevinding, chronologisch leesbaar.
-- nieuw_status blijft NOT NULL: bij 'opvolging'/'hertest' staat daar de status op dat
-- moment, zodat bestaande queries/weergave niet breken.
ALTER TABLE finding_events ADD COLUMN IF NOT EXISTS soort  TEXT NOT NULL DEFAULT 'status';
ALTER TABLE finding_events ADD COLUMN IF NOT EXISTS detail TEXT;
ALTER TABLE finding_events ADD COLUMN IF NOT EXISTS run_id BIGINT REFERENCES attack_runs(id) ON DELETE SET NULL;

-- -----------------------------------------------------------------------------
-- scheduler_log  -  administratie van de autonome cycli (fase 5)
-- WAAROM: zodat je ziet wanneer de scheduler draaide, wat hij deed, en zodat hij
-- per uur maar één keer start (ook na een herstart van de container).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scheduler_log (
    id          SERIAL PRIMARY KEY,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    trigger     TEXT NOT NULL DEFAULT 'auto',   -- 'auto' (venster) of 'handmatig'
    samenvatting TEXT                            -- korte tekst: #runs, #findings, #opgelost
);

-- -----------------------------------------------------------------------------
-- scheduler_control  -  runtime-knoppen voor de autonome scheduler (één rij)
-- WAT:   Eén enkele rij (id=1) met de kill-switch-vlag. Staat 'killswitch' op TRUE,
--        dan legt de scheduler per direct alle autonome runs stil (zie scheduler.
--        killswitch_actief): geen nieuwe cyclus en een lopende cyclus breekt af vóór
--        de volgende run.
-- WAAROM in de DB: het ./config-volume is in de container read-only, dus de UI-knop
--        kan geen bestand schrijven; via deze vlag kan de web-UI de scheduler tóch
--        ogenblikkelijk stilleggen. Het losse bestand-sentinel (SCHEDULER_KILLSWITCH_
--        FILE) blijft daarnaast bestaan als hands-on noodrem op de box. Eén van beide
--        actief = scheduler ligt stil.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scheduler_control (
    id         INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),   -- maar één rij toegestaan
    killswitch BOOLEAN NOT NULL DEFAULT FALSE,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    changed_by TEXT                                          -- wie zette 'm (UI/host)
);
-- Autonome cycli die na elkaar niet aan bod kwamen omdat ander werk het slot bezet
-- hield (dashboard: "Scheduler valt stil"); 0 zodra er weer een cyclus start.
ALTER TABLE scheduler_control ADD COLUMN IF NOT EXISTS overgeslagen INT NOT NULL DEFAULT 0;
ALTER TABLE scheduler_control ADD COLUMN IF NOT EXISTS overgeslagen_sinds TIMESTAMPTZ;
-- Laatste keer geteld: twee nodes die hetzelfde venster missen, tellen samen voor één.
ALTER TABLE scheduler_control ADD COLUMN IF NOT EXISTS overgeslagen_op TIMESTAMPTZ;
-- Zorg dat de enige rij bestaat (idempotent: tweede keer draaien verandert niets).
INSERT INTO scheduler_control (id, killswitch) VALUES (1, FALSE)
    ON CONFLICT (id) DO NOTHING;

-- -----------------------------------------------------------------------------
-- cf_sync_log  -  historiek van elk contact met ClusterForge (UI: CF-sync-status)
-- WAT:   Eén rij per inventaris-sync, nmap-XML-import of findings-push, met of het
--        lukte en een korte samenvatting (of de foutreden).
-- WAAROM: tot nu toe stond het resultaat van een CF-call enkel in de containerlog;
--        in de UI zag je niet wanneer de laatste sync was of waarom een push faalde.
--        Bevat GEEN tokens of payloads, enkel tellingen/foutteksten.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cf_sync_log (
    id           BIGSERIAL PRIMARY KEY,
    soort        TEXT NOT NULL,            -- 'inventaris' | 'nmap-import' | 'findings-push'
    ok           BOOLEAN NOT NULL,
    samenvatting TEXT,                     -- tellingen of foutreden (nooit secrets)
    run_id       BIGINT REFERENCES attack_runs(id) ON DELETE SET NULL,
    target_id    INT REFERENCES targets(id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cf_sync_log_tijd ON cf_sync_log(created_at DESC);

-- -----------------------------------------------------------------------------
-- run_diffs  -  verschil van een run t.o.v. de toestand ervoor (nieuw/weg/erger)
-- WAT:   Eén rij per run waarin iets veranderde: nieuwe bevindingen (of eerder
--        opgeloste die terugkomen), verdwenen bevindingen (hertest) en bevindingen
--        met een hogere severity. 'details' bevat de lijsten (id, severity, titel,
--        poort) — nooit evidence of ruwe output. Runs zonder verschil krijgen GEEN rij.
-- WAAROM: basis voor de ntfy-melding (alleen bij verschil) én een spoor van wanneer
--        welke melding wel/niet verstuurd is (gemeld + melding_info, bv. 'ntfy uit',
--        'onder drempel LAAG' of de foutreden). Puur informatief; raakt geen poort.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS run_diffs (
    id           BIGSERIAL PRIMARY KEY,
    run_id       BIGINT NOT NULL UNIQUE REFERENCES attack_runs(id) ON DELETE CASCADE,
    target_id    INT REFERENCES targets(id) ON DELETE SET NULL,
    n_nieuw      INT NOT NULL DEFAULT 0,
    n_weg        INT NOT NULL DEFAULT 0,
    n_erger      INT NOT NULL DEFAULT 0,
    details      JSONB NOT NULL DEFAULT '{}'::jsonb,
    gemeld       BOOLEAN NOT NULL DEFAULT FALSE,   -- is er een ntfy-melding verstuurd?
    melding_info TEXT,                             -- 'verstuurd' / reden waarom niet (nooit secrets)
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_run_diffs_tgt ON run_diffs(target_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- meld_problemen  -  open meldingsproblemen (centraal meldingsysteem, 8/12/2026)
-- WAT:   Eén rij per vaste probleem-ID (= ntfy sequence_id), bv. 'pentest-doel-7'
--        (nieuwe/ergere bevindingen op doel 7) of 'pentest-run-mislukt' (scans die
--        mislukten). 'items' = wat er nu open staat (id, ernst, titel, poort of
--        doel + aanval); nooit evidence, IP's of ruwe output.
-- WAAROM: "Opgelost" moet met DEZELFDE ID komen als het probleem, ook na een
--        herstart van de orchestrator (elke uitrol). Herhalingen tellen we hier
--        (herhalingen) i.p.v. ze opnieuw te sturen; laatst_luid = ontdubbelen.
--        Puur informatief; raakt geen enkele poort, scheduler of finding-status.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS meld_problemen (
    probleem_id  TEXT PRIMARY KEY,                 -- ntfy sequence_id ([-_A-Za-z0-9], max 64)
    soort        TEXT NOT NULL,                    -- 'bevindingen' | 'run-mislukt'
    target_id    INT REFERENCES targets(id) ON DELETE SET NULL,
    open         BOOLEAN NOT NULL DEFAULT FALSE,
    items        JSONB NOT NULL DEFAULT '{}'::jsonb,
    op_gsm       BOOLEAN NOT NULL DEFAULT FALSE,   -- laatste melding = probleem (dus "Opgelost" nodig)
    prioriteit   INT,                              -- prioriteit van de laatste luide melding
    laatst_luid  TIMESTAMPTZ,
    herhalingen  INT NOT NULL DEFAULT 0,
    sinds        TIMESTAMPTZ,
    opgelost_op  TIMESTAMPTZ,
    info         TEXT,                             -- laatste beslissing ('verstuurd', reden waarom niet)
    bijgewerkt   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- Handige indexen voor de UI-overzichten.
-- -----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_runs_exploit  ON attack_runs(exploit_id);
-- Laatste run per doel en aanval (matrix, dekking, hertest): zonder deze index leest elke
-- vraag alle runs van een doel.
CREATE INDEX IF NOT EXISTS idx_runs_target_exploit_tijd ON attack_runs(target_id, exploit_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_stat ON findings(status);
-- Voor de snapshot/rollback-historiek per doel (detailpagina + dashboard).
CREATE INDEX IF NOT EXISTS idx_snapshots_tgt ON snapshots(target_id, created_at DESC);


-- =============================================================================
-- VIEWS  -  "gedekt / open / score" rechtstreeks uit de data
-- =============================================================================

-- Dekkingsmatrix: per target x exploit de laatste run + uitkomst.
-- WAAROM: dit voedt het UI-raster "wat is al getest en met welk resultaat".
CREATE OR REPLACE VIEW v_coverage AS
SELECT t.id AS target_id, t.ip, t.hostname, t.vlan,
       e.id AS exploit_id, e.naam AS exploit_naam, e.categorie,
       r.id AS last_run_id, r.status AS last_run_status,
       r.ai_oordeel, r.score, r.finished_at AS last_tested
FROM targets t
CROSS JOIN exploit_catalog e
LEFT JOIN LATERAL (
    SELECT * FROM attack_runs ar
    WHERE ar.target_id = t.id AND ar.exploit_id = e.id
    ORDER BY ar.created_at DESC
    LIMIT 1
) r ON TRUE
WHERE t.in_scope = TRUE AND e.enabled = TRUE;

-- Open bevindingen = alles wat nog aandacht vraagt. 'Buiten scope' (opvolgen) telt
-- als afgesloten: hoort niet bij de opdracht, dus niet in werklijst of score.
CREATE OR REPLACE VIEW v_open_findings AS
SELECT * FROM findings
WHERE status NOT IN ('Gefixt','Opgelost','Vals positief','Geaccepteerd risico','Buiten scope','Dubbel');

-- Hardening-score per target: start op 100, trek punten af per open finding,
-- zwaarder gewogen naar severity. WAAROM: één getal dat daalt bij een vondst en
-- weer stijgt als je het fixt (en de heraanval de finding doet verdwijnen).
CREATE OR REPLACE VIEW v_hardening_score AS
SELECT t.id AS target_id, t.ip, t.hostname,
       GREATEST(0, 100 - COALESCE(SUM(
           CASE f.severity
               WHEN 'KRITIEK' THEN 40
               WHEN 'HOOG'    THEN 20
               WHEN 'MIDDEL'  THEN 10
               WHEN 'LAAG'    THEN 3
               ELSE 0
           END), 0)) AS score,
       COUNT(f.id) FILTER (WHERE f.id IS NOT NULL) AS open_findings
FROM targets t
LEFT JOIN v_open_findings f ON f.target_id = t.id
WHERE t.in_scope = TRUE
GROUP BY t.id, t.ip, t.hostname;

-- Fasen-dekking per doel (aanvalsplan §5). Mapt de destructiviteit van de
-- exploits op de aanval-fasen: A-recon (read-only), B-bevestigen (intrusive),
-- C-uitbuiten (exploit). Per (doel, fase): hoeveel runs, hoeveel geslaagd/bezig/
-- geblokkeerd, of er iets kwetsbaars uitkwam, en wanneer het laatst draaide.
-- WAAROM: voedt het fasen-paneel in de UI, zodat je per doel ziet hoe ver de
-- 4-fasen-methodiek staat. Hertest (fase D) tonen we los uit de findings
-- (status 'Opgelost'), want dat is een eigenschap van de run, niet van de exploit.
CREATE OR REPLACE VIEW v_fase_dekking AS
WITH fase_map(fase, destr) AS (
    VALUES ('A-recon',      'read-only'::destructiveness_t),
           ('B-bevestigen', 'intrusive'::destructiveness_t),
           ('C-uitbuiten',  'exploit'::destructiveness_t)
)
SELECT t.id AS target_id, t.ip, fm.fase,
       COUNT(r.id)                                         AS runs,
       COUNT(r.id) FILTER (WHERE r.status = 'geslaagd')    AS geslaagd,
       COUNT(r.id) FILTER (WHERE r.status = 'bezig')       AS bezig,
       COUNT(r.id) FILTER (WHERE r.status = 'geblokkeerd') AS geblokkeerd,
       bool_or(r.ai_oordeel = 'kwetsbaar')                 AS kwetsbaar,
       MAX(r.finished_at)                                  AS laatste
FROM targets t
CROSS JOIN fase_map fm
LEFT JOIN exploit_catalog e ON e.destructiveness = fm.destr AND e.enabled = TRUE
LEFT JOIN attack_runs r
       ON r.target_id = t.id AND r.exploit_id = e.id AND r.is_hertest = FALSE
WHERE t.in_scope = TRUE
GROUP BY t.id, t.ip, fm.fase;

-- =============================================================================
-- CVE- EN EPSS-VERRIJKING  (gevonden softwareversies -> bekende CVE's + EPSS)
-- =============================================================================
-- WAT:   Drie tabellen. software_inventory = welke product/versie (+ CPE) nmap -sV
--        op welke host:poort zag. cve_cache = per CPE de CVE-lijst uit NVD.
--        epss_cache = per CVE de EPSS-kans (FIRST) dat ze binnen 30 dagen misbruikt
--        wordt.
-- WAAROM apart van findings: een CVE op basis van een versienummer is een
--        AANWIJZING, geen bewezen bevinding (distro's backporten fixes zonder het
--        versienummer te verhogen). We houden de tracker dus zuiver en tonen de
--        verrijking als context naast de bevindingen. De caches zitten per CPE/CVE
--        (niet per host), zodat dezelfde versie op tien hosts één NVD-vraag kost.
-- PRIVACY: in cve_cache/epss_cache staat géén IP of klantnaam; dat is precies wat
--        we naar buiten sturen (enkel product/versie als CPE en CVE-id's).
-- =============================================================================
CREATE TABLE IF NOT EXISTS software_inventory (
    id              BIGSERIAL PRIMARY KEY,
    target_id       INT REFERENCES targets(id) ON DELETE CASCADE,
    host            INET NOT NULL,
    port            INT NOT NULL DEFAULT 0,
    proto           TEXT NOT NULL DEFAULT 'tcp',
    service_name    TEXT,                    -- nmap service@name (ssh, http, ...)
    product         TEXT NOT NULL DEFAULT '',-- nmap service@product (OpenSSH, nginx, ...)
    version         TEXT NOT NULL DEFAULT '',-- nmap service@version (ruw, bv. '8.9p1 Ubuntu 3')
    cpe             TEXT,                    -- genormaliseerde CPE 2.3 (NULL = niet bruikbaar)
    first_seen_run  BIGINT REFERENCES attack_runs(id) ON DELETE SET NULL,
    last_seen_run   BIGINT REFERENCES attack_runs(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Eén rij per (doel, host, poort, product, versie): een upgrade geeft een nieuwe
    -- rij, zodat je in de historiek ziet dat de oude versie verdween.
    UNIQUE (target_id, host, port, proto, product, version)
);
CREATE INDEX IF NOT EXISTS idx_software_inventory_cpe ON software_inventory(cpe);

CREATE TABLE IF NOT EXISTS cve_cache (
    cpe                 TEXT PRIMARY KEY,      -- CPE 2.3, zoals naar NVD gestuurd
    status              TEXT NOT NULL DEFAULT 'nieuw',  -- nieuw | ok | fout | ongeldig
    cves                JSONB NOT NULL DEFAULT '[]'::jsonb,  -- [{id,cvss,severity,vector,kev,...}]
    totaal              INT NOT NULL DEFAULT 0,
    opgehaald_at        TIMESTAMPTZ,           -- laatste GESLAAGDE ophaling
    fouten              INT NOT NULL DEFAULT 0,-- mislukte pogingen op rij (voor backoff)
    laatste_fout        TEXT,
    volgende_poging_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS epss_cache (
    cve_id       TEXT PRIMARY KEY,
    epss         NUMERIC(7,5),    -- kans 0..1 op misbruik binnen 30 dagen
    percentile   NUMERIC(7,5),    -- rang t.o.v. alle CVE's (0..1)
    epss_datum   DATE,            -- datum van het FIRST-model
    opgehaald_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- OPDRACHTEN (engagements)  -  scope, regels en toestemming per opdracht
-- =============================================================================
-- WAT:   Eén rij per pentest-opdracht (klant of de eigen homelab) met eigen scope,
--        regels, tijdvenster, contactpersoon en toestemmingsdocument. Hooguit één
--        opdracht is tegelijk actief; de runner en de scheduler gebruiken die.
-- WAAROM: elke aanval moet herleidbaar zijn tot een afspraak en mag nooit buiten
--        de afgesproken scope of tijd vallen. De opdracht BEPERKT enkel: de globale
--        scope (config.env), doeltype, pentest_allowed, snapshot- en VLAN-250-poort
--        blijven er gewoon bovenop. Geen actieve opdracht = er draait niets.
-- Migratie: bij de eerste start maakt de orchestrator opdracht 'Homelab' aan uit
--        SCOPE_ALLOWED_SUBNETS en hangt alle bestaande doelen/runs/bevindingen
--        eraan (backend/engagements.py: migreer_homelab).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS engagements (
    id                   SERIAL PRIMARY KEY,
    naam                 TEXT NOT NULL UNIQUE,
    klant                TEXT,
    scope_subnets        TEXT[] NOT NULL DEFAULT '{}',  -- CIDR's; moeten binnen SCOPE_ALLOWED_SUBNETS vallen
    scope_uitsluiten     TEXT[] NOT NULL DEFAULT '{}',  -- CIDR's/IP's die NOOIT geraakt mogen worden
    -- Regels. Fail-safe defaults: enkel read-only, niet autonoom.
    max_destructiveness  destructiveness_t NOT NULL DEFAULT 'read-only',
    autonoom_toegestaan  BOOLEAN NOT NULL DEFAULT FALSE,  -- mag de scheduler hier zelf draaien?
    regels               TEXT,                            -- vrije tekst (afspraken, verboden acties)
    -- Tijdvenster: begin/einde van de opdracht (NULL = onbeperkt) en optioneel een
    -- dagvenster in de ingestelde tijdzone (bv. 09:00-17:00; over middernacht mag).
    venster_start        TIMESTAMPTZ,
    venster_eind         TIMESTAMPTZ,
    dag_start            TIME,
    dag_eind             TIME,
    -- Contactpersoon bij de klant (bij incidenten of vragen tijdens de test).
    contact_naam         TEXT,
    contact_email        TEXT,
    contact_telefoon     TEXT,
    -- Toestemming. Klantopdracht: verplicht document (bewaard onder RESULTS_DIR,
    -- met SHA-256 als bewijs dat het niet vervangen is). Eigen omgeving: een
    -- geschreven bevestiging in toestemming_notitie volstaat.
    eigen_omgeving       BOOLEAN NOT NULL DEFAULT FALSE,
    toestemming_bestand  TEXT,
    toestemming_naam     TEXT,
    toestemming_sha256   TEXT,
    toestemming_geupload_op TIMESTAMPTZ,
    toestemming_notitie  TEXT,
    actief               BOOLEAN NOT NULL DEFAULT FALSE,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (venster_eind IS NULL OR venster_start IS NULL OR venster_eind > venster_start),
    CHECK ((dag_start IS NULL) = (dag_eind IS NULL))
);
-- Hooguit ÉÉN actieve opdracht. WAAROM in de DB: ook een bug of een directe
-- SQL-update kan nooit twee opdrachten tegelijk actief zetten.
CREATE UNIQUE INDEX IF NOT EXISTS uq_engagements_een_actief ON engagements (actief) WHERE actief;

-- Audit-trail van alles wat aan een opdracht verandert (aangemaakt, gewijzigd,
-- geactiveerd, gestopt, document geüpload, doel gekoppeld, migratie).
CREATE TABLE IF NOT EXISTS engagement_events (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id INT REFERENCES engagements(id) ON DELETE SET NULL,
    actie         TEXT NOT NULL,
    details       TEXT,
    door          TEXT NOT NULL DEFAULT 'ui',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engagement_events ON engagement_events(engagement_id, created_at DESC);

-- Koppelingen. targets: bij welke opdracht hoort dit doel (de poort eist dat het
-- doel bij de ACTIEVE opdracht hoort). attack_runs/findings: onder welke opdracht
-- ontstond deze run/bevinding (voor rapport per opdracht; blijft staan als het
-- doel later naar een andere opdracht verhuist).
ALTER TABLE targets     ADD COLUMN IF NOT EXISTS engagement_id INT REFERENCES engagements(id) ON DELETE SET NULL;
ALTER TABLE attack_runs ADD COLUMN IF NOT EXISTS engagement_id INT REFERENCES engagements(id) ON DELETE SET NULL;
ALTER TABLE findings    ADD COLUMN IF NOT EXISTS engagement_id INT REFERENCES engagements(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_targets_engagement  ON targets(engagement_id);
CREATE INDEX IF NOT EXISTS idx_runs_engagement     ON attack_runs(engagement_id);
CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(engagement_id);

-- Nieuw doel (UI of CF-sync) zonder opdracht -> hangt aan de actieve opdracht.
-- WAAROM in de DB: zo hoeven de bestaande invoegpaden niet te veranderen, en een
-- doel zonder opdracht zou anders altijd geblokkeerd worden.
CREATE OR REPLACE FUNCTION targets_engagement_default() RETURNS trigger AS $$
BEGIN
    IF NEW.engagement_id IS NULL THEN
        SELECT id INTO NEW.engagement_id FROM engagements WHERE actief LIMIT 1;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE TRIGGER trg_targets_engagement BEFORE INSERT ON targets
    FOR EACH ROW EXECUTE FUNCTION targets_engagement_default();

-- Bevinding zonder opdracht -> opdracht van de run die ze vond, anders die van het doel.
-- WAAROM: ook bevindingen die rechtstreeks in de DB gepusht worden landen zo in de
-- juiste opdracht (voor het rapport).
CREATE OR REPLACE FUNCTION findings_engagement_default() RETURNS trigger AS $$
BEGIN
    IF NEW.engagement_id IS NULL AND NEW.first_run_id IS NOT NULL THEN
        SELECT engagement_id INTO NEW.engagement_id FROM attack_runs WHERE id = NEW.first_run_id;
    END IF;
    IF NEW.engagement_id IS NULL AND NEW.target_id IS NOT NULL THEN
        SELECT engagement_id INTO NEW.engagement_id FROM targets WHERE id = NEW.target_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE TRIGGER trg_findings_engagement BEFORE INSERT ON findings
    FOR EACH ROW EXECUTE FUNCTION findings_engagement_default();

-- Run: opdracht invullen (uit het doel) en, als laatste verdedigingslijn, een
-- DESTRUCTIEVE run die start ('bezig') weigeren als die opdracht niet actief is of
-- deze destructiviteit niet toestaat. De runner checkt dit (en meer: scope, venster,
-- toestemming) al vooraf in code. WAAROM alleen bij de start en alleen destructief:
-- latere status-updates (afronden, watchdog) en read-only data die het pentesting-
-- project rechtstreeks pusht mogen hier niet op vastlopen.
CREATE OR REPLACE FUNCTION attack_runs_engagement_check() RETURNS trigger AS $$
DECLARE d destructiveness_t; ea BOOLEAN; em destructiveness_t;
BEGIN
    IF NEW.engagement_id IS NULL THEN
        SELECT engagement_id INTO NEW.engagement_id FROM targets WHERE id = NEW.target_id;
    END IF;
    IF NEW.status = 'bezig' AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'bezig') THEN
        SELECT destructiveness INTO d FROM exploit_catalog WHERE id = NEW.exploit_id;
        IF d IN ('intrusive','exploit') THEN
            SELECT actief, max_destructiveness INTO ea, em FROM engagements WHERE id = NEW.engagement_id;
            IF ea IS DISTINCT FROM TRUE THEN
                RAISE EXCEPTION 'Destructieve run (%) zonder actieve opdracht geweigerd', NEW.exploit_id;
            END IF;
            IF d > em THEN
                RAISE EXCEPTION 'Destructieve run (%, %) overschrijdt de opdracht (max %)', NEW.exploit_id, d, em;
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE TRIGGER trg_runs_engagement BEFORE INSERT OR UPDATE ON attack_runs
    FOR EACH ROW EXECUTE FUNCTION attack_runs_engagement_check();
-- action_log  -  ONVERANDERLIJK actielogboek (append-only + hash-keten)
-- =============================================================================
-- WAT:   Eén rij per actie die het platform doet of die een mens via de UI/API
--        start: aanval-commando's (exact zoals uitgevoerd), snapshots, rollbacks,
--        herstarts, toggles op doelen, kill-switch, CF-sync, ... Met tijd, wie/wat
--        (actor), actie, doel en het (geredigeerde) commando.
-- WAAROM: voor echte klantopdrachten moet je achteraf kunnen aantonen wat er
--        wanneer op welk doel gebeurd is, en dat niemand dat logboek nadien heeft
--        bijgewerkt. Twee lagen bescherming:
--          1. De DB WEIGERT elke UPDATE, DELETE en TRUNCATE op deze tabel (triggers
--             hieronder). Ook de orchestrator zelf kan dus niets wijzigen of wissen.
--          2. Elke rij bevat de SHA-256 van zichzelf + de hash van de vorige rij
--             (hash-keten). Wie toch met beheerrechten de triggers uitschakelt en een
--             rij aanpast of tussenuit haalt, breekt de keten; backend/actielog.py
--             (verifieer_keten) en de pagina /logboek tonen dan exact waar.
--        De DB (niet de app) zet id, tijd en hashes, zodat de app geen tijdstip of
--        keten kan vervalsen. Secrets worden in backend/actielog.py geredigeerd
--        VÓÓR het insert: wat hier staat, staat er voorgoed.
-- Kanonieke vorm voor de hash (moet 1-op-1 matchen met actielog._kanoniek):
--   prev_hash ␟ id ␟ ts(UTC, 'YYYY-MM-DDTHH:MI:SS.US') ␟ actor ␟ actie ␟ doel ␟
--   target_id ␟ run_id ␟ commando ␟ resultaat ␟ details     (␟ = chr(31), NULL = '\N')
-- =============================================================================
CREATE TABLE IF NOT EXISTS action_log (
    id          BIGINT PRIMARY KEY,             -- door de trigger gezet, binnen het slot
    ts          TIMESTAMPTZ NOT NULL,           -- door de trigger gezet (clock_timestamp)
    actor       TEXT NOT NULL,                  -- wie/wat: 'ui', 'ui:<authentik-user>', 'scheduler', 'systeem', ...
    actie       TEXT NOT NULL,                  -- bv. 'aanval.start', 'proxmox.rollback', 'http.POST'
    doel        TEXT,                           -- IP / vm / pad waarop de actie sloeg
    target_id   INTEGER,                        -- bewust GEEN FK: logregels moeten blijven als een doel weg is
    run_id      INTEGER,                        -- idem, geen FK
    commando    TEXT,                           -- exact commando/API-call, GEREDIGEERD
    resultaat   TEXT,                           -- 'ok', exit-code, HTTP-status, foutmelding (geredigeerd)
    details     TEXT,                           -- extra JSON (als tekst: de hash moet exact reproduceerbaar zijn)
    prev_hash   TEXT NOT NULL,                  -- hash van de vorige rij (64 nullen voor de eerste)
    hash        TEXT NOT NULL UNIQUE            -- SHA-256 (hex) over de kanonieke vorm hierboven
);
-- WAAROM een eigen sequence i.p.v. BIGSERIAL: het id wordt pas BINNEN het
-- keten-slot getrokken. Anders kan een transactie met een lager id later
-- committen dan een met een hoger id, en klopt de volgorde van de keten niet meer.
CREATE SEQUENCE IF NOT EXISTS action_log_id_seq OWNED BY action_log.id;
CREATE INDEX IF NOT EXISTS idx_action_log_ts     ON action_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_action_log_target ON action_log(target_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_action_log_run    ON action_log(run_id);
-- Filteren op actie/actor is een voorvoegsel-LIKE ('proxmox.%'). Zonder
-- deze indexen werd een zeldzaam voorvoegsel een volledige tabelscan (14 ms bij 100.000
-- regels, lineair verder). text_pattern_ops laat LIKE 'x%' de index gebruiken, ook
-- als de DB-collatie niet 'C' is.
CREATE INDEX IF NOT EXISTS idx_action_log_actie  ON action_log(actie text_pattern_ops);
CREATE INDEX IF NOT EXISTS idx_action_log_actor  ON action_log(actor text_pattern_ops);

-- Kanonieke tekst van één rij. Eén functie, zodat trigger en eventuele handmatige
-- SQL-controle exact dezelfde vorm gebruiken.
CREATE OR REPLACE FUNCTION action_log_kanoniek(r action_log) RETURNS text AS $$
    SELECT concat(
        r.prev_hash, chr(31),
        r.id::text, chr(31),
        to_char(r.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), chr(31),
        r.actor, chr(31),
        r.actie, chr(31),
        COALESCE(r.doel, '\N'), chr(31),
        COALESCE(r.target_id::text, '\N'), chr(31),
        COALESCE(r.run_id::text, '\N'), chr(31),
        COALESCE(r.commando, '\N'), chr(31),
        COALESCE(r.resultaat, '\N'), chr(31),
        COALESCE(r.details, '\N'));
$$ LANGUAGE sql IMMUTABLE;

-- BEFORE INSERT: id, tijd en hashes zelf zetten (wat de app meestuurt wordt genegeerd).
CREATE OR REPLACE FUNCTION action_log_keten() RETURNS trigger AS $$
DECLARE
    vorige TEXT;
BEGIN
    -- Eén schrijver tegelijk aan de keten (transactie-slot, vrijgegeven bij commit).
    PERFORM pg_advisory_xact_lock(hashtext('action_log_keten'));
    NEW.id := nextval('action_log_id_seq');
    NEW.ts := clock_timestamp();
    SELECT hash INTO vorige FROM action_log ORDER BY id DESC LIMIT 1;
    NEW.prev_hash := COALESCE(vorige, repeat('0', 64));
    NEW.hash := encode(sha256(convert_to(action_log_kanoniek(NEW), 'UTF8')), 'hex');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- UPDATE / DELETE / TRUNCATE: altijd weigeren. Het logboek is append-only.
CREATE OR REPLACE FUNCTION action_log_onveranderlijk() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is onveranderlijk: % geweigerd', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

-- CREATE OR REPLACE TRIGGER (PG14+): idempotent zonder een moment zonder trigger
-- (een DROP + CREATE zou heel even een gat laten bij het herladen van dit schema).
CREATE OR REPLACE TRIGGER trg_action_log_keten
    BEFORE INSERT ON action_log
    FOR EACH ROW EXECUTE FUNCTION action_log_keten();
CREATE OR REPLACE TRIGGER trg_action_log_geen_wijziging
    BEFORE UPDATE OR DELETE ON action_log
    FOR EACH ROW EXECUTE FUNCTION action_log_onveranderlijk();
CREATE OR REPLACE TRIGGER trg_action_log_geen_truncate
    BEFORE TRUNCATE ON action_log
    FOR EACH STATEMENT EXECUTE FUNCTION action_log_onveranderlijk();

-- Extra slot op de deur: niemand behalve de eigenaar mag schrijven/wissen. (De
-- eigenaar wordt door de triggers hierboven tegengehouden; als iemand die
-- triggers uitschakelt, verraadt de hash-keten het.)
REVOKE UPDATE, DELETE, TRUNCATE ON action_log FROM PUBLIC;

-- Zegel per logregel: HMAC-SHA256 over "id:hash" met een sleutel die NIET in de database
-- staat (backend/actielog.py). WAAROM: de keten hierboven gebruikt geen geheim, dus wie de
-- triggers kan uitschakelen, kan ze helemaal opnieuw berekenen. Een zegel kan die niet maken.
-- Aparte tabel: de kanonieke vorm, en dus elke bestaande hash, blijft gelijk.
CREATE TABLE IF NOT EXISTS action_log_zegel (
    action_id   BIGINT PRIMARY KEY REFERENCES action_log(id),
    sleutel_id  TEXT NOT NULL,                  -- kort kenmerk van de sleutel, niet de sleutel zelf
    hmac        TEXT NOT NULL
);
CREATE OR REPLACE TRIGGER trg_action_log_zegel_geen_wijziging
    BEFORE UPDATE OR DELETE ON action_log_zegel
    FOR EACH ROW EXECUTE FUNCTION action_log_onveranderlijk();
CREATE OR REPLACE TRIGGER trg_action_log_zegel_geen_truncate
    BEFORE TRUNCATE ON action_log_zegel
    FOR EACH STATEMENT EXECUTE FUNCTION action_log_onveranderlijk();
REVOKE UPDATE, DELETE, TRUNCATE ON action_log_zegel FROM PUBLIC;

-- Contactgegevens die bij een logregel horen, bewust WEL te wissen. De regel in action_log
-- houdt enkel 'ref' en een controlegetal met zout over; na een DELETE hier is de keten nog
-- intact en zijn de gegevens weg.
CREATE TABLE IF NOT EXISTS action_log_persoon (
    ref         TEXT PRIMARY KEY,
    zout        TEXT NOT NULL,
    gegevens    TEXT NOT NULL,                  -- JSON: veldnaam -> waarde
    ts          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- ONTDUBBELEN  (backend/ontdubbel.py)
-- =============================================================================
-- dubbel_van: bij status 'Dubbel' het id van de hoofdbevinding. Nieuwe scans
-- schrijven naar die hoofdbevinding i.p.v. de dubbel te heropenen.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS dubbel_van TEXT
    REFERENCES findings(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_findings_dubbelsleutel ON findings (host, port, proto);

-- =============================================================================
-- DOEL ARCHIVEREN ("uit de lijst halen")
-- =============================================================================
-- WAT:   Een doel dat niet meer bestaat (bv. Plex-media2 na het weghalen van Plex)
--        kan gearchiveerd worden: weg uit de doelenlijst, scores en dekking, en
--        meteen buiten scope. Runs, bevindingen en logboek blijven bewaard.
-- WAAROM niet verwijderen: de historiek (en het actielogboek dat ernaar verwijst)
--        moet aantoonbaar blijven; een DELETE zou dat bewijs weggooien.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS gearchiveerd BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS gearchiveerd_op TIMESTAMPTZ;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS gearchiveerd_door TEXT;

-- -----------------------------------------------------------------------------
-- Rapport in klantstijl: accentkleur (#rrggbb), vertrouwelijkheidslabel,
-- opsteller en pad naar het logo (PNG/JPEG onder RESULTS_DIR/opdrachten/<id>/).
-- Puur cosmetisch, raakt geen scope of poort. Idempotent.
-- -----------------------------------------------------------------------------
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS rapport_kleur TEXT;
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS rapport_label TEXT;
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS rapport_opsteller TEXT;
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS rapport_logo TEXT;

-- -----------------------------------------------------------------------------
-- Vergelijking tussen runs. Per run: welke bevindingen die run ZELF
-- aantoonde (niet enkel first/last seen), en of het doel bereikbaar was. Zo kan je
-- twee willekeurige runs, of een doel op twee data, exact naast elkaar leggen.
-- Enkel lezen voor de UI; raakt geen poort of status. Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS run_waarnemingen (
    run_id      BIGINT NOT NULL REFERENCES attack_runs(id) ON DELETE CASCADE,
    finding_id  TEXT   NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    severity    severity_t NOT NULL DEFAULT 'INFO',
    PRIMARY KEY (run_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_run_waarnemingen_fid ON run_waarnemingen(finding_id);
-- NULL = run van vóór deze kolom (onbekend); TRUE = doel bereikbaar, dus 'niet meer
-- gezien' betekent echt opgelost; FALSE = niet kunnen kijken.
ALTER TABLE attack_runs ADD COLUMN IF NOT EXISTS doel_bereikbaar BOOLEAN;
CREATE INDEX IF NOT EXISTS idx_runs_target_tijd ON attack_runs(target_id, created_at DESC);
-- Indexen voor de zwaarste lijsten. WAAROM: het dashboard sorteert alle
-- runs op tijd (recente runs, /runs-pagina) en zoekt afgebroken runs op eindtijd;
-- zonder index is dat een volledige tabelscan + sort, bij elke paginalaad (en het
-- dashboard ververst zichzelf tijdens een run). Idempotent (IF NOT EXISTS).
CREATE INDEX IF NOT EXISTS idx_runs_tijd ON attack_runs(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_runs_status_tijd ON attack_runs(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_afgebroken ON attack_runs(finished_at DESC)
    WHERE status = 'afgebroken';
-- Bevindingen per doel én status (doelpagina, v_open_findings, hardening-score).
CREATE INDEX IF NOT EXISTS idx_findings_tgt_stat ON findings(target_id, status);
-- Vervaldatum van een risico-acceptatie. Na deze datum zet risico.py de
-- bevinding terug op 'Te verifiëren'. NULL = geen acceptatie, of een acceptatie van
-- vóór deze kolom (die blijft ongemoeid tot een mens ze opnieuw zet).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risico_tot DATE;
CREATE INDEX IF NOT EXISTS idx_findings_risico_tot ON findings(risico_tot)
    WHERE status = 'Geaccepteerd risico';

-- Sessieversie. Elke login krijgt het huidige nummer in zijn (ondertekende)
-- cookie; een beheerder kan het nummer ophogen ("alle sessies intrekken"), waarna elke
-- bestaande OIDC-sessie ongeldig is. WAAROM in de DB en niet een nieuwe sessiesleutel:
-- de sleutel staat in een 600-bestand op de box en vraagt een herstart; dit werkt
-- meteen vanuit de UI. Eén rij (id = 1).
CREATE TABLE IF NOT EXISTS auth_status (
    id            INT PRIMARY KEY CHECK (id = 1),
    sessie_versie INT NOT NULL DEFAULT 0,
    gewijzigd_op  TIMESTAMPTZ,
    door          TEXT
);
INSERT INTO auth_status (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- -----------------------------------------------------------------------------
-- Wekelijkse hardening-samenvatting. Eén rij per week (maandag),
-- met de berekende samenvatting als JSON, zodat de pagina de historiek en de trend
-- (score t.o.v. vorige week) kan tonen. Enkel lezen/samenvatten. Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS weekoverzichten (
    week_start   DATE PRIMARY KEY,                  -- maandag (ingestelde tijdzone)
    inhoud       JSONB NOT NULL,
    gemeld       BOOLEAN NOT NULL DEFAULT FALSE,    -- ntfy-melding verstuurd?
    melding_info TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Sinds wanneer de melding 'bezig' is: stopte de app onderweg, dan probeert de lus opnieuw.
ALTER TABLE weekoverzichten ADD COLUMN IF NOT EXISTS melding_sinds TIMESTAMPTZ;

-- -----------------------------------------------------------------------------
-- Doelen die ClusterForge niet meer kent. De inventaris-sync zet
-- cf_verdwenen_sinds wanneer een CF-doel (cf_node_id gezet) niet meer in de
-- inventaris staat, en wist het als het terugkomt. Het dashboard stelt dan voor om
-- het doel te archiveren. Er wordt NOOIT iets automatisch weggehaald. Idempotent.
-- -----------------------------------------------------------------------------
ALTER TABLE targets ADD COLUMN IF NOT EXISTS cf_verdwenen_sinds TIMESTAMPTZ;
-- PT-06 (security review 21-12): wat ClusterForge voor een BESTAAND doel voorstelt
-- maar niet automatisch toegepast wordt (wegwerp, aanval-/rollbackrecht, andere
-- vm_id of node). De beheerder beslist op de doelpagina. NULL = geen voorstel.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS cf_voorstel JSONB;

-- -----------------------------------------------------------------------------
-- CF-patchstatus per doel. Elke keer dat we bij ClusterForge
-- teruglezen wat het na een import gefixt zegt te hebben (knop op de doelpagina of
-- de hertest), komt het genormaliseerde antwoord hier. WAAROM bewaren: de
-- doelpagina toont het per bevinding zonder bij elke paginalading CF aan te spreken,
-- en je ziet achteraf wat CF wanneer claimde. CF is CONTEXT, geen bewijs: niets
-- hier zet een bevinding op opgelost; dat doet enkel onze eigen herscan. Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cf_patchstatus (
    id           BIGSERIAL PRIMARY KEY,
    target_id    INT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    cf_run_id    TEXT,
    ok           BOOLEAN NOT NULL,
    status       TEXT,                               -- CF-status of de reden van falen
    gefixt       JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{host,port,titel,cve,status}]
    door         TEXT,                               -- 'ui:<gebruiker>' of 'hertest'
    opgehaald_op TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cf_patchstatus_doel ON cf_patchstatus (target_id, opgehaald_op DESC);

-- -----------------------------------------------------------------------------
-- Rapportmomenten. Bij elke rapport-PDF bewaren we de telling open
-- bevindingen per ernst, zodat het volgende rapport van dezelfde opdracht de trend
-- kan tonen ("kritiek 2, was 3"). WAAROM bij de PDF en niet bij elke HTML-weergave:
-- de PDF is wat de klant krijgt; vergelijken met elke keer dat iemand de pagina
-- opende, zegt niets. Geen namen of IP's, enkel getallen. Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rapport_momenten (
    id             BIGSERIAL PRIMARY KEY,
    opdracht_id    INT NOT NULL,
    taal           TEXT NOT NULL,
    open_per_ernst JSONB NOT NULL,           -- {"KRITIEK": 2, "HOOG": 3, ...}
    aantal_open    INT NOT NULL,
    gemaakt_op     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rapport_momenten_opdracht ON rapport_momenten (opdracht_id, gemaakt_op DESC);

-- -----------------------------------------------------------------------------
-- Lokale accounts. "Authentik/LDAP is een toevoeging,
-- geen omzetting." Lokale aanmelding (gebruiker + wachtwoord + MFA) moet altijd
-- werken, ook als Authentik of nginx plat ligt. Beheer via
-- 'python -m backend.lokale_accounts'. Geen standaardaccount.
--   wachtwoord_hash   : 'scrypt$n$r$p$zout$hash', nooit het wachtwoord zelf
--   totp_geheim       : MFA-geheim, versleuteld ('v1:...', backend/geheimkluis.py, context
--                       'totp/<naam>'). Oude waarden in klare tekst versleutelt de app bij
--                       het opstarten (de sleutel staat bewust niet in de DB)
--   laatste_totp_stap : elke code werkt maar één keer
--   mislukt/slot_tot  : fouten op rij; na de grens op slot tot slot_tot. Tijdens een slot
--                       telt mislukt de nog toegelaten controles
--   oidc_sub          : enkel gezet na EXPLICIET koppelen in "Mijn account" (V4),
--                       nooit automatisch op naam of e-mail
--   sessie_versie     : elke lokale login zet dit nummer in zijn (ondertekende) cookie; een
--                       nieuw wachtwoord, een nieuw MFA-geheim of uitschakelen hoogt het op,
--                       waarna de bestaande sessies van dit account niet meer gelden
-- Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS lokale_gebruikers (
    id                SERIAL PRIMARY KEY,
    naam              TEXT NOT NULL UNIQUE CHECK (naam ~ '^[a-z0-9][a-z0-9._-]{1,63}$'),
    wachtwoord_hash   TEXT NOT NULL,
    totp_geheim       TEXT NOT NULL,
    laatste_totp_stap BIGINT,
    rol               TEXT NOT NULL DEFAULT 'beheer' CHECK (rol IN ('beheer', 'lezen')),
    uitgeschakeld     BOOLEAN NOT NULL DEFAULT FALSE,
    mislukt           INT NOT NULL DEFAULT 0,
    slot_tot          TIMESTAMPTZ,
    oidc_sub          TEXT UNIQUE,
    laatste_login     TIMESTAMPTZ,
    aangemaakt_op     TIMESTAMPTZ NOT NULL DEFAULT now(),
    gewijzigd_op      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Sessies van vóór deze kolom dragen geen nummer en gelden als versie 0: niemand wordt
-- door de update zelf uitgelogd.
ALTER TABLE lokale_gebruikers ADD COLUMN IF NOT EXISTS sessie_versie INT NOT NULL DEFAULT 0;

-- -----------------------------------------------------------------------------
-- lokale_api_tokens: API-tokens per lokaal account
-- -----------------------------------------------------------------------------
-- WAAROM: extensies en API-clients moeten kunnen werken zonder browser-login en
-- zonder Authentik (principe 1-12). Een token hoort bij één lokaal account en
-- krijgt diens rol (lezen/beheer); uitschakelen van het account stopt het token.
--   token_hash : sha256 (hex) van het token; het token zelf wordt nooit bewaard en
--                enkel één keer getoond bij het aanmaken
--   prefix     : eerste tekens, om een token in de lijst te herkennen
-- Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS lokale_api_tokens (
    id               SERIAL PRIMARY KEY,
    gebruiker_id     INT NOT NULL REFERENCES lokale_gebruikers(id) ON DELETE CASCADE,
    label            TEXT NOT NULL DEFAULT '',
    token_hash       TEXT NOT NULL UNIQUE,
    prefix           TEXT NOT NULL,
    aangemaakt_op    TIMESTAMPTZ NOT NULL DEFAULT now(),
    laatst_gebruikt  TIMESTAMPTZ,
    ingetrokken_op   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS lokale_api_tokens_gebruiker ON lokale_api_tokens (gebruiker_id);

-- -----------------------------------------------------------------------------
-- webpentest_runs (13-12): web-pentestmodule voor je EIGEN servers/webapps
-- -----------------------------------------------------------------------------
-- WAT:   één rij per web-pentest op één basis-URL (bv. https://app.example.com),
--        met de bevindingen (ernst, prioriteit, fixadvies), ontdekte endpoints,
--        herkende softwareversies (CPE, voor de CVE-verrijking) en het oordeel
--        (cijfer + 'klaar om online te zetten?'). Zie backend/webpentest.py.
-- WAAROM apart van findings/attack_runs: dit werkt op URL/hostnaam (achter
--        Cloudflare = publiek IP), niet op een doel-IP uit targets; de harde
--        poorten van de aanvalsketen (doeltype, snapshot) gaan over IP-doelen.
-- REDACTIE: in deze tabel staat NOOIT response-inhoud, broncode, cookie-waarde of
--        dump: enkel type + pad + headernaam (zelfde regel als findings.py).
--   bevestigd_host  : de host die de beheerder zelf overtypte als doelbevestiging
--   zwaar_bevestigd : extra bevestiging voor het zware profiel (per run)
-- Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webpentest_runs (
    id              BIGSERIAL PRIMARY KEY,
    app             TEXT,                       -- slug uit config/eigen-projecten.json (optioneel)
    basis_url       TEXT NOT NULL,
    host            TEXT NOT NULL,
    profiel         TEXT NOT NULL CHECK (profiel IN ('licht', 'zwaar', 'diep')),
    status          TEXT NOT NULL DEFAULT 'wachtrij'
                    CHECK (status IN ('wachtrij', 'bezig', 'klaar', 'mislukt', 'gestopt')),
    gestart_door    TEXT NOT NULL DEFAULT '',
    bevestigd_host  TEXT NOT NULL,
    zwaar_bevestigd BOOLEAN NOT NULL DEFAULT FALSE,
    -- Vangnet in de DB: een zware run zonder extra bevestiging kan niet bestaan.
    CHECK (profiel <> 'zwaar' OR zwaar_bevestigd),
    aangemaakt_op   TIMESTAMPTZ NOT NULL DEFAULT now(),
    gestart_op      TIMESTAMPTZ,
    klaar_op        TIMESTAMPTZ,
    verzoeken       INT NOT NULL DEFAULT 0,
    bevindingen     JSONB NOT NULL DEFAULT '[]'::jsonb,
    endpoints       JSONB NOT NULL DEFAULT '{}'::jsonb,
    software        JSONB NOT NULL DEFAULT '[]'::jsonb,
    notities        JSONB NOT NULL DEFAULT '[]'::jsonb,
    oordeel         JSONB,
    fout            TEXT
);
CREATE INDEX IF NOT EXISTS webpentest_runs_app ON webpentest_runs (app, id DESC);

-- -----------------------------------------------------------------------------
-- dbpentest_doelen + dbpentest_runs (13-12): database-pentestmodule voor jouw
-- EIGEN PostgreSQL- (Patroni) en MariaDB-clusters (Galera). Zie backend/dbpentest.py.
-- -----------------------------------------------------------------------------
-- WAT:   een doel = één cluster (engine + clusterleden als IP's + optioneel een
--        auditaccount). Een run = één controle met bevindingen (ernst, prioriteit,
--        fixadvies), open poorten per host, herkende versies (CPE) en een oordeel A-F.
-- GEHEIMEN: het WACHTWOORD van het auditaccount staat NOOIT in de DB, maar in een
--        600-bestand onder RESULTS_DIR/dbpentest/geheimen/. Hier enkel de gebruikersnaam.
-- REDACTIE: nooit tabelinhoud, dumps, hashes of archive_command-tekst; enkel namen
--        van rollen/regels/instellingen + type + pad.
-- Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dbpentest_doelen (
    id             BIGSERIAL PRIMARY KEY,
    naam           TEXT NOT NULL UNIQUE,
    engine         TEXT NOT NULL CHECK (engine IN ('postgresql', 'mariadb')),
    hosts          TEXT[] NOT NULL,             -- clusterleden (IP's, door dbscope gecontroleerd)
    db_poort       INT,                         -- leeg = 5432 / 3306
    gebruiker      TEXT NOT NULL DEFAULT '',    -- auditaccount (leeg = enkel netwerkchecks)
    database       TEXT NOT NULL DEFAULT '',    -- PostgreSQL: database om mee te verbinden
    aangemaakt_op  TIMESTAMPTZ NOT NULL DEFAULT now(),
    bijgewerkt_op  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS dbpentest_runs (
    id              BIGSERIAL PRIMARY KEY,
    doel_id         BIGINT REFERENCES dbpentest_doelen(id) ON DELETE SET NULL,
    doel_naam       TEXT NOT NULL,
    engine          TEXT NOT NULL CHECK (engine IN ('postgresql', 'mariadb')),
    hosts           TEXT[] NOT NULL,
    profiel         TEXT NOT NULL CHECK (profiel IN ('licht', 'zwaar')),
    status          TEXT NOT NULL DEFAULT 'wachtrij'
                    CHECK (status IN ('wachtrij', 'bezig', 'klaar', 'mislukt', 'gestopt')),
    gestart_door    TEXT NOT NULL DEFAULT '',
    bevestigd_naam  TEXT NOT NULL,              -- de doelnaam die de beheerder zelf overtypte
    zwaar_bevestigd BOOLEAN NOT NULL DEFAULT FALSE,
    -- Vangnet in de DB: een zware run zonder extra bevestiging kan niet bestaan.
    CHECK (profiel <> 'zwaar' OR zwaar_bevestigd),
    geauth          BOOLEAN NOT NULL DEFAULT FALSE,
    aangemaakt_op   TIMESTAMPTZ NOT NULL DEFAULT now(),
    gestart_op      TIMESTAMPTZ,
    klaar_op        TIMESTAMPTZ,
    verbindingen    INT NOT NULL DEFAULT 0,
    bevindingen     JSONB NOT NULL DEFAULT '[]'::jsonb,
    poorten         JSONB NOT NULL DEFAULT '{}'::jsonb,
    software        JSONB NOT NULL DEFAULT '[]'::jsonb,
    notities        JSONB NOT NULL DEFAULT '[]'::jsonb,
    oordeel         JSONB,
    fout            TEXT
);
CREATE INDEX IF NOT EXISTS dbpentest_runs_doel ON dbpentest_runs (doel_id, id DESC);

-- -----------------------------------------------------------------------------
-- infra_doelen + infra_runs (13-12): gedeelde opslag van de infra-pentestmodules
-- (segmentatie, Docker, SSH, Proxmox, Authentik, NPM). Zie backend/infrakern.py.
-- -----------------------------------------------------------------------------
-- WAT:   een doel = de formulierwaarden van één module (zonder geheim); een run = één
--        controle met bevindingen, waarnemingen (module-specifieke tabel), software en
--        een oordeel A-F. meetpunt = naam van een extern meetpunt (segmentatie).
-- GEHEIMEN: tokens/wachtwoorden staan NOOIT hier, maar in een 600-bestand onder
--        RESULTS_DIR/infra/geheimen/.
-- Idempotent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS infra_doelen (
    id             BIGSERIAL PRIMARY KEY,
    module         TEXT NOT NULL,
    naam           TEXT NOT NULL,
    instellingen   JSONB NOT NULL DEFAULT '{}'::jsonb,
    aangemaakt_op  TIMESTAMPTZ NOT NULL DEFAULT now(),
    bijgewerkt_op  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (module, naam)
);

CREATE TABLE IF NOT EXISTS infra_runs (
    id              BIGSERIAL PRIMARY KEY,
    module          TEXT NOT NULL,
    doel_id         BIGINT REFERENCES infra_doelen(id) ON DELETE SET NULL,
    doel_naam       TEXT NOT NULL,
    instellingen    JSONB NOT NULL DEFAULT '{}'::jsonb,
    profiel         TEXT NOT NULL CHECK (profiel IN ('licht', 'zwaar')),
    status          TEXT NOT NULL DEFAULT 'wachtrij'
                    CHECK (status IN ('wachtrij', 'bezig', 'klaar', 'mislukt', 'gestopt')),
    gestart_door    TEXT NOT NULL DEFAULT '',
    bevestigd_naam  TEXT NOT NULL,
    zwaar_bevestigd BOOLEAN NOT NULL DEFAULT FALSE,
    -- Vangnet in de DB: een zware run zonder extra bevestiging kan niet bestaan.
    CHECK (profiel <> 'zwaar' OR zwaar_bevestigd),
    meetpunt        TEXT,
    aangemaakt_op   TIMESTAMPTZ NOT NULL DEFAULT now(),
    gestart_op      TIMESTAMPTZ,
    klaar_op        TIMESTAMPTZ,
    verbindingen    INT NOT NULL DEFAULT 0,
    bevindingen     JSONB NOT NULL DEFAULT '[]'::jsonb,
    waarnemingen    JSONB NOT NULL DEFAULT '{}'::jsonb,
    software        JSONB NOT NULL DEFAULT '[]'::jsonb,
    notities        JSONB NOT NULL DEFAULT '[]'::jsonb,
    oordeel         JSONB,
    fout            TEXT
);
CREATE INDEX IF NOT EXISTS infra_runs_module ON infra_runs (module, id DESC);

-- =============================================================================
-- app_instellingen (Over & updates, 13-12): instelbare links in de UI
-- =============================================================================
-- WAT:   kleine sleutel/waarde-tabel voor wat een beheerder in de UI instelt i.p.v.
--        in config.env: 'koffie_url' (Buy me a coffee, leeg = uit) en 'docs_url'.
-- WAAROM: De beheerder vult zijn eigen koffielink zelf in; niets hardcoded. Geen secrets:
--        enkel publieke links (backend/over.py valideert: enkel https).
-- Idempotent: CREATE ... IF NOT EXISTS (het schema wordt op de box telkens opnieuw geladen).
CREATE TABLE IF NOT EXISTS app_instellingen (
    sleutel         TEXT PRIMARY KEY,
    waarde          TEXT NOT NULL DEFAULT '',
    gewijzigd_door  TEXT,
    gewijzigd_op    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- lichte_scans (13-12): autonome LICHTE scans van de web- en infra-modules
-- =============================================================================
-- WAT:   één rij per poging van backend/lichtescans.py (achtergrond-lus of CLI
--        'python -m backend.scan --licht'): welke module, welk doel, welke run in
--        webpentest_runs/infra_runs, de uitkomst en de (gehashte) sleutels van de
--        bevindingen, zodat de volgende scan weet wat nieuw en wat verdwenen is.
-- WAAROM: de box draait de lichte profielen zelf op een ritme
--        (LICHTE_SCANS_INTERVAL_UUR); deze tabel bepaalt wat achterstallig is.
-- GEEN IP's in bevinding_sleutels (sha256-hash). Idempotent.
CREATE TABLE IF NOT EXISTS lichte_scans (
    id                  BIGSERIAL PRIMARY KEY,
    soort               TEXT NOT NULL,           -- web | segmentatie | docker | ssh | proxmox | authentik | npm
    doel_sleutel        TEXT NOT NULL,           -- web:<app> of infra:<doel-id>
    doel_naam           TEXT NOT NULL,
    trigger             TEXT NOT NULL CHECK (trigger IN ('auto', 'cli')),
    status              TEXT NOT NULL DEFAULT 'bezig'
                        CHECK (status IN ('bezig', 'klaar', 'gestopt', 'mislukt', 'geweigerd', 'overgeslagen')),
    run_id              BIGINT,                  -- id in webpentest_runs (web) of infra_runs (rest)
    reden               TEXT,
    aantal              INT NOT NULL DEFAULT 0,
    bevinding_sleutels  JSONB NOT NULL DEFAULT '[]'::jsonb,
    gestart_op          TIMESTAMPTZ NOT NULL DEFAULT now(),
    klaar_op            TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS lichte_scans_doel ON lichte_scans (soort, doel_sleutel, id DESC);

-- Kali valt weg (13-12: pentest draait volledig standalone op de box). Nieuwe
-- attack_runs-rijen krijgen standaard de docker-engine (attacker-container); de
-- enum-waarde 'kali-ssh' blijft bestaan voor oude rijen. Idempotent.
ALTER TABLE attack_runs ALTER COLUMN engine SET DEFAULT 'docker';

-- Security-bundel 13-12: web-pentestdoel gemarkeerd als 'achter NPM' (reverse proxy doet
-- TLS); dan is ontbrekende HTTPS info en wordt directe bereikbaarheid apart gemeld. Idempotent.
ALTER TABLE webpentest_runs ADD COLUMN IF NOT EXISTS achter_npm BOOLEAN NOT NULL DEFAULT FALSE;

-- Security-bundel 13-12 ronde 2: hartslag van lopende runs (backend/hartslag.py). De
-- opruimfunctie sluit enkel runs zonder recente hartslag af, zodat een run die in een
-- ander proces (CLI) nog leeft niet meer op 'mislukt' gezet wordt. Idempotent.
ALTER TABLE webpentest_runs ADD COLUMN IF NOT EXISTS hartslag_op TIMESTAMPTZ;
ALTER TABLE infra_runs ADD COLUMN IF NOT EXISTS hartslag_op TIMESTAMPTZ;
ALTER TABLE dbpentest_runs ADD COLUMN IF NOT EXISTS hartslag_op TIMESTAMPTZ;

-- Logreview 13-12: web-pentestprofiel 'diep (niet-destructief)' (externe scanners in de
-- scannercontainer). WAAROM opnieuw aanmaken: de profiel-CHECK liet enkel licht/zwaar
-- toe. Net als zwaar kan een diepe run in de DB niet bestaan zonder extra bevestiging.
-- Idempotent: enkel als de regel nog niet zo in de DB staat. WAAROM niet telkens opnieuw:
-- dat leest bij elke lading de hele tabel, met een exclusief slot.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'webpentest_runs_profiel_check'
                   AND conrelid = 'webpentest_runs'::regclass
                   AND pg_get_constraintdef(oid) LIKE '%''diep''%') THEN
        ALTER TABLE webpentest_runs DROP CONSTRAINT IF EXISTS webpentest_runs_profiel_check;
        ALTER TABLE webpentest_runs ADD CONSTRAINT webpentest_runs_profiel_check
            CHECK (profiel IN ('licht', 'zwaar', 'diep'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'webpentest_runs_diep_bevestigd'
                   AND conrelid = 'webpentest_runs'::regclass) THEN
        ALTER TABLE webpentest_runs ADD CONSTRAINT webpentest_runs_diep_bevestigd
            CHECK (profiel <> 'diep' OR zwaar_bevestigd);
    END IF;
END $$;

-- Logreview 13-12: web-pentest 'via NPM' = verbinden met het IP van NPM (eigen LAN-VIP)
-- met de hostnaam als Host-header en SNI. Bewaard zodat het rapport toont waarlangs
-- getest werd. Idempotent.
ALTER TABLE webpentest_runs ADD COLUMN IF NOT EXISTS via TEXT;

-- Deep scan 20-12: signing out revokes THIS session on the server too. The session
-- lives in a signed cookie, so clearing it in the browser left a copied cookie valid
-- until AUTH_SESSION_MAX_UUR. Each login now carries a random session id ('sid');
-- logout stores it here until the cookie would have expired anyway, and the auth
-- middleware refuses a cookie whose sid is listed. Expired rows are removed on the
-- next logout. Idempotent.
CREATE TABLE IF NOT EXISTS ingetrokken_sessies (
    sid TEXT PRIMARY KEY,
    tot TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS ingetrokken_sessies_tot ON ingetrokken_sessies (tot);
-- codescan_runs (20-12): code- and supply-chain scans of our OWN repositories and images
-- (backend/codescan.py, container pentest-codescan). One row = one project scanned by
-- Semgrep, gitleaks, Trivy, Grype, pip-audit, npm audit, govulncheck and OpenSSF Scorecard.
-- REDACTION: findings hold rule/package/version/path/reference only; never a secret value
-- (gitleaks --redact) or a source-code snippet. Idempotent.
CREATE TABLE IF NOT EXISTS codescan_runs (
    id             BIGSERIAL PRIMARY KEY,
    project        TEXT NOT NULL,                -- slug ('pentest' = this platform)
    project_naam   TEXT NOT NULL,
    repo           TEXT NOT NULL DEFAULT '',     -- https://github.com/<owner>/<repo>, '' = none in scope
    images         TEXT[] NOT NULL DEFAULT '{}',
    status         TEXT NOT NULL DEFAULT 'wachtrij'
                   CHECK (status IN ('wachtrij', 'bezig', 'klaar', 'mislukt', 'gestopt')),
    gestart_door   TEXT NOT NULL DEFAULT '',
    aangemaakt_op  TIMESTAMPTZ NOT NULL DEFAULT now(),
    gestart_op     TIMESTAMPTZ,
    klaar_op       TIMESTAMPTZ,
    hartslag_op    TIMESTAMPTZ,
    tools          JSONB NOT NULL DEFAULT '{}'::jsonb,   -- per tool: status, targets, findings, note
    bevindingen    JSONB NOT NULL DEFAULT '[]'::jsonb,
    telling        JSONB NOT NULL DEFAULT '{}'::jsonb,   -- per severity
    scorecard      NUMERIC(4, 1),                        -- OpenSSF Scorecard 0-10
    fout           TEXT
);
CREATE INDEX IF NOT EXISTS idx_codescan_runs_project ON codescan_runs(project, id DESC);

-- cert_vastgelegd (22-12): fingerprint of the server certificate seen at the first audit
-- login on an address (backend/certpin.py). A later login goes ahead only when the server
-- shows the same certificate. Idempotent.
CREATE TABLE IF NOT EXISTS cert_vastgelegd (
    adres          TEXT PRIMARY KEY,             -- ip:port
    vingerafdruk   TEXT NOT NULL,                -- SHA-256 of the DER certificate
    vastgelegd_op  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- app_uiterlijk (22-12): look of the app itself, one row, set by an administrator
-- (backend/uiterlijk.py). Kept in the database so that every node shows the same and a
-- backup includes it. NULL = the default. Idempotent.
CREATE TABLE IF NOT EXISTS app_uiterlijk (
    id                INT PRIMARY KEY CHECK (id = 1),
    accent            TEXT CHECK (accent ~ '^#[0-9a-f]{6}$'),
    logo              BYTEA,                     -- PNG, JPEG or WebP, at most 1 MB
    logo_type         TEXT,
    logo_hash         TEXT,
    achtergrond       BYTEA,                     -- PNG, JPEG or WebP, at most 5 MB
    achtergrond_type  TEXT,
    achtergrond_hash  TEXT,
    achtergrond_aan   BOOLEAN NOT NULL DEFAULT TRUE,
    gewijzigd_op      TIMESTAMPTZ NOT NULL DEFAULT now(),
    gewijzigd_door    TEXT NOT NULL DEFAULT ''
);

-- 'tijdzone' in app_instellingen (22-12): an installation that was already in use before
-- TIMEZONE existed keeps Europe/Brussels, the fixed value until then; a new one gets ''
-- (TZ, otherwise UTC). Decided once (ON CONFLICT DO NOTHING). Idempotent.
INSERT INTO app_instellingen (sleutel, waarde)
SELECT 'tijdzone', CASE WHEN EXISTS (SELECT 1 FROM action_log) OR EXISTS (SELECT 1 FROM attack_runs)
                          OR EXISTS (SELECT 1 FROM targets)
                        THEN 'Europe/Brussels' ELSE '' END
ON CONFLICT (sleutel) DO NOTHING;

-- Dubbele indexen weg (23-12): idx_runs_target_tijd en idx_findings_tgt_stat beginnen met
-- dezelfde kolom. En een index op de verwijzingen naar een run, bevinding, doel of snapshot:
-- het run-oordeel (ai.py) koppelt op first_run_id/last_seen_run en vergeleek anders elke
-- open run met elke bevinding, en wissen las telkens de hele tabel. Idempotent.
DROP INDEX IF EXISTS idx_runs_target;
DROP INDEX IF EXISTS idx_findings_tgt;
CREATE INDEX IF NOT EXISTS idx_findings_first_run    ON findings(first_run_id);
CREATE INDEX IF NOT EXISTS idx_findings_last_run     ON findings(last_seen_run);
CREATE INDEX IF NOT EXISTS idx_findings_hertest_run  ON findings(hertest_run_id) WHERE hertest_run_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_findings_exploit      ON findings(exploit_id);
CREATE INDEX IF NOT EXISTS idx_findings_dubbel       ON findings(dubbel_van) WHERE dubbel_van IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_fixes_finding         ON fixes(finding_id);
CREATE INDEX IF NOT EXISTS idx_fixes_run             ON fixes(verified_run_id);
CREATE INDEX IF NOT EXISTS idx_finding_events_run    ON finding_events(run_id) WHERE run_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_runs_snapshot         ON attack_runs(snapshot_id) WHERE snapshot_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cf_sync_run           ON cf_sync_log(run_id) WHERE run_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cf_sync_target        ON cf_sync_log(target_id) WHERE target_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_software_first_run    ON software_inventory(first_seen_run);
CREATE INDEX IF NOT EXISTS idx_software_last_run     ON software_inventory(last_seen_run);
CREATE INDEX IF NOT EXISTS idx_meld_target           ON meld_problemen(target_id) WHERE target_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS infra_runs_doel           ON infra_runs(doel_id) WHERE doel_id IS NOT NULL;

-- Slot van bovenaan vrijgeven. Nieuwe regels horen hierboven.
SELECT pg_advisory_unlock(hashtextextended('orchestrator_schema', 0));
