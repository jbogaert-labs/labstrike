# Een klantopdracht van begin tot einde

Dit is de volledige handleiding voor één opdracht, van het toestemmingsdocument tot het
archief. Runbook §9 is de korte versie. Het waarom van elke poort staat in
`docs/architectuur.md`.

De routes en bestanden tussen backticks worden in CI nagekeken
(`tests/test_klantopdracht_doc.py`). Verdwijnt een route of bestand, dan faalt die test.

> **Vuistregel:** zonder actieve opdracht draait er niets, ook geen scan. Een opdracht
> beperkt enkel. De globale poorten (scope, doeltype, toestemming, snapshot) blijven
> altijd gelden, wat de opdracht ook toelaat.

## 0. Vooraf: wat je nodig hebt

| Wat | Waarom |
|---|---|
| Ondertekend toestemmingsdocument (PDF) | Zonder kan een klantopdracht niet actief worden |
| Scope als CIDR-lijst + eventuele uitsluitingen | Moet binnen `SCOPE_ALLOWED_SUBNETS` van de box vallen |
| Tijdvenster (start/einde) en eventueel dagvenster | Buiten het venster weigert de opdracht-poort elke run |
| Contactpersoon bij de klant (naam, e-mail, telefoon) | Verplicht voor een klantopdracht; wie bel je bij een incident |
| Maximale destructiviteit | `read-only`, `intrusive` of `exploit`; standaard read-only |

Een "eigen omgeving" (je eigen lab) mag zonder contactpersoon, maar ook dan liever met
een toestemmingsnotitie.

## 1. Opdracht aanmaken

Ga naar `/opdrachten` en vul het formulier in (bewaren gaat via `POST /opdrachten`):

- **Klant en naam**: komen op het rapport en in de naam van het archief.
- **Scope**: één CIDR per regel. Elke range moet binnen `SCOPE_ALLOWED_SUBNETS` vallen,
  anders wordt de opdracht niet activeerbaar. **Uitsluiten** gaat altijd voor op scope.
- **Tijdvenster**: start en einde (UTC opgeslagen, Brusselse tijd getoond). Na het
  einde weigert de poort alles, ook als de opdracht nog "actief" staat.
  Je krijgt een ntfy-melding `OPDRACHT_WAARSCHUW_UUR` uur vóór het einde (standaard
  24) en nog één als ze verlopen is maar actief blijft staan (`backend/opdrachtwacht.py`).
- **Dagvenster** (optioneel): bv. 19:00-07:00 Brusselse tijd. Een venster over
  middernacht werkt.
- **Max. destructiviteit**: de zwaarste soort aanval die deze opdracht toelaat.
- **Autonoom toegestaan**: of de scheduler binnen deze opdracht zelf mag draaien.
  Destructief autonoom blijft daarnaast gebonden aan `SCHEDULER_INCLUDE_DESTRUCTIVE`
  (standaard uit) en aan het wegwerp-VLAN.
- **Regels**: vrije tekst met de afspraken (komt in rapport en archief).

Upload daarna het toestemmingsdocument via de knop op de opdracht
(`POST /opdrachten/{eid}/toestemming`). Het bestand is later terug op te vragen via
`GET /opdrachten/{eid}/toestemming` en zit ook in het archief.
Toegelaten zijn PDF, PNG, JPG, TXT, DOCX, EML en MSG tot 20 MB. De inhoud moet bij
het type passen: een hernoemd bestand (bv. HTML of een programma als `.pdf`) wordt
geweigerd. Op de box staat het document met rechten 600, in een map met rechten 700.
Elke download van het document komt in het actielogboek (wie, wanneer, welke hash).

Optioneel: huisstijl van de klant (logo, kleur) voor het rapport via
`POST /opdrachten/{eid}/huisstijl`.

Elke wijziging komt in de opdracht-audit en in het actielogboek
(`backend/actielog.py`).

## 2. Doelen koppelen

Twee manieren:

1. **Eén doel**: op `/opdrachten` een bestaand doel aan de opdracht hangen
   (`POST /opdrachten/doel`).
2. **CSV-import** (`POST /opdrachten/{eid}/doelen-import`, code in
   `backend/doelimport.py`). Plak of upload een CSV met per regel
   `ip[,hostname[,rol[,vm_id[,proxmox_node[,vm_type]]]]]`; een kopregel mag.
   - Eerst krijg je een **voorbeeld**: per regel *nieuw*, *koppelen* of *geweigerd*
     met de reden (buiten de globale scope, buiten de scope van deze opdracht,
     uitgesloten, ongeldig IP of hostnaam, dubbel). Er wordt dan nog niets bewaard.
   - Bij **Importeren** wordt alles opnieuw beoordeeld en worden enkel de goedgekeurde
     regels bewaard. Maximaal 500 regels.
   - Nieuwe doelen komen **altijd als productie** binnen (enkel read-only scans), en
     enkel *in scope* als je dat vakje aanvinkt.

Wat er daarna op een doel mag, hangt af van het doeltype:

| Doeltype | Wat mag | Wie zet het |
|---|---|---|
| `productie` (standaard) | Enkel read-only scans | Iedereen, standaard |
| `wegwerp` | Ook intrusive/exploit, mét snapshot | Enkel de CF-sync, voor een `template-clone` |

Een destructieve run vraagt bovendien `pentest_allowed` (uit ClusterForge) en een
geslaagde Proxmox-snapshot. De DB-triggers weigeren hem anders zelf.

## 3. Activeren

Knop **Activeren** (`POST /opdrachten/{eid}/activeer`). Er kan maar één opdracht
tegelijk actief zijn: de vorige gaat in dezelfde transactie uit.

Activeren lukt enkel als:

1. de scope ingevuld is;
2. er een toestemmingsdocument is (verplicht voor een klantopdracht);
3. er een contactpersoon is (behalve bij een eigen omgeving);
4. het tijdvenster nog niet voorbij is;
5. elke scope-range binnen `SCOPE_ALLOWED_SUBNETS` valt.

Lukt het niet, dan staat de reden bovenaan de pagina. Staat ze actief, dan zegt een balk eronder of er
**nu** iets mag draaien (tijdvenster, dagvenster, toestemming) en zo nee, wanneer het
weer opengaat. Per doel gelden daarna nog de gewone poorten. Scripts kunnen de actieve
opdracht opvragen via `GET /api/opdrachten/actief`.

## 4. Draaien

Elke run (knop, hertest of scheduler) gaat door deze opdracht-poort
(`backend/engagements.py`, `check_run`). Ze weigert, in deze volgorde, als:

- er geen actieve opdracht is, of geen toestemmingsdocument;
- het tijdvenster nog niet begonnen of al voorbij is;
- het nu buiten het dagvenster is;
- het doel niet bij **deze** opdracht hoort (privé-ranges overlappen tussen klanten);
- het IP uitgesloten is of buiten de scope van de opdracht valt;
- de aanval destructiever is dan de opdracht toelaat.

Een geweigerde run staat als *geblokkeerd* in de runlijst, met de reden. De trigger
`trg_runs_engagement` in `db/schema.sql` vangt een rechtstreekse insert op.

Read-only recon (nmap, http-enum) is genoeg voor een eerste beeld. Aanvallen op een
wegwerp-kloon kunnen per doel vanaf de doelpagina.

## 5. Opvolgen tijdens de opdracht

Alles op de doelpagina (`/targets/{target_id}`) en het dashboard:

- **Eigenaar en deadline** per bevinding (`POST /findings/{finding_id}/opvolging`). De
  deadline volgt standaard uit `SLA_DAGEN` per ernst; te laat staat rood.
- **Mijn bevindingen**: op het dashboard `?mijn=1` toont enkel wat aan jou toegewezen
  is (op basis van je Authentik-naam of e-mail).
- **Status zetten** (`POST /findings/{finding_id}/status`): bv. Bevestigd, In
  behandeling, Gefixt, Vals positief of **Geaccepteerd risico**. Een aanvaard risico
  vraagt een reden en een einddatum (hooguit `RISICO_MAX_DAGEN` dagen); daarna gaat
  het vanzelf weer open.
- **Bulk-triage** (`POST /targets/{target_id}/bevindingen-bulk`): vink meerdere
  bevindingen aan en zet ze in één keer op een status, met één notitie. Verborgen
  rijen (door de filter) gaan nooit stil mee. Maximaal 200 per keer.
- **Dubbels** met de hand samenvoegen (`POST /findings/{finding_id}/dubbel`), of alle
  identieke dubbels van een doel in één keer (`POST /targets/{target_id}/ontdubbel`,
  de oudste blijft).
- **Hertest** van één bevinding (`POST /findings/{finding_id}/hertest`): draait enkel
  de exploit die de bevinding vond, door dezelfde poorten.
- **CF-patchstatus** (`POST /targets/{target_id}/cf-patchstatus`): haalt op wat ClusterForge
  zegt dat gepatcht is. Dat is een *claim* (blauwe badge "CF: …"); pas een hertest bewijst het.

Bevindingen gaan, geredigeerd, naar de AI voor advies (`backend/ai.py`). Dat advies
beslist niets.

## 6. Afsluiten

1. **Stoppen**: `POST /opdrachten/{eid}/stop`. Vanaf nu draait er niets meer binnen
   deze opdracht. Stop vóór je het rapport maakt, zodat het niet meer verandert.
2. **Rapport** (`GET /opdrachten/{opdracht_id}/rapport`, NL of EN, HTML of PDF):
   - De PDF wordt in de achtergrond gemaakt (`backend/rapportjob.py`): je krijgt een
     wachtpagina (`/rapporten/{job_id}`) die zichzelf ververst, met een downloadlink
     zodra hij klaar is. Het bestand blijft 24 uur op de box (rechten 600) en wordt
     daarna gewist. Voor een script geeft `?formaat=pdf&direct=1` de PDF meteen.
   - Het rapport bevat per bevinding de termijn, een tabel met **aanvaarde risico's**
     (tot wanneer, waarom) en een **trend** tegenover het vorige rapport van dezelfde
     opdracht (open per ernst, met het verschil).
   - Elke download komt in het actielogboek.
3. **Archief** (`GET /opdrachten/{eid}/archief.zip`, code in `backend/archief.py`):
   rapport NL + EN, bevindingen met volledige historiek, runs, opdracht-audit, het
   actielogboek van deze opdracht met hashes, het toestemmingsdocument en een
   `MANIFEST.sha256`. Nakijken na uitpakken: `sha256sum -c MANIFEST.sha256`. Geen ruwe
   aanval-output, geen serverpaden.
4. **Bewaren**: archief + toestemmingsdocument samen buiten de box (klantdossier).

## 7. Opruimen

- Ruwe output in `results/` wordt automatisch gewist na `RESULTS_BEWAAR_DAGEN`
  (`backend/opruimen.py`).
- Oude snapshots ruimt `backend/cleanup.py` op. Het laat snapshots zonder geldige tijd
  en snapshots van een run die nog bezig is altijd staan.
- Doelen blijven bestaan na de opdracht. Zet ze uit scope als de klant afgesloten is,
  zodat een volgende opdracht er niet per ongeluk bij kan.
- Een hangende run of een snapshot die blijft staan: zie runbook §3. Niet met de hand
  in de DB of op Proxmox opruimen zonder die stappen.

## 8. Snel nakijken: waarom draait mijn run niet?

| Melding begint met | Kijk naar |
|---|---|
| "geen actieve opdracht" | §3, activeren |
| "is nog niet begonnen" / "is verlopen" | Tijdvenster van de opdracht |
| "buiten het dagvenster" | Dagvenster (Brusselse tijd) |
| "doel hoort niet bij de actieve opdracht" | §2, doel koppelen |
| "valt buiten de scope" / "is uitgesloten" | Scope en uitsluitingen van de opdracht |
| "staat maximaal … toe" | Max. destructiviteit van de opdracht |
| Iets over doeltype, toestemming of snapshot | Globale poorten, zie `docs/architectuur.md` §3 |
