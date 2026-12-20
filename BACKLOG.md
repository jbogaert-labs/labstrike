<!--
WAT:    De werklijst voor de pentest-orchestrator: wat er nog gebouwd wordt, in de
        volgorde waarin het opgepakt wordt, met de PR waarin het zit.
WAAROM: Jonas (30-11): "als je lijst leeg is, stop niet". Eén lijst in de repo, zodat
        iedereen ziet wat af is, wat loopt en wat nog komt. Is ze leeg, dan komt er
        een nieuwe ronde van minstens 10 punten.
REGELS: elk punt = eigen PR met groene CI, gestapeld op de vorige. Nooit iets
        destructiefs inschakelen (INCLUDE_DESTRUCTIVE blijft uit), niet uitrollen
        (dat doet de orchestrator-sessie), geen secrets in git.
-->
# Backlog

Status: ✅ af (PR open of gemerged) · 🔧 bezig · ⏳ gepland.

## V. Ronde 20 (1-12): SSO-principe van Jonas, eerst

Jonas (1-12), voor alle projecten: **Authentik/LDAP is een toevoeging, geen omzetting.** Lokale aanmelding (gebruiker + wachtwoord + MFA) moet altijd blijven werken: voor extensies en API-clients, als Authentik of nginx plat ligt, en bij een eigen LDAP-cluster. SSO mag lokale login nooit uitschakelen. Een SSO-login maakt nooit een nieuw account voor een gebruiker die al bestaat; koppelen gebeurt enkel expliciet (in de gebruikersinstellingen), nooit automatisch.

**Toetsing van de huidige code** (`backend/auth.py`, 1-12):
- Er bestaat **geen lokale login**. De enige manieren binnen zijn Authentik-OIDC en de forward-auth-header van de proxy. Ligt Authentik plat, dan kan niemand iets wijzigen (stand `auto`: vergrendeld) of zelfs kijken (stand `true`: 503). Dat botst rechtstreeks met het principe.
- Er is geen gebruikerstabel: een SSO-login maakt (nog) geen account aan. Zodra er lokale accounts zijn, mag een SSO-login met dezelfde naam daar **niet** stil aan vastgeplakt worden. Vandaag zou dat wel gebeuren via de naam: actor `ui:<naam>` en "Mijn bevindingen" (`eigen_namen`) kijken enkel naar de naam, niet naar de bron.
- Uitloggen stuurt altijd door naar Authentik (end-session), ook voor iemand die niet via Authentik binnenkwam.
- Extensies en API-clients hebben geen eigen manier om in te loggen (enkel `/metrics` heeft een los token).

| # | Soort | Punt | Status |
|---|---|---|---|
| V0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #271 |
| V1 | Security | **Lokale accounts**: tabel `lokale_gebruikers` (naam, wachtwoordhash met scrypt, rol beheer/lezen, uitgeschakeld), beheerscript om accounts aan te maken, wachtwoord te zetten en uit te schakelen. Geen standaardaccount, geen standaardwachtwoord | ✅ #272 |
| V2 | Security | **Lokale login met verplichte MFA** (TOTP, RFC 6238): `/auth/lokaal`, wachtwoord en code samen gecontroleerd, tijdelijk slot na herhaalde mislukte pogingen, alles in het actielogboek | ✅ #273 |
| V3 | Security | **Lokale login los van Authentik en de proxy**: ook zonder OIDC-config, met Authentik plat of nginx plat kan een lokaal account inloggen. Vergrendeld/503 enkel als er helemaal geen loginmethode is. De loginpagina toont beide keuzes | ✅ #274 |
| V4 | Security | **SSO maakt of koppelt nooit vanzelf een account**: een SSO-sessie blijft een eigen identiteit (bron in de actor en in "Mijn bevindingen"). Koppelen aan een lokaal account kan enkel expliciet in "Mijn account", ingelogd als dat lokale account met opnieuw wachtwoord + MFA | ✅ #275 |
| V5 | Feature | **API-tokens per lokaal account** voor extensies en API-clients: enkel als hash bewaard, rol volgt het account, intrekbaar, laatst gebruikt zichtbaar | ✅ #276 |
| V6 | Fix | **Uitloggen zonder omweg**: wie lokaal inlogde, gaat niet langs de end-session van Authentik | ✅ #277 |
| V7 | Docs | Runbook en `docs/architectuur.md`: lokale login, MFA instellen, koppelen, noodtoegang als Authentik plat ligt | ✅ #278 |

## A. Ideeën van Jonas (30-11), eerst

Wat al gebouwd is, staat erbij. Enkel het ontbrekende deel staat nog open.

| # | Punt | Al gebouwd | Nog te doen | Status |
|---|---|---|---|---|
| A1 | **Klantmodus** | Scope per opdracht + toestemmingsdocument (#35), PDF-rapport NL/EN (#36), archief.zip | Rapport **in klantstijl**: logo, klantnaam, kleur en vertrouwelijkheidslabel per opdracht; voorblad met scope, periode en contact | ✅ #50 |
| A2 | **Vergelijking tussen runs** | Verschil met de vorige run per doel (#32), ntfy bij nieuw/weg | Twee willekeurige runs, of een doel tussen twee data, naast elkaar: nieuw, opgelost, ongewijzigd | ✅ #51 |
| A3 | **Bevindingen ↔ CVE/CVSS + herstelvoorstel** | CVE/EPSS/KEV per softwareversie (#34), hersteladvies per aanvalsmodule in het rapport | Per **bevinding**: gekoppelde CVE's met hoogste CVSS, KEV-vlag en een concreet herstelvoorstel (op de bevindingpagina en in het rapport) | ✅ #52 |
| A4 | **Wekelijkse hardening-samenvatting** | Hardening-score per doel, dekking (#46) | Elke week een samenvatting van de eigen homelab: score per doel en trend, nieuw/opgelost, open hoog/kritiek. Pagina + ntfy-melding | ✅ #53 |

## B. Eigen punten

| # | Soort | Punt | Status |
|---|---|---|---|
| B1 | Ops | Gezondheidscheck `/health` + check na deploy | ✅ #48 |
| B2 | ClusterForge | Doelen die CF niet meer kent (zoals Plex-media2) markeren en voorstellen om te archiveren; nooit automatisch weghalen | ✅ #54 |
| B3 | Feature | Read-only TLS- en SSH-hardeningchecks (`testssl.sh`/`sslscan`, `ssh-audit`) als nieuwe catalogusmodules: vullen de dekking op productie aan | ✅ #55 |
| B4 | UX | Bevindingen filteren en zoeken (ernst, status, doel, tekst) zonder herladen | ✅ #57 |
| B5 | Feature | Bevindingen exporteren als CSV en JSON (zoals OpenVAS/Faraday), met dezelfde redactie als het rapport | ✅ #58 |
| B6 | Security | CSP zonder `'unsafe-inline'` voor scripts: inline scripts naar een statisch bestand | ✅ #56 |
| B7 | Ops | Dagelijkse database-back-up (systemd-timer, `pg_dump`, 600-rechten, bewaartermijn) | ✅ #59 |
| B8 | Ops | Oude ruwe run-logs en XML in `results/` opruimen na N dagen (bewaartermijn instelbaar, rapportdata blijft) | ✅ #60 |
| B9 | Performance | Indexen voor de dashboardqueries (bevindingen per host/status, runs per tijd) + paginering van de runlijst | ✅ #61 |
| B10 | Tests | UI-rooktest in CI met Playwright: dashboard, tabs, STOP, vergrendelde stand | ✅ #62 |
| B11 | SSO | Authentik: rollen uit groepen tonen op een "wie ben ik"-pagina + test van het volledige OIDC-verloop met een nep-provider | ✅ #63 |
| B12 | Docs | Configuratiereferentie: elke sleutel uit `config.py` met standaard en uitleg, automatisch gecontroleerd in CI | ✅ #64 |

## D. Ronde 2 (30-11, na B12)

Gekozen na een vergelijking met DefectDojo, Faraday en OpenVAS en wat er in de code nog ontbreekt. Wat al bestaat (eigenaar + deadline per bevinding, Origin-check tegen CSRF, CF-patchstatus bij hertest) staat er niet opnieuw in.

| # | Soort | Punt | Status |
|---|---|---|---|
| D1 | Feature | **SLA per ernst** (zoals DefectDojo): een bevestigde bevinding krijgt automatisch een deadline (kritiek 7 d, hoog 30 d, middel 90 d, instelbaar) als er nog geen is; overzicht "over termijn" | ✅ #66 |
| D2 | Feature | **Geaccepteerd risico met vervaldatum**: na de datum komt de bevinding terug op "Te verifiëren", met een regel in de audit-log | ✅ #67 |
| D3 | UX | **KPI-kop op het dashboard**: open kritiek/hoog, over termijn, gemiddelde hardening-score, laatste cyclus, in één rij bovenaan | ✅ #68 |
| D4 | Ops | **`/metrics` voor Prometheus** (open bevindingen per ernst, runs per status, sweep/scheduler-toestand), read-only, zonder hostnamen | ✅ #69 |
| D5 | Security | **Alle sessies intrekken**: een beheerder kan met één knop elke sessie ongeldig maken (sessieversie), bv. na het weghalen van iemand uit een Authentik-groep | ✅ #70 |
| D6 | Security | **`pip-audit` in de CI**: bekende kwetsbaarheden in de Python-afhankelijkheden kleuren de build | ✅ #71 |
| D7 | Tests | **Dekkingsrapport in de CI** (coverage) met een ondergrens, zodat nieuwe code niet ongetest binnenkomt | ✅ #72 |
| D8 | Feature | **Scope-import via CSV** voor een klantopdracht: veel doelen in één keer, elk door de scope-poort, met een voorbeeld vóór het opslaan | ✅ #73 |
| D9 | Docs | **Architectuur en vertrouwensgrenzen** (`docs/architectuur.md`): componenten, dataflow, waar secrets zitten, welke poort wat tegenhoudt | ✅ #74 |
| D10 | ClusterForge | **CF-patchstatus per bevinding zichtbaar**: wat CF voor een bevinding gepland of gedaan heeft, op de doelpagina (nu enkel intern bij de hertest) | ✅ #75 |
| D11 | UX | **Bulkacties op bevindingen**: meerdere tegelijk afhandelen (status + reden), met dezelfde audit-regels als één voor één | ✅ #76 |
| D12 | Performance | **Rapport-PDF in de achtergrond**: grote opdrachten blokkeren de request niet meer; downloadlink zodra klaar | ✅ #77 |

## C. Klaar in deze ronde (stapel #38–#48)

#38 integratie #22–#37 · #39 cross-site POST + headers · #40 draaiboek · #41 poorttests · #42 versie · #43 login standaard aan · #44 schedulervenster · #45 AI-run-oordelen · #46 CF-sync + dekking · #47 archiveren + tabs · #48 /health. ShadowBroker beoordeeld en niet toegevoegd (zie de merge- en testlijst).

## E. Ronde 3 (30-11, na D12)

Gekozen uit wat de dekkingsmeting (#72) en de nieuwe architectuurtekst (#74) blootlegden: de zwakst geteste modules zijn net de modules die met de buitenwereld praten (Proxmox, ClusterForge, Ollama), plus wat een klant in het rapport mist.

| # | Soort | Punt | Status |
|---|---|---|---|
| E0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #78 |
| E1 | Tests | **Proxmox-client getest** met een nep-API (snapshot maken/terugrollen/wissen, foutcodes, token nooit in een foutmelding); `proxmox.py` staat nu op 38 % | ✅ #79 |
| E2 | Tests | **ClusterForge-client getest** met een nep-API (inventaris, findings-push met bijlage, run-status, fail-safe vertaling van node_type); `clusterforge.py` staat op 21 % | ✅ #80 |
| E3 | Tests | **AI-beoordeling getest** met een nep-Ollama (geldig antwoord, rommel, time-out, backoff en pauze na 5 fouten); `ai.py` staat op 22 % | ✅ #81 |
| E4 | Tests | **Snapshot-opruiming getest** (`cleanup.py`, 20 %): enkel eigen `preattack-`-snapshots, nooit die van een lopende run | ✅ #82 |
| E5 | Onderhoud | **`on_event` → lifespan**: FastAPI waarschuwt dat startup/shutdown-hooks verdwijnen; threads netjes starten en stoppen via lifespan | ✅ #83 |
| E6 | Rapport | **Termijn en aanvaard risico in het rapport**: per open bevinding de deadline/SLA, per aanvaard risico tot wanneer en waarom | ✅ #84 |
| E7 | Ops | **Alle achtergrond-threads in `/health`**: ook CVE-verrijking en de rapport-PDF-thread, zodat een stilgevallen thread opvalt | ✅ #85 |
| E8 | Security | **HSTS achter HTTPS**: `Strict-Transport-Security` enkel als `AUTH_COOKIE_SECURE=true` (anders breekt http :8090) | ✅ #86 |
| E9 | UX | **"Mijn bevindingen"**: filter op eigenaar = ingelogde gebruiker, op het dashboard en via een link vanaf `/ik` | ✅ #87 |
| E10 | Rapport | **Trend in het rapport**: open bevindingen per ernst t.o.v. het vorige rapport van dezelfde opdracht | ✅ #88 |
| E11 | Docs | **Klantopdracht van begin tot eind** (`docs/klantopdracht.md`): toestemming, scope-import, venster, rapport, archief, opruimen, met de knoppen in volgorde | ✅ #89 |
| E12 | Tests | **Dekkingsondergrens omhoog** naar wat E1–E4 opleveren, zodat het niet terugzakt | ✅ #90 |

## F. Ronde 4 (30-11, na E12)

Gekozen uit de dekkingsmeting na E12 (76 %): de zwakst geteste modules zijn nu net de **poorten** zelf (opdracht-poort 43 %, opdracht-webroutes 47 %, scheduler 61 %, runner 64 %). Die moeten het best getest zijn van allemaal. Daarnaast twee gaten die bij het schrijven van de klanthandleiding (#89) opvielen.

| # | Soort | Punt | Status |
|---|---|---|---|
| F0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #91 |
| F1 | Tests | **Opdracht-poort getest**: elke weigerreden van `waarom_niet` (venster, dagvenster over middernacht, ander doel, uitsluiting, destructiviteit) en elke activeervoorwaarde; `engagements.py` staat op 43 % | ✅ #92 |
| F2 | Tests | **Opdracht-webroutes getest**: aanmaken, activeren met en zonder voorwaarden, stoppen, toestemming uploaden en terughalen; `opdrachten_web.py` staat op 47 % | ✅ #93 |
| F3 | Tests | **Autonome poort (A) en kill-switch getest**: destructief enkel met INCLUDE + wegwerp + toestemming + VLAN 250, anders hooguit read-only; STOP-bestand houdt elke cyclus tegen; `scheduler.py` 61 % | ✅ #94 |
| F4 | Tests | **Runner-poorten 1c/1d/2 getest** in volgorde, met de blokkeerreden in de run en in het actielogboek; mislukte snapshot = geblokkeerd; `runner.py` 64 % | ✅ #95 |
| F5 | Tests | **Watchdog en hertest getest**: enkel stille runs afbreken, 0 = uit; hertest gaat door dezelfde poorten | ✅ #96 |
| F6 | Security | **Toestemmingsdocument nakijken**: inhoud moet bij de extensie passen (PDF begint met `%PDF-` enz.) en het bestand krijgt rechten 600 | ✅ #97 |
| F7 | Ops | **Melding als een opdracht afloopt**: ntfy als de actieve opdracht binnen 24 uur eindigt, en als ze verlopen is maar nog actief staat | ✅ #98 |
| F8 | UX | **"Draait er nu iets?" op de opdrachtpagina**: binnen tijd- en dagvenster ja/nee, en wanneer het venster weer opengaat | ✅ #99 |
| F9 | Docs | **Nieuwe exploit veilig toevoegen** (runbook): destructiviteit kiezen, redactie, seed-bestand, test, wat de poorten ermee doen | ✅ #100 |
| F10 | Tests | **Risico-heropening en opruimen van ruwe output getest** (`risico.py` 68 %, `opruimen.py` 71 %) | ✅ #101 |
| F11 | Tests | **Dekkingsondergrens opnieuw omhoog** naar wat F1–F5 en F10 opleveren | ✅ #102 |

## G. Ronde 5 (30-11, na F11)

Gekozen uit wat ronde F blootlegde (de VLAN-als-poort-fout, de toestemmingsrechten van vóór #97, een GET die niet in het logboek komt) en uit de dekking: `main.py` (58 %), `cve.py` (64 %) en `findings.py` (71 %) zijn nu de grootste gaten.

| # | Soort | Punt | Status |
|---|---|---|---|
| G0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #103 |
| G1 | Bug | **VLAN als poort**: de runner geeft `target.vlan` door waar de engine een poort verwacht; rechtzetten zodat `{port}` nooit een VLAN-nummer wordt | ✅ #104 |
| G2 | Security | **Toestemmingsdocument downloaden komt in het actielogboek** (een GET logt de middleware niet), zoals het archief | ✅ #105 |
| G3 | Ops | **Rechten van oude toestemmingsdocumenten** bij het opstarten op 600/700 zetten, zodat de handmatige `chmod` uit #97 wegvalt | ✅ #106 |
| G4 | Tests | **Redactie bewezen met kwaadaardige output**: nikto/sqlmap/NSE-uitvoer met broncode, wachtwoorden en DB-rijen mag nooit in een bevinding belanden (`findings.py` 71 %) | ✅ #107 |
| G5 | Tests | **CVE-verrijking getest** met nep-NVD/FIRST: rate-limit, time-out, onbekende CVE, geen doelgegevens naar buiten (`cve.py` 64 %) | ✅ #108 |
| G6 | Tests | **Doelpagina-knoppen getest**: doeltype, `pentest_allowed`, `rollback_allowed`, archiveren en herstellen, elk in het actielogboek (`main.py` 58 %) | ✅ #109 |
| G7 | UX | **"Nu open / Nu dicht" ook op het dashboard**, naast de STOP-knop | ✅ #110 |
| G8 | Docs | **`docs/testen.md`**: tests lokaal draaien (test-DB, `ORCH_TEST_DB`, UI-rooktest, dekking), voor wie later aan de code werkt | ✅ #111 |
| G9 | Tests | **Rapport- en archiefroutes getest** via de app: onbekende opdracht, taalkeuze, download in het logboek | ✅ #112 |
| G10 | Tests | **Dashboard-routes getest**: STOP en hervatten, cyclus nu draaien (geweigerd zonder VLAN-250-doel), filters | ✅ #113 |
| G11 | Tests | **Dekkingsondergrens opnieuw omhoog** naar wat G4–G6, G9 en G10 opleveren | ✅ #114 |

## H. Ronde 6 (30-11, na G11)

Gekozen uit wat ronde G blootlegde: de knop "Cyclus nu draaien" staat enkel in de UI uit (de route zelf weigert niet), de export van het volledige actielogboek is een GET die niet in het logboek komt, en de CI-wachtrij loopt traag omdat elke push op een gestapelde branch een volle run start. Daarna de grootste dekkingsgaten: `main.py` (65 %), `db.py` (64 %), `ai.py` (76 %) en `watchdog.py` (79 %).

| # | Soort | Punt | Status |
|---|---|---|---|
| H0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #115 |
| H1 | Security | **"Cyclus nu draaien" ook server-side geweigerd** zonder in-scope wegwerp-doel in VLAN 250, zoals de knop in de UI | ✅ #116 |
| H2 | Security | **Export van het actielogboek komt zelf in het logboek** (wie nam wanneer een volledige kopie mee), zoals rapport en archief | ✅ #117 |
| H3 | CI | **Oude CI-runs van dezelfde branch annuleren** (`concurrency` per ref), zodat de wachtrij niet volloopt met achterhaalde runs | ✅ #118 |
| H4 | Tests | **Runpagina's getest**: `/runs` met filters en `/runs/{id}` (commando, snapshot, bevindingen, onbekende run) | ✅ #119 |
| H5 | Tests | **Logboekpagina's getest**: filters, paginering, `/logboek/verifieer` en de export | ✅ #120 |
| H6 | Tests | **AI-sweep getest**: backoff, pauze na N fouten, hervatten, stop binnen één sweep (`ai.py` 76 %) | ✅ #121 |
| H7 | Tests | **Watchdog-randen getest**: run zonder start, DB-fout, melding één keer (`watchdog.py` 79 %) | ✅ #122 |
| H8 | Tests | **DB-laag getest**: verbindingsfout, rollback bij een fout, `execute` zonder RETURNING (`db.py` 64 %) | ✅ #123 |
| H9 | Tests | **Vergelijk- en samenvattingspagina's getest** (`/vergelijk`, `/targets/{id}/vergelijk`, `/samenvatting`) | ✅ #124 |
| H10 | Tests | **`/ik`, sessies intrekken en de Proxmox-test** getest met nep-Proxmox, zonder netwerk | ✅ #125 |
| H11 | Tests | **Dekkingsondergrens opnieuw omhoog** naar wat H4–H10 opleveren | ✅ #126 |

## I. Ronde 7 (30-11, na H11)

Ronde H vond twee keer hetzelfde soort gat: een waarde uit de DB of de URL die ongecontroleerd in een pad belandde (ruwe output, Proxmox-node). Deze ronde zoekt de rest van die soort (de CF-run-id), logt het laatste klantdocument dat nog stil bekeken kon worden, schrijft de vertrouwensgrenzen bij in de architectuur, en dicht de laatste dekkingsgaten onder 85 %.

| # | Soort | Punt | Status |
|---|---|---|---|
| I0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #127 |
| I1 | Security | **CF-run-id gecontroleerd** vóór hij in de run-status-URL gaat (zelfde soort als H10) | ✅ #128 |
| I2 | Security | **Rapport bekijken (HTML) komt in het actielogboek**, zoals de PDF-download | ✅ #129 |
| I3 | Docs | **Vertrouwensgrenzen bijgewerkt** in `docs/architectuur.md`: welke invoer van buiten komt en waar ze gecontroleerd wordt (H4, H10, I1) | ✅ #130 |
| I4 | Tests | **Parsers in `findings.py`** (83 %): de takken die nog niet geraakt worden | ✅ #131 |
| I5 | Tests | **Scheduler-cyclus** (83 %): volgorde A→B→C, afbreken op :00, lege cyclus | ✅ #132 |
| I6 | Tests | **Weekoverzicht** (82 %): melding, stille week, fout bij versturen | ✅ #133 |
| I7 | Tests | **Archief-randen** (84 %): opdracht zonder toestemming of runs, manifest klopt | ✅ #134 |
| I8 | Tests | **`/health`** (83 %): DB weg, Proxmox traag, wat de status zegt | ✅ #135 |
| I9 | Tests | **Doelpagina `/targets/{id}`**: onbekend doel, gearchiveerd doel, CVE-blok (`main.py` 75 %) | ✅ #136 |
| I10 | Tests | **Opdrachtbeheer-randen** in `engagements.py` (85 %) | ✅ #137 |
| I11 | Tests | **Dekkingsondergrens opnieuw omhoog** | ✅ #138 |

## J. Ronde 8 (30-11, na I11)

Ronde I vond twee nmap-regels die op echte output nooit afgaan (SMB-signing was er één). Deze ronde legt **elke** regel in `findings.py` naast echte nmap-uitvoer, te beginnen bij RDP zonder NLA, en dicht daarna de grootste gaten die nog onder 88 % zitten: `main.py` (81 %), `runner.py` (85 %), `auth.py`, `engine.py` (86 %), `actielog.py`, `clusterforge.py`, `rapport.py` (87 %).

| # | Soort | Punt | Status |
|---|---|---|---|
| J0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #139 |
| J1 | Bug | **RDP zonder NLA** wordt herkend op echte `rdp-enum-encryption`-uitvoer ("Native RDP: SUCCESS"), niet enkel op een tekst die nmap niet schrijft | ✅ #140 |
| J2 | Tests | **Alle nmap-regels tegen echte uitvoer**: per regel één voorbeeld dat moet afgaan en één dat niet mag afgaan | ✅ #141 |
| J3 | Tests | **Runner-randen** (`runner.py` 85 %): time-out, lege uitvoer, poort weigert midden in de run | ✅ #142 |
| J4 | Tests | **Engine-randen** (`engine.py` 86 %): container weg, exitcode ≠ 0 | ✅ #143 |
| J5 | Tests | **Login-randen** (`auth.py` 86 %): verlopen sessie, verkeerde state, provider onbereikbaar | ✅ #144 |
| J6 | Tests | **Actielogboek-randen** (`actielog.py` 87 %): DB weg tijdens schrijven, lege keten verifiëren | ✅ #145 |
| J7 | Tests | **ClusterForge-randen** (`clusterforge.py` 87 %): 401, kapotte JSON, paginering | ✅ #146 |
| J8 | Tests | **Rapport-randen** (`rapport.py`, `huisstijl.py` 87 %): opdracht zonder bevindingen, logo ontbreekt | ✅ #147 |
| J9 | Tests | **Dashboard-routes die nog niet geraakt worden** (`main.py` 81 %) | ✅ #148 |
| J10 | Tests | **CVE-randen** (`cve.py` 89 %): NVD 403/503, lege CPE | ✅ #149 |
| J11 | Tests | **Dekkingsondergrens opnieuw omhoog** | ✅ #150 |

## K. Ronde 9 (30-11, na J11)

Ronde J keek naar wat nmap écht schrijft. Deze ronde kijkt naar de uitvoer van de aanvalstools als **onvertrouwde invoer**: het doel bepaalt wat erin staat. Daarbij vielen drie gaten op: (1) nikto/sqlmap-bevindingen nemen hun host-IP uit de tekst (leeg = de INSERT faalt op `inet`, een vreemd IP = bevinding op het verkeerde doel); (2) een fout bij het opslaan van bevindingen slaat de rollback van het wegwerp-doel over; (3) een bevinding voor een ander IP dan het doel wordt toch onder dat doel bewaard. Daarna: tests met echte nikto/sqlmap-uitvoer, en nagaan dat scaninhoud nergens als HTML, formule of melding naar buiten kan.

| # | Soort | Punt | Status |
|---|---|---|---|
| K0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #151 |
| K1 | Bug | **Web-tekstbevindingen krijgen het IP van het doel**, niet een IP uit de tooluitvoer | ✅ #152 |
| K2 | Bug | **Een fout bij bevindingen opslaan of hertest-vergelijken slaat de rollback niet over** | ✅ #153 |
| K3 | Security | **Bevindingen voor een ander IP dan het doel worden niet onder dat doel bewaard** | ✅ #154 |
| K4 | Tests | **nikto en sqlmap tegen echte uitvoer** (zoals J2): wat afgaat, wat stil blijft, geen dump in het bewijs | ✅ #155 |
| K5 | Tests | **Open-poortregels** (PostgreSQL, MariaDB, WinRM) op echte XML: open telt, filtered/closed niet | ✅ #156 |
| K6 | Security | **HTML uit scanuitvoer wordt nergens uitgevoerd**: bevindingpagina, runpagina, doelpagina en rapport | ✅ #157 |
| K7 | Security | **CSV-injectie vanuit scaninhoud**: titels en bewijs die met `=`, `+`, `-`, `@` beginnen | ✅ #158 |
| K8 | Security | **ntfy-meldingen bevatten geen bewijs of wachtwoord** | ✅ #159 |
| K9 | Docs | **`docs/detectieregels.md`**: per regel wat afgaat en de fix, met een controle dat de lijst gelijk loopt met de code | ✅ #160 |
| K10 | Docs | **Vertrouwensgrenzen bijgewerkt**: tooluitvoer is onvertrouwde invoer (K1–K3) | ✅ #161 |

## L. Ronde 10 (30-11, na K10)

Ronde K behandelde tooluitvoer als onvertrouwde invoer voor de parser, de HTML, de CSV en ntfy. Deze ronde doet dat voor de twee plekken die nog over zijn: de **AI-prompt** (een banner kan instructies bevatten) en de **containerlog** (exceptions kunnen waarden meedragen). Daarnaast de stukken die op de box zelf draaien en nog geen test hebben (`auto-deploy.sh`), de laatste randen van hertest, TLS-certificaten en de autonome scheduler, en hoe je een bevinding betwist.

| # | Soort | Punt | Status |
|---|---|---|---|
| L0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #162 |
| L1 | Security | **AI-prompt: het bewijs is afgebakende, onvertrouwde data**; een banner kan de afbakening niet sluiten of instructies geven | ✅ #163 |
| L2 | Tests | **AI-antwoord-randen**: geen JSON, te lang, NaN/oneindig, verkeerd type, onbekend oordeel | ✅ #164 |
| L3 | Security | **Containerlog geredigeerd**: één logfilter met dezelfde redactie als het actielogboek | ✅ #165 |
| L4 | Tests | **`deploy/auto-deploy.sh`** met nep-git en nep-docker: pauze, slot, niets nieuw, nieuwe commit, mislukte build | ✅ #166 |
| L5 | Tests | **Gerichte hertest met een web-tool** (geen XML) sluit nooit een bevinding | ✅ #167 |
| L6 | Tests | **`ssl-cert`-grenzen**: verloopt vandaag, tijd en tijdzone in de datum, EC-sleutel, onderwerp met extra velden | ✅ #168 |
| L7 | Security | **`/metrics` zonder klantnaam of geheim** | ✅ #169 |
| L8 | Security | **Autonome scheduler bij rare DB-waarden**: vlan NULL, vlan 250 met een IP buiten 10.0.250.0/24, doeltype NULL | ✅ #170 |
| L9 | Docs | **Een bevinding betwisten**: detectieregel, ruwe output, hertest, vals positief markeren | ✅ #171 |
| L10 | CI | **ruff ook op `scripts/`** (zoals `docs/testen.md` al zegt) | ✅ #172 |

## M. Ronde 11 (30-11, na L10)

Ronden K en L behandelden wat het doel ons terugstuurt. Deze ronde kijkt naar wat **mensen en bestanden** het platform binnenbrengen of eruit halen: geüploade XML en PDF's, downloadnamen, de ruwe output op de runpagina, en de cookies en headers van elke pagina. Daarnaast de tweede box-script zonder test (`db-backup.sh`), het opruimen van oude resultaten, tijdgrenzen (zomertijd, jaargrens) en het actielogboek bij een gewijzigde rij.

| # | Soort | Punt | Status |
|---|---|---|---|
| M0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #173 |
| M1 | Security | **XML-bom en externe entiteiten** in nmap-XML (parser, CVE-inventaris, doelimport): snel geweigerd, geen crash, geen bestand gelezen | ✅ #174 |
| M2 | Security | **Ruwe output op de runpagina geredigeerd** (wachtwoorden uit hydra/snmp-brute); het bestand zelf blijft ongewijzigd | ✅ #175 |
| M3 | Tests | **`deploy/db-backup.sh`** met nep-docker: rotatie, een mislukte dump laat geen half bestand achter | ✅ #176 |
| M4 | Security | **Downloadnamen altijd veilig**: aanhalingstekens, regeleinde en niet-ASCII in `Content-Disposition` op elke download | ✅ #177 |
| M5 | Tests | **Cookie-vlaggen en beveiligingsheaders** op elke HTML-pagina, ook op 404 en 500 | ✅ #178 |
| M6 | Tests | **Termijnen rond zomertijd en jaargrens** (Europe/Brussels): deadline, SLA en aanvaard risico | ✅ #179 |
| M7 | Tests | **Actielogboek met een gewijzigde of ontbrekende rij** in het midden: de controle noemt de eerste foute rij | ✅ #180 |
| M8 | Security | **Uploadgrenzen**: toestemmingsdocument en nmap-import te groot, verkeerd type of leeg | ✅ #181 |
| M9 | Docs | **Een nieuwe detectieregel toevoegen**, stap voor stap (regel, echte uitvoer als test, docs genereren) | ✅ #182 |
| M10 | Tests | **Opruimen van oude resultaten** raakt enkel `.log`/`.xml` in de resultatenmap, nooit `opdrachten/` of een symlink | ✅ #183 |

## N. Ronde 12 (30-11, na M10)

Ronden K tot M keken naar wat binnenkomt. Deze ronde kijkt naar de plekken waar de orchestrator zelf iets **buiten de box** aanstuurt of beslist: de Proxmox-API (snapshot en rollback), de scope-poort, de cross-site-controle en de run-vergelijking. Daarnaast de foutpaden die de dekking nog mist, het rapport met lange of vreemde tekst, en de vertrouwensgrenzen in `docs/architectuur.md` bijwerken met ronde L en M.

| # | Soort | Punt | Status |
|---|---|---|---|
| N0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #184 |
| N1 | Security | **Proxmox-API-paden**: node, vm-id, type en snapshotnaam gevalideerd vóór ze in een URL komen (geen `/`, `..`, `?`) | ✅ #185 |
| N2 | Bug | **Proxmox-antwoord zonder JSON** (HTML-foutpagina, lege body) wordt een gewone Proxmox-fout, ook bij starten, terugrollen en verwijderen | ✅ #186 |
| N3 | Tests | **Scope-poort met rare invoer**: kapotte subnetregels, IPv6, IPv4-in-IPv6 (`::ffff:…`), spaties en voorloopnullen | ✅ #187 |
| N4 | Tests | **Cross-site-controle**: Origin met hoofdletters, standaardpoort, IPv6-host, IDN en een Referer zonder Origin | ✅ #188 |
| N5 | Tests | **Run-vergelijking (rundiff)**: foutpaden en een vorige run zonder bevindingen | ✅ #189 |
| N6 | Tests | **Opdrachtroutes met foute invoer**: onbekende opdracht, lege of rare formulierwaarden geven een melding, nooit een 500 | ✅ #190 |
| N7 | Tests | **CF-patchstatus en herstelvoorstellen**: foutpaden (CF weg, onbekende status, lege lijst) | ✅ #191 |
| N8 | Tests | **Rapport met lange en vreemde tekst**: 5.000 tekens bewijs, Unicode, HTML-tekens, lege opdracht | ✅ #192 |
| N9 | Docs | **Vertrouwensgrenzen bijgewerkt** met ronde L en M (AI-prompt, containerlog, uploads, downloads, headers) | ✅ #193 |
| N10 | CI | **Dekkingsgrens 94 → 95** na deze ronde | ✅ #194 |

## O. Ronde 13 (30-11, na N10)

Ronde N vond bugs waar een nummer of status van buiten niet bestond of het omgekeerde betekende: stop op een onbekende opdracht, "unfixed" telde als gefixt. Deze ronde zoekt hetzelfde soort fout op de plekken die nog niet bekeken zijn: de doelpagina en haar knoppen, de hertest, de CSV-import, ntfy- en CSV-tekst, het archief, het weekoverzicht, de login-callback en het logboekfilter. Plus een runbook-stap voor als de scope-poort alles blokkeert.

| # | Soort | Punt | Status |
|---|---|---|---|
| O0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #195 |
| O1 | Tests | **Doelknoppen met onbekend doel**: elke POST onder `/targets/{id}/…` met een onbekend, 0, negatief of te groot nummer geeft een melding of 404, nooit een 500 of een spook-logregel | ✅ #196 |
| O2 | Tests | **Hertest-foutpaden**: onbekend doel, geen open bevindingen, een run die al loopt, STOP actief | ✅ #197 |
| O3 | Tests | **CSV-import van doelen**: BOM, `;` als scheidingsteken, dubbele IP's, lege regels, 10.000 regels, NUL-tekens | ✅ #198 |
| O4 | Security | **ntfy-tekst**: stuurtekens, ANSI-codes en bidi-overrides uit titel en tekst, zoals in het rapport (N8) | ✅ #199 |
| O5 | Tests | **CSV-export**: stuurtekens, regeleindes in een cel, Unicode, een lege opdracht | ✅ #200 |
| O6 | Tests | **Archief-zip**: namen in de zip blijven vast en veilig, ook met een opdrachtnaam vol Unicode of `../` | ✅ #201 |
| O7 | Tests | **Weekoverzicht-foutpaden**: geen data, DB weg, ntfy weg, twee keer in hetzelfde uur | ✅ #202 |
| O8 | Security | **Login-callback met rare invoer**: ontbrekende of dubbele `state`/`code`, een `error` van Authentik, een te lange waarde | ✅ #203 |
| O9 | Tests | **Logboekfilter met rare parameters**: onbekende actie, datum in de toekomst, negatieve pagina, enorme limiet | ✅ #204 |
| O10 | Docs | **Runbook: de scope-poort blokkeert alles**: hoe je de foute regel vindt en wat je níet moet doen | ✅ #205 |

## P. Ronde 14 (1-12, na O10)

Focus: modules die nog geen ronde met rare invoer kregen (huisstijl, run-vergelijking, ontdubbelen, watchdog, rapportjob, risico) en het gedrag als een afhankelijkheid wegvalt.

| # | Soort | Punt | Status |
|---|---|---|---|
| P0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #206 |
| P1 | Security | **Huisstijl met rare invoer**: kleur die CSS breekt, logo dat geen PNG/JPEG is (SVG, HTML, verkeerde magische bytes), te groot logo | ✅ #207 |
| P2 | Tests | **Vergelijking tussen runs met rare invoer**: onbekende run, twee keer dezelfde run, runs van verschillende doelen, datum als tekst | ✅ #208 |
| P3 | Tests | **Ontdubbelen-randen**: geen dubbels, een bevinding die naar zichzelf wijst, een keten A→B→A, een al gesloten hoofdbevinding | ✅ #209 |
| P4 | Security | **Watchdog bij rare DB-waarden**: run zonder starttijd, starttijd in de toekomst, run die net klaar is; nooit een afgeronde run aanraken | ✅ #210 |
| P5 | Tests | **CVE/EPSS met NaN, oneindig en tekst**: geen NaN in score of rapport, een EPSS buiten 0–1 wordt genegeerd | ✅ #211 |
| P6 | Tests | **Opdrachtvenster-randen**: venster over middernacht, begin na einde, einde gelijk aan begin, opdracht zonder venster | ✅ #212 |
| P7 | Tests | **Rapportjob-foutpaden**: rapport faalt, twee keer tegelijk aangevraagd, job die blijft hangen | ✅ #213 |
| P8 | Security | **`/health` als de DB weg is**: geen DSN, wachtwoord of stacktrace in het antwoord, wel een duidelijke status | ✅ #214 |
| P9 | Tests | **Risicoscore-randen**: geen bevindingen, enkel info, ontbrekende ernst, een onbekende ernst | ✅ #215 |
| P10 | Docs | **Runbook: het rapport faalt**: symptoom, oorzaak opzoeken in de log, opnieuw aanvragen | ✅ #216 |

## Q. Ronde 15 (1-12, na P10)

Focus: wat er naar buiten gaat (JSON-export, ntfy, metrics) en gelijktijdigheid (doeltype of bevindingen die wijzigen terwijl een run loopt).

| # | Soort | Punt | Status |
|---|---|---|---|
| Q0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #217 |
| Q1 | Bug | **JSON-export altijd geldige JSON**: NaN, oneindig, Decimal en datums in de export geven geen `NaN` in het bestand (dat is geen JSON) | ✅ #218 |
| Q2 | Tests | **Actielogboek met rare details**: datum, Decimal, set, bytes, een te groot of recursief object; de hash-keten blijft kloppen | ✅ #219 |
| Q3 | Bug | **ntfy met Unicode-titel en lange tekst**: een titel met `–` of `é` in een HTTP-header, een tekst boven de limiet van ntfy | ✅ #220 |
| Q4 | Security | **Doeltype wijzigt terwijl een run loopt**: een doel dat midden in een run naar productie gaat, krijgt geen destructieve stap meer | ✅ #221 |
| Q5 | Tests | **Bevindingen gelijktijdig opslaan**: twee runs die dezelfde bevinding tegelijk wegschrijven; geen dubbel, geen verloren severity | ✅ #222 |
| Q6 | Security | **Metrics-labels**: aanhalingstekens, backslash en regeleinden in een label breken het Prometheus-formaat niet | ✅ #223 |
| Q7 | Tests | **Weekoverzicht-trend**: eerste week, doel weg of gearchiveerd, score die ontbreekt | ✅ #224 |
| Q8 | Tests | **Scheduler-venster op de grenzen**: :44:59, :45:00, :59:59, middernacht, en de nacht van de wintertijd (dubbel uur) | ✅ #225 |
| Q9 | Ops | **Oude logo's opruimen**: een vervangen of verwijderd logo blijft niet op de schijf staan | ✅ #226 |
| Q10 | Docs | **Vertrouwensgrenzen bijgewerkt** met ronde O en P | ✅ #227 |

## R. Ronde 16 (1-12, na Q10)

Focus: de berekeningen die het dashboard en het rapport voeden (termijn, KPI, herstelvoorstel) en de achtergrondtaken die iets opruimen of terugzetten (snapshots, ruwe output, risico-acceptaties). Daar komt data uit de DB, van Proxmox of van CF binnen die niet altijd de verwachte vorm heeft.

| # | Soort | Punt | Status |
|---|---|---|---|
| R0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #228 |
| R1 | Bug | **SLA-termijn met rare waarden**: een deadline als tekst, `SLA_DAGEN` met een vreemd cijfer of een enorm getal, een tijd zonder tijdzone | ✅ #229 |
| R2 | Bug | **KPI-tegels**: een tijd zonder tijdzone, een score als tekst of NaN, lege lijsten | ✅ #230 |
| R3 | Bug | **Herstelvoorstel**: CVSS of EPSS als tekst of NaN, een onbekende taal, een CVE-lijst met rare items | ✅ #231 |
| R4 | Security | **Snapshot-opruiming**: een Proxmox-antwoord dat geen lijst is, een snapshot zonder of met een vreemde tijd, een naam die enkel op onze prefix lijkt; nooit een snapshot van iemand anders of een te jonge | ✅ #232 |
| R5 | Tests | **Ruwe output opruimen**: symlinks, een bestand dat tussendoor verdwijnt, een bewaartermijn die negatief of tekst is, een wijzigtijd in de toekomst | ✅ #233 |
| R6 | Tests | **Run-verschil**: een onbekende ernst, ntfy weg, dezelfde run twee keer vergeleken | ✅ #234 |
| R7 | Tests | **Opdrachtwacht**: opdracht zonder einde, einde verschoven, twee keer in hetzelfde uur, einde zonder tijdzone | ✅ #235 |
| R8 | Tests | **CF-patchstatus**: een antwoord dat geen lijst is, items zonder id, een enorme lijst, dubbele items | ✅ #236 |
| R9 | Security | **Risico-heropening**: een vervaldatum ver in het verleden of als tekst, en een mens die de status intussen wijzigde (niet overschrijven) | ✅ #237 |
| R10 | Docs | **Runbook: de box herstart midden in een run**: wat er met de run, de snapshot en de watchdog gebeurt, en wat je zelf nakijkt | ✅ #238 |

## S. Ronde 17 (1-12, na R10)

Focus: groei. De vorige rondes keken naar rare waarden; deze kijkt naar véél waarden (duizenden bevindingen, honderdduizenden logregels) en naar wat er gebeurt bij een schema-update, een volle schijf of een catalogus die verandert.

| # | Soort | Punt | Status |
|---|---|---|---|
| S0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #239 |
| S1 | Tests | **Schema-update twee keer**: `db/schema.sql` twee keer na elkaar draaien geeft geen fout en verandert niets | ✅ #240 |
| S2 | Perf | **Dashboard met veel data**: 5.000 bevindingen en 200 doelen; het aantal queries per pagina blijft vast | ✅ #241 |
| S3 | Perf | **Logboek met 100.000 regels**: pagineren en filteren gebruiken een index, de keten-controle blijft lineair | ✅ #242 |
| S4 | Perf | **Rapport met 2.000 bevindingen**: geen kwadratische lus in de opbouw | ✅ #243 |
| S5 | Tests | **Export van 10.000 bevindingen**: CSV en JSON blijven geldig en volledig | ✅ #244 |
| S6 | Security | **Sessiecookie**: HttpOnly, SameSite en Secure achter HTTPS; een verlopen sessie geeft opnieuw inloggen, geen 500 | ✅ #245 |
| S7 | Tests | **Archief met een verdwenen toestemmingsdocument**: de zip komt er, met een duidelijke vermelding | ✅ #246 |
| S8 | Bug | **Hertest met een verdwenen exploit**: een exploit die uit de catalogus ging, geeft "overgeslagen", geen crash | ✅ #247 |
| S9 | Tests | **AI-antwoord dat te lang is of in een andere taal**: wordt afgekapt of genegeerd, nooit een kapotte bevinding | ✅ #248 |
| S10 | Docs | **Draaiboek: schijf vol**: wat eerst faalt, wat je veilig mag opruimen en wat nooit | ✅ #249 |

## T. Ronde 18 (1-12, na S10)

Focus: zien wat er gebeurt. Ronde S toonde dat `/health` groen blijft bij een volle schijf en dat de hertestknop enkel aantallen toont. Deze ronde maakt zulke dingen zichtbaar, en test de grenzen van de bediening (uploads, filters, vertaling).

| # | Soort | Punt | Status |
|---|---|---|---|
| T0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #250 |
| T1 | Feature | **Vrije schijfruimte in `/health` en `/metrics`**: waarschuwing onder een drempel, zonder dat `/health` op 503 gaat | ✅ #251 |
| T2 | Bug | **Hertestmelding met redenen**: per overgeslagen check waarom (kill-switch, venster, uitgezet), niet enkel een aantal | ✅ #252 |
| T3 | Security | **`/health` en `/metrics` lekken niets**: geen paden, hostnamen, IP's of fouttekst, enkel vaste woorden en getallen | ✅ #253 |
| T4 | Tests | **Scheduler met 50 doelen**: geen run start na `SCHEDULER_LAATSTE_START_MIN`, de cyclus stopt vóór :00 | ✅ #254 |
| T5 | Perf | **`/metrics` met 200 doelen**: het aantal queries blijft vast | ✅ #255 |
| T6 | Feature | **Logboek filteren op datum** (van/tot, Brusselse tijd), met dezelfde paginering | ✅ #256 |
| T7 | Security | **Ketencontrole van de pagina na een breuk**: vindt `/logboek/verifieer` een breuk, dan vergeet de pagina haar onthouden stand meteen | ✅ #257 |
| T8 | Tests | **Engels rapport**: elk label bestaat in beide talen en het Engelse rapport bevat geen Nederlandse kopjes | ✅ #258 |
| T9 | Docs | **Draaiboek: ClusterForge onbereikbaar of rare inventaris**: wat de orchestrator dan doet (fail-safe) en wat je nakijkt | ✅ #259 |
| T10 | Tests | **Upload-grenzen**: een toestemmingsdocument of logo van precies de limiet, 1 byte erboven, leeg, of met een verkeerde inhoud geeft een nette melding | ✅ #260 |

## U. Ronde 19 (1-12, na T10)

Focus: wat als een afhankelijkheid hapert. Ronde T maakte de toestand zichtbaar. Deze ronde kijkt naar Proxmox (snapshot en rollback), gelijktijdige klikken en rare configuratie: daar zit het meeste risico bij een aanval op een wegwerp-kloon.

| # | Soort | Punt | Status |
|---|---|---|---|
| U0 | Docs | Deze ronde in `BACKLOG.md` | ✅ #261 |
| U1 | Tests | **Snapshot hapert**: Proxmox time-out, HTTP-fout of een taak die faalt tijdens de snapshot geeft geen aanval, een duidelijke reden en een logregel | ✅ #262 |
| U2 | Tests | **Rollback mislukt**: het doel blijft zichtbaar "niet teruggerold" en krijgt geen nieuwe destructieve run tot het nagekeken is | ✅ #263 |
| U3 | Security | **Proxmox-token lekt nergens**: niet in de containerlog, de actielog, de UI-melding of `/metrics`, ook niet bij een HTTP-fout | ✅ #264 |
| U4 | Docs | **Draaiboek: Proxmox onbereikbaar of snapshot mislukt**: wat de poort dan doet en wat je nakijkt | ✅ #265 |
| U5 | Tests | **Twee keer snel "Cyclus nu draaien"**: er start maar één cyclus | ✅ #266 |
| U6 | Tests | **Dezelfde bevinding uit twee runs tegelijk**: één rij, geen dubbel | ✅ al gedekt door Q5 (`tests/test_bevindingen_gelijktijdig.py`: acht runs tegelijk, één bevinding) |
| U7 | Feature | **Leeftijd van de laatste geslaagde CF-sync in `/metrics`**: zo ziet monitoring een sync die al uren faalt | ✅ #267 |
| U8 | Tests | **Rare waarden in config.env** (tekst, negatief, leeg) voor de getallen: de orchestrator start met een veilige waarde of een duidelijke fout, nooit een traceback | ✅ #268 |
| U9 | Perf | **Doelpagina met 1000 runs en 500 bevindingen**: het aantal queries blijft vast | ✅ #269 |
| U10 | Tests | **Archief van een grote opdracht** (10k bevindingen, groot logboek): de zip komt er, met een geldig MANIFEST | ✅ #270 |
