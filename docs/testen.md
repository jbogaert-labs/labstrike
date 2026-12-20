<!--
WAT:    Hoe je de tests van de orchestrator lokaal draait: zonder database, met een
        wegwerp-database, de browser-rooktest en de dekkingsmeting. Plus de regels
        die voor nieuwe tests gelden.
WAAROM: de CI (.github/workflows/ci.yml) doet dit allemaal, maar wie lokaal iets
        wijzigt, moet dezelfde stappen kunnen herhalen zonder de workflow te lezen.
        Backlog G8.
-->
# Tests draaien

Alles hier draait **lokaal of in CI**, nooit op de AI-box (CT 100) en nooit tegen de echte database. Geen enkele test start een echte aanval: de attacker-container, Proxmox, ClusterForge, Ollama, ntfy, NVD en FIRST worden nagebootst.

## 1. Snel, zonder database

```bash
pip install -r backend/requirements.txt pytest pytest-cov ruff
ruff check --select F backend tests scripts     # enkel echte fouten
python scripts/configref.py --controle          # klopt docs/configuratie.md nog?
python scripts/detectieregels.py --controle     # klopt docs/detectieregels.md nog?
for f in deploy/*.sh; do bash -n "$f"; done      # shell-scripts syntactisch geldig
python -m pytest -q tests backend/tests
```

Zonder database worden de DB-tests **overgeslagen** (ze staan als `skipped` in de samenvatting). Wat overblijft: de poortlogica, parsers, redactie, clients met nep-API's.

## 2. Volledig, met een wegwerp-database

De DB-tests schrijven in de database (doelen, runs, opdrachten, het actielogboek). Gebruik dus **altijd een lege database die je daarna weggooit**, nooit die van de box.

```bash
# PostgreSQL 16, lege database 'orch_test'
createdb orch_test
for f in db/schema.sql db/seed.sql db/seed_web.sql db/seed_hardening.sql; do
  psql -v ON_ERROR_STOP=1 -q -d orch_test -f "$f"
done

export DB_HOST=localhost DB_PORT=5432 POSTGRES_DB=orch_test POSTGRES_USER=… POSTGRES_PASSWORD=…
export ORCH_TEST_DB=1                       # zet de DB-tests aan
export RESULTS_DIR=/tmp/orch-results        # schrijfbare map voor ruwe output
export SCHEDULER_ENABLED=false AI_SWEEP_INTERVAL_MIN=0 CVE_ENRICH_ENABLED=false
python -m pytest -q tests backend/tests
```

Het wachtwoord zet je enkel in je eigen shell, niet in een bestand in de repo.

De seeds horen erbij: `tests/test_catalogus.py` controleert de exploit-catalogus en faalt als de seeds niet geladen zijn.

Een tweede run op dezelfde database mag, maar sommige tests rekenen op een verse stand. Twijfel je bij een rode test, maak dan een nieuwe database.

## 3. Browser-rooktest

Start de app in een echte Chromium en kijkt of de pagina's laden, het JavaScript werkt en de CSP niets blokkeert.

```bash
pip install playwright
python -m playwright install chromium       # of PW_CHROMIUM=/pad/naar/chromium
ORCH_UI_TEST=1 ORCH_TEST_DB=1 python -m pytest -q tests/ui
```

## 4. Dekking

```bash
python -m pytest -q --cov --cov-report=term tests backend/tests
```

- De ondergrens voor het geheel staat in `.coveragerc` (`fail_under`). Onder die grens faalt de run. Optrekken mag, verlagen om een PR door te laten niet.
- In een PR eist CI bovendien dat **80 %** van de gewijzigde regels getest is (`diff-cover`).

## 5. Regels voor nieuwe tests

- **Kop met WAT en WAAROM**, zoals in elk bestand van dit project.
- **DB-tests** markeer je met een `skipif` op `ORCH_TEST_DB != "1"`. Gebruik eigen, unieke IP's in `10.0.250.0/24` (zie de bestaande tests: elk bestand heeft zijn eigen adressen) zodat tests elkaar niet raken.
- **Zet terug wat je verandert.** Activeer je een opdracht, zet dan na de test dezelfde opdracht terug actief als ervoor (zie de fixtures in `tests/test_opdrachten_web.py`). Laat geen run op `bezig` staan.
- **Geen netwerk.** HTTP-clients krijgen een `httpx.MockTransport` (en `trust_env=False` waar de client zelf gebouwd wordt), de engine een nep-container.
- **Mutatiecheck.** Bij een test voor een poort of redactie: zet de code even fout en kijk of de test faalt. Een poorttest die nooit faalt, bewijst niets.
- **Nooit** een test overslaan of uitzetten om CI groen te krijgen.
