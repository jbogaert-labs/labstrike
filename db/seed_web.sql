-- =============================================================================
-- db/seed_web.sql  -  Web-exploit-catalogus (spoor 1: web-exploits op :80)
-- =============================================================================
-- WAT:   Zet de web-aanvallen in exploit_catalog zodat de orchestrator spoor 1
--        kan draaien: web-exploits op poort :80, op een wegwerp-kloon, met
--        snapshot -> rollback. Vijf groepen:
--          1. http-enum (diep)      -> blootgestelde locaties/mappen
--          2. .git-/config-leak     -> broncode- en config/backup-lek via HTTP
--          3. http-vuln-NSE         -> gekende webkwetsbaarheden (http-vuln-*)
--          4. nikto                 -> brede webserver-scan
--          5. sqlmap                -> SQL-injectie bevestigen
-- WAAROM apart bestand (niet in seed.sql): seed.sql is de recon/dienst-catalogus;
--        dit is de web-fase. Los laden houdt de diff klein en de herkomst helder.
--        Laden: psql -U orchestrator -d orchestrator -f db/seed_web.sql
--
-- REDACTIE 'TYPE + PAD' — INGEBAKKEN. Web-tools lekken in hun output al snel de
-- INHOUD (broncode uit .git, config-bestanden, door sqlmap gedumpte DB-rijen).
-- Zulke inhoud mag NOOIT in de DB/logs belanden. De bevindingen van al deze
-- exploits worden daarom tot enkel 'type + pad' geredigeerd (wat + waar), nooit
-- de body/dump zelf. Dat gebeurt in backend/findings.py:
--   - nmap-NSE web-regels (http-git/http-config-backup/http-enum/http-vuln-*):
--     via de RULES-vlag `web_redact` + _web_evidence().
--   - nikto/sqlmap (geen nmap-XML): via parse_web_text_findings().
-- Deze seed hoort dus samen met die findings.py-wijziging; zonder beide lekt of
-- verdwijnt web-bewijs. Zie ook de web-tools in Dockerfile.attacker (nikto/sqlmap).
--
-- VEILIGHEID. Alle web-exploits hieronder zijn 'intrusive' of 'exploit' (ze
-- verbinden/proberen), dus:
--   - de DB-trigger + runner + scheduler staan ze UITSLUITEND toe op een
--     'wegwerp'-doel met pentest_allowed, en ALLEEN na een geslaagde snapshot;
--   - op productie weigert de doeltype-poort ze hoe dan ook (enkel read-only).
-- Draai ALLEEN op een gekloond wegwerp-doel (bv. de CF-webkloon voor spoor 1).
--
-- Idempotent en veilig opnieuw te laden; enabled blijft zoals de gebruiker het zette.
-- =============================================================================

INSERT INTO exploit_catalog AS c
    (id, naam, categorie, beschrijving, tool_template, destructiveness, default_score)
VALUES
  -- 1. HTTP-ENUM (DIEP) -------------------------------------------------------
  ('EXP-web-http-enum',
   'Web: diepe directory-/bestand-enumeratie (http-enum)',
   'web',
   'Diepe enumeratie van de webserver op :80 met nmap http-enum (displayall): '
   'zoekt beheerpanels, uploadmappen, status-pagina''s, .svn/.git, backups e.d. '
   'Elke blootgestelde locatie is extra aanvalsoppervlak. Bevindingen worden tot '
   'type + pad geredigeerd (geen response-body). Fix: onnodige paden afschermen/'
   'verwijderen, directory-listing uit, auth op beheerpanels.',
   'nmap -Pn -p80 -sV --script http-enum --script-args http-enum.displayall {ip}',
   'intrusive', 5.0),

  -- 2. .GIT-/CONFIG-LEAK ------------------------------------------------------
  ('EXP-web-git-config-leak',
   'Web: .git-/config-/backup-lek via HTTP',
   'web',
   'Checkt of de .git-directory, config-bestanden of backups (.bak, ~, .old, '
   'wp-config) via HTTP op :80 bereikbaar zijn. Een blootgestelde /.git/ laat de '
   'volledige broncode (en vaak secrets) reconstrueren; backups bevatten DB-'
   'gegevens. Bevindingen worden tot type + pad geredigeerd (nooit de broncode/'
   'inhoud). Fix: /.git/ en backup-bestanden blokkeren/verwijderen, buiten de '
   'webroot bewaren.',
   'nmap -Pn -p80 --script http-git,http-config-backup,http-backup-finder {ip}',
   'intrusive', 7.0),

  -- 3. HTTP-VULN-NSE ----------------------------------------------------------
  ('EXP-web-vuln-nse',
   'Web: gekende webkwetsbaarheden (http-vuln-*)',
   'web',
   'Draait de http-vuln-* NSE-scripts tegen :80: gekende kwetsbaarheden in '
   'webservers/CMS/plugins (CVE-gebaseerde checks). Meldt ''VULNERABLE'' met het '
   'getroffen pad. Bevindingen worden tot type + pad geredigeerd (geen payload/'
   'body). Fix: de betrokken software patchen/updaten, kwetsbare componenten '
   'verwijderen.',
   'nmap -Pn -p80 --script "http-vuln-*" {ip}',
   'intrusive', 7.0),

  -- 4. NIKTO ------------------------------------------------------------------
  ('EXP-web-nikto',
   'Web: brede webserver-scan (nikto)',
   'web',
   'Brede webserver-scan met nikto op :80: verouderde software, gevaarlijke '
   'bestanden/CGI, directory indexing, default-bestanden, ontbrekende headers. '
   'Geen nmap-XML; de tekst-output wordt tot type + pad geredigeerd '
   '(parse_web_text_findings), nooit de response-inhoud. Fix: software updaten, '
   'onnodige bestanden/CGI verwijderen, headers en directory-listing afstellen. '
   'Vereist nikto in de attacker-container (zie Dockerfile.attacker).',
   'nikto -h {ip} -p 80 -nointeractive -maxtime 600',
   'intrusive', 5.0),

  -- 5. SQLMAP -----------------------------------------------------------------
  ('EXP-web-sqlmap',
   'Web: SQL-injectie bevestigen (sqlmap)',
   'web',
   'Crawlt :80 en test gevonden parameters op SQL-injectie met sqlmap (batch, '
   'laag level/risk, --smart). Bevestigt of de database uit te lezen/wijzigen is. '
   'LUIDRUCHTIG + destructief-geclassificeerd: enkel op een wegwerp-kloon, met '
   'snapshot. Geen nmap-XML; de output wordt tot type + pad + parameternaam '
   'geredigeerd (parse_web_text_findings) — NOOIT de gedumpte DB-inhoud. Fix: '
   'geparametriseerde queries (prepared statements), input-validatie, least-'
   'privilege DB-account. Vereist sqlmap in de attacker-container.',
   'sqlmap -u http://{ip}:80/ --batch --crawl=2 --level=1 --risk=1 --smart --flush-session --ignore-redirects',
   'exploit', 9.0)
ON CONFLICT (id) DO UPDATE
   SET naam = EXCLUDED.naam, categorie = EXCLUDED.categorie, beschrijving = EXCLUDED.beschrijving,
       tool_template = EXCLUDED.tool_template, destructiveness = EXCLUDED.destructiveness,
       default_score = EXCLUDED.default_score
 WHERE (c.naam, c.categorie, c.beschrijving, c.tool_template, c.destructiveness, c.default_score)
       IS DISTINCT FROM (EXCLUDED.naam, EXCLUDED.categorie, EXCLUDED.beschrijving, EXCLUDED.tool_template,
                         EXCLUDED.destructiveness, EXCLUDED.default_score);

-- PT-02 (security review 21-12): sqlmap volgde met --batch een redirect van het doel
-- naar een ANDERE host en herhaalde daar zijn testverzoeken, buiten de scope-poort.
-- --ignore-redirects houdt hem op het gecontroleerde adres. Deze idempotente UPDATE geeft
-- ook een zelf toegevoegde sqlmap-check die optie (de engine voegt ze ook zelf toe, backend/engine.py).
UPDATE exploit_catalog
   SET tool_template = tool_template || ' --ignore-redirects'
 WHERE tool_template LIKE 'sqlmap %'
   AND tool_template NOT LIKE '%--ignore-redirects%';
