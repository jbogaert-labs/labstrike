-- =============================================================================
-- db/diagnose_dubbels.sql  -  Dubbele bevindingen bekijken (ALLEEN LEZEN)
-- =============================================================================
-- WAT:   Toont per host/poort/protocol waar meer dan één open bevinding staat,
--        met id, titel, status, exploit en eerste/laatste run. Apart blok voor
--        alle MariaDB/MySQL-bevindingen (de "MariaDB 10.42"-dubbel die de beheerder zag;
--        bewust niet op één IP vastgepind, want het is niet zeker of 10.42 het
--        adres of de versie is).
-- WAAROM: De oorzaak van die dubbel is nog niet bevestigd op de echte DB. Met deze
--        uitvoer zie je of het om twee titels voor dezelfde dienst gaat (twee
--        exploits die elk een bevinding maken) of om exact dezelfde titel met een
--        ander id (bv. een oude id-formule). De UI-knop "Identieke dubbels
--        samenvoegen" lost enkel het tweede geval automatisch op.
-- VEILIG: De transactie staat op READ ONLY; een schrijfopdracht zou falen.
--        Gebruik: psql -f db/diagnose_dubbels.sql (verandert niets).
-- =============================================================================
BEGIN TRANSACTION READ ONLY;

-- 1) Alle plekken met meer dan één nog niet afgesloten bevinding.
SELECT host, port, proto, count(*) AS aantal,
       string_agg(id || ' [' || status || '] ' || title, E'\n' ORDER BY id) AS bevindingen
FROM findings
WHERE status::text NOT IN ('Gefixt', 'Opgelost', 'Vals positief', 'Geaccepteerd risico',
                          'Buiten scope', 'Dubbel')  -- = GESLOTEN_STATUSSEN in findings.py
GROUP BY host, port, proto
HAVING count(*) > 1
ORDER BY host, port;

-- 2) Detail voor alle MariaDB/MySQL-bevindingen (alle statussen).
SELECT id, host, port, title, status, severity, exploit_id,
       first_run_id, last_seen_run, created_at
FROM findings
WHERE port = 3306 OR title ILIKE '%maria%' OR title ILIKE '%mysql%'
   OR service ILIKE '%mysql%' OR service ILIKE '%maria%'
ORDER BY host, port, created_at;

ROLLBACK;
