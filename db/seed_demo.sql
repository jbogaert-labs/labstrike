-- =============================================================================
-- db/seed_demo.sql  -  demodata voor screenshots, de demo-GIF en wie de app wil
--                      uitproberen zonder eigen netwerk.
--
-- WAT:   een verzonnen lab "Demo lab" met 6 doelen in 10.20.30.0/24, een actieve
--        opdracht, runs, bevindingen (alle ernsten en statussen), software met CVE's
--        en een snapshot. Hostnamen eindigen op .demo.example (gereserveerd, RFC 2606).
-- WAAROM: README-screenshots en de demo mogen geen echte IP's, hostnamen of
--        bevindingen van een echte installatie tonen. Alles hier is verzonnen.
-- GEBRUIK (enkel op een LEGE database, na schema.sql + seed*.sql):
--        psql -f db/seed_demo.sql
--        en start de app met SCOPE_ALLOWED_SUBNETS=10.20.30.0/24, zodat de demo-doelen
--        binnen de scope vallen.
-- VEILIGHEID: weigert te draaien als er al doelen buiten 10.20.30.0/24 bestaan, zodat
--        je nooit per ongeluk demodata in een echte installatie mengt. Er wordt niets
--        aangevallen: dit zijn enkel rijen in de database.
-- =============================================================================

\set ON_ERROR_STOP on

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM targets WHERE NOT (ip << inet '10.20.30.0/24')) THEN
        RAISE EXCEPTION 'seed_demo.sql: deze database bevat al echte doelen; demodata enkel op een lege database';
    END IF;
    -- Twee keer laden zou runs en snapshots verdubbelen: dan stoppen met een duidelijke melding.
    IF EXISTS (SELECT 1 FROM engagements WHERE naam = 'Demo lab') THEN
        RAISE EXCEPTION 'seed_demo.sql: demodata is al geladen';
    END IF;
END $$;

BEGIN;

-- Opdracht: eigen omgeving, actief, read-only tot intrusive. Komt eerst, zodat de
-- triggers nieuwe doelen/runs/bevindingen automatisch aan deze opdracht koppelen.
INSERT INTO engagements (naam, klant, scope_subnets, max_destructiveness, autonoom_toegestaan,
                         regels, venster_start, venster_eind, eigen_omgeving, toestemming_notitie,
                         contact_naam, contact_email, actief)
VALUES ('Demo lab', 'Example Corp', ARRAY['10.20.30.0/24'], 'exploit', FALSE,
        'Demo engagement with made-up data.', now() - interval '20 days', now() + interval '40 days',
        TRUE, 'demo environment', 'Alex Example', 'security@example.com', TRUE)
ON CONFLICT (naam) DO NOTHING;

INSERT INTO targets (ip, hostname, vlan, rol, proxmox_node, vm_id, vm_type, in_scope, doeltype,
                     pentest_allowed, rollback_allowed, notes) VALUES
  ('10.20.30.10', 'web-01.demo.example',   30, 'webserver',    NULL,    NULL, 'qemu', TRUE, 'productie', FALSE, FALSE, NULL),
  ('10.20.30.11', 'db-01.demo.example',    30, 'database',     NULL,    NULL, 'qemu', TRUE, 'productie', FALSE, FALSE, NULL),
  ('10.20.30.12', 'files-01.demo.example', 30, 'fileserver',   NULL,    NULL, 'lxc',  TRUE, 'productie', FALSE, FALSE, NULL),
  ('10.20.30.13', 'mail-01.demo.example',  30, 'mailserver',   NULL,    NULL, 'qemu', TRUE, 'productie', FALSE, FALSE, NULL),
  ('10.20.30.20', 'lab-clone-01.demo.example', 30, 'test clone', 'node-a', 9101, 'qemu', TRUE, 'wegwerp', TRUE, TRUE, 'Disposable clone of web-01'),
  ('10.20.30.30', 'printer.demo.example',  30, 'printer',      NULL,    NULL, 'qemu', FALSE, 'productie', FALSE, FALSE, 'Out of scope')
ON CONFLICT (ip) DO NOTHING;

-- Snapshot vóór de intrusieve run op de kloon (snapshot-poort in de DB-trigger).
INSERT INTO snapshots (target_id, proxmox_snapname, created_at, rolled_back, rolled_back_at)
SELECT id, 'preattack-demo-1', now() - interval '2 days', TRUE, now() - interval '2 days' + interval '20 minutes'
FROM targets WHERE ip = '10.20.30.20';

-- Runs: read-only op productie, intrusief/exploit enkel op de kloon (met snapshot).
INSERT INTO attack_runs (target_id, exploit_id, status, started_at, finished_at, command, ai_oordeel, score, snapshot_id)
SELECT t.id, r.exploit, 'geslaagd', now() - r.wanneer, now() - r.wanneer + interval '3 minutes',
       'demo', r.oordeel::ai_oordeel_t, r.score,
       CASE WHEN r.snap THEN (SELECT id FROM snapshots WHERE proxmox_snapname = 'preattack-demo-1') END
FROM (VALUES
  ('10.20.30.10', 'EXP-recon-nmap-top100',   interval '6 days',  'kwetsbaar',     7.5, FALSE),
  ('10.20.30.10', 'EXP-recon-tls',           interval '6 days',  'kwetsbaar',     5.0, FALSE),
  ('10.20.30.10', 'EXP-recon-web',           interval '1 day',   'kwetsbaar',     6.5, FALSE),
  ('10.20.30.11', 'EXP-recon-nmap-top100',   interval '5 days',  'kwetsbaar',     8.0, FALSE),
  ('10.20.30.11', 'EXP-recon-ssh-hardening', interval '5 days',  'niet-kwetsbaar', 0.0, FALSE),
  ('10.20.30.12', 'EXP-recon-nmap-top100',   interval '4 days',  'kwetsbaar',     6.0, FALSE),
  ('10.20.30.12', 'EXP-recon-nmap-allports', interval '4 days',  'onzeker',       3.0, FALSE),
  ('10.20.30.13', 'EXP-recon-nmap-top100',   interval '3 days',  'niet-kwetsbaar', 0.0, FALSE),
  ('10.20.30.13', 'EXP-recon-tls-breed',     interval '3 days',  'kwetsbaar',     4.0, FALSE),
  ('10.20.30.20', 'EXP-recon-nmap-top100',   interval '2 days',  'kwetsbaar',     7.0, FALSE),
  ('10.20.30.20', 'EXP-web-nikto',           interval '2 days',  'kwetsbaar',     6.0, TRUE),
  ('10.20.30.20', 'EXP-recon-web',           interval '3 hours', 'niet-kwetsbaar', 0.0, FALSE)
) AS r(ip, exploit, wanneer, oordeel, score, snap)
JOIN targets t ON t.ip = r.ip::inet;

-- Bevindingen: alle ernsten, verschillende opvolgstatussen, eigenaars en deadlines.
INSERT INTO findings (id, target_id, host, port, proto, service, severity, title, why, status, exploit_id,
                      first_run_id, last_seen_run, ai_oordeel, ai_score, ai_toelichting, eigenaar, deadline,
                      created_at, updated_at)
SELECT f.id, t.id, t.ip, f.port, 'tcp', f.service, f.sev::severity_t, f.titel, f.waarom, f.status::finding_status_t,
       f.exploit,
       (SELECT min(id) FROM attack_runs a WHERE a.target_id = t.id),
       (SELECT max(id) FROM attack_runs a WHERE a.target_id = t.id),
       f.oordeel::ai_oordeel_t, f.ai_score, f.uitleg, f.eigenaar, current_date + f.deadline,
       now() - f.leeftijd, now() - f.leeftijd / 2
FROM (VALUES
  ('F-demo0001', '10.20.30.11', 5432, 'postgresql', 'KRITIEK', 'PostgreSQL reachable from the whole network with password authentication',
   'The database port is open to every host in the subnet.', 'Bevestigd', 'EXP-recon-nmap-top100',
   'kwetsbaar', 9.0, 'Restrict pg_hba.conf and the firewall to the application server.', 'alex', -2, interval '12 days'),
  ('F-demo0002', '10.20.30.10', 443, 'https', 'HOOG', 'TLS 1.0 and 1.1 still enabled',
   'Old protocol versions allow downgrade attacks.', 'In behandeling', 'EXP-recon-tls',
   'kwetsbaar', 7.0, 'Disable TLS < 1.2 in the web server configuration.', 'sam', 5, interval '9 days'),
  ('F-demo0003', '10.20.30.10', 80, 'http', 'HOOG', 'Directory listing enabled on /backup/',
   'Files in the backup folder can be downloaded without authentication.', 'Te verifiëren', 'EXP-recon-web',
   'kwetsbaar', 7.5, 'Turn off autoindex and move backups out of the web root.', NULL, NULL, interval '1 day'),
  ('F-demo0004', '10.20.30.12', 445, 'microsoft-ds', 'MIDDEL', 'SMB signing not required',
   'Without signing, SMB traffic can be relayed.', 'Bevestigd', 'EXP-recon-nmap-top100',
   'kwetsbaar', 5.5, 'Require SMB signing on the file server.', 'alex', 20, interval '8 days'),
  ('F-demo0005', '10.20.30.20', 80, 'http', 'MIDDEL', 'Missing security headers (CSP, HSTS, X-Frame-Options)',
   'Browsers get no protection against clickjacking and content injection.', 'Bevestigd', 'EXP-web-nikto',
   'kwetsbaar', 5.0, 'Add the headers in the reverse proxy.', NULL, NULL, interval '2 days'),
  ('F-demo0006', '10.20.30.13', 25, 'smtp', 'LAAG', 'SMTP banner reveals software version',
   'Version information helps an attacker pick an exploit.', 'Geaccepteerd risico', 'EXP-recon-tls-breed',
   'onzeker', 2.5, 'Hide the version in the SMTP banner.', 'sam', NULL, interval '15 days'),
  ('F-demo0007', '10.20.30.12', 22, 'ssh', 'LAAG', 'SSH allows password authentication',
   'Password login is open to brute force.', 'Gefixt', 'EXP-recon-nmap-allports',
   'kwetsbaar', 3.0, 'Use keys only.', 'alex', NULL, interval '10 days'),
  ('F-demo0008', '10.20.30.11', 22, 'ssh', 'INFO', 'SSH server supports modern algorithms only',
   'Informational: no weak key exchange found.', 'Opgelost', 'EXP-recon-ssh-hardening',
   'niet-kwetsbaar', 0.5, 'No action needed.', NULL, NULL, interval '5 days'),
  ('F-demo0009', '10.20.30.10', 8080, 'http-proxy', 'MIDDEL', 'Admin interface reachable without VPN',
   'Management pages should only be reachable from the admin network.', 'Te verifiëren', 'EXP-recon-nmap-top100',
   'nog-niet-beoordeeld', NULL, NULL, NULL, NULL, interval '6 hours')
) AS f(id, ip, port, service, sev, titel, waarom, status, exploit, oordeel, ai_score, uitleg, eigenaar, deadline, leeftijd)
JOIN targets t ON t.ip = f.ip::inet
ON CONFLICT (id) DO NOTHING;

-- Software met versies, zodat de CVE-tabel op de doelpagina iets toont (cpe = enkel
-- product/versie; er gaat niets naar buiten zolang CVE_ENRICH_ENABLED uit staat).
INSERT INTO software_inventory (target_id, host, port, proto, service_name, product, version, cpe)
SELECT t.id, t.ip, s.port, 'tcp', s.svc, s.product, s.versie, s.cpe
FROM (VALUES
  ('10.20.30.10', 443, 'https', 'nginx', '1.18.0', 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*'),
  ('10.20.30.11', 5432, 'postgresql', 'PostgreSQL', '13.4', 'cpe:2.3:a:postgresql:postgresql:13.4:*:*:*:*:*:*:*'),
  ('10.20.30.11', 22, 'ssh', 'OpenSSH', '9.6p1', 'cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*'),
  ('10.20.30.12', 445, 'microsoft-ds', 'Samba smbd', '4.15.13', 'cpe:2.3:a:samba:samba:4.15.13:*:*:*:*:*:*:*')
) AS s(ip, port, svc, product, versie, cpe)
JOIN targets t ON t.ip = s.ip::inet
ON CONFLICT DO NOTHING;

COMMIT;
