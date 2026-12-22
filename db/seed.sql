-- =============================================================================
-- db/seed.sql  -  Beginvulling van de exploit-catalogus (fase 1)
-- =============================================================================
-- WAT:   Zet één read-only "aanval" klaar zodat je het hele pad kan testen:
--        UI -> attacker-container -> nmap -> DB -> UI.
-- WAAROM read-only als eerste: geen snapshot nodig, geen risico. Echte,
--        destructieve exploits komen pas als de snapshot-poort er is (fase 2).
-- Idempotent en veilig opnieuw te laden: een gewijzigde check komt zo ook op een bestaande
-- installatie aan. De keuze van de gebruiker (enabled) blijft staan.
-- =============================================================================

INSERT INTO exploit_catalog AS c (id, naam, categorie, beschrijving, tool_template, destructiveness, default_score)
VALUES
  ('EXP-recon-nmap-top100',
   'Nmap: snelle poort- en versiescan (top 100)',
   'recon',
   'Read-only verkenning: welke van de 100 meest voorkomende poorten open staan en welke dienst/versie erachter zit. Geen exploit, geen brute force. Basis om te beslissen welke gerichte aanvallen daarna zinvol zijn.',
   'nmap -Pn -T3 -sV --top-ports 100 {ip}',
   'read-only',
   0.0)
ON CONFLICT (id) DO UPDATE
   SET naam = EXCLUDED.naam, categorie = EXCLUDED.categorie, beschrijving = EXCLUDED.beschrijving,
       tool_template = EXCLUDED.tool_template, destructiveness = EXCLUDED.destructiveness,
       default_score = EXCLUDED.default_score
 WHERE (c.naam, c.categorie, c.beschrijving, c.tool_template, c.destructiveness, c.default_score)
       IS DISTINCT FROM (EXCLUDED.naam, EXCLUDED.categorie, EXCLUDED.beschrijving, EXCLUDED.tool_template,
                         EXCLUDED.destructiveness, EXCLUDED.default_score);

-- -----------------------------------------------------------------------------
-- FASE 3 — gerichte exploit-catalogus. WAAROM enkel nmap-NSE: de attacker-
-- container heeft alleen nmap, dus deze draaien zonder image-rebuild. Ze
-- spiegelen de echte homelab-vondsten (blootgestelde DB's, SNMP, zwakke auth)
-- zodat de fix rechtstreeks op de productie-hosts toepasbaar is.
-- destructiveness: 'intrusive' = leest/verbindt (snapshot verplicht);
--                  'exploit'   = probeert in te loggen/brute (snapshot verplicht).
-- Draai ALLEEN op een gekloond wegwerp-doel.
-- -----------------------------------------------------------------------------
INSERT INTO exploit_catalog AS c (id, naam, categorie, beschrijving, tool_template, destructiveness, default_score)
VALUES
  ('EXP-snmp-public',
   'SNMP: default community (public)',
   'snmp',
   'Probeert de SNMP-dienst uit te lezen met zwakke/standaard community-strings (o.a. public). Lukt dit, dan lekt systeeminfo. Fix: SNMP v1/v2c uit, SNMPv3 met auth, of minstens een sterke community.',
   'nmap -Pn -sU -p161 --script snmp-info,snmp-brute {ip}',
   'intrusive', 5.0),

  ('EXP-pg-exposed',
   'PostgreSQL: blootgesteld op het netwerk',
   'database',
   'Bevestigt dat PostgreSQL (5432) van buiten de host antwoordt en leest de versie. Een DB hoort niet LAN-breed bereikbaar. Fix: listen_addresses=localhost + pg_hba + firewall tot de app-host.',
   'nmap -Pn -p5432 -sV {ip}',
   'intrusive', 6.0),

  ('EXP-pg-weakauth',
   'PostgreSQL: zwakke/standaard inloggegevens',
   'database',
   'Probeert in te loggen op PostgreSQL met een kleine lijst standaard-credentials (bv. postgres/postgres). Lukt dit, dan is de DB volledig open. Fix: sterk wachtwoord, scram-sha-256, geen default-account op het net.',
   'nmap -Pn -p5432 --script pgsql-brute {ip}',
   'exploit', 9.0),

  ('EXP-mysql-exposed',
   'MariaDB/MySQL: blootgesteld + leeg wachtwoord',
   'database',
   'Bevestigt dat MariaDB/MySQL (3306) van buiten antwoordt, leest de versie en test op een leeg root-wachtwoord. Fix: bind-address=127.0.0.1 + firewall; nooit een leeg wachtwoord.',
   'nmap -Pn -p3306 -sV --script mysql-info,mysql-empty-password {ip}',
   'intrusive', 6.0),

  ('EXP-mysql-weakauth',
   'MariaDB/MySQL: zwakke inloggegevens',
   'database',
   'Probeert in te loggen op MariaDB/MySQL met een kleine credential-lijst. Fix: sterke wachtwoorden, geen default-account bereikbaar vanaf het net.',
   'nmap -Pn -p3306 --script mysql-brute {ip}',
   'exploit', 9.0),

  ('EXP-ssh-weakcreds',
   'SSH: zwakke inloggegevens',
   'ssh',
   'Beperkte login-test op SSH (22) met een kleine lijst. Fix: keys-only (PasswordAuthentication no) + fail2ban. ALLEEN op een wegwerp-doel draaien (brute is luidruchtig).',
   'nmap -Pn -p22 --script ssh-brute --script-args ssh-brute.timeout=4s {ip}',
   'exploit', 8.0)
ON CONFLICT (id) DO UPDATE
   SET naam = EXCLUDED.naam, categorie = EXCLUDED.categorie, beschrijving = EXCLUDED.beschrijving,
       tool_template = EXCLUDED.tool_template, destructiveness = EXCLUDED.destructiveness,
       default_score = EXCLUDED.default_score
 WHERE (c.naam, c.categorie, c.beschrijving, c.tool_template, c.destructiveness, c.default_score)
       IS DISTINCT FROM (EXCLUDED.naam, EXCLUDED.categorie, EXCLUDED.beschrijving, EXCLUDED.tool_template,
                         EXCLUDED.destructiveness, EXCLUDED.default_score);

-- -----------------------------------------------------------------------------
-- FASE WINDOWS — Win11-wegwerp-doel (gekloond van template 9002, clean 26H2).
-- WAAROM enkel nmap-NSE: de attacker-container heeft alleen nmap, dus geen
-- image-rebuild nodig. Deze checks spiegelen modules/windows.sh (SMB/RDP/WinRM).
-- destructiveness: 'intrusive' = leest/verbindt (snapshot verplicht);
--                  'exploit'   = login-test/brute (snapshot verplicht).
-- Draai ALLEEN op een gekloond Windows-wegwerp-doel, nooit op template 9002 of
-- productie. NB: een CLEAN, geupdatet 26H2 is grotendeels niet kwetsbaar (SMBv1
-- uit, geen MS17-010). Om de patch->hertest-lus te tonen wordt het wegwerp-doel
-- eerst bewust verzwakt (SMBv1 aan, RDP zonder NLA, WinRM-HTTP, zwakke local admin).
-- -----------------------------------------------------------------------------
INSERT INTO exploit_catalog AS c (id, naam, categorie, beschrijving, tool_template, destructiveness, default_score)
VALUES
  ('EXP-win-smb-audit',
   'SMB: protocol- en signing-audit',
   'windows',
   'Leest welke SMB-versies de host spreekt en of message-signing verplicht is. SMBv1 = het protocol achter WannaCry; signing niet verplicht = NTLM-relay mogelijk. Fix: SMBv1 uit (Disable-WindowsOptionalFeature SMB1Protocol), signing verplichten via GPO.',
   'nmap -Pn -p445 --script smb-protocols,smb2-security-mode,smb-security-mode {ip}',
   'intrusive', 6.0),

  ('EXP-win-eternalblue',
   'SMB: EternalBlue (MS17-010)',
   'windows',
   'Veilige check (CVE-2017-0143) of de host de MS17-010-patch mist. Kwetsbaar = code-uitvoering op afstand zonder login. Fix: Windows-updates installeren, toestel isoleren tot het gepatcht is.',
   'nmap -Pn -p445 --script smb-vuln-ms17-010 {ip}',
   'intrusive', 9.5),

  ('EXP-win-rdp-audit',
   'RDP: NLA- en encryptie-audit',
   'windows',
   'Leest of RDP (3389) Network Level Authentication afdwingt en welke encryptie het aanbiedt. Zonder NLA kan een sessie starten voor authenticatie (brute force en lekken makkelijker). Fix: NLA verplichten, RDP enkel via VPN of beheer-VLAN.',
   'nmap -Pn -p3389 --script rdp-ntlm-info,rdp-enum-encryption {ip}',
   'intrusive', 5.0),

  ('EXP-win-winrm-http',
   'WinRM: onversleuteld HTTP (5985)',
   'windows',
   'Bevestigt of WinRM op 5985 (onversleuteld HTTP) open staat; beheerverkeer en NTLM-hashes kunnen dan onderschept worden. Fix: enkel WinRM-HTTPS (5986) toestaan, beperkt tot beheerhosts.',
   'nmap -Pn -p5985,5986 -sV {ip}',
   'intrusive', 5.0),

  ('EXP-win-smb-weakcreds',
   'SMB: zwakke inloggegevens',
   'windows',
   'Beperkte login-test op SMB (445) met een kleine credential-lijst. Fix: sterke wachtwoorden, geen zwakke local-admin, accountvergrendeling. ALLEEN op een wegwerp-doel draaien (luidruchtig).',
   'nmap -Pn -p445 --script smb-brute --script-args smb-brute.timeout=4s {ip}',
   'exploit', 8.0)
ON CONFLICT (id) DO UPDATE
   SET naam = EXCLUDED.naam, categorie = EXCLUDED.categorie, beschrijving = EXCLUDED.beschrijving,
       tool_template = EXCLUDED.tool_template, destructiveness = EXCLUDED.destructiveness,
       default_score = EXCLUDED.default_score
 WHERE (c.naam, c.categorie, c.beschrijving, c.tool_template, c.destructiveness, c.default_score)
       IS DISTINCT FROM (EXCLUDED.naam, EXCLUDED.categorie, EXCLUDED.beschrijving, EXCLUDED.tool_template,
                         EXCLUDED.destructiveness, EXCLUDED.default_score);

-- -----------------------------------------------------------------------------
-- RECON-uitbreiding  -  bredere read-only verkenning (nmap-NSE, geen rebuild).
-- WAAROM: de top-100-scan mist hoge-poort-diensten en UDP (SNMP); web- en
-- TLS-recon geven rijkere context vooraleer de web-exploits (zie seed_web.sql)
-- draaien. Allemaal read-only => geen snapshot nodig, veilig ook op productie.
-- (De web/http-EXPLOITS zelf zitten in db/seed_web.sql, PR #26.)
-- -----------------------------------------------------------------------------
INSERT INTO exploit_catalog AS c (id, naam, categorie, beschrijving, tool_template, destructiveness, default_score)
VALUES
  ('EXP-recon-nmap-allports',
   'Nmap: volledige TCP-poortscan (alle 65535) + versies',
   'recon',
   'Read-only verkenning van ALLE TCP-poorten + dienst/versie; vangt hoge-poort-diensten die de top-100 mist (bv. Docker-apps op 4000/7000/8050/10081). Trager dan de top-100, dus als 2e, diepere recon-stap per doel.',
   'nmap -Pn -T3 -sV -p- {ip}',
   'read-only', 0.0),

  ('EXP-recon-snmp-udp',
   'Nmap: SNMP-info over UDP (161)',
   'recon',
   'Read-only uitlezen van SNMP op 161/udp (sysdescr/info) - UDP-diensten vallen buiten een TCP-scan. Toont systeeminfo-lek bij zwakke/standaard community. Fix: SNMPv3 met auth, of SNMP uit.',
   'nmap -Pn -sU -p161 --script snmp-info,snmp-sysdescr {ip}',
   'read-only', 0.0),

  ('EXP-recon-web',
   'Nmap: web-recon (titel/headers/methods)',
   'recon',
   'Read-only web-verkenning op de gangbare HTTP(S)-poorten: paginatitel, server-headers en toegestane HTTP-methods. Basis om te zien welke webservers/apps draaien voor gerichte web-tests volgen.',
   'nmap -Pn -sV -p80,443,8080,8443,8043,8088 --script http-title,http-headers,http-methods {ip}',
   'read-only', 0.0),

  ('EXP-recon-tls',
   'Nmap: TLS-cert + cipher-audit',
   'recon',
   'Read-only controle van het TLS-certificaat (zelf-ondertekend/verlopen) en de aangeboden ciphers (zwak/verouderd). Fix: geldig cert, moderne ciphers, oude protocollen uit.',
   'nmap -Pn -p443,8443,8043 --script ssl-cert,ssl-enum-ciphers {ip}',
   'read-only', 0.0)
ON CONFLICT (id) DO UPDATE
   SET naam = EXCLUDED.naam, categorie = EXCLUDED.categorie, beschrijving = EXCLUDED.beschrijving,
       tool_template = EXCLUDED.tool_template, destructiveness = EXCLUDED.destructiveness,
       default_score = EXCLUDED.default_score
 WHERE (c.naam, c.categorie, c.beschrijving, c.tool_template, c.destructiveness, c.default_score)
       IS DISTINCT FROM (EXCLUDED.naam, EXCLUDED.categorie, EXCLUDED.beschrijving, EXCLUDED.tool_template,
                         EXCLUDED.destructiveness, EXCLUDED.default_score);
