-- =============================================================================
-- db/seed_hardening.sql  -  Read-only TLS/SSH-hardeningchecks (backlog B3)
-- =============================================================================
-- WAT:   Extra read-only modules die enkel kijken wat een dienst aanbiedt:
--          - EXP-recon-ssh-hardening: SSH-algoritmes, aanmeldmethodes, host-keys
--          - EXP-recon-tls-breed:     TLS-protocollen/ciphers + certificaat op meer
--                                     poorten (ook mail, LDAPS, RDP, Proxmox 8006)
--        De bestaande EXP-recon-tls (443/8443/8043) blijft; findings.py herkent nu
--        ook wat ssl-enum-ciphers/ssl-cert/ssh2-enum-algos/ssh-auth-methods tonen
--        (verouderde TLS, zwakke ciphers, verlopen/zelfondertekend cert, zwakke
--        sleutel, verouderde SSH-algoritmes, wachtwoord-login).
-- WAAROM: productiedoelen mogen ENKEL read-only; deze checks vullen daar de
--        dekking aan met echte hardening-punten i.p.v. enkel open poorten.
-- VEILIG: geen brute force, geen login-pogingen, geen exploit: destructiveness
--        'read-only'. Idempotent; enabled blijft zoals de gebruiker het zette.
-- Laden: psql -U orchestrator -d orchestrator -f db/seed_hardening.sql
-- =============================================================================
INSERT INTO exploit_catalog AS c (id, naam, categorie, beschrijving, tool_template, destructiveness, default_score)
VALUES
  ('EXP-recon-ssh-hardening',
   'Nmap: SSH-hardening (algoritmes, aanmeldmethodes)',
   'recon',
   'Read-only: welke sleuteluitwisseling, ciphers en MACs de SSH-server aanbiedt en of wachtwoord-login aan staat. Fix: moderne algoritmes, PasswordAuthentication no.',
   'nmap -Pn -sV -p22,2222 --script ssh2-enum-algos,ssh-auth-methods,ssh-hostkey {ip}',
   'read-only', 0.0),

  ('EXP-recon-tls-breed',
   'Nmap: TLS-audit op alle gangbare TLS-poorten',
   'recon',
   'Read-only controle van TLS-protocollen, ciphers en certificaat op HTTPS, Proxmox (8006), mail (465/993/995), LDAPS (636) en RDP (3389). Fix: enkel TLS 1.2/1.3, moderne ciphers, geldig cert.',
   'nmap -Pn -p443,636,993,995,465,3389,8006,8443,9443 --script ssl-cert,ssl-enum-ciphers {ip}',
   'read-only', 0.0)
ON CONFLICT (id) DO UPDATE
   SET naam = EXCLUDED.naam, categorie = EXCLUDED.categorie, beschrijving = EXCLUDED.beschrijving,
       tool_template = EXCLUDED.tool_template, destructiveness = EXCLUDED.destructiveness,
       default_score = EXCLUDED.default_score
 WHERE (c.naam, c.categorie, c.beschrijving, c.tool_template, c.destructiveness, c.default_score)
       IS DISTINCT FROM (EXCLUDED.naam, EXCLUDED.categorie, EXCLUDED.beschrijving, EXCLUDED.tool_template,
                         EXCLUDED.destructiveness, EXCLUDED.default_score);
