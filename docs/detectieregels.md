<!--
WAT:    Overzicht van elke detectieregel: wanneer nmap-uitvoer een bevinding wordt.
WAAROM: zodat operator en klant kunnen nalezen waarom iets een bevinding werd.
        GEGENEREERD door scripts/detectieregels.py uit backend/findings.py: niet
        met de hand aanpassen (CI controleert het). Backlog K9.
-->
# Detectieregels

Dit overzicht komt rechtstreeks uit `backend/findings.py`. Elke regel is getest tegen echte nmap-uitvoer: een voorbeeld dat moet afgaan en één dat stil moet blijven (`tests/test_nmap_echte_uitvoer.py`, `tests/test_open_poorten.py`, `tests/test_nikto_sqlmap_echt.py`).

- **Gaat af als**: een reguliere expressie (hoofdletterongevoelig) op de uitvoer van het script.
- **Vals alarm**: staat dit in de uitvoer, dan is het géén bevinding, ook al past "gaat af als".
- **Bewijs**: `type + pad` betekent dat enkel het soort probleem en het pad bewaard worden, nooit de inhoud. Anders de uitvoer zelf, met wachtwoorden en tokens vervangen door `***` en afgekapt op 500 tekens.


## nmap-scripts

| Script | Bevinding | Ernst | Gaat af als | Vals alarm | Bewijs |
|---|---|---|---|---|---|
| `http-backup-finder` | Web: blootgestelde config-/backup-bestanden | HOOG | `/\S` | — | type + pad |
| `http-config-backup` | Web: blootgestelde config-/backup-bestanden | HOOG | `/\S` | — | type + pad |
| `http-enum` | Web: blootgestelde locaties (http-enum) | MIDDEL | `/\S` | — | type + pad |
| `http-git` | Web: blootgestelde .git-repository | HOOG | `\.git\|Git repository\|repository found` | — | type + pad |
| `mysql-brute` | MariaDB/MySQL: zwakke inloggegevens | KRITIEK | `Valid credentials\|Login success\|Account` | `No valid\|Login failed\|No accounts` | uitvoer, geredigeerd |
| `mysql-empty-password` | MariaDB/MySQL: leeg root-wachtwoord | KRITIEK | `empty password\|has empty` | — | uitvoer, geredigeerd |
| `pgsql-brute` | PostgreSQL: zwakke/standaard inloggegevens | KRITIEK | `Valid credentials\|Login success\|Account` | `No valid\|Login failed\|No accounts` | uitvoer, geredigeerd |
| `rdp-enum-encryption` | RDP: Network Level Authentication niet afgedwongen | MIDDEL | `Native RDP:\s*SUCCESS\|(?<![A-Za-z])SSL:\s*SUCCESS\|CredSSP \(NLA\): no\|without NLA` | — | uitvoer, geredigeerd |
| `smb-brute` | SMB: zwakke inloggegevens | HOOG | `Valid credentials\|Account.*:.*=>.*Valid\|=> Valid` | `No valid\|No accounts` | uitvoer, geredigeerd |
| `smb-protocols` | SMB: SMBv1 ingeschakeld | HOOG | `SMBv1\|\b1\.0\b\|NT LM 0\.12` | — | uitvoer, geredigeerd |
| `smb-vuln-ms17-010` | SMB: EternalBlue (MS17-010) niet gepatcht | KRITIEK | `\bVULNERABLE\b` | `\bNOT VULNERABLE\b` | uitvoer, geredigeerd |
| `smb2-security-mode` | SMB: message-signing niet verplicht | MIDDEL | `message signing enabled but not required\|not required` | `enabled and required` | uitvoer, geredigeerd |
| `snmp-brute` | SNMP: zwakke/standaard community-string | HOOG | `Valid credentials\|community string\|\bpublic\b` | `No valid\|Couldn't` | uitvoer, geredigeerd |
| `snmp-info` | SNMP: leest systeeminfo uit | MIDDEL | `engineIDFormat\|snmpEngineBoots\|enterprise` | — | uitvoer, geredigeerd |
| `ssh-brute` | SSH: zwakke inloggegevens | HOOG | `Valid credentials\|Account` | `No valid\|No accounts` | uitvoer, geredigeerd |

### Waarom en fix per script

- **`http-backup-finder`**: Config- of backup-bestanden zijn via HTTP op te halen: ze bevatten vaak wachtwoorden/DB-gegevens. Fix: deze bestanden verwijderen of blokkeren; backups buiten de webroot bewaren.
- **`http-config-backup`**: Config- of backup-bestanden (bv. .bak, ~, .old, wp-config) zijn via HTTP op te halen: ze bevatten vaak wachtwoorden/DB-gegevens. Fix: deze bestanden verwijderen of blokkeren; backups buiten de webroot bewaren.
- **`http-enum`**: De diepe directory-enumeratie vond interessante locaties (beheerpanels, uploadmappen, status-pagina's). Elk is een mogelijk aanvalsoppervlak. Fix: onnodige paden afschermen/verwijderen, directory-listing uit, auth op beheerpanels.
- **`http-git`**: De .git-directory is via HTTP bereikbaar: de volledige broncode en mogelijk secrets/credentials zijn te reconstrueren. Fix: /.git/ blokkeren in de webserver (deny) of de map buiten de webroot zetten.
- **`mysql-brute`**: Inloggen op MariaDB/MySQL lukt met een zwakke credential. Fix: sterke wachtwoorden, geen default-account bereikbaar vanaf het net.
- **`mysql-empty-password`**: Het root-account heeft een leeg wachtwoord. Fix: onmiddellijk een sterk wachtwoord zetten en de DB alleen op localhost laten luisteren.
- **`pgsql-brute`**: Inloggen op PostgreSQL lukt met standaard-credentials: de DB is volledig open. Fix: sterk wachtwoord, scram-sha-256, geen default-account op het net.
- **`rdp-enum-encryption`**: RDP accepteert sessies zonder NLA: makkelijker brute force / info-leak. Fix: NLA verplichten, RDP enkel via VPN/beheer-VLAN.
- **`smb-brute`**: Inloggen op SMB lukt met een zwakke credential. Fix: sterke wachtwoorden, accountvergrendeling, geen zwakke local-admin.
- **`smb-protocols`**: SMBv1 is het protocol achter WannaCry/EternalBlue. Fix: SMBv1 uitschakelen (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).
- **`smb-vuln-ms17-010`**: De host mist de MS17-010-patch: code-uitvoering op afstand zonder login. Fix: Windows-updates installeren en de host isoleren tot hij gepatcht is.
- **`smb2-security-mode`**: Zonder verplichte SMB-signing is een NTLM-relay-aanval mogelijk. Fix: signing verplichten via GPO.
- **`snmp-brute`**: SNMP antwoordt op een zwakke/standaard community (bv. public): systeeminfo lekt. Fix: SNMP v1/v2c uit, SNMPv3 met auth, of minstens een sterke community.
- **`snmp-info`**: De SNMP-dienst geeft systeeminformatie prijs. Fix: SNMP afschermen of op SNMPv3 zetten.
- **`ssh-brute`**: Inloggen op SSH lukt met een zwakke credential. Fix: keys-only (PasswordAuthentication no) + fail2ban.

## Open poorten

Een open **TCP**-poort is op zichzelf een bevinding (closed, filtered, open|filtered en UDP niet).

| Poort | Bevinding | Ernst | Waarom en fix |
|---|---|---|---|
| 3306/tcp | MariaDB/MySQL blootgesteld op het netwerk | MIDDEL | MariaDB/MySQL antwoordt van buiten de host. Fix: bind-address=127.0.0.1 + firewall. |
| 5432/tcp | PostgreSQL blootgesteld op het netwerk | MIDDEL | PostgreSQL antwoordt van buiten de host. Fix: listen_addresses=localhost + pg_hba + firewall tot enkel de app-host. |
| 5985/tcp | WinRM onversleuteld (HTTP 5985) open | MIDDEL | WinRM op 5985 is onversleuteld: beheerverkeer en NTLM-hashes zijn te onderscheppen. Fix: enkel WinRM-HTTPS (5986), beperkt tot beheerhosts. |

## Hardening (TLS en SSH)

Deze regels zijn code, geen enkele expressie. Ze lezen de uitvoer van vier read-only scripts.

| Script | Bevinding | Ernst | Wanneer |
|---|---|---|---|
| `ssl-enum-ciphers` | TLS: verouderde protocolversie | MIDDEL | SSLv2, SSLv3, TLS 1.0 of TLS 1.1 wordt aanvaard |
| `ssl-enum-ciphers` | TLS: zwakke ciphers (graad C–F) | LAAG (C) / MIDDEL | nmap geeft de zwakste cipher graad C, D, E of F |
| `ssl-cert` | TLS: certificaat verlopen | MIDDEL | "Not valid after" (datum, tijd, tijdzone; standaard UTC) ligt in het verleden |
| `ssl-cert` | TLS: zwakke sleutel | MIDDEL | RSA- of DSA-sleutel korter dan 2048 bit, EC korter dan 224 bit |
| `ssl-cert` | TLS: zelfondertekend certificaat | LAAG | onderwerp en uitgever zijn gelijk |
| `ssh2-enum-algos` | SSH: verouderde algoritmes | LAAG | o.a. `diffie-hellman-group1-sha1`, `ssh-dss`, `3des-cbc`, `*-cbc`, `arcfour`, `hmac-md5` |
| `ssh-auth-methods` | SSH: inloggen met wachtwoord toegestaan | LAAG | `password` staat bij de ondersteunde methodes |

## Web-tools zonder nmap (nikto, sqlmap)

| Tool | Bevinding | Ernst | Wanneer | Bewijs |
|---|---|---|---|---|
| nikto | Web: nikto vond blootgestelde/interessante locaties | uit de module (standaard MIDDEL) | een `+`-regel met o.a. backup, admin, config, .git, .env, directory indexing, outdated, injection | `type + pad`, enkel paden op het doel (geen referentie-URL's) |
| sqlmap | Web: SQL-injectie bevestigd | uit de module (standaard KRITIEK) | sqlmap's eigen samenvatting ("identified/resumed the following injection point(s)", "is vulnerable"), of een vermoeden dat sqlmap niet zelf afwees | `type + pad` + parameternaam, nooit gedumpte data |

## Vangnet

Een nmap-script zonder eigen regel wordt een bevinding "`<script>`: kwetsbaar bevonden" als de uitvoer `VULNERABLE` zegt, en niet `NOT VULNERABLE` of `LIKELY VULNERABLE`. De ernst volgt uit de score van de module (standaard HOOG). Bij `http-*`-scripts wordt het bewijs `type + pad`.

## Altijd

- Een bevinding wordt enkel bewaard onder het doel als haar host **het IP van het doel** is. Een ander IP in de uitvoer wordt gelogd en genegeerd.
- De titel is vast per regel. Daardoor krijgt dezelfde kwetsbaarheid bij een hertest hetzelfde id, en werkt "verdwenen = opgelost".
