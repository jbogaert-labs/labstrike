# =============================================================================
# backend/rapport_teksten.py  -  Vaste teksten voor het opdrachtrapport (NL + EN)
# =============================================================================
# WAT:   Alle labels, koppen en standaardzinnen van het rapport in twee talen, plus
#        hersteladvies per aanvalsmodule (exploit_catalog.id) en per categorie.
# WAAROM apart bestand: de rapportlogica (rapport.py) blijft taal-onafhankelijk;
#        een tekst aanpassen of een taal toevoegen raakt geen code. Het advies staat
#        hier (en niet in de DB) zodat het mee in git/review zit en elke klant
#        hetzelfde, nagekeken advies krijgt.
# LET OP: geen klant- of homelab-gegevens in dit bestand; enkel generieke teksten.
# =============================================================================
from __future__ import annotations

TALEN = ("nl", "en")

# -----------------------------------------------------------------------------
# Labels en koppen. Sleutels zijn taal-neutraal; het template vraagt t["sleutel"].
# -----------------------------------------------------------------------------
LABELS: dict[str, dict[str, str]] = {
    "nl": {
        "titel": "Penetratietestrapport",
        "vertrouwelijk": "Vertrouwelijk",
        "opdracht": "Opdracht",
        "klant": "Klant",
        "opsteller": "Opgesteld door",
        "contact": "Contactpersoon",
        "venster": "Testvenster",
        "toestemming": "Toestemmingsdocument",
        # Integratie actielogboek: kop van de hash-keten bij het maken van het rapport.
        "logboek": "Actielogboek",
        "logboek_tekst": "{regels} acties van deze opdracht gelogd; keten {staat}, kop #{kop_id} (SHA-256 {kop_hash})",
        "keten_ok": "intact", "keten_kapot": "NIET intact",
        "regels": "Spelregels",
        "scope": "Scope",
        "gegenereerd": "Gegenereerd op",
        "inhoud": "Inhoud",
        "h_samenvatting": "Managementsamenvatting",
        "h_scope": "Scope en aanpak",
        "h_overzicht": "Overzicht bevindingen",
        "h_bevindingen": "Bevindingen in detail",
        "h_afgesloten": "Afgesloten bevindingen",
        "h_bijlage": "Bijlage: methode en ernstschaal",
        "totaal_risico": "Totaal risico",
        "systemen": "Geteste systemen",
        "modules": "Uitgevoerde aanvalsmodules",
        "runs": "Aanvalsruns",
        "open": "Open",
        "afgesloten": "Afgesloten",
        "prioriteiten": "Eerst aanpakken",
        "geen_bevindingen": "Er zijn binnen deze opdracht geen bevindingen vastgesteld.",
        "ernst": "Ernst",
        "cvss": "CVSS",
        "cvss_bron": "Bron score",
        "status": "Status",
        "systeem": "Systeem",
        "titel_kol": "Titel",
        "poort": "Poort/dienst",
        "beschrijving": "Beschrijving en risico",
        "bewijs": "Bewijs",
        "bewijs_noot": "Bewijs is geredigeerd: geen wachtwoorden, response-bodies, broncode of database-inhoud.",
        "aangetoond": "Aangetoond door",
        "commando": "Commando",
        "herstel": "Hersteladvies",
        "prioriteit": "Prioriteit",
        "bekende_cves": "Bekende CVE's van deze versie",
        "hertest": "Hertestresultaat",
        # Backlog E10: trend t.o.v. het vorige rapport.
        "vorig": "Vorig rapport",
        "trend_zin": "Vergeleken met het rapport van {datum}: {nu} open bevinding(en), toen {vorig}.",
        # Backlog E6: termijn en aanvaard risico.
        "termijn": "Termijn",
        "termijn_deadline": "deadline",
        "termijn_sla": "SLA",
        "termijn_nog": "nog {n} dag(en)",
        "termijn_over": "{n} dag(en) over termijn",
        "h_aanvaard": "Aanvaarde risico's",
        "aanvaard_intro": "Deze bevindingen zijn bewust aanvaard. Elke aanvaarding vervalt; daarna wordt de bevinding opnieuw beoordeeld.",
        "aanvaard_tot": "Aanvaard tot",
        "reden": "Reden",
        "zonder_einddatum": "zonder einddatum",
        "eerst_gezien": "Eerst gezien",
        "laatst_gezien": "Laatst gezien",
        "id": "Kenmerk",
        "vals_positief_noot": "bevinding(en) zijn na controle als vals positief afgesloten en staan niet in dit rapport.",
        "doel": "Doel",
        "rol": "Rol",
        "doeltype": "Type",
        "geen_waarde": "niet opgegeven",
        "methode": (
            "De test is uitgevoerd met een vaste catalogus van nagekeken aanvalsmodules. "
            "Elke module draait een vooraf vastgelegd commando tegen een doel binnen de scope. "
            "Productiesystemen kregen uitsluitend niet-destructieve scans; destructieve modules "
            "liepen alleen op wegwerpklonen, met een snapshot vooraf. Een bevinding geldt als "
            "opgelost wanneer een hertest met dezelfde module ze niet meer aantoont."
        ),
        "schaal": "Ernstschaal (CVSS v3.1-basisscore)",
        "cvss_noot": (
            "Waar geen CVSS-vector beschikbaar is, is de score een inschatting op basis van de "
            "aanvalsmodule of de AI-beoordeling; de bron staat bij elke bevinding."
        ),
        "taal_ander": "English version",
        "pdf": "PDF downloaden",
        "pagina": "Pagina",
    },
    "en": {
        "titel": "Penetration Test Report",
        "vertrouwelijk": "Confidential",
        "opdracht": "Engagement",
        "klant": "Client",
        "opsteller": "Prepared by",
        "contact": "Contact person",
        "venster": "Test window",
        "toestemming": "Authorisation document",
        "logboek": "Action log",
        "logboek_tekst": "{regels} actions of this engagement logged; chain {staat}, head #{kop_id} (SHA-256 {kop_hash})",
        "keten_ok": "intact", "keten_kapot": "NOT intact",
        "regels": "Rules of engagement",
        "scope": "Scope",
        "gegenereerd": "Generated on",
        "inhoud": "Contents",
        "h_samenvatting": "Executive summary",
        "h_scope": "Scope and approach",
        "h_overzicht": "Findings overview",
        "h_bevindingen": "Detailed findings",
        "h_afgesloten": "Closed findings",
        "h_bijlage": "Appendix: method and severity scale",
        "totaal_risico": "Overall risk",
        "systemen": "Systems tested",
        "modules": "Attack modules run",
        "runs": "Attack runs",
        "open": "Open",
        "afgesloten": "Closed",
        "prioriteiten": "Address first",
        "geen_bevindingen": "No findings were identified within this engagement.",
        "ernst": "Severity",
        "cvss": "CVSS",
        "cvss_bron": "Score source",
        "status": "Status",
        "systeem": "System",
        "titel_kol": "Title",
        "poort": "Port/service",
        "beschrijving": "Description and risk",
        "bewijs": "Evidence",
        "bewijs_noot": "Evidence is redacted: no passwords, response bodies, source code or database content.",
        "aangetoond": "Demonstrated by",
        "commando": "Command",
        "herstel": "Remediation",
        "prioriteit": "Priority",
        "bekende_cves": "Known CVEs for this version",
        "hertest": "Retest result",
        # Backlog E10: trend versus the previous report.
        "vorig": "Previous report",
        "trend_zin": "Compared with the report of {datum}: {nu} open finding(s), then {vorig}.",
        # Backlog E6: due date and accepted risk.
        "termijn": "Due",
        "termijn_deadline": "deadline",
        "termijn_sla": "SLA",
        "termijn_nog": "{n} day(s) left",
        "termijn_over": "{n} day(s) overdue",
        "h_aanvaard": "Accepted risks",
        "aanvaard_intro": "These findings were deliberately accepted. Every acceptance expires; the finding is then reviewed again.",
        "aanvaard_tot": "Accepted until",
        "reden": "Reason",
        "zonder_einddatum": "no end date",
        "eerst_gezien": "First seen",
        "laatst_gezien": "Last seen",
        "id": "Reference",
        "vals_positief_noot": "finding(s) were closed as false positives after review and are not listed in this report.",
        "doel": "Target",
        "rol": "Role",
        "doeltype": "Type",
        "geen_waarde": "not specified",
        "methode": (
            "Testing used a fixed catalogue of reviewed attack modules. Each module runs a "
            "predefined command against a target inside the scope. Production systems received "
            "non-destructive scans only; destructive modules ran solely on disposable clones, "
            "with a snapshot taken beforehand. A finding counts as resolved when a retest with "
            "the same module no longer demonstrates it."
        ),
        "schaal": "Severity scale (CVSS v3.1 base score)",
        "cvss_noot": (
            "Where no CVSS vector is available, the score is an estimate based on the attack "
            "module or the AI assessment; the source is shown with each finding."
        ),
        "taal_ander": "Nederlandse versie",
        "pdf": "Download PDF",
        "pagina": "Page",
        "tool_noot": "Tool-generated details (title, description) are shown in their original language.",
    },
}
LABELS["nl"]["tool_noot"] = ""

# -----------------------------------------------------------------------------
# Ernst: interne severity_t-waarden -> label per taal + CVSS-band (voor de bijlage).
# -----------------------------------------------------------------------------
ERNST_VOLGORDE = ("KRITIEK", "HOOG", "MIDDEL", "LAAG", "INFO")
ERNST: dict[str, dict[str, str]] = {
    "nl": {"KRITIEK": "Kritiek", "HOOG": "Hoog", "MIDDEL": "Middel", "LAAG": "Laag", "INFO": "Info"},
    "en": {"KRITIEK": "Critical", "HOOG": "High", "MIDDEL": "Medium", "LAAG": "Low", "INFO": "Info"},
}
CVSS_BAND = {"KRITIEK": "9.0 – 10.0", "HOOG": "7.0 – 8.9", "MIDDEL": "4.0 – 6.9",
             "LAAG": "0.1 – 3.9", "INFO": "0.0"}

# -----------------------------------------------------------------------------
# Doeltypes (backlog T8): de DB-waarde is Nederlands ('wegwerp'/'productie') en
# stond zo ook in het Engelse rapport. Onbekend = ongewijzigd tonen.
# -----------------------------------------------------------------------------
DOELTYPE: dict[str, dict[str, str]] = {
    "nl": {"wegwerp": "wegwerp (kloon)", "productie": "productie"},
    "en": {"wegwerp": "disposable (clone)", "productie": "production"},
}

# -----------------------------------------------------------------------------
# Statussen. Bevat zowel de huidige finding_status_t-waarden als de nieuwe
# opvolg-statussen (open / aanvaard risico / opgelost / buiten scope) die een
# parallelle PR toevoegt. WAAROM beide: zo werkt het rapport vóór én na die PR.
# Onbekende statussen worden ongewijzigd getoond (geen crash).
# -----------------------------------------------------------------------------
STATUS: dict[str, dict[str, str]] = {
    "nl": {},
    "en": {
        "Te verifiëren": "To be verified", "Bevestigd": "Confirmed",
        "Vals positief": "False positive", "In behandeling": "In progress",
        "Gefixt": "Fixed", "Opgelost": "Resolved", "Geaccepteerd risico": "Risk accepted",
        "Open": "Open", "Aanvaard risico": "Risk accepted", "Buiten scope": "Out of scope",
        "open": "Open", "aanvaard risico": "Risk accepted", "opgelost": "Resolved",
        "buiten scope": "Out of scope",
        "Dubbel": "Duplicate", "dubbel": "Duplicate",
    },
}
# Statussen die een bevinding afsluiten (telt niet meer als open risico).
AFGESLOTEN = {"Gefixt", "Opgelost", "Geaccepteerd risico", "Aanvaard risico",
              "opgelost", "aanvaard risico"}
# Statussen die NIET in het rapport horen (wel geteld in een voetnoot).
# 'Dubbel': kopie van een andere bevinding (ontdubbel.py); de hoofdbevinding staat er al in.
UITGESLOTEN = {"Vals positief", "Buiten scope", "buiten scope", "Dubbel", "dubbel"}

# -----------------------------------------------------------------------------
# Totaal-risico-zin voor de managementsamenvatting, per hoogste open ernst.
# -----------------------------------------------------------------------------
RISICO_ZIN: dict[str, dict[str, str]] = {
    "nl": {
        "KRITIEK": "Er zijn kritieke kwetsbaarheden gevonden die een aanvaller zonder veel moeite volledige controle over systemen kunnen geven. Directe actie is nodig.",
        "HOOG": "Er zijn ernstige kwetsbaarheden gevonden die op korte termijn opgelost moeten worden.",
        "MIDDEL": "Er zijn kwetsbaarheden met een gemiddeld risico gevonden. Plan het herstel in de komende weken.",
        "LAAG": "Er zijn alleen kwetsbaarheden met een laag risico gevonden. Neem ze mee in regulier onderhoud.",
        "INFO": "Er zijn alleen informatieve bevindingen; er is geen direct uitbuitbaar risico aangetoond.",
        "GEEN": "Er staan geen open bevindingen meer; alle aangetoonde problemen zijn afgehandeld.",
    },
    "en": {
        "KRITIEK": "Critical vulnerabilities were found that could give an attacker full control of systems with little effort. Immediate action is required.",
        "HOOG": "Serious vulnerabilities were found that should be resolved in the short term.",
        "MIDDEL": "Medium-risk vulnerabilities were found. Schedule remediation within the coming weeks.",
        "LAAG": "Only low-risk vulnerabilities were found. Address them as part of regular maintenance.",
        "INFO": "Only informational findings were made; no directly exploitable risk was demonstrated.",
        "GEEN": "No findings remain open; all demonstrated issues have been addressed.",
    },
}

# -----------------------------------------------------------------------------
# Hertest-zinnen. {run} = run-nummer, {datum} = datum van de hertest.
# -----------------------------------------------------------------------------
HERTEST: dict[str, dict[str, str]] = {
    "nl": {
        "opgelost": "Opgelost: hertest #{run} van {datum} toont de bevinding niet meer.",
        "aanwezig": "Nog aanwezig: hertest #{run} van {datum} toont de bevinding opnieuw.",
        "afgesloten_zonder": "Afgesloten met status {status}, niet bevestigd door een hertest.",
        "niet": "Nog niet hertest.",
        "fix": "Uitgevoerde fix: {fix}",
    },
    "en": {
        "opgelost": "Resolved: retest #{run} on {datum} no longer shows the finding.",
        "aanwezig": "Still present: retest #{run} on {datum} shows the finding again.",
        "afgesloten_zonder": "Closed with status {status}, not confirmed by a retest.",
        "niet": "Not yet retested.",
        "fix": "Fix applied: {fix}",
    },
}

# -----------------------------------------------------------------------------
# Hersteladvies per aanvalsmodule (exploit_catalog.id). Kort, concreet, in de
# gebiedende wijs. WAAROM per module: de module bepaalt wát er aangetoond is, dus
# ook welk herstel past. Ontbreekt een module, dan valt het rapport terug op het
# advies per categorie en daarna op een algemene zin.
# -----------------------------------------------------------------------------
HERSTEL_PER_MODULE: dict[str, dict[str, str]] = {
    "EXP-recon-nmap-top100": {
        "nl": "Sluit poorten die niet nodig zijn en scherm beheerdiensten af met een firewall, zodat alleen beheerhosts ze bereiken.",
        "en": "Close ports that are not needed and restrict management services with a firewall so only management hosts can reach them.",
    },
    "EXP-snmp-public": {
        "nl": "Schakel SNMP v1/v2c uit en gebruik SNMPv3 met authenticatie en encryptie; vervang standaard-communities zoals 'public'.",
        "en": "Disable SNMP v1/v2c and use SNMPv3 with authentication and encryption; replace default communities such as 'public'.",
    },
    "EXP-pg-exposed": {
        "nl": "Laat PostgreSQL alleen op localhost of het app-netwerk luisteren (listen_addresses) en beperk pg_hba.conf en de firewall tot de applicatiehost.",
        "en": "Bind PostgreSQL to localhost or the application network only (listen_addresses) and restrict pg_hba.conf and the firewall to the application host.",
    },
    "EXP-pg-weakauth": {
        "nl": "Stel sterke, unieke wachtwoorden in met scram-sha-256, verwijder standaardaccounts en roteer gelekte credentials.",
        "en": "Set strong, unique passwords using scram-sha-256, remove default accounts and rotate exposed credentials.",
    },
    "EXP-mysql-exposed": {
        "nl": "Zet bind-address op 127.0.0.1 of het app-netwerk en beperk toegang via de firewall tot de applicatiehost.",
        "en": "Set bind-address to 127.0.0.1 or the application network and restrict access to the application host via the firewall.",
    },
    "EXP-mysql-weakauth": {
        "nl": "Geef elk account (ook root) een sterk wachtwoord, verwijder anonieme en standaardaccounts en sta root alleen lokaal toe.",
        "en": "Give every account (including root) a strong password, remove anonymous and default accounts and allow root locally only.",
    },
    "EXP-ssh-weakcreds": {
        "nl": "Schakel wachtwoordlogin uit (PasswordAuthentication no), gebruik alleen sleutels, zet fail2ban of rate-limiting aan en roteer het getroffen wachtwoord.",
        "en": "Disable password login (PasswordAuthentication no), use keys only, enable fail2ban or rate limiting and rotate the affected password.",
    },
    # Backlog B3: read-only TLS/SSH-hardening.
    "EXP-recon-tls": {
        "nl": "Laat enkel TLS 1.2 en 1.3 toe met moderne ciphers (AES-GCM, ChaCha20), vervang verlopen of zelfondertekende certificaten door een cert van een (interne) CA en gebruik minstens 2048-bit RSA of ECDSA.",
        "en": "Allow only TLS 1.2 and 1.3 with modern ciphers (AES-GCM, ChaCha20), replace expired or self-signed certificates with one from a (internal) CA and use at least 2048-bit RSA or ECDSA.",
    },
    "EXP-recon-ssh-hardening": {
        "nl": "Beperk KexAlgorithms, Ciphers en MACs in sshd_config tot moderne waarden (curve25519, chacha20-poly1305, AES-GCM, ETM-MACs), schakel ssh-dss en CBC uit en zet PasswordAuthentication no.",
        "en": "Restrict KexAlgorithms, Ciphers and MACs in sshd_config to modern values (curve25519, chacha20-poly1305, AES-GCM, ETM MACs), disable ssh-dss and CBC and set PasswordAuthentication no.",
    },
    "EXP-win-smb-audit": {
        "nl": "Schakel SMBv1 uit en maak SMB-signing verplicht via groepsbeleid.",
        "en": "Disable SMBv1 and require SMB signing via Group Policy.",
    },
    "EXP-win-eternalblue": {
        "nl": "Installeer de MS17-010-update (of alle cumulatieve Windows-updates) en isoleer de host tot hij gepatcht is.",
        "en": "Install the MS17-010 update (or all cumulative Windows updates) and isolate the host until it is patched.",
    },
    "EXP-win-rdp-audit": {
        "nl": "Dwing Network Level Authentication af en maak RDP alleen bereikbaar via VPN of een beheer-VLAN.",
        "en": "Enforce Network Level Authentication and expose RDP only via VPN or a management VLAN.",
    },
    "EXP-win-winrm-http": {
        "nl": "Gebruik alleen WinRM over HTTPS (5986), sluit 5985 en beperk WinRM tot beheerhosts.",
        "en": "Use WinRM over HTTPS (5986) only, close 5985 and restrict WinRM to management hosts.",
    },
    "EXP-win-smb-weakcreds": {
        "nl": "Dwing sterke wachtwoorden en accountvergrendeling af, schakel zwakke lokale beheerders uit (LAPS) en roteer het getroffen wachtwoord.",
        "en": "Enforce strong passwords and account lockout, remove weak local administrators (LAPS) and rotate the affected password.",
    },
    "EXP-web-http-enum": {
        "nl": "Verwijder of scherm onnodige paden af (beheerpanelen, uploadmappen, statuspagina's), zet directory-listing uit en zet authenticatie op beheerfuncties.",
        "en": "Remove or restrict unnecessary paths (admin panels, upload folders, status pages), disable directory listing and require authentication for admin functions.",
    },
    "EXP-web-git-config-leak": {
        "nl": "Blokkeer /.git/ en back-up-/configbestanden in de webserver, zet ze buiten de webroot en roteer alle secrets die erin stonden.",
        "en": "Block /.git/ and backup/config files in the web server, move them outside the web root and rotate every secret they contained.",
    },
    "EXP-web-vuln-nse": {
        "nl": "Werk de webserver en de applicatie bij naar de laatste versie en pas de leveranciersadviezen voor de gemelde kwetsbaarheden toe.",
        "en": "Update the web server and application to the latest version and apply the vendor advisories for the reported vulnerabilities.",
    },
    "EXP-web-nikto": {
        "nl": "Verwijder standaard- en testbestanden, verberg versie-informatie, zet beveiligingsheaders (HSTS, CSP, X-Frame-Options) en werk verouderde componenten bij.",
        "en": "Remove default and test files, hide version information, set security headers (HSTS, CSP, X-Frame-Options) and update outdated components.",
    },
    "EXP-web-sqlmap": {
        "nl": "Gebruik overal geparametriseerde queries of prepared statements, valideer invoer en geef het applicatie-DB-account minimale rechten.",
        "en": "Use parameterised queries or prepared statements everywhere, validate input and give the application's database account least privilege.",
    },
}

# De brede TLS-audit (B3) krijgt hetzelfde advies als de gewone TLS-audit.
HERSTEL_PER_MODULE["EXP-recon-tls-breed"] = HERSTEL_PER_MODULE["EXP-recon-tls"]

HERSTEL_PER_CATEGORIE: dict[str, dict[str, str]] = {
    "network": {"nl": "Beperk de blootgestelde dienst tot de hosts die hem echt nodig hebben en houd hem up-to-date.",
                "en": "Restrict the exposed service to the hosts that genuinely need it and keep it up to date."},
    "web": {"nl": "Werk de webapplicatie bij en verwijder of bescherm de gemelde locaties.",
            "en": "Update the web application and remove or protect the reported locations."},
    "database": {"nl": "Scherm de database af van het netwerk en gebruik sterke, unieke credentials.",
                 "en": "Shield the database from the network and use strong, unique credentials."},
    "windows": {"nl": "Installeer de Windows-updates en harden de dienst volgens de CIS-benchmark.",
                "en": "Install Windows updates and harden the service according to the CIS benchmark."},
}

HERSTEL_ALGEMEEN = {
    "nl": "Beoordeel de bevinding met de systeemeigenaar, pas de leveranciersaanbeveling toe en laat daarna een hertest uitvoeren.",
    "en": "Review the finding with the system owner, apply the vendor recommendation and then request a retest.",
}
