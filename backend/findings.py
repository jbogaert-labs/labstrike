# =============================================================================
# backend/findings.py  -  Nmap-XML parsen naar bevindingen (de tracker vullen)
# =============================================================================
# WAT:   Zet de ruwe nmap-XML van een aanval-run om in gestructureerde
#        bevindingen (findings) en schrijft die idempotent naar de DB. Zo vult
#        de tracker zich vanzelf: open bevindingen, dekkingsmatrix en
#        hardening-score zijn rechtstreeks uit deze data afgeleid.
# WAAROM: De findings-tabel en de views (v_open_findings, v_hardening_score,
#        v_coverage) bestonden al, maar werden door niets gevuld. Zonder deze
#        stap kan de patch->hertest-lus niet zien of een fix werkte (een finding
#        die na de hertest niet meer verschijnt = opgelost) en blijft de UI leeg.
#
# ONTWERP:
#   - Finding-id = 'F-' || substr(sha1(host|port|proto|title),1,8). Exact dezelfde
#     stijl als de read-only scan-toolkit, zodat een bevinding uit een scan en
#     dezelfde uit een aanval hetzelfde item zijn (herscan/heraanval werkt over
#     beide heen).
#   - Detectie is REGEL-GEBASEERD (RULES hieronder): per nmap-NSE-script een
#     voorspelbaar patroon dat 'kwetsbaar' betekent. Plus een generieke vangnet-
#     regel: elk script waarvan de output 'VULNERABLE' (en niet 'NOT VULNERABLE')
#     meldt. Zo blijft elke bevinding herleidbaar naar bewijs in de ruwe output.
#   - GEEN SECRETS: brute-scripts geven gevonden wachtwoorden terug. Die worden
#     in het bewijs geredigeerd (user:*** ), nooit letterlijk opgeslagen.
#   - WEB-REDACTIE 'TYPE + PAD' (web-fase): web-aanvallen (http-enum, .git-/config-
#     leak, http-vuln-NSE, nikto, sqlmap) kunnen response-bodies, broncode of
#     gedumpte DB-inhoud teruggeven. Zulk bewijs mag NIET in de DB/logs belanden.
#     Daarom wordt een web-bevinding geredigeerd tot enkel het TYPE (wat het is)
#     en het PAD (waar op de webserver), nooit de inhoud zelf. Zie _web_evidence()
#     en parse_web_text_findings().
# =============================================================================
from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import date

from . import db


# -----------------------------------------------------------------------------
# Eén bevinding zoals we die uit de XML afleiden (vóór het naar de DB gaat).
# -----------------------------------------------------------------------------
@dataclass
class Finding:
    host: str
    port: int
    proto: str
    service: str
    severity: str          # KRITIEK | HOOG | MIDDEL | LAAG | INFO
    title: str
    why: str
    evidence: str
    exploit_id: str | None = None

    def finding_id(self) -> str:
        """Stabiele id in F-xxxxxxxx-stijl (sha1 van host|port|proto|title)."""
        sleutel = f"{self.host}|{self.port}|{self.proto}|{self.title}"
        return "F-" + hashlib.sha1(sleutel.encode()).hexdigest()[:8]


# -----------------------------------------------------------------------------
# Hulpmiddelen
# -----------------------------------------------------------------------------
def _score_naar_severity(score) -> str:
    """CVSS-achtig getal -> severity-label. WAAROM: de catalogus heeft per exploit
    een default_score; zo is de severity consistent met die inschatting."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "INFO"
    if s >= 9.0:
        return "KRITIEK"
    if s >= 7.0:
        return "HOOG"
    if s >= 4.0:
        return "MIDDEL"
    if s > 0.0:
        return "LAAG"
    return "INFO"


def _redigeer_secrets(tekst: str) -> str:
    """Haalt gevonden wachtwoorden uit brute-output zodat ze NOOIT in de DB/logs
    belanden. Nmap-brute meldt credentials als 'user:pass' of
    'Account found: user:pass'. We vervangen het wachtwoord-deel door ***.
    WAAROM: 'geen secrets in git/logs' geldt ook voor de bewijs-tekst in de DB."""
    if not tekst:
        return tekst
    # 'iets:geheim - Valid credentials'  ->  'iets:*** - Valid credentials'
    # Backlog G4: smb-brute schrijft 'user:geheim => Valid credentials' (pijl i.p.v.
    # streepje); dat glipte erdoor en kwam als leesbaar wachtwoord in de DB.
    tekst = re.sub(
        r"([A-Za-z0-9_.\-\\$]{1,64}):([^\s'\"]{1,128})(\s*(?:-|=>)\s*Valid)",
        r"\1:***\3",
        tekst,
    )
    # Generiek: 'Account found: user:pass'  /  'Valid credentials: user:pass'
    tekst = re.sub(
        r"(Account\s+found|Valid\s+credentials|credentials)\s*:?\s*"
        r"([A-Za-z0-9_.\-\\$]{1,64}):([^\s'\"]{1,128})",
        r"\1: \2:***",
        tekst,
        flags=re.I,
    )
    # Backlog J2: snmp-brute schrijft de gevonden community zonder gebruikersnaam:
    # "geheim - Valid credentials". Zonder dubbelpunt raakte geen van de regels
    # hierboven die regel, en de community (= het SNMP-wachtwoord) kwam leesbaar in
    # de DB. De standaardwaarden public/private blijven staan: die zijn publiek
    # bekend en net de reden van de bevinding.
    # Backlog M2: ook met het '|  '- of '|_ '-voorvoegsel van nmap's tekstuitvoer
    # (.log, getoond op de runpagina); de XML heeft dat voorvoegsel niet.
    tekst = re.sub(
        r"(?m)^(\s*(?:\|_?\s+)?)([^\s:|]{1,128})(\s+-\s+Valid credentials)",
        lambda m: m.group(0) if m.group(2).lower() in ("public", "private")
        else f"{m.group(1)}***{m.group(3)}",
        tekst,
    )
    # Backlog I4: daarna dezelfde redactie als het actielogboek (key=waarde met een
    # geheim woord, Bearer/Basic, token-prefixen, URL met wachtwoord, en de inhoud
    # van onze eigen secret-bestanden). WAAROM: het generieke VULNERABLE-vangnet
    # bewaarde niet-web-output zoals ze was; een 'password=Geheim123' in de uitvoer
    # van een vuln-script kwam zo leesbaar in de DB. Late import: actielog is zwaar.
    from . import actielog
    return actielog.redigeer(tekst)


def _knip(tekst: str, n: int = 500) -> str:
    """Bewijs afkappen (na redactie) zodat de DB niet volloopt met ruwe dumps."""
    tekst = (tekst or "").strip()
    return tekst if len(tekst) <= n else tekst[:n] + " …(afgekapt)"


# -----------------------------------------------------------------------------
# WEB-REDACTIE 'type + pad'. WAAROM: web-tools lekken in hun output al snel de
# inhoud (broncode uit .git, config-bestanden, gedumpte DB-rijen bij sqlmap).
# Die inhoud mag NIET opgeslagen worden. We bewaren per web-bevinding enkel:
#   - het TYPE (de titel/het soort probleem), en
#   - het PAD / de paden op de webserver waar het zit.
# Nooit de response-body, de broncode of gedumpte data.
# -----------------------------------------------------------------------------
# URL-paden uit een stuk tekst halen: tokens die met '/' beginnen (bv. /.git/,
# /admin/, /config.php.bak). Query-strings en fragmenten knippen we eraf zodat er
# geen waarden (mogelijke secrets) meeglippen.
_PAD_RE = re.compile(r"/[A-Za-z0-9._~%\-/]*")


# Backlog G4: WAAR in de tekst we een pad aannemen. Vroeger: elk token met een '/'
# in de hele output. Dat lekte stukken van gedumpte waarden: een bcrypt-hash of
# wachtwoord met een '/' erin ("Zomer2024/Geheim!" -> "/Geheim"), of een secret na
# "Contents: DB_PASSWORD=hunter2/xyz" -> "/xyz". Nu enkel op drie plekken waar een
# scanner een PAD zet, nooit midden in een regel met inhoud:
#   1. het pad van een URL                   http://host:80/admin/login.php
#   2. host:poort gevolgd door een pad       10.0.250.12:80/.git/
#   3. een pad vooraan op de regel           "|   /admin/: ..."  of  "+ /backup/: ..."
#      (na enkel opsommingstekens, een nikto-id [123] of "OSVDB-3092:" van een
#      oudere nikto, en/of een HTTP-methode)
_URL_PAD_RE = re.compile(r"https?://[^\s/'\"<>]+(/[^\s'\"<>]*)?")
# Q2: ook '-' in de lookbehind, zodat een match niet midden in een reeks '-' begint
# (kwadratisch op '-----...'); een host:poort begint toch bij de eerste '-'.
_HOSTPOORT_PAD_RE = re.compile(r"(?<![\w/:.\-])[\w.-]+:\d{1,5}(/[^\s'\"<>]*)")
_REGELSTART_PAD_RE = re.compile(
    r"^[ \t|_+*\-]*(?:\[\d+\][ \t]*)?(?:(?:OSVDB|CVE)-[\d-]+:[ \t]*)?"
    r"(?:(?:GET|POST|HEAD|PUT|OPTIONS)[ \t]+)?(/[A-Za-z0-9._~%\-/]*)",
    re.M)


def _paden_uit_output(output: str, maxn: int = 12, *, alleen_urls: bool = False) -> list[str]:
    """Haalt de (web)paden uit scanner-/tool-output. Dedupe, behoud volgorde, cap
    op maxn zodat één luidruchtige scan de bevinding niet laat ontploffen. WAAROM
    query afknippen: achter '?' staan vaak parameterwaarden die een secret kunnen
    bevatten; het pad alleen is genoeg om te weten WAAR het probleem zit.
    alleen_urls=True: enkel paden uit URL's (voor sqlmap, waar de rest van de
    uitvoer gedumpte tabelinhoud kan zijn)."""
    tekst = output or ""
    kandidaten: list[tuple[int, str]] = []
    regexen = [_URL_PAD_RE] if alleen_urls else [_URL_PAD_RE, _HOSTPOORT_PAD_RE, _REGELSTART_PAD_RE]
    for rx in regexen:
        for m in rx.finditer(tekst):
            if m.group(1):
                kandidaten.append((m.start(1), m.group(1)))
    gezien: list[str] = []
    for _, ruw in sorted(kandidaten):
        pad = ruw.split("?", 1)[0].split("#", 1)[0]
        # Enkel de veilige padtekens, en vanaf het eerste andere teken afknippen
        # (bv. ':' na "/admin/:" of een aanhalingsteken).
        m = _PAD_RE.match(pad)
        pad = m.group(0) if m else ""
        # Losse '/' of te korte ruis overslaan.
        if len(pad) < 2:
            continue
        # '//host' = restant van 'http://host' (scheme+host), geen pad: overslaan.
        if pad.startswith("//"):
            continue
        if pad not in gezien:
            gezien.append(pad)
        if len(gezien) >= maxn:
            break
    return gezien


def _web_evidence(soort: str, paden: list[str], extra: str = "") -> str:
    """Bouwt het bewijs voor een web-bevinding als ENKEL 'type + pad'. Geen body,
    geen dump, geen secrets. 'soort' = korte typeaanduiding, 'paden' = de locaties,
    'extra' = een korte, veilige noot (bv. een parameternaam), nooit een waarde."""
    paden_str = ", ".join(paden) if paden else "/"
    stuk = f"type: {soort} | pad: {paden_str}"
    if extra:
        stuk += f" | {extra}"
    return _knip(_redigeer_secrets(stuk))


# -----------------------------------------------------------------------------
# DETECTIEREGELS. Per nmap-NSE-script: wanneer telt de output als een bevinding?
#   match     : regex die 'kwetsbaar/aanwezig' aantoont in de script-output
#   negeer    : regex die een VALS alarm aantoont (heeft voorrang op match)
#   titel     : vaste titel (zo blijft de finding-id stabiel over herscans heen)
#   severity  : vaste ernst; None = afleiden uit de exploit-default_score
#   why       : waarom dit een probleem is (komt in de tracker)
#   web_redact: True = bewijs tot 'type + pad' redigeren (geen response-body). Zet
#               dit op elke web-regel; zo lekt broncode/config-inhoud nooit de DB in.
# WAAROM vaste titels: de finding-id hangt van de titel af. Een stabiele titel
# zorgt dat dezelfde kwetsbaarheid bij een hertest dezelfde id krijgt, zodat
# 'verdwenen na fix = opgelost' werkt.
# -----------------------------------------------------------------------------
RULES: dict[str, dict] = {
    "smb-vuln-ms17-010": {
        "match": r"\bVULNERABLE\b",
        "negeer": r"\bNOT VULNERABLE\b",
        "titel": "SMB: EternalBlue (MS17-010) niet gepatcht",
        "severity": "KRITIEK",
        "why": "De host mist de MS17-010-patch: code-uitvoering op afstand zonder login. "
               "Fix: Windows-updates installeren en de host isoleren tot hij gepatcht is.",
    },
    "smb-protocols": {
        "match": r"SMBv1|\b1\.0\b|NT LM 0\.12",
        "negeer": None,
        "titel": "SMB: SMBv1 ingeschakeld",
        "severity": "HOOG",
        "why": "SMBv1 is het protocol achter WannaCry/EternalBlue. Fix: SMBv1 uitschakelen "
               "(Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).",
    },
    "smb2-security-mode": {
        "match": r"message signing enabled but not required|not required",
        # Backlog I4: was r"required", maar dat staat ook in "not required" zelf;
        # de negeer-regel ving dus elke match af en deze bevinding kwam er nooit.
        # Enkel de veilige vorm negeren: "Message signing enabled and required".
        "negeer": r"enabled and required",
        "titel": "SMB: message-signing niet verplicht",
        "severity": "MIDDEL",
        "why": "Zonder verplichte SMB-signing is een NTLM-relay-aanval mogelijk. "
               "Fix: signing verplichten via GPO.",
    },
    "snmp-brute": {
        "match": r"Valid credentials|community string|\bpublic\b",
        "negeer": r"No valid|Couldn't",
        "titel": "SNMP: zwakke/standaard community-string",
        "severity": "HOOG",
        "why": "SNMP antwoordt op een zwakke/standaard community (bv. public): systeeminfo lekt. "
               "Fix: SNMP v1/v2c uit, SNMPv3 met auth, of minstens een sterke community.",
    },
    "snmp-info": {
        "match": r"engineIDFormat|snmpEngineBoots|enterprise",
        "negeer": None,
        "titel": "SNMP: leest systeeminfo uit",
        "severity": "MIDDEL",
        "why": "De SNMP-dienst geeft systeeminformatie prijs. Fix: SNMP afschermen of op SNMPv3 zetten.",
    },
    "pgsql-brute": {
        "match": r"Valid credentials|Login success|Account",
        "negeer": r"No valid|Login failed|No accounts",
        "titel": "PostgreSQL: zwakke/standaard inloggegevens",
        "severity": "KRITIEK",
        "why": "Inloggen op PostgreSQL lukt met standaard-credentials: de DB is volledig open. "
               "Fix: sterk wachtwoord, scram-sha-256, geen default-account op het net.",
    },
    "mysql-brute": {
        "match": r"Valid credentials|Login success|Account",
        "negeer": r"No valid|Login failed|No accounts",
        "titel": "MariaDB/MySQL: zwakke inloggegevens",
        "severity": "KRITIEK",
        "why": "Inloggen op MariaDB/MySQL lukt met een zwakke credential. "
               "Fix: sterke wachtwoorden, geen default-account bereikbaar vanaf het net.",
    },
    "mysql-empty-password": {
        "match": r"empty password|has empty",
        "negeer": None,
        "titel": "MariaDB/MySQL: leeg root-wachtwoord",
        "severity": "KRITIEK",
        "why": "Het root-account heeft een leeg wachtwoord. Fix: onmiddellijk een sterk "
               "wachtwoord zetten en de DB alleen op localhost laten luisteren.",
    },
    "ssh-brute": {
        "match": r"Valid credentials|Account",
        "negeer": r"No valid|No accounts",
        "titel": "SSH: zwakke inloggegevens",
        "severity": "HOOG",
        "why": "Inloggen op SSH lukt met een zwakke credential. Fix: keys-only "
               "(PasswordAuthentication no) + fail2ban.",
    },
    "smb-brute": {
        "match": r"Valid credentials|Account.*:.*=>.*Valid|=> Valid",
        "negeer": r"No valid|No accounts",
        "titel": "SMB: zwakke inloggegevens",
        "severity": "HOOG",
        "why": "Inloggen op SMB lukt met een zwakke credential. Fix: sterke wachtwoorden, "
               "accountvergrendeling, geen zwakke local-admin.",
    },
    "rdp-enum-encryption": {
        # Backlog J1: echte rdp-enum-encryption-uitvoer zegt nooit "NLA: no". Ze somt
        # per beveiligingslaag op wat lukt ("CredSSP (NLA): SUCCESS", "Native RDP:
        # SUCCESS", "SSL: SUCCESS"). NLA is pas afgedwongen als enkel CredSSP lukt;
        # lukt "Native RDP" of kaal "SSL" (TLS zonder CredSSP), dan kan een client
        # zonder NLA binnen. De oude regex ging daardoor op echte output nooit af.
        # De oude tekstvormen blijven als vangnet. Geen negeer-regel meer: "CredSSP:
        # SUCCESS" staat ook in de kwetsbare uitvoer (NLA kan, maar hoeft niet).
        "match": r"Native RDP:\s*SUCCESS|(?<![A-Za-z])SSL:\s*SUCCESS|"
                 r"CredSSP \(NLA\): no|without NLA",
        "negeer": None,
        "titel": "RDP: Network Level Authentication niet afgedwongen",
        "severity": "MIDDEL",
        "why": "RDP accepteert sessies zonder NLA: makkelijker brute force / info-leak. "
               "Fix: NLA verplichten, RDP enkel via VPN/beheer-VLAN.",
    },
    # --- WEB-fase (nmap-NSE). Bewijs wordt tot 'type + pad' geredigeerd. ---
    "http-git": {
        # http-git meldt een blootgestelde .git-map ('Git repository found').
        "match": r"\.git|Git repository|repository found",
        "negeer": None,
        "titel": "Web: blootgestelde .git-repository",
        "severity": "HOOG",
        "why": "De .git-directory is via HTTP bereikbaar: de volledige broncode en "
               "mogelijk secrets/credentials zijn te reconstrueren. Fix: /.git/ blokkeren "
               "in de webserver (deny) of de map buiten de webroot zetten.",
        "web_redact": True,
    },
    "http-config-backup": {
        # http-config-backup / http-backup-finder vinden config- of backup-bestanden.
        "match": r"/\S",
        "negeer": None,
        "titel": "Web: blootgestelde config-/backup-bestanden",
        "severity": "HOOG",
        "why": "Config- of backup-bestanden (bv. .bak, ~, .old, wp-config) zijn via HTTP "
               "op te halen: ze bevatten vaak wachtwoorden/DB-gegevens. Fix: deze bestanden "
               "verwijderen of blokkeren; backups buiten de webroot bewaren.",
        "web_redact": True,
    },
    "http-backup-finder": {
        "match": r"/\S",
        "negeer": None,
        "titel": "Web: blootgestelde config-/backup-bestanden",
        "severity": "HOOG",
        "why": "Config- of backup-bestanden zijn via HTTP op te halen: ze bevatten vaak "
               "wachtwoorden/DB-gegevens. Fix: deze bestanden verwijderen of blokkeren; "
               "backups buiten de webroot bewaren.",
        "web_redact": True,
    },
    "http-enum": {
        # http-enum somt interessante paden/mappen op (admin-panels, upload, .svn, ...).
        "match": r"/\S",
        "negeer": None,
        "titel": "Web: blootgestelde locaties (http-enum)",
        "severity": "MIDDEL",
        "why": "De diepe directory-enumeratie vond interessante locaties (beheerpanels, "
               "uploadmappen, status-pagina's). Elk is een mogelijk aanvalsoppervlak. "
               "Fix: onnodige paden afschermen/verwijderen, directory-listing uit, auth "
               "op beheerpanels.",
        "web_redact": True,
    },
}

# Diensten die, als ze OPEN staan, op zichzelf al een bevinding zijn ('blootgesteld
# op het LAN'). WAAROM: een DB of beheerpoort hoort niet LAN-breed bereikbaar; de
# open poort is de bevinding, ook zonder een vuln-script. Key = portid.
BLOOTGESTELDE_POORTEN: dict[int, dict] = {
    5432: {"titel": "PostgreSQL blootgesteld op het netwerk", "severity": "MIDDEL",
           "why": "PostgreSQL antwoordt van buiten de host. Fix: listen_addresses=localhost + "
                  "pg_hba + firewall tot enkel de app-host."},
    3306: {"titel": "MariaDB/MySQL blootgesteld op het netwerk", "severity": "MIDDEL",
           "why": "MariaDB/MySQL antwoordt van buiten de host. Fix: bind-address=127.0.0.1 + firewall."},
    5985: {"titel": "WinRM onversleuteld (HTTP 5985) open", "severity": "MIDDEL",
           "why": "WinRM op 5985 is onversleuteld: beheerverkeer en NTLM-hashes zijn te onderscheppen. "
                  "Fix: enkel WinRM-HTTPS (5986), beperkt tot beheerhosts."},
}

# Generiek vangnet: elk script waarvan de output dit matcht telt als kwetsbaar,
# ook zonder specifieke regel hierboven. (NOT VULNERABLE wordt uitgesloten.)
_GENERIEK_VULN = re.compile(r"\bVULNERABLE\b", re.I)
_GENERIEK_NIET = re.compile(r"\bNOT VULNERABLE\b|\bLIKELY VULNERABLE\b", re.I)


def host_up_in_xml(xml_text: str, ip: str | None = None) -> bool:
    """Was (de) host echt bereikbaar in deze scan? WAAROM: nmap draait met -Pn en
    'slaagt' ook als het doel offline is -> dan vindt het niets. Een lege uitkomst
    mag dan NIET als 'alles opgelost' gelezen worden bij een hertest. Deze check
    voorkomt dat we een finding ten onrechte sluiten omdat het doel even offline was."""
    if not xml_text or not xml_text.strip():
        return False
    try:
        root = veilig_xml(xml_text)
    except ET.ParseError:
        return False
    for host in root.findall("host"):
        if ip and not any(a.get("addr") == ip for a in host.findall("address")):
            continue
        # Bereikbaar = minstens één poort gaf een definitief antwoord: 'open' OF
        # 'closed' (een TCP-reset bewijst dat de host leeft). Alleen 'filtered'/
        # niets = waarschijnlijk offline. WAAROM 'closed' meetelt: na een fix kan
        # een poort dicht zijn terwijl de host nog leeft -> dan is de bijbehorende
        # 'blootgesteld'-finding juist OPGELOST, en moet de hertest doorgaan.
        ports_el = host.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                st = p.find("state")
                if st is not None and st.get("state") in ("open", "closed"):
                    return True
    return False


# Backlog M1: een DOCTYPE met een interne subset ('[') of een externe verwijzing
# (SYSTEM/PUBLIC) weigeren we vóór het parsen. nmap schrijft enkel '<!DOCTYPE nmaprun>'.
_GEVAARLIJK_DOCTYPE = re.compile(r"<!DOCTYPE\s+[^\s>\[]+\s*(\[|SYSTEM\b|PUBLIC\b)", re.I)


def veilig_xml(xml_text: str) -> ET.Element:
    """Parst nmap-XML, maar weigert entiteit-declaraties en externe DTD's.
    WAAROM: de XML komt van de aanvalscontainer of uit een import. Een 'XML-bom'
    (geneste entiteiten, 'billion laughs') kan CPU en geheugen opblazen, een externe
    entiteit kan een bestand proberen te lezen. Recente expat-versies remmen dat al af,
    maar de image of een oudere Python kan een oudere expat hebben. Gooit
    ET.ParseError, net als kapotte XML, zodat elke aanroeper het al opvangt."""
    if _GEVAARLIJK_DOCTYPE.search(xml_text[:4096]) or "<!ENTITY" in xml_text[:65536]:
        raise ET.ParseError("XML met DTD-declaraties of entiteiten geweigerd")
    return ET.fromstring(xml_text)


# -----------------------------------------------------------------------------
# De parser zelf.
# -----------------------------------------------------------------------------
def parse_findings(xml_text: str, exploit: dict | None = None) -> list[Finding]:
    """Leest nmap-XML en geeft een lijst Finding-objecten terug. 'exploit' is de
    catalogusrij van de uitgevoerde aanval (voor categorie/default_score); mag
    None zijn (dan leiden we alles uit de XML af)."""
    findings: list[Finding] = []
    if not xml_text or not xml_text.strip():
        return findings
    try:
        root = veilig_xml(xml_text)
    except ET.ParseError:
        return findings  # kapotte/halve XML: geen bevindingen i.p.v. crashen

    exploit_id = (exploit or {}).get("id")
    default_score = (exploit or {}).get("default_score")

    for host in root.findall("host"):
        # Alleen hosts die 'up' zijn; een 'down'-host levert geen bevinding.
        status = host.find("status")
        if status is not None and status.get("state") == "down":
            continue

        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr")
                break
        if not ip:
            continue

        # --- Poort-scripts + open-poort-bevindingen ---
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = int(port.get("portid", "0") or 0)
                proto = port.get("protocol", "tcp")
                svc_el = port.find("service")
                service = ""
                if svc_el is not None:
                    service = " ".join(
                        x for x in (svc_el.get("name"), svc_el.get("product"), svc_el.get("version"))
                        if x
                    )

                # Blootgestelde-dienst-bevinding (open poort = probleem).
                # Backlog K5: enkel TCP. PostgreSQL, MariaDB en WinRM luisteren op TCP;
                # een UDP-poort met hetzelfde nummer (bv. een -sU-scan die 3306/udp
                # 'open' meldt) is een andere dienst en gaf een valse titel.
                if portid in BLOOTGESTELDE_POORTEN and proto == "tcp":
                    r = BLOOTGESTELDE_POORTEN[portid]
                    findings.append(Finding(
                        host=ip, port=portid, proto=proto, service=service,
                        severity=r["severity"], title=r["titel"], why=r["why"],
                        evidence=_knip(f"poort {portid}/{proto} open; dienst: {service or 'onbekend'}"),
                        exploit_id=exploit_id,
                    ))

                # Script-gebaseerde bevindingen op deze poort.
                for script in port.findall("script"):
                    f = _finding_uit_script(ip, portid, proto, service, script,
                                            exploit_id, default_score)
                    if f:
                        findings.append(f)
                    # TLS/SSH-hardening (backlog B3): kan meerdere bevindingen geven.
                    findings.extend(_hardening_findings(ip, portid, proto, service, script,
                                                        exploit_id))

        # --- Host-scripts (bv. smb-protocols staat soms op host-niveau) ---
        hostscript = host.find("hostscript")
        if hostscript is not None:
            for script in hostscript.findall("script"):
                f = _finding_uit_script(ip, 0, "tcp", "", script, exploit_id, default_score)
                if f:
                    findings.append(f)

    # Dubbels (zelfde finding-id) samenvoegen; de eerste wint.
    uniek: dict[str, Finding] = {}
    for f in findings:
        uniek.setdefault(f.finding_id(), f)
    return list(uniek.values())


# -----------------------------------------------------------------------------
# HARDENING-REGELS TLS/SSH (backlog B3). Eén nmap-script kan hier MEERDERE
# bevindingen geven (bv. TLSv1.0 aan EN zwakke ciphers). Allemaal uit read-only
# scripts (ssl-enum-ciphers, ssl-cert, ssh2-enum-algos, ssh-auth-methods): er wordt
# niets geprobeerd, enkel gekeken wat de dienst aanbiedt.
# -----------------------------------------------------------------------------
_OUDE_TLS = re.compile(r"^\|?\s*(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1):", re.M)
_TLS_GRAAD = re.compile(r"least strength:\s*([A-F])", re.I)
# Backlog L6: ook het tijdstip en een eventuele tijdzone (nmap schrijft UTC, soms met
# 'Z' of '+00:00'). Zonder tijd telt het einde van die dag.
_CERT_EINDE = re.compile(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})"
                         r"(?:[T ](\d{2}:\d{2}(?::\d{2})?)(Z|[+-]\d{2}:?\d{2})?)?")
_CERT_TYPE = re.compile(r"Public Key type:\s*(\w+)", re.I)
# Minimale sleutelgrootte per type (bit). EC 256 is sterk; EC onder 224 (secp192) en
# DSA/RSA onder 2048 niet (NIST SP 800-57).
_MIN_BITS = {"rsa": 2048, "dsa": 2048, "ec": 224}
_CERT_BITS = re.compile(r"Public Key bits:\s*(\d+)")
_CERT_SUBJ = re.compile(r"^\|?\s*Subject:\s*(.+)$", re.M)
_CERT_ISSU = re.compile(r"^\|?\s*Issuer:\s*(.+)$", re.M)
_SSH_ZWAK = re.compile(
    r"\b(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|"
    r"ssh-dss|ssh-rsa-cert-v00|arcfour\w*|3des-cbc|aes\d+-cbc|blowfish-cbc|cast128-cbc|"
    r"hmac-md5\S*|hmac-sha1-96\S*|umac-64@openssh\.com)\b")


def _cert_verlopen(m: re.Match, nu=None) -> bool:
    """Is het certificaat verlopen? 'nu' = datetime (standaard: nu, UTC) of een date
    (enkel de dag telt). Backlog L6: vroeger enkel de datum, dus een certificaat dat
    vandaag om 00:00 verliep, gold de hele dag nog als geldig. Een onmogelijke datum
    (2026-02-30) is geen bevinding: liever stil dan een vals alarm."""
    from datetime import date as _date, datetime as _dt, timezone as _tz
    try:
        dag = _date.fromisoformat(m.group(1))
        if nu is None:
            nu = _dt.now(_tz.utc)
        if not isinstance(nu, _dt):                       # enkel een dag gegeven
            return dag < nu
        tijd = m.group(2) or "23:59:59"
        zone = m.group(3) or "+00:00"
        zone = "+00:00" if zone == "Z" else (zone if ":" in zone else f"{zone[:3]}:{zone[3:]}")
        einde = _dt.fromisoformat(f"{m.group(1)}T{tijd}{zone}")
        nu = nu if nu.tzinfo else nu.replace(tzinfo=_tz.utc)
        return einde <= nu
    except ValueError:
        return False


def _hardening_regels(sid: str, output: str, vandaag=None) -> list[tuple[str, str, str]]:
    """(titel, ernst, waarom) per hardening-probleem in de output van één script.
    'vandaag' (date of datetime) is er voor de tests; standaard: nu."""
    uit: list[tuple[str, str, str]] = []
    if sid == "ssl-enum-ciphers":
        oud = sorted(set(_OUDE_TLS.findall(output)))
        if oud:
            uit.append((f"TLS: verouderde protocolversie ({', '.join(oud)})", "MIDDEL",
                        "De dienst aanvaardt een verouderd TLS/SSL-protocol. Fix: enkel TLS 1.2 "
                        "en 1.3 toelaten."))
        g = _TLS_GRAAD.search(output)
        if g and g.group(1).upper() in "CDEF":
            uit.append((f"TLS: zwakke ciphers (graad {g.group(1).upper()})",
                        "LAAG" if g.group(1).upper() == "C" else "MIDDEL",
                        "Nmap geeft de zwakste aangeboden cipher een lage graad. Fix: enkel "
                        "moderne AEAD-ciphers (AES-GCM, ChaCha20) aanbieden."))
    elif sid == "ssl-cert":
        e = _CERT_EINDE.search(output)
        if e and _cert_verlopen(e, vandaag):
            uit.append(("TLS: certificaat verlopen", "MIDDEL",
                        f"Het certificaat is verlopen op {e.group(1)}. Fix: vernieuwen "
                        "(bv. via ACME/Let's Encrypt of de interne CA)."))
        b, t = _CERT_BITS.search(output), _CERT_TYPE.search(output)
        soort = t.group(1).lower() if t else ""
        # Backlog L6: niet enkel RSA. DSA 1024 en EC 192 zijn even zwak; een onbekend
        # type (ed25519, ...) laten we met rust.
        if b and soort in _MIN_BITS and int(b.group(1)) < _MIN_BITS[soort]:
            uit.append((f"TLS: zwakke sleutel ({b.group(1)} bit)", "MIDDEL",
                        f"De {soort.upper()}-sleutel van het certificaat is korter dan "
                        f"{_MIN_BITS[soort]} bit. Fix: nieuw certificaat met minstens 2048-bit "
                        "RSA of ECDSA P-256."))
        su, iu = _CERT_SUBJ.search(output), _CERT_ISSU.search(output)
        if su and iu and su.group(1).strip() == iu.group(1).strip():
            uit.append(("TLS: zelfondertekend certificaat", "LAAG",
                        "Onderwerp en uitgever zijn gelijk: browsers en clients vertrouwen dit niet, "
                        "wat gebruikers leert waarschuwingen weg te klikken. Fix: certificaat van "
                        "een (interne) CA."))
    elif sid == "ssh2-enum-algos":
        zwak = sorted(set(_SSH_ZWAK.findall(output)))
        if zwak:
            uit.append(("SSH: verouderde algoritmes", "LAAG",
                        f"De SSH-server biedt verouderde algoritmes aan ({', '.join(zwak[:6])}"
                        f"{' …' if len(zwak) > 6 else ''}). Fix: KexAlgorithms/Ciphers/MACs beperken "
                        "tot moderne waarden (ssh-audit geeft een voorstel)."))
    elif sid == "ssh-auth-methods":
        if re.search(r"Supported authentication methods:[\s\S]*\bpassword\b", output):
            uit.append(("SSH: inloggen met wachtwoord toegestaan", "LAAG",
                        "De SSH-server aanvaardt wachtwoord-login, wat raden mogelijk maakt. Fix: "
                        "PasswordAuthentication no (enkel sleutels)."))
    return uit


def _hardening_findings(ip, portid, proto, service, script, exploit_id) -> list[Finding]:
    sid = script.get("id", "")
    output = script.get("output", "") or ""
    return [Finding(host=ip, port=portid, proto=proto, service=service, severity=sev,
                    title=titel, why=why, evidence=_knip(_redigeer_secrets(output)),
                    exploit_id=exploit_id)
            for titel, sev, why in _hardening_regels(sid, output)]


def _finding_uit_script(ip, portid, proto, service, script, exploit_id, default_score) -> Finding | None:
    """Past de detectieregels toe op één <script>-element. Geeft een Finding of None."""
    sid = script.get("id", "")
    output = script.get("output", "") or ""

    regel = RULES.get(sid)
    if regel:
        if regel.get("negeer") and re.search(regel["negeer"], output, re.I):
            return None
        if re.search(regel["match"], output, re.I):
            sev = regel["severity"] or _score_naar_severity(default_score)
            # WEB-REDACTIE: web-regels bewaren enkel 'type + pad', nooit de ruwe
            # response-body (die kan broncode/config-inhoud/secrets bevatten).
            if regel.get("web_redact"):
                evidence = _web_evidence(regel["titel"], _paden_uit_output(output))
            else:
                evidence = _knip(_redigeer_secrets(output))
            return Finding(
                host=ip, port=portid, proto=proto, service=service,
                severity=sev, title=regel["titel"], why=regel["why"],
                evidence=evidence,
                exploit_id=exploit_id,
            )
        return None

    # Geen specifieke regel: generiek vangnet op 'VULNERABLE'.
    if _GENERIEK_VULN.search(output) and not _GENERIEK_NIET.search(output):
        # WAAROM ook hier redigeren bij http-vuln-*: de vuln-scripts tonen vaak een
        # stuk response/payload. Voor web-scripts (sid begint met 'http-') bewaren
        # we enkel 'type + pad'; voor niet-web vangnet blijft de (gered.) output.
        is_web = sid.startswith("http-")
        if is_web:
            evidence = _web_evidence(f"{sid}: VULNERABLE", _paden_uit_output(output))
        else:
            evidence = _knip(_redigeer_secrets(output))
        return Finding(
            host=ip, port=portid, proto=proto, service=service,
            severity=_score_naar_severity(default_score) if default_score else "HOOG",
            title=f"{sid}: kwetsbaar bevonden",
            why="Nmap-script meldt VULNERABLE. Zie de ruwe output voor details en fix.",
            evidence=evidence,
            exploit_id=exploit_id,
        )
    return None


# -----------------------------------------------------------------------------
# WEB TEKST-PARSER (nikto / sqlmap) — geen nmap-XML, dus uit de stdout.
# WAAROM apart: nikto en sqlmap zijn geen nmap en leveren geen XML dat de parser
# hierboven leest. Deze functie haalt uit hun tekst-output de bevindingen en
# redigeert die DIRECT tot 'type + pad' (nooit de dumps/bodies die beide tools
# teruggeven). Eén samengevatte bevinding per tool per host, zodat de tracker niet
# volloopt met honderden losse regels.
# -----------------------------------------------------------------------------
# Nikto: markeert interessante hits met '+ ' en noemt vaak een pad. We houden
# enkel regels met een pad én een duidelijk 'let op'-kenmerk aan.
_NIKTO_INTERESSANT = re.compile(
    r"interesting|OSVDB|exposed|directory indexing|index of|backup|admin|config|"
    r"phpmyadmin|\.git|\.svn|\.env|default file|outdated|CGI|traversal|injection",
    re.I,
)
# Sqlmap. Backlog K4: sqlmap meldt tijdens het zoeken "parameter 'x' appears to be
# '...' injectable" en kan dat daarna zelf afwijzen ("false positive or
# unexploitable injection point detected" / "all tested parameters do not appear
# to be injectable"). Vroeger telde die eerste zin al als bevestiging: een vals
# positieve KRITIEK-bevinding. Nu: bevestigd = de samenvatting van sqlmap zelf
# ("identified/resumed the following injection point(s)", "is vulnerable");
# een vermoeden telt enkel als sqlmap het niet afwees.
# nikto: "See: https://..." achteraan een regel is een referentie, geen bevinding.
# Q2: (?<!\s) = enkel beginnen bij de eerste spatie van een reeks. WAAROM: anders
# probeerde de regex elke positie in een lange reeks spaties opnieuw (kwadratisch;
# een nikto-regel met 40.000 spaties kostte seconden). Zelfde treffers.
_NIKTO_REF = re.compile(r"(?<!\s)\s+See:\s+", re.I)


def _vreemde_urls_weg(lijn: str, host: str | None) -> str:
    """Haalt URL's naar een ándere host uit een regel (K4). Zonder bekend doel-IP
    blijft de regel zoals ze is."""
    if not host:
        return lijn

    def vervang(m: re.Match) -> str:
        netloc = m.group(0).split("//", 1)[1].split("/", 1)[0]
        h = netloc.rsplit("@", 1)[-1].split(":", 1)[0].strip("[]")
        return m.group(0) if h == host else ""
    return _URL_PAD_RE.sub(vervang, lijn)


_SQLMAP_BEVESTIGD = re.compile(
    r"(identified|resumed) the following injection point|\bis vulnerable\b", re.I)
_SQLMAP_VERMOEDEN = re.compile(r"appears to be .*injectable", re.I)
_SQLMAP_AFGEWEZEN = re.compile(
    r"false positive or unexploitable|do not appear to be injectable", re.I)
# Parameternaam enkel van een regel die mét 'Parameter:' begint (het blok met de
# injectiepunten). K4: vroeger overal in de tekst, dus ook in een gedumpte
# tabelcel ("| Parameter: Zomer2024 |"), en dan stond die waarde in het bewijs.
_SQLMAP_PARAM = re.compile(r"^Parameter:\s*([A-Za-z0-9_\[\]\-]{1,64})", re.M)


def _sqlmap_bevestigd(tekst: str) -> bool:
    if _SQLMAP_BEVESTIGD.search(tekst):
        return True
    return bool(_SQLMAP_VERMOEDEN.search(tekst)) and not _SQLMAP_AFGEWEZEN.search(tekst)


def _tool_uit_exploit(exploit: dict | None) -> str:
    """Leidt af welke web-tool draaide (nikto/sqlmap/overig) uit de catalogusrij.
    WAAROM op id én template kijken: robuust als één van beide anders geschreven is."""
    blob = f"{(exploit or {}).get('id', '')} {(exploit or {}).get('tool_template', '')}".lower()
    if "nikto" in blob:
        return "nikto"
    if "sqlmap" in blob:
        return "sqlmap"
    return "web"


def _webpoort(sjabloon: str | None) -> tuple[int, str]:
    """(poort, dienst) waarop een nikto- of sqlmap-check draait, uit het sjabloon van de
    check zelf. Nooit uit de tooluitvoer: die is onvertrouwd."""
    s = sjabloon or ""
    https = bool(re.search(r"https://|\s-ssl\b", s))
    m = re.search(r"https?://\{ip\}:(\d{1,5})\b", s) or re.search(r"\s-p(?:ort)?\s+(\d{1,5})\b", s)
    poort = int(m.group(1)) if m and 0 < int(m.group(1)) < 65536 else (443 if https else 80)
    return poort, "https" if https else "http"


def parse_web_text_findings(text: str, exploit: dict | None = None,
                            host: str | None = None) -> list[Finding]:
    """Zet de tekst-output van een web-tool (nikto/sqlmap) om in bevindingen die
    tot 'type + pad' geredigeerd zijn.

    host: het IP van het doel (de runner geeft het mee). Backlog K1: vroeger kwam
    het host-IP uit de tekst zelf ('Target IP:' of de eerste http-URL). Dat is
    onvertrouwde invoer: sqlmap schrijft vaak geen URL (host bleef '' en de INSERT
    faalde op de inet-kolom, waarna de run crashte), en een redirect of link in
    een antwoord van het doel kon de bevinding op een ánder IP zetten. Het IP uit
    de tekst is nu enkel nog een terugval voor aanroepers zonder doel (tests).

    LET OP: we bewaren NOOIT gedumpte DB-inhoud, broncode of response-bodies —
    enkel het soort probleem en het pad/parameter."""
    findings: list[Finding] = []
    if not text or not text.strip():
        return findings

    tool = _tool_uit_exploit(exploit)
    exploit_id = (exploit or {}).get("id")
    default_score = (exploit or {}).get("default_score")
    # Host-IP uit de output proberen (nmap-stijl staat er niet in; bij nikto staat
    # 'Target IP: x.x.x.x'). Lukt dit niet, dan vult opslaan() via target_id en
    # blijft host leeg — de finding-id blijft stabiel op (|port|proto|titel).
    if not host:
        m_ip = re.search(r"Target IP:\s*([0-9a-fA-F:.]+)", text) or \
            re.search(r"https?://([0-9]{1,3}(?:\.[0-9]{1,3}){3})", text)
        host = m_ip.group(1) if m_ip else ""

    poort, dienst = _webpoort((exploit or {}).get("tool_template"))
    if tool == "nikto":
        paden: list[str] = []
        for lijn in text.splitlines():
            if not lijn.lstrip().startswith("+"):
                continue
            # Backlog K4: echte nikto-regels eindigen vaak op "See: <URL>" (een
            # referentie naar documentatie). Dat is geen pad op het doel; vroeger
            # kwam bv. "/cgi-bin/cvename.cgi" van cve.mitre.org zo in het bewijs.
            # Of de regel interessant is, beslist de héle regel (ook "See: OSVDB-561").
            if not _NIKTO_INTERESSANT.search(lijn):
                continue
            lijn = _NIKTO_REF.split(lijn, 1)[0]
            paden.extend(_paden_uit_output(_vreemde_urls_weg(lijn, host), maxn=3))
        # Dedupe met behoud van volgorde, cap.
        paden = list(dict.fromkeys(paden))[:12]
        if paden:
            findings.append(Finding(
                host=host, port=poort, proto="tcp", service=dienst,
                severity=_score_naar_severity(default_score) if default_score else "MIDDEL",
                title="Web: nikto vond blootgestelde/interessante locaties",
                why="De webserver-scan (nikto) vond locaties die een aanvaller kan "
                    "misbruiken (beheerpanels, backups, verouderde bestanden, info-leaks). "
                    "Fix: onnodige paden afschermen/verwijderen, software updaten, "
                    "directory-listing uit.",
                evidence=_web_evidence("nikto-bevindingen", paden),
                exploit_id=exploit_id,
            ))

    elif tool == "sqlmap":
        if _sqlmap_bevestigd(text):
            params = list(dict.fromkeys(_SQLMAP_PARAM.findall(text)))[:8]
            # G4: enkel URL-paden; de rest van de sqlmap-uitvoer kan dumps bevatten.
            paden = _paden_uit_output(text, maxn=6, alleen_urls=True)
            # Enkel het type, het pad en de parameternáám — NOOIT de gedumpte data.
            extra = ("parameter: " + ", ".join(params)) if params else ""
            findings.append(Finding(
                host=host, port=poort, proto="tcp", service=dienst,
                severity=_score_naar_severity(default_score) if default_score else "KRITIEK",
                title="Web: SQL-injectie bevestigd",
                why="sqlmap bevestigde een SQL-injectie: een aanvaller kan de database "
                    "uitlezen/wijzigen. Fix: geparametriseerde queries (prepared statements), "
                    "input-validatie, least-privilege DB-account.",
                evidence=_web_evidence("SQL-injectie", paden, extra),
                exploit_id=exploit_id,
            ))

    # Dubbels samenvoegen (zelfde finding-id).
    uniek: dict[str, Finding] = {}
    for f in findings:
        uniek.setdefault(f.finding_id(), f)
    return list(uniek.values())


# -----------------------------------------------------------------------------
# Naar de DB schrijven (idempotent) + terugmelden welke id's deze run opleverde.
# -----------------------------------------------------------------------------
def opslaan(findings: list[Finding], target_id: int, run_id: int) -> list[str]:
    """Schrijft bevindingen weg. Nieuw = INSERT (status 'Te verifiëren'); bestaand
    = updaten en last_seen_run bijwerken. Geeft de lijst finding-id's terug die in
    DEZE run gezien zijn (nodig voor de hertest-vergelijking: wat er niet meer bij
    zit, is mogelijk opgelost)."""
    # Import hier: ontdubbel importeert findings (GESLOTEN_STATUSSEN) -> geen kringimport.
    from . import ontdubbel
    gezien: list[str] = []
    for f in findings:
        # Q5: één transactie per bevinding met een advisory lock op host/poort/proto/
        # titel. WAAROM: twee runs tegelijk (bv. scheduler + hertest) zagen allebei
        # "bestaat nog niet" in hoofd_id_voor en maakten elk een eigen bevinding (een
        # dubbel). Met het slot wacht de tweede tot de eerste gecommit is en vindt ze
        # die dan. Het slot verdwijnt vanzelf bij commit/rollback.
        sleutel = f"bevinding|{f.host}|{f.port}|{f.proto}|{ontdubbel.norm_titel(f.title)}"
        with db.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (sleutel,))
            # Dubbels bewaken: schrijf naar de hoofdbevinding als deze bevinding (of een
            # identieke met een ander id) al bestaat. Zie ontdubbel.hoofd_id_voor.
            fid = ontdubbel.hoofd_id_voor(f.finding_id(), f.host, f.port, f.proto, f.title)
            if fid in gezien:
                conn.rollback()
                continue  # twee scan-regels die op dezelfde hoofdbevinding uitkomen
            gezien.append(fid)
            # Q5: een OUDERE run die later klaar is (lager run-id) mag de gegevens van
            # een nieuwere niet overschrijven: last_seen_run enkel omhoog, severity/
            # bewijs/dienst en heropenen enkel vanuit de nieuwste run.
            cur.execute(
                """
                INSERT INTO findings
                    (id, target_id, host, port, proto, service, severity, title, why,
                     evidence, status, exploit_id, first_run_id, last_seen_run)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'Te verifiëren',%s,%s,%s)
                ON CONFLICT (id) DO UPDATE SET
                    last_seen_run = GREATEST(COALESCE(findings.last_seen_run, 0),
                                             EXCLUDED.last_seen_run),
                    severity = CASE WHEN EXCLUDED.last_seen_run >= COALESCE(findings.last_seen_run, 0)
                                    THEN EXCLUDED.severity ELSE findings.severity END,
                    evidence = CASE WHEN EXCLUDED.last_seen_run >= COALESCE(findings.last_seen_run, 0)
                                    THEN EXCLUDED.evidence ELSE findings.evidence END,
                    service  = CASE WHEN EXCLUDED.last_seen_run >= COALESCE(findings.last_seen_run, 0)
                                    THEN EXCLUDED.service ELSE findings.service END,
                    updated_at    = now(),
                    -- Een eerder opgeloste finding die tóch weer opduikt: heropenen
                    -- (enkel als deze run de nieuwste is die haar zag, Q5).
                    status = CASE
                        WHEN findings.status IN ('Gefixt','Opgelost')
                         AND EXCLUDED.last_seen_run >= COALESCE(findings.last_seen_run, 0)
                        THEN 'Te verifiëren'::finding_status_t
                        ELSE findings.status
                    END
                """,
                (fid, target_id, f.host, f.port, f.proto, f.service, f.severity,
                 f.title, f.why, f.evidence, f.exploit_id, run_id, run_id),
            )
            conn.commit()
    return gezien


def parse_en_opslaan(xml_pad: str, exploit: dict | None, target_id: int, run_id: int) -> list[str]:
    """Gemak-wrapper: leest het XML-bestand, parset en slaat op. Geeft de in deze
    run geziene finding-id's terug. Faalt zacht (lege lijst) als het bestand
    onleesbaar is, zodat de aanroeper nooit crasht op een parse-probleem."""
    try:
        with open(xml_pad, "r", errors="replace") as fh:
            xml_text = fh.read()
    except OSError:
        return []
    findings = parse_findings(xml_text, exploit)
    return opslaan(findings, target_id, run_id)


# -----------------------------------------------------------------------------
# HERTEST-VERGELIJKING  -  de kern van 'verdwenen na fix = opgelost'.
# -----------------------------------------------------------------------------
def markeer_opgelost_indien_verdwenen(target_id: int, exploit_id: str,
                                      gezien_ids: list[str], run_id: int) -> list[str]:
    """Na een (her)run: elke finding die bij DIT target+exploit nog open stond maar
    in deze run NIET meer gezien is, geldt als opgelost. We zetten de status op
    'Opgelost' en loggen een fix-regel met deze run als bevestiging.

    WAAROM target+exploit als sleutel: we vergelijken alleen bevindingen die
    dezelfde aanval normaal zou aantonen. Zo markeren we niet per ongeluk een
    finding van een ándere exploit als opgelost omdat die nu niet meegedraaid is.

    Geeft de lijst opgeloste finding-id's terug (voor logging/terugmelding)."""
    # 'Gefixt' hoort erbij: dat is "een mens zegt dat het gefixt is" en wacht precies
    # op deze bevestiging. Zonder 'Gefixt' hier bleef zo'n bevinding eeuwig op Gefixt
    # staan en tilde de hertest ze nooit naar 'Opgelost' (zoals de triage-uitleg belooft).
    open_statussen = ('Te verifiëren', 'Bevestigd', 'In behandeling', 'Gefixt')
    nog_open = db.query(
        """SELECT id FROM findings
           WHERE target_id = %s AND exploit_id = %s AND status = ANY(%s)""",
        (target_id, exploit_id, list(open_statussen)),
    )
    opgelost: list[str] = []
    for rij in nog_open:
        fid = rij["id"]
        if fid in gezien_ids:
            continue  # nog steeds aanwezig -> blijft open
        # Verdwenen: markeren als opgelost en de fix-bevestiging vastleggen.
        # Q5: enkel als ze NU nog open staat en geen nieuwere run haar intussen zag.
        # WAAROM: tussen de SELECT hierboven en deze UPDATE kon een mens 'Vals positief'
        # zetten (werd overschreven), of een nieuwere run die later startte maar eerder
        # klaar was, had haar net nog gezien (dan is ze niet opgelost).
        rij = db.execute(
            """UPDATE findings SET status = 'Opgelost', updated_at = now()
               WHERE id = %s AND status = ANY(%s)
                 AND COALESCE(last_seen_run, 0) <= %s
               RETURNING id""",
            (fid, list(open_statussen), run_id),
        )
        if not rij:
            continue
        db.execute(
            """INSERT INTO fixes (finding_id, beschrijving, verified_run_id, resultaat)
               VALUES (%s, %s, %s, 'opgelost')""",
            (fid,
             "Bevestigd door hertest: de aanval toont deze bevinding niet meer aan.",
             run_id),
        )
        opgelost.append(fid)
    return opgelost


# =============================================================================
# HANDMATIGE TRIAGE  -  een mens zet de status van een bevinding via de UI
# =============================================================================
# WAAROM hier: het parsen/opslaan en de automatische hertest-overgang zitten al in
# dit bestand; de handmatige dispositie hoort logisch bij de rest van de findings-
# levenscyclus. Deze functie raakt ALLEEN de findings-tabel (status) en schrijft een
# audit-regel in finding_events. Ze raakt GEEN enkele veiligheidspoort aan (scope,
# doeltype, pentest_allowed, snapshot) — ze bepaalt niets over aanvallen, enkel hoe
# een reeds-gevonden bevinding administratief wordt afgehandeld.

# De statussen die een mens via de UI mag zetten. Bewust een WHITELIST (fail-safe):
# alles daarbuiten wordt geweigerd, zodat de route nooit een onzinnige of gevaarlijke
# waarde in de DB zet.
#   - Open-houdend : 'Bevestigd' (echt waar), 'In behandeling' (wordt aan gewerkt)
#   - Afsluitend   : 'Vals positief' (geen echt probleem), 'Geaccepteerd risico'
#                    (bewust aanvaard), 'Gefixt' (handmatig gefixt — wacht nog op
#                    bevestiging door een hertest)
#   - Heropenen    : 'Te verifiëren' (terug op de stapel)
# BEWUST NIET toegestaan: 'Opgelost'. Dat blijft gereserveerd voor een door een
# hertest BEVESTIGDE fix (markeer_opgelost_indien_verdwenen); een mens kan wél
# 'Gefixt' zetten, waarna de hertest het naar 'Opgelost' tilt. Zo blijft 'Opgelost'
# betrouwbaar 'machinaal bevestigd'.
TOEGESTANE_TRIAGE_STATUSSEN = (
    "Te verifiëren", "Bevestigd", "In behandeling",
    "Gefixt", "Vals positief", "Geaccepteerd risico", "Buiten scope",
)
# Welke daarvan sluiten de bevinding (verdwijnt uit v_open_findings en telt niet meer
# mee in de hardening-score)? Puur informatief voor de UI-terugmelding.
AFSLUITENDE_STATUSSEN = ("Gefixt", "Vals positief", "Geaccepteerd risico", "Buiten scope")

# ALLE gesloten statussen (ook het machinaal bevestigde 'Opgelost'). Eén bron van
# waarheid voor Python-code en templates; v_open_findings in schema.sql gebruikt
# exact dezelfde lijst. WAAROM centraal: deze lijst stond op vijf plaatsen hardcoded
# en een nieuwe status ('Buiten scope') zou anders ergens vergeten worden.
GESLOTEN_STATUSSEN = ("Gefixt", "Opgelost", "Vals positief", "Geaccepteerd risico", "Buiten scope",
                      # 'Dubbel' (ontdubbel.py): kopie van een andere bevinding; het werk
                      # loopt verder op de hoofdbevinding (kolom dubbel_van).
                      "Dubbel")

# Statussen waarvoor een REDEN verplicht is. WAAROM: een aanvaard risico of een
# buiten-scope-beslissing haalt een bevinding uit de werklijst en het rapport-
# overzicht; bij een klantopdracht moet je later kunnen uitleggen waarom.
REDEN_VERPLICHT = ("Geaccepteerd risico", "Buiten scope")

# OPVOLGSTATUS: de vier eenvoudige statussen waarin Jonas bevindingen opvolgt
# (open, aanvaard risico, opgelost, buiten scope), afgeleid uit de fijnere
# technische status. WAAROM afgeleid i.p.v. een tweede kolom: zo kunnen de twee nooit
# uit elkaar lopen; de technische status blijft wat de hertest/parser gebruiken.
# 'Vals positief' is geen van de vier en blijft daarom apart zichtbaar.
_OPVOLG = {
    "Te verifiëren": "open", "Bevestigd": "open", "In behandeling": "open",
    "Geaccepteerd risico": "aanvaard risico",
    "Gefixt": "opgelost", "Opgelost": "opgelost",
    "Buiten scope": "buiten scope",
    "Vals positief": "vals positief",
    "Dubbel": "dubbel",
}


def opvolgstatus(status: str | None) -> str:
    """Vertaalt een technische status naar de opvolgstatus (zie _OPVOLG).
    Onbekend -> 'open' (fail-safe: liever in de werklijst dan stilletjes weg)."""
    return _OPVOLG.get(status or "", "open")


def _parse_risico_tot(waarde: str, vandaag: date) -> tuple[date | None, str | None]:
    """Vervaldatum van een risico-acceptatie (backlog D2). Leeg = vandaag +
    RISICO_MAX_DAGEN. Geweigerd: geen geldige datum, niet in de toekomst, of verder
    dan het maximum. Geeft (datum, None) of (None, fout)."""
    from datetime import timedelta
    from .config import config
    # R9: een absurd grote RISICO_MAX_DAGEN gaf een OverflowError (500 bij triage).
    # Begrensd op 10 jaar: langer aanvaarden is geen tijdelijke acceptatie meer.
    maximum = vandaag + timedelta(days=max(1, min(int(config.RISICO_MAX_DAGEN), 3650)))
    waarde = (waarde or "").strip()
    if not waarde:
        return maximum, None
    try:
        d = date.fromisoformat(waarde)
    except ValueError:
        return None, "ongeldige vervaldatum (verwacht JJJJ-MM-DD)"
    if d <= vandaag:
        return None, "vervaldatum van het aanvaard risico moet in de toekomst liggen"
    if d > maximum:
        return None, f"aanvaard risico kan hooguit {(maximum - vandaag).days} dagen (tot {maximum.isoformat()})"
    return d, None


def zet_status(finding_id: str, nieuwe_status: str, notitie: str = "",
               door: str = "ui", risico_tot: str = "", vandaag: date | None = None) -> dict:
    """Zet de status van één bevinding op een door-een-mens-gekozen waarde en legt
    de wijziging vast in finding_events (audit-trail). Geeft een dict terug:
      {ok, finding_id, oud_status, nieuw_status, afsluitend}  of  {ok: False, fout}.

    Fail-safe: een status buiten TOEGESTANE_TRIAGE_STATUSSEN of een onbekende
    bevinding wordt geweigerd (ok=False), zodat de DB nooit een ongeldige of niet-
    toegestane overgang krijgt. Niets hier beïnvloedt een aanval; enkel administratie.
    """
    nieuwe_status = (nieuwe_status or "").strip()
    if nieuwe_status not in TOEGESTANE_TRIAGE_STATUSSEN:
        return {"ok": False, "fout": f"status '{nieuwe_status}' niet toegestaan"}

    rijen = db.query("SELECT id, status FROM findings WHERE id = %s", (finding_id,))
    if not rijen:
        return {"ok": False, "fout": "onbekende bevinding"}
    oud_status = rijen[0]["status"]

    # Notitie afkappen (defensief): een reden is handig, een roman hoeft niet in de DB.
    notitie = (notitie or "").strip()[:1000] or None
    # Aanvaard risico / buiten scope zonder reden weigeren (zie REDEN_VERPLICHT).
    if nieuwe_status in REDEN_VERPLICHT and not notitie:
        return {"ok": False, "fout": f"reden verplicht voor '{nieuwe_status}'"}

    # Backlog D2: een aanvaard risico vervalt altijd (standaard/maximum RISICO_MAX_DAGEN);
    # elke andere status wist de vervaldatum. De datum komt ook in de audit-notitie.
    tot = None
    if nieuwe_status == "Geaccepteerd risico":
        from datetime import datetime
        from zoneinfo import ZoneInfo
        vandaag = vandaag or datetime.now(ZoneInfo("Europe/Brussels")).date()
        tot, fout = _parse_risico_tot(risico_tot, vandaag)
        if fout:
            return {"ok": False, "fout": fout}
        notitie = f"{notitie} [aanvaard tot {tot.strftime('%d-%m-%Y')}]"

    # De eigenlijke wijziging + audit-regel. updated_at bijwerken zodat de UI-sortering
    # (recentst gewijzigd eerst) klopt en de views meteen het nieuwe beeld tonen.
    db.execute(
        "UPDATE findings SET status = %s, risico_tot = %s, updated_at = now() WHERE id = %s",
        (nieuwe_status, tot, finding_id),
    )
    db.execute(
        """INSERT INTO finding_events (finding_id, oud_status, nieuw_status, notitie, door)
           VALUES (%s, %s, %s, %s, %s)""",
        (finding_id, oud_status, nieuwe_status, notitie, door),
    )
    return {
        "ok": True,
        "finding_id": finding_id,
        "oud_status": oud_status,
        "nieuw_status": nieuwe_status,
        "afsluitend": nieuwe_status in AFSLUITENDE_STATUSSEN,
        "risico_tot": tot,
    }


# Backlog D11: maximaal aantal bevindingen per bulkactie. WAAROM een grens: een
# verkeerd aangevinkte "alles"-selectie mag niet in één klik honderden bevindingen
# sluiten; 200 dekt ruim één doel.
BULK_MAX = 200


def zet_status_bulk(finding_ids: list[str], nieuwe_status: str, notitie: str = "",
                    door: str = "ui", risico_tot: str = "", target_id: int | None = None,
                    vandaag: date | None = None) -> dict:
    """Backlog D11: dezelfde triage op meerdere bevindingen tegelijk, met EXACT de
    regels van zet_status (whitelist, verplichte reden, vervaldatum aanvaard risico):
    per bevinding wordt zet_status aangeroepen, dus per bevinding een eigen regel in
    finding_events. In de notitie staat '[bulk: N]' zodat de audit toont dat het een
    groepsbeslissing was.

    Eerst ALLES controleren, dan pas wijzigen (alles of niets bij invoerfouten):
      - status toegestaan, reden aanwezig waar verplicht, vervaldatum geldig;
      - 1 tot BULK_MAX unieke id's, die allemaal bestaan en (met target_id) bij dat
        doel horen. WAAROM die laatste: een vervalst formulier mag geen bevindingen
        van een ander doel meenemen.
    Overgeslagen (geen fout): bevindingen die al die status hebben (behalve aanvaard
    risico, dat een nieuwe vervaldatum mag krijgen) en 'Opgelost' (enkel via hertest,
    zoals in de UI per bevinding).

    Teruggave: {ok, gewijzigd: [id...], overgeslagen: [id...]} of {ok: False, fout}.
    """
    nieuwe_status = (nieuwe_status or "").strip()
    if nieuwe_status not in TOEGESTANE_TRIAGE_STATUSSEN:
        return {"ok": False, "fout": f"status '{nieuwe_status}' niet toegestaan"}
    ids = list(dict.fromkeys(i.strip() for i in finding_ids if i and i.strip()))
    if not ids:
        return {"ok": False, "fout": "geen bevindingen geselecteerd"}
    if len(ids) > BULK_MAX:
        return {"ok": False, "fout": f"te veel bevindingen tegelijk (max {BULK_MAX})"}
    kale_notitie = (notitie or "").strip()
    if nieuwe_status in REDEN_VERPLICHT and not kale_notitie:
        return {"ok": False, "fout": f"reden verplicht voor '{nieuwe_status}'"}
    if nieuwe_status == "Geaccepteerd risico":
        from datetime import datetime
        from zoneinfo import ZoneInfo
        vandaag = vandaag or datetime.now(ZoneInfo("Europe/Brussels")).date()
        _, fout = _parse_risico_tot(risico_tot, vandaag)
        if fout:
            return {"ok": False, "fout": fout}
    rijen = {r["id"]: r for r in db.query(
        "SELECT id, status, target_id FROM findings WHERE id = ANY(%s)", (ids,))}
    onbekend = [i for i in ids if i not in rijen]
    if onbekend:
        return {"ok": False, "fout": f"onbekende bevinding(en): {', '.join(onbekend[:5])}"}
    if target_id is not None:
        vreemd = [i for i in ids if rijen[i]["target_id"] != target_id]
        if vreemd:
            return {"ok": False, "fout": f"bevinding(en) van een ander doel: {', '.join(vreemd[:5])}"}

    te_doen = [i for i in ids if rijen[i]["status"] != "Opgelost"
               and (rijen[i]["status"] != nieuwe_status or nieuwe_status == "Geaccepteerd risico")]
    overgeslagen = [i for i in ids if i not in te_doen]
    bulk_notitie = f"{kale_notitie} [bulk: {len(te_doen)}]".strip()
    gewijzigd = []
    for fid in te_doen:
        res = zet_status(fid, nieuwe_status, bulk_notitie, door=door,
                         risico_tot=risico_tot, vandaag=vandaag)
        if res.get("ok"):
            gewijzigd.append(fid)
        else:                       # kan na de controles hierboven niet meer, maar nooit stil
            overgeslagen.append(fid)
    return {"ok": True, "gewijzigd": gewijzigd, "overgeslagen": overgeslagen,
            "nieuw_status": nieuwe_status, "afsluitend": nieuwe_status in AFSLUITENDE_STATUSSEN}


def triage_historiek(target_id: int, limiet: int = 50) -> dict:
    """Laatste handmatige triage-beslissingen voor alle bevindingen van één doel,
    gegroepeerd per finding_id: {finding_id: [event, ...]} (nieuwste eerst). Voedt de
    detailpagina zodat je per bevinding ziet wie wat wanneer en waarom afhandelde.
    Nooit-fataal: bestaat finding_events nog niet (schema niet herladen), dan geven we
    een leeg overzicht terug i.p.v. de pagina te breken."""
    try:
        rijen = db.query(
            """SELECT e.finding_id, e.oud_status, e.nieuw_status, e.notitie, e.door,
                      e.created_at, e.soort, e.detail, e.run_id
               FROM finding_events e
               JOIN findings f ON f.id = e.finding_id
               WHERE f.target_id = %s
               ORDER BY e.created_at DESC
               LIMIT %s""",
            (target_id, limiet),
        )
    except Exception:
        return {}
    per_finding: dict = {}
    for r in rijen:
        per_finding.setdefault(r["finding_id"], []).append(r)
    return per_finding


# =============================================================================
# OPVOLGEN  -  eigenaar, deadline en het resultaat van een gerichte hertest
# =============================================================================
# WAT:   Administratieve velden om een bevinding naar closure te leiden: wie moet het
#        oplossen (eigenaar), tegen wanneer (deadline), en wat zei de laatste hertest
#        van ENKEL deze bevinding. Elke wijziging komt in finding_events (audit-trail).
# WAAROM: voor klantopdrachten moet je per bevinding kunnen tonen wie verantwoordelijk
#        is, of de afspraak gehaald is, en wat de hertest bevestigde (rapport).
# VEILIG: deze functies raken ALLEEN findings/finding_events. Het hertesten zelf
#        (een echte run) gebeurt in hertest.hertest_finding, via runner.execute_run en
#        dus langs alle bestaande poorten.
# =============================================================================
# Toegestane uitkomsten van een gerichte hertest (whitelist, zie leg_hertest_vast).
HERTEST_RESULTATEN = ("opgelost", "nog aanwezig", "onbeslist", "geblokkeerd", "mislukt")


def _parse_deadline(waarde: str) -> tuple[bool, date | None]:
    """'' -> (True, None) = deadline wissen; 'JJJJ-MM-DD' -> (True, date);
    alles anders -> (False, None). WAAROM streng ISO: dat is wat <input type=date>
    altijd post; vrije tekst ('volgende week') kan je niet op 'verlopen' controleren."""
    waarde = (waarde or "").strip()
    if not waarde:
        return True, None
    try:
        return True, date.fromisoformat(waarde)
    except ValueError:
        return False, None


def zet_opvolging(finding_id: str, eigenaar: str, deadline: str,
                  notitie: str = "", door: str = "ui") -> dict:
    """Zet eigenaar en deadline van één bevinding en logt wat er veranderde.
    Lege velden wissen de waarde. Geeft {ok, finding_id, gewijzigd} of {ok: False, fout}.
    Niets gewijzigd -> ok=True, gewijzigd=False en GEEN audit-regel (geen ruis)."""
    rijen = db.query("SELECT id, status, eigenaar, deadline FROM findings WHERE id = %s",
                     (finding_id,))
    if not rijen:
        return {"ok": False, "fout": "onbekende bevinding"}
    f = rijen[0]

    # Eigenaar: vrije tekst, ingekort (defensief). Geen validatie op formaat: dat kan
    # een naam, team of ticket-ID zijn. Geen secrets hierin zetten (UI-hint).
    nieuwe_eigenaar = (eigenaar or "").strip()[:200] or None
    ok, nieuwe_deadline = _parse_deadline(deadline)
    if not ok:
        return {"ok": False, "fout": "deadline moet JJJJ-MM-DD zijn"}

    wijzigingen = []
    if nieuwe_eigenaar != f.get("eigenaar"):
        wijzigingen.append(f"eigenaar: {f.get('eigenaar') or '—'} → {nieuwe_eigenaar or '—'}")
    if nieuwe_deadline != f.get("deadline"):
        oud = f.get("deadline").isoformat() if f.get("deadline") else "—"
        nieuw = nieuwe_deadline.isoformat() if nieuwe_deadline else "—"
        wijzigingen.append(f"deadline: {oud} → {nieuw}")
    if not wijzigingen:
        return {"ok": True, "finding_id": finding_id, "gewijzigd": False}

    db.execute(
        "UPDATE findings SET eigenaar = %s, deadline = %s, updated_at = now() WHERE id = %s",
        (nieuwe_eigenaar, nieuwe_deadline, finding_id),
    )
    # Status verandert niet: oud = nieuw = huidige status (kolom is NOT NULL).
    db.execute(
        """INSERT INTO finding_events
               (finding_id, oud_status, nieuw_status, notitie, door, soort, detail)
           VALUES (%s, %s, %s, %s, %s, 'opvolging', %s)""",
        (finding_id, f["status"], f["status"], (notitie or "").strip()[:1000] or None,
         door, "; ".join(wijzigingen)),
    )
    return {"ok": True, "finding_id": finding_id, "gewijzigd": True}


def leg_hertest_vast(finding_id: str, resultaat: str, detail: str,
                     run_id: int | None, door: str = "ui") -> None:
    """Schrijft het resultaat van een gerichte hertest op de bevinding (actuele stand)
    én als audit-regel (soort 'hertest'). oud_status = status vóór de hertest is hier
    niet meer te kennen (de run kan ze al gewijzigd hebben), dus we loggen de status
    NA de hertest in nieuw_status en laten oud_status leeg; 'detail' zegt wat er
    gebeurde. Onbekende resultaat-waarde -> 'onbeslist' (fail-safe, nooit 'opgelost')."""
    if resultaat not in HERTEST_RESULTATEN:
        resultaat = "onbeslist"
    detail = (detail or "").strip()[:500] or None
    db.execute(
        """UPDATE findings SET hertest_at = now(), hertest_run_id = %s,
               hertest_resultaat = %s, hertest_detail = %s
           WHERE id = %s""",
        (run_id, resultaat, detail, finding_id),
    )
    rij = db.query("SELECT status FROM findings WHERE id = %s", (finding_id,))
    if rij:
        db.execute(
            """INSERT INTO finding_events
                   (finding_id, oud_status, nieuw_status, notitie, door, soort, detail, run_id)
               VALUES (%s, NULL, %s, NULL, %s, 'hertest', %s, %s)""",
            (finding_id, rij[0]["status"], door, f"hertest: {resultaat}"
             + (f" — {detail}" if detail else ""), run_id),
        )

