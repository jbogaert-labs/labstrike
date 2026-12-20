# =============================================================================
# tests/test_nmap_echte_uitvoer.py  -  Elke nmap-regel tegen echte uitvoer (J2)
# =============================================================================
# WAT:   per detectieregel in backend/findings.py (RULES + de hardening-regels)
#        één voorbeeld zoals nmap 7.9x het echt in de XML schrijft dat MOET
#        afgaan, en één dat NIET mag afgaan (veilige configuratie, niets
#        gevonden, of een scriptfout). Plus: de regeltabel en deze test lopen
#        gelijk, zodat een nieuwe regel niet zonder voorbeeld binnenkomt.
#        Tot slot de redactie: een gevonden SNMP-community komt niet in het bewijs.
# WAAROM: twee regels (SMB-signing in I4, RDP-NLA in J1) zochten tekst die nmap
#        nooit schrijft en gingen dus nooit af. Een test met zelfverzonnen tekst
#        bewijst dat niet; een test met echte uitvoer wel.
# =============================================================================
from xml.sax.saxutils import quoteattr

import pytest

from backend import findings

IP = "10.0.250.157"

BRUTE_OK = ("\n  Accounts: \n    beheer:Zomer2024 - Valid credentials\n"
            "  Statistics: Performed 412 guesses in 31 seconds, average tps: 13.3")
BRUTE_NIETS = ("\n  Accounts: No valid accounts found\n"
               "  Statistics: Performed 412 guesses in 31 seconds, average tps: 13.3")
SCRIPTFOUT = "ERROR: Script execution failed (use -d to debug)"

# sid -> (uitvoer die afgaat, verwachte titel, uitvoer die stil blijft)
GEVALLEN = {
    "smb-vuln-ms17-010": (
        "\n  VULNERABLE:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n"
        "    State: VULNERABLE\n    IDs:  CVE:CVE-2017-0143\n    Risk factor: HIGH",
        "SMB: EternalBlue (MS17-010) niet gepatcht",
        "\n  NOT VULNERABLE:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n"
        "    State: NOT VULNERABLE"),
    "smb-protocols": (
        "\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    2:0:2\n    2:1\n    3:0\n"
        "    3:0:2\n    3:1:1",
        "SMB: SMBv1 ingeschakeld",
        "\n  dialects: \n    2:0:2\n    2:1\n    3:0\n    3:0:2\n    3:1:1"),
    "smb2-security-mode": (
        "\n  3:1:1: \n    Message signing enabled but not required",
        "SMB: message-signing niet verplicht",
        "\n  3:1:1: \n    Message signing enabled and required"),
    "snmp-brute": (
        "\n  geheimeCommunity - Valid credentials",
        "SNMP: zwakke/standaard community-string",
        SCRIPTFOUT),
    "snmp-info": (
        "\n  enterprise: net-snmp\n  engineIDFormat: unknown\n  engineIDData: 6c8d1a2b3c4d5e6f\n"
        "  snmpEngineBoots: 19\n  snmpEngineTime: 3h12m05s",
        "SNMP: leest systeeminfo uit",
        SCRIPTFOUT),
    "pgsql-brute": (BRUTE_OK, "PostgreSQL: zwakke/standaard inloggegevens", BRUTE_NIETS),
    "mysql-brute": (BRUTE_OK, "MariaDB/MySQL: zwakke inloggegevens", BRUTE_NIETS),
    "ssh-brute": (BRUTE_OK, "SSH: zwakke inloggegevens", BRUTE_NIETS),
    "smb-brute": (
        "\n  Accounts:\n    administrator:Welkom01 => Valid credentials\n"
        "  Statistics: Performed 120 guesses in 9 seconds, average tps: 13.3",
        "SMB: zwakke inloggegevens",
        "\n  No accounts found\n  Statistics: Performed 120 guesses in 9 seconds"),
    "mysql-empty-password": (
        "\n  root account has empty password",
        "MariaDB/MySQL: leeg root-wachtwoord",
        SCRIPTFOUT),
    "rdp-enum-encryption": (
        "\n  Security layer\n    CredSSP (NLA): SUCCESS\n    CredSSP with Early User Auth: SUCCESS\n"
        "    Native RDP: SUCCESS\n    RDSTLS: SUCCESS\n    SSL: SUCCESS\n"
        "  RDP Encryption level: Client Compatible\n  RDP Protocol Version:  RDP 10.7 server",
        "RDP: Network Level Authentication niet afgedwongen",
        "\n  Security layer\n    CredSSP (NLA): SUCCESS\n    CredSSP with Early User Auth: SUCCESS\n"
        "    RDSTLS: SUCCESS\n  RDP Protocol Version:  RDP 10.7 server"),
    "http-git": (
        "\n  10.0.250.157:80/.git/\n    Git repository found!\n    Repository description: Unnamed "
        "repository; edit this file 'description' to name the...\n    Last commit message: wachtwoord eruit",
        "Web: blootgestelde .git-repository",
        SCRIPTFOUT),
    "http-config-backup": (
        "\n  /wp-config.php~\n    define('DB_PASSWORD', 'Geheim123');",
        "Web: blootgestelde config-/backup-bestanden",
        SCRIPTFOUT),
    "http-backup-finder": (
        "\n  Spidering limited to: maxdepth=3; maxpagecount=20; withinhost=10.0.250.157\n"
        "    http://10.0.250.157:80/index.php.bak",
        "Web: blootgestelde config-/backup-bestanden",
        SCRIPTFOUT),
    "http-enum": (
        "\n  /admin/: Possible admin folder\n  /phpmyadmin/: phpMyAdmin\n  /robots.txt: Robots file",
        "Web: blootgestelde locaties (http-enum)",
        SCRIPTFOUT),
}

# Hardening-scripts: geen vaste regel in RULES maar eigen logica.
HARDENING = {
    "ssl-enum-ciphers": (
        "\n  TLSv1.0: \n    ciphers: \n      TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C\n"
        "    compressors: \n      NULL\n    cipher preference: server\n"
        "  TLSv1.2: \n    ciphers: \n      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A\n"
        "  least strength: C",
        {"TLS: verouderde protocolversie (TLSv1.0)", "TLS: zwakke ciphers (graad C)"},
        "\n  TLSv1.2: \n    ciphers: \n      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A\n"
        "  TLSv1.3: \n    ciphers: \n      TLS_AKE_WITH_AES_256_GCM_SHA384 (ecdh_x25519) - A\n"
        "  least strength: A"),
    "ssl-cert": (
        "Subject: commonName=nas.lan\nSubject Alternative Name: DNS:nas.lan\n"
        "Issuer: commonName=nas.lan\nPublic Key type: rsa\nPublic Key bits: 1024\n"
        "Signature Algorithm: sha256WithRSAEncryption\nNot valid before: 2019-03-01T10:00:00\n"
        "Not valid after:  2021-03-01T10:00:00\nMD5:   0a1b\nSHA-1: 2c3d",
        {"TLS: certificaat verlopen", "TLS: zwakke sleutel (1024 bit)",
         "TLS: zelfondertekend certificaat"},
        "Subject: commonName=nas.lan\nSubject Alternative Name: DNS:nas.lan\n"
        "Issuer: commonName=Thuis Root CA/organizationName=Thuis\nPublic Key type: ec\n"
        "Public Key bits: 256\nSignature Algorithm: ecdsa-with-SHA256\n"
        "Not valid before: 2026-01-01T00:00:00\nNot valid after:  2099-01-01T00:00:00"),
    "ssh2-enum-algos": (
        "\n  kex_algorithms: (2)\n      curve25519-sha256\n      diffie-hellman-group1-sha1\n"
        "  server_host_key_algorithms: (1)\n      ssh-ed25519\n"
        "  encryption_algorithms: (2)\n      chacha20-poly1305@openssh.com\n      aes128-cbc\n"
        "  mac_algorithms: (1)\n      hmac-sha2-256-etm@openssh.com",
        {"SSH: verouderde algoritmes"},
        "\n  kex_algorithms: (2)\n      curve25519-sha256\n      sntrup761x25519-sha512@openssh.com\n"
        "  server_host_key_algorithms: (1)\n      ssh-ed25519\n"
        "  encryption_algorithms: (2)\n      chacha20-poly1305@openssh.com\n      aes256-gcm@openssh.com\n"
        "  mac_algorithms: (1)\n      hmac-sha2-256-etm@openssh.com"),
    "ssh-auth-methods": (
        "\n  Supported authentication methods: \n    publickey\n    password",
        {"SSH: inloggen met wachtwoord toegestaan"},
        "\n  Supported authentication methods: \n    publickey"),
}


def _xml(sid, output, poort=443):
    return ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            f'<address addr="{IP}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{poort}">'
            '<state state="open"/><service name="dienst"/>'
            f'<script id="{sid}" output={quoteattr(output)}/></port></ports></host></nmaprun>')


def test_elke_regel_heeft_een_voorbeeld():
    # Een nieuwe regel in RULES zonder echte uitvoer hier laat deze test falen.
    assert set(findings.RULES) == set(GEVALLEN)


@pytest.mark.parametrize("sid", sorted(GEVALLEN))
def test_regel_gaat_af_op_echte_uitvoer(sid):
    raak, titel, _ = GEVALLEN[sid]
    assert [f.title for f in findings.parse_findings(_xml(sid, raak))] == [titel]


@pytest.mark.parametrize("sid", sorted(GEVALLEN))
def test_regel_blijft_stil_op_veilige_uitvoer(sid):
    _, _, stil = GEVALLEN[sid]
    assert findings.parse_findings(_xml(sid, stil)) == []


@pytest.mark.parametrize("sid", sorted(HARDENING))
def test_hardening_op_echte_uitvoer(sid):
    raak, titels, stil = HARDENING[sid]
    assert {f.title for f in findings.parse_findings(_xml(sid, raak))} == titels
    assert findings.parse_findings(_xml(sid, stil)) == []


@pytest.mark.parametrize("sid", ["pgsql-brute", "mysql-brute", "ssh-brute", "smb-brute", "snmp-brute"])
def test_gevonden_wachtwoord_nooit_in_bewijs(sid):
    raak = GEVALLEN[sid][0]
    bewijs = findings.parse_findings(_xml(sid, raak))[0].evidence
    for geheim in ("Zomer2024", "Welkom01", "geheimeCommunity"):
        assert geheim not in bewijs
    assert "Valid credentials" in bewijs


def test_standaard_community_blijft_zichtbaar():
    # 'public' is geen geheim maar net de bevinding; die moet leesbaar blijven.
    bewijs = findings.parse_findings(_xml("snmp-brute", "\n  public - Valid credentials"))[0].evidence
    assert "public - Valid credentials" in bewijs


@pytest.mark.parametrize("sid", ["http-git", "http-config-backup"])
def test_web_bewijs_zonder_inhoud(sid):
    bewijs = findings.parse_findings(_xml(sid, GEVALLEN[sid][0]))[0].evidence
    assert "Geheim123" not in bewijs and "wachtwoord eruit" not in bewijs
