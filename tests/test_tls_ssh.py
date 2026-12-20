# =============================================================================
# tests/test_tls_ssh.py  -  TLS/SSH-hardeningregels (backlog B3), zonder DB
# =============================================================================
# WAT:   nmap-XML met ssl-enum-ciphers, ssl-cert, ssh2-enum-algos en
#        ssh-auth-methods -> de juiste bevindingen; een goed geconfigureerde dienst
#        -> geen bevindingen; de nieuwe catalogusmodules zijn read-only.
# WAAROM: deze checks draaien ook op productie (read-only). Een valse melding op
#        een correct ingestelde server zou ruis zijn; een gemiste zou dekking veinzen.
# =============================================================================
from datetime import date
from pathlib import Path

from backend import findings

SLECHT = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.0.250.120" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
<script id="ssl-enum-ciphers" output="&#xa;  TLSv1.0: &#xa;    ciphers: x&#xa;  TLSv1.2: &#xa;    ciphers: y&#xa;  least strength: D"/>
<script id="ssl-cert" output="Subject: commonName=pve&#xa;Issuer: commonName=pve&#xa;Public Key type: rsa&#xa;Public Key bits: 1024&#xa;Not valid after:  2024-01-01T00:00:00"/>
</port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/>
<script id="ssh2-enum-algos" output="kex_algorithms: (2)&#xa;  curve25519-sha256&#xa;  diffie-hellman-group1-sha1&#xa;encryption_algorithms: (1)&#xa;  aes128-cbc"/>
<script id="ssh-auth-methods" output="&#xa;  Supported authentication methods: &#xa;    publickey&#xa;    password"/>
</port></ports></host></nmaprun>"""

GOED = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.0.250.121" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
<script id="ssl-enum-ciphers" output="&#xa;  TLSv1.2: &#xa;    ciphers: y&#xa;  TLSv1.3: &#xa;  least strength: A"/>
<script id="ssl-cert" output="Subject: commonName=pve.lan&#xa;Issuer: commonName=Homelab CA&#xa;Public Key type: ec&#xa;Public Key bits: 256&#xa;Not valid after:  2099-01-01T00:00:00"/>
</port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/>
<script id="ssh2-enum-algos" output="kex_algorithms: (1)&#xa;  curve25519-sha256&#xa;encryption_algorithms: (1)&#xa;  chacha20-poly1305@openssh.com"/>
<script id="ssh-auth-methods" output="&#xa;  Supported authentication methods: &#xa;    publickey"/>
</port></ports></host></nmaprun>"""


def test_slechte_dienst_geeft_bevindingen():
    titels = {f.title: f.severity for f in findings.parse_findings(SLECHT, {"id": "EXP-recon-tls"})}
    assert titels["TLS: verouderde protocolversie (TLSv1.0)"] == "MIDDEL"
    assert titels["TLS: zwakke ciphers (graad D)"] == "MIDDEL"
    assert titels["TLS: certificaat verlopen"] == "MIDDEL"
    assert titels["TLS: zwakke sleutel (1024 bit)"] == "MIDDEL"
    assert titels["TLS: zelfondertekend certificaat"] == "LAAG"
    assert titels["SSH: verouderde algoritmes"] == "LAAG"
    assert titels["SSH: inloggen met wachtwoord toegestaan"] == "LAAG"


def test_goede_dienst_geeft_niets():
    assert [f.title for f in findings.parse_findings(GOED, {"id": "EXP-recon-tls"})] == []


def test_vervaldatum_tegen_vandaag():
    out = "Not valid after:  2026-12-31T00:00:00"
    assert findings._hardening_regels("ssl-cert", out, date(2026, 12, 1)) == []
    assert findings._hardening_regels("ssl-cert", out, date(2027, 1, 1))


def test_seed_enkel_read_only():
    sql = (Path(__file__).resolve().parent.parent / "db" / "seed_hardening.sql").read_text()
    # Elke rij eindigt op destructiveness + score; allebei 'read-only'.
    assert sql.count("'read-only', 0.0)") == 2 and "'intrusive', " not in sql
    for verboden in ("-brute", "'exploit',", "--script-args"):
        assert verboden not in sql
