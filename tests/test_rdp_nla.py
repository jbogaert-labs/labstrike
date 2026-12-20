# =============================================================================
# tests/test_rdp_nla.py  -  RDP zonder NLA op echte nmap-uitvoer (backlog J1)
# =============================================================================
# WAT:   de regel voor rdp-enum-encryption tegen uitvoer zoals nmap ze echt
#        schrijft: per beveiligingslaag "<laag>: SUCCESS". Gaat af als "Native
#        RDP" of kaal "SSL" lukt (client kan zonder NLA binnen), blijft stil als
#        enkel CredSSP lukt (NLA afgedwongen).
# WAAROM: de oude regex zocht "NLA: no" / "NLA.*yes", tekst die nmap nooit schrijft.
#        De bevinding kwam er dus nooit, ook niet op een RDP-server zonder NLA.
# =============================================================================
from xml.sax.saxutils import quoteattr

import pytest

from backend import findings

IP = "10.0.250.156"
TITEL = "RDP: Network Level Authentication niet afgedwongen"

# Uitvoer van nmap 7.9x tegen een Windows-server met standaardinstellingen
# (NLA aangeboden, maar niet verplicht): alle lagen lukken.
ZONDER_NLA = """
  Security layer
    CredSSP (NLA): SUCCESS
    CredSSP with Early User Auth: SUCCESS
    Native RDP: SUCCESS
    RDSTLS: SUCCESS
    SSL: SUCCESS
  RDP Encryption level: Client Compatible
    40-bit RC4: SUCCESS
    56-bit RC4: SUCCESS
    128-bit RC4: SUCCESS
    FIPS 140-1: SUCCESS
  RDP Protocol Version:  RDP 10.7 server"""

# Enkel TLS zonder CredSSP (bv. xrdp met security_layer=tls): ook zonder NLA.
ENKEL_TLS = """
  Security layer
    SSL: SUCCESS
  RDP Protocol Version:  RDP 5.x, 6.x, 7.x, or 8.x server"""

# NLA verplicht ("Require NLA" aan): enkel de CredSSP-lagen lukken.
MET_NLA = """
  Security layer
    CredSSP (NLA): SUCCESS
    CredSSP with Early User Auth: SUCCESS
    RDSTLS: SUCCESS
  RDP Protocol Version:  RDP 10.7 server"""


def _xml(output):
    return ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            f'<address addr="{IP}" addrtype="ipv4"/><ports><port protocol="tcp" portid="3389">'
            '<state state="open"/><service name="ms-wbt-server"/>'
            f'<script id="rdp-enum-encryption" output={quoteattr(output)}/>'
            '</port></ports></host></nmaprun>')


@pytest.mark.parametrize("output", [ZONDER_NLA, ENKEL_TLS], ids=["alles-lukt", "enkel-tls"])
def test_zonder_nla_geeft_bevinding(output):
    f = findings.parse_findings(_xml(output))
    assert [x.title for x in f] == [TITEL]
    assert f[0].severity == "MIDDEL" and f[0].port == 3389


def test_nla_verplicht_blijft_stil():
    # Ook "RDSTLS: SUCCESS" mag niet als kaal SSL tellen.
    assert findings.parse_findings(_xml(MET_NLA)) == []


def test_oude_tekstvorm_blijft_werken():
    assert findings.parse_findings(_xml("CredSSP (NLA): no"))[0].title == TITEL
