# =============================================================================
# tests/test_xml_bom.py  -  XML-bom en externe entiteiten in nmap-XML (backlog M1)
# =============================================================================
# WAT:   parse_findings, host_up_in_xml en cve.versies_uit_xml weigeren XML met
#        entiteit-declaraties of een externe DTD: snel, zonder crash, zonder een
#        bestand te lezen. Echte nmap-XML (met '<!DOCTYPE nmaprun>') werkt gewoon.
# WAAROM: de XML komt uit de aanvalscontainer of een import. Een 'billion laughs'
#        kan CPU en geheugen opblazen; een externe entiteit kan /etc/passwd of een
#        tokenbestand proberen in te lezen. Nieuwe expat remt dat, een oude niet.
# =============================================================================
import time
import xml.etree.ElementTree as ET

import pytest

from backend import cve, findings

IP = "10.0.250.169"
NMAP_KOP = ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
            '<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>\n')


def _lichaam(output="VULNERABLE: Remote Code Execution"):
    return (f'<nmaprun scanner="nmap"><host><status state="up"/><address addr="{IP}" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="445"><state state="open"/>'
            '<service name="microsoft-ds" product="Samba smbd" version="4.6.2"/>'
            f'<script id="smb-vuln-ms17-010" output="{output}"/></port></ports></host></nmaprun>')


BOM = ('<?xml version="1.0"?>\n<!DOCTYPE nmaprun [\n <!ENTITY a "aaaaaaaaaa">\n'
       + "".join(f' <!ENTITY {chr(98 + i)} "{("&" + chr(97 + i) + ";") * 10}">\n' for i in range(9))
       + ']>\n' + _lichaam("&j;"))
EXTERN = ('<?xml version="1.0"?>\n<!DOCTYPE nmaprun [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>\n'
          + _lichaam("&x;"))
EXTERNE_DTD = '<?xml version="1.0"?>\n<!DOCTYPE nmaprun SYSTEM "http://aanvaller.test/x.dtd">\n' + _lichaam()
PUBLIEK = ('<?xml version="1.0"?>\n<!DOCTYPE nmaprun PUBLIC "-//x//EN" "http://aanvaller.test/x.dtd">\n'
           + _lichaam())
ENKEL_ENTITEIT = '<?xml version="1.0"?>\n<!DOCTYPE nmaprun [ <!ENTITY v "VULNERABLE"> ]>\n' + _lichaam("&v;")


def test_echte_nmap_kop_werkt():
    xml = NMAP_KOP + _lichaam()
    assert [f.title for f in findings.parse_findings(xml)]
    assert findings.host_up_in_xml(xml, IP) is True
    assert cve.versies_uit_xml(xml)[0]["product"] == "Samba smbd"


@pytest.mark.parametrize("xml", [BOM, EXTERN, EXTERNE_DTD, PUBLIEK, ENKEL_ENTITEIT],
                         ids=["bom", "extern-bestand", "externe-dtd", "public-dtd", "interne-entiteit"])
def test_gevaarlijke_xml_geweigerd(xml):
    t0 = time.monotonic()
    with pytest.raises(ET.ParseError):
        findings.veilig_xml(xml)
    assert findings.parse_findings(xml) == []
    assert findings.host_up_in_xml(xml, IP) is False
    assert cve.versies_uit_xml(xml) == []
    assert time.monotonic() - t0 < 1.0


def test_doctype_kleine_letters_en_witruimte():
    with pytest.raises(ET.ParseError):
        findings.veilig_xml('<?xml version="1.0"?><!doctype nmaprun   [<!ENTITY a "b">]>' + _lichaam())
    # Gewone tekst met het woord ENTITY in een attribuut (ge-escaped) is geen probleem.
    xml = NMAP_KOP + _lichaam("VULNERABLE: &lt;!ENTITY in output&gt;")
    assert len(findings.parse_findings(xml)) == 1
