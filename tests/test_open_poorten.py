# =============================================================================
# tests/test_open_poorten.py  -  Open-poortregels op echte nmap-XML (backlog K5)
# =============================================================================
# WAT:   PostgreSQL (5432), MariaDB (3306) en WinRM-HTTP (5985) zijn op zichzelf
#        een bevinding als ze open staan. Met XML zoals nmap -sV ze schrijft:
#        (1) open/tcp geeft de bevinding, met de dienst uit -sV in het bewijs;
#        (2) closed, filtered en open|filtered geven niets;
#        (3) bugfix: dezelfde poort over UDP geeft geen (valse) bevinding;
#        (4) host 'down' geeft niets, ook al staat er een open poort in;
#        (5) een andere open poort (22) geeft geen open-poortbevinding.
# WAAROM: J2 dekte de script-regels; deze regels hangen enkel aan de poortstatus.
#        'filtered' als 'open' tellen zou op elk doel achter een firewall een
#        bevinding geven.
# =============================================================================
import pytest

from backend import findings

IP = "10.0.250.165"


def _xml(poorten, host_state="up"):
    p = "".join(
        f'<port protocol="{proto}" portid="{pid}"><state state="{st}" reason="syn-ack" reason_ttl="64"/>'
        f'<service name="{naam}" product="{prod}" version="{ver}" method="probed" conf="10"/></port>'
        for proto, pid, st, naam, prod, ver in poorten)
    return ('<?xml version="1.0" encoding="UTF-8"?><nmaprun scanner="nmap" args="nmap -sV">'
            f'<host starttime="1" endtime="2"><status state="{host_state}" reason="echo-reply"/>'
            f'<address addr="{IP}" addrtype="ipv4"/><ports>{p}</ports></host></nmaprun>')


@pytest.mark.parametrize("poort, naam, prod, ver, titel", [
    (5432, "postgresql", "PostgreSQL DB", "9.6.0 or later", "PostgreSQL blootgesteld op het netwerk"),
    (3306, "mysql", "MariaDB", "10.11.6", "MariaDB/MySQL blootgesteld op het netwerk"),
    (5985, "http", "Microsoft HTTPAPI httpd", "2.0", "WinRM onversleuteld (HTTP 5985) open"),
])
def test_open_tcp_geeft_bevinding(poort, naam, prod, ver, titel):
    f = findings.parse_findings(_xml([("tcp", poort, "open", naam, prod, ver)]))
    assert [x.title for x in f] == [titel]
    assert f[0].port == poort and f[0].proto == "tcp" and f[0].severity == "MIDDEL"
    assert f[0].evidence == f"poort {poort}/tcp open; dienst: {naam} {prod} {ver}"


@pytest.mark.parametrize("staat", ["closed", "filtered", "open|filtered", "unfiltered"])
def test_niet_open_geeft_niets(staat):
    assert findings.parse_findings(_xml([("tcp", 5432, staat, "postgresql", "PostgreSQL DB", "")])) == []


def test_udp_met_zelfde_nummer_geeft_niets():
    # Backlog K5: 3306/udp is geen MariaDB.
    assert findings.parse_findings(_xml([("udp", 3306, "open", "unknown", "", "")])) == []


def test_host_down_geeft_niets():
    assert findings.parse_findings(_xml([("tcp", 3306, "open", "mysql", "MariaDB", "")], "down")) == []


def test_andere_open_poort_geeft_niets():
    assert findings.parse_findings(_xml([("tcp", 22, "open", "ssh", "OpenSSH", "9.6p1")])) == []
