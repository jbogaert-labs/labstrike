#!/usr/bin/env python3
# =============================================================================
# tests/data/maak_verkeer_pcap.py  -  Maakt tests/data/verkeer.pcap (testvangst)
# =============================================================================
# WAT:   Synthetisch verkeer met precies één voorbeeld per detectieregel van
#        wireshark/pentest.lua, tussen demo-adressen (10.20.30.0/24, zie docs/demo.md).
#        Geen echte hosts, geen echte wachtwoorden ("demo"-waarden).
# WAAROM: tests/test_infra_verkeer.py laat de plugin via tshark op deze vangst los en
#        controleert dat elke regel afgaat (en de backend de uitvoer goed leest).
# GEBRUIK: pip install scapy && python tests/data/maak_verkeer_pcap.py
# =============================================================================
from __future__ import annotations

import struct
from pathlib import Path

from scapy.all import (ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, ICMPv6ND_RA, IP, IPv6, TCP, UDP, Ether,
                       Raw, wrpcap)
from scapy.layers.hsrp import HSRP
from scapy.layers.netbios import NBNSHeader, NBNSQueryRequest
from scapy.layers.tls.handshake import TLSServerHello
from scapy.layers.tls.record import TLS

UIT = Path(__file__).with_name("verkeer.pcap")
CLIENT, SERVER, SERVER2 = "10.20.30.50", "10.20.30.10", "10.20.30.11"
MAC_C, MAC_S, MAC_X = "02:00:00:00:00:50", "02:00:00:00:00:10", "02:00:00:00:00:99"

_seq = {"n": 1000}


def tcp(src, dst, sport, dport, data: bytes, mac_src=MAC_C, mac_dst=MAC_S):
    _seq["n"] += 1000
    return Ether(src=mac_src, dst=mac_dst) / IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, flags="PA", seq=_seq["n"], ack=1) / Raw(data)


def naar(dport, data, sport=40000):
    return tcp(CLIENT, SERVER, sport, dport, data)


def van(sport, data, dport=40000):
    return tcp(SERVER, CLIENT, sport, dport, data, MAC_S, MAC_C)


def ldap_bind(wachtwoord: bytes) -> bytes:
    """LDAPMessage{ id 1, BindRequest{ v3, name 'cn=demo', simple wachtwoord } } (BER)."""
    naam = b"cn=demo"
    bind = b"\x02\x01\x03" + b"\x04" + bytes([len(naam)]) + naam + b"\x80" + bytes([len(wachtwoord)]) + wachtwoord
    bind = b"\x60" + bytes([len(bind)]) + bind
    msg = b"\x02\x01\x01" + bind
    return b"\x30" + bytes([len(msg)]) + msg


def snmp_get(community: bytes) -> bytes:
    """SNMPv2c GetRequest sysDescr.0 (BER)."""
    oid = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00"
    vb = b"\x30" + bytes([len(oid) + 2]) + oid + b"\x05\x00"
    vbl = b"\x30" + bytes([len(vb)]) + vb
    pdu = b"\x02\x01\x01\x02\x01\x00\x02\x01\x00" + vbl
    pdu = b"\xa0" + bytes([len(pdu)]) + pdu
    body = b"\x02\x01\x01" + b"\x04" + bytes([len(community)]) + community + pdu
    return b"\x30" + bytes([len(body)]) + body


def smb1_negotiate() -> bytes:
    smb = b"\xffSMB" + b"\x72" + b"\x00" * 4 + b"\x18" + b"\x53\xc8" + b"\x00" * 12 + b"\xff\xfe" + b"\x00" * 6
    smb += b"\x00" + b"\x0c\x00" + b"\x02NT LM 0.12\x00"
    return b"\x00" + struct.pack(">I", len(smb))[1:] + smb


def smb2_negotiate_rsp_zonder_signing() -> bytes:
    hdr = (b"\xfeSMB" + struct.pack("<H", 64) + b"\x00\x00" + b"\x00" * 4 + struct.pack("<H", 0)
           + struct.pack("<H", 1) + struct.pack("<I", 1) + b"\x00" * 4 + struct.pack("<Q", 0)
           + b"\x00" * 4 + b"\x00" * 4 + struct.pack("<Q", 0) + b"\x00" * 16)
    body = (struct.pack("<H", 65) + struct.pack("<H", 1) + struct.pack("<H", 0x0210) + b"\x00\x00"
            + b"\x11" * 16 + struct.pack("<I", 0) + struct.pack("<III", 65536, 65536, 65536)
            + b"\x00" * 16 + struct.pack("<HH", 0x80, 0) + b"\x00" * 4 + b"\x00")
    smb = hdr + body
    return b"\x00" + struct.pack(">I", len(smb))[1:] + smb


def pgsql_password() -> bytes:
    pw = b"demo\x00"
    return b"p" + struct.pack(">I", 4 + len(pw)) + pw


def dhcp_offer(server, mac):
    return (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src=server, dst="255.255.255.255")
            / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr="10.20.30.77", siaddr=server, chaddr=b"\x02" * 6)
            / DHCP(options=[("message-type", "offer"), ("server_id", server), "end"]))


def bouw() -> list:
    p = []
    p.append(naar(23, b"login: demo\r\n"))                                                   # telnet
    p.append(naar(21, b"USER demo\r\n"))
    p.append(naar(21, b"PASS demo\r\n"))                                                     # ftp
    p.append(naar(80, b"GET /beheer HTTP/1.1\r\nHost: demo.example\r\nAuthorization: Basic ZGVtbzpkZW1v\r\n\r\n"))
    body = b"gebruiker=demo&password=demo"
    p.append(naar(80, b"POST /login HTTP/1.1\r\nHost: demo.example\r\nContent-Type: application/x-www-form-urlencoded"
                  b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body, sport=40001))
    p.append(van(80, b"HTTP/1.1 200 OK\r\nSet-Cookie: sessie=demo\r\nContent-Length: 0\r\n\r\n", dport=40002))
    p.append(naar(110, b"USER demo\r\n"))                                                    # pop3
    p.append(naar(143, b"a1 LOGIN demo demo\r\n"))                                           # imap
    p.append(naar(25, b"AUTH PLAIN AGRlbW8AZGVtbw==\r\n"))                                   # smtp auth
    p.append(naar(25, b"MAIL FROM:<demo@demo.example>\r\n", sport=40003))
    p.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / UDP(sport=40010, dport=161)
             / Raw(snmp_get(b"public")))
    p.append(naar(389, ldap_bind(b"demo")))
    p.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=443, dport=40020, flags="PA")
             / TLS(version=0x0301, msg=[TLSServerHello(version=0x0301, cipher=0x0005)]))     # TLS1.0 + RC4
    p.append(naar(445, smb1_negotiate()))
    p.append(van(445, smb2_negotiate_rsp_zonder_signing(), dport=40030))
    p.append(Ether(src=MAC_C, dst="01:00:5e:00:00:fc") / IP(src=CLIENT, dst="224.0.0.252")
             / UDP(sport=50000, dport=5355) / DNS(qd=DNSQR(qname="fileserver")))             # llmnr
    p.append(Ether(src=MAC_C, dst="ff:ff:ff:ff:ff:ff") / IP(src=CLIENT, dst="10.20.30.255")
             / UDP(sport=137, dport=137) / NBNSHeader(NM_FLAGS=0x11) / NBNSQueryRequest(QUESTION_NAME="WPAD"))
    p.append(Ether(src=MAC_C, dst="01:00:5e:00:00:fb") / IP(src=CLIENT, dst="224.0.0.251")
             / UDP(sport=5353, dport=5353) / DNS(qd=DNSQR(qname="_http._tcp.local", qtype="PTR")))
    p.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / UDP(sport=40040, dport=53)
             / DNS(qd=DNSQR(qname="wpad.demo.example")))
    axfr = DNS(id=7, qr=1, aa=1, qd=DNSQR(qname="demo.example", qtype=252),
               an=DNSRR(rrname="demo.example", type="A", rdata="10.20.30.10"))
    raw = bytes(axfr)
    p.append(van(53, struct.pack(">H", len(raw)) + raw, dport=40041))                        # axfr (tcp)
    p.append(dhcp_offer(SERVER, MAC_S))
    p.append(dhcp_offer(SERVER2, MAC_X))                                                     # tweede dhcp
    p.append(Ether(src=MAC_S, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=SERVER, hwsrc=MAC_S, pdst=CLIENT))
    p.append(Ether(src=MAC_X, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=SERVER, hwsrc=MAC_X, pdst=CLIENT))
    p.append(Ether(src=MAC_S, dst="33:33:00:00:00:01") / IPv6(src="fe80::10", dst="ff02::1") / ICMPv6ND_RA())
    p.append(Ether(src=MAC_X, dst="33:33:00:00:00:01") / IPv6(src="fe80::99", dst="ff02::1") / ICMPv6ND_RA())
    p.append(Ether(src=MAC_S, dst="01:00:5e:00:00:02") / IP(src=SERVER, dst="224.0.0.2")
             / UDP(sport=1985, dport=1985) / HSRP(auth=b"cisco\x00\x00\x00"))
    p.append(naar(5432, pgsql_password()))
    p.append(van(5900, b"RFB 003.008\n", dport=40050))
    p.append(van(22, b"SSH-1.5-OpenSSH_demo\r\n", dport=40060))
    p.append(Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / UDP(sport=40070, dport=69)
             / Raw(b"\x00\x01config.txt\x00octet\x00"))                                        # tftp rrq
    p.append(Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / UDP(sport=40080, dport=514)
             / Raw(b"<13>Dec 18 12:00:00 demo test: hallo"))
    return p


if __name__ == "__main__":
    wrpcap(str(UIT), bouw())
    print(f"{UIT} geschreven")
