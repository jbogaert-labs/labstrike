# =============================================================================
# backend/infra_verkeer.py  -  Module Verkeer (Wireshark): passieve verkeersanalyse
# =============================================================================
# WAT:   Luistert een begrensde tijd mee met het verkeer van en naar Jonas' eigen hosts
#        en zoekt daarin met de Wireshark-plugin wireshark/pentest.lua naar:
#          - logins en wachtwoorden in klare tekst (Telnet, FTP, HTTP Basic, formulieren
#            via http, POP3/IMAP/SMTP, LDAP simple bind, PostgreSQL, SNMP-community,
#            HSRP/VRRP/OSPF/RIP);
#          - zwakke versleuteling (oude TLS/SSL, zwakke ciphers, NTLMv1, Kerberos-RC4,
#            SSH-1, SMBv1, SMB zonder signing, RDP zonder TLS/NLA);
#          - aanvalsoppervlak op het LAN (LLMNR, NBNS, WPAD, mDNS, meerdere DHCP-servers
#            of IPv6-routers, dubbele IP's in ARP, CDP/LLDP, AXFR, TFTP, syslog);
#          - 19-12: MQTT, Redis, SIP, Docker-API zonder TLS, SNMP SET, NTP mode 6/7,
#            UPnP/SSDP, NFS AUTH_SYS, anonieme FTP/NTLM, zwakke certificaten in de
#            handshake en DNS rechtstreeks naar buiten.
#        licht: VERKEER_DUUR_SEC vangen (standaard 60 s), enkel verkeer van/naar de doelen.
#        zwaar: VERKEER_DUUR_ZWAAR_SEC (standaard 10 min) en ook ARP/DHCP/ICMPv6 van het
#               hele segment (om een vreemde DHCP-server of router te zien).
# WAAROM: Jonas (18-12): "wireshark plugin met wireshark container en pentest scans
#        daarrond". Actieve scans zien niet wat er over de lijn gaat; een paar minuten
#        meeluisteren toont meteen welke diensten nog wachtwoorden in klare tekst sturen.
# VEILIG (niets hiervan is via config te verruimen):
#   - PASSIEF: dumpcap ontvangt enkel, er wordt geen enkel pakket verstuurd. tshark
#     draait met -n (geen DNS-opzoekingen).
#   - Scope: eigen allowlist VERKEER_ALLOWLIST (standaard leeg = niets), enkel privé-IP's,
#     nooit de AI-box of SCOPE_NEVER_TOUCH; het capture-filter bevat ENKEL die IP's.
#   - De vangst (kan wachtwoorden bevatten) bestaat enkel op de tmpfs van de
#     wiresharkcontainer en wordt na de analyse altijd gewist; ze komt nooit in de
#     orchestrator, de DB of results/. Uit de analyse bewaren we enkel check-id, host,
#     poort en de vaste uitleg van de plugin, nooit inhoud.
#   - Hosts buiten de allowlist (de tegenpartij van een gesprek, een vreemde DHCP-server)
#     komen zonder IP in het rapport.
#   - Elk commando komt vooraf in het actielogboek (scanner.voer_uit, streng); STOP-knop
#     en kill-switch doden dumpcap/tshark in de container.
# =============================================================================
from __future__ import annotations

import ipaddress
import re
import uuid

from . import hartslag
from . import infrakern as k
from . import scanner
from .config import config

PLUGIN = "/opt/pentest/pentest.lua"
MAX_HOSTS = 32
# PT-12 (security review 21-12): enkel de naam van een LOKALE netwerkkaart. Een Linux-
# interfacenaam heeft hooguit 15 tekens en nooit '@' of ':'. Vroeger kon het veld
# 'TCP@host:poort' bevatten: dan opent dumpcap een TCP-verbinding naar dat adres (remote
# capture), buiten de scope-poort, en leest het antwoord als capture-bestand.
_INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
_PLUGIN_VELDEN = ("pentest.check", "pentest.ernst", "pentest.host", "pentest.poort", "pentest.detail")
_AGGREGATOR = "|"
MAX_PROTOCOLLEN = 40

# Teksten per check-id (zelfde id's als wireshark/pentest.lua; een test bewaakt dat).
CATALOGUS = {
    "telnet-klaretekst": dict(t="Telnet-sessie in klare tekst", e="hoog", c="klaretekst",
        a="Zet Telnet uit en gebruik SSH (sleutels, geen wachtwoorden)."),
    "rsh-rlogin": dict(t="rsh/rlogin in gebruik", e="hoog", c="klaretekst",
        a="Verwijder rsh/rlogin (inetd/xinetd) en gebruik SSH."),
    "ftp-login-klaretekst": dict(t="FTP-wachtwoord in klare tekst", e="hoog", c="klaretekst",
        a="Vervang FTP door SFTP of FTPS (TLS verplicht) en wijzig het wachtwoord dat over de lijn ging."),
    "ftp-klaretekst": dict(t="FTP zonder TLS", e="middel", c="klaretekst",
        a="Gebruik SFTP of FTPS met verplichte TLS."),
    "http-basic-klaretekst": dict(t="HTTP Basic-login zonder TLS", e="hoog", c="klaretekst",
        a="Zet https (met doorsturen van http) voor deze dienst en wijzig het wachtwoord dat over de lijn ging."),
    "http-wachtwoord-klaretekst": dict(t="Wachtwoordformulier via http", e="hoog", c="klaretekst",
        a="Serveer de login enkel via https (Force SSL + HSTS) en wijzig het wachtwoord dat over de lijn ging."),
    "http-cookie-klaretekst": dict(t="Cookie gezet via http", e="laag", c="klaretekst",
        a="Serveer de site via https en zet cookies met Secure en HttpOnly."),
    "mail-login-klaretekst": dict(t="Mail-login in klare tekst", e="hoog", c="klaretekst",
        a="Verplicht TLS (IMAPS/POP3S/submission met STARTTLS-verplichting) en weiger logins zonder TLS."),
    "smtp-klaretekst": dict(t="SMTP zonder STARTTLS", e="laag", c="klaretekst",
        a="Bied STARTTLS aan en dwing het af tussen je eigen servers."),
    "snmp-v1v2c": dict(t="SNMP v1/v2c (community in klare tekst)", e="middel", c="klaretekst",
        a="Gebruik SNMPv3 met authPriv, of beperk v2c tot het beheer-VLAN met een sterke, read-only community."),
    "ldap-simple-bind": dict(t="LDAP simple bind zonder TLS", e="hoog", c="klaretekst",
        a="Gebruik LDAPS (636) of StartTLS en weiger simple binds zonder TLS."),
    "tls-oud-protocol": dict(t="Oude TLS/SSL-versie onderhandeld", e="middel", c="tls",
        a="Sta enkel TLS 1.2 en 1.3 toe."),
    "tls-zwakke-cipher": dict(t="Zwakke TLS-cipher onderhandeld", e="middel", c="tls",
        a="Sta enkel ECDHE met AES-GCM of CHACHA20 toe."),
    "smbv1": dict(t="SMBv1 in gebruik", e="middel", c="versleuteling",
        a="Schakel SMBv1 uit op server en clients (Samba: server min protocol = SMB2_10)."),
    "smb-signing-niet-vereist": dict(t="SMB-signing niet vereist", e="laag", c="versleuteling",
        a="Zet 'signing required' aan (Samba: server signing = mandatory) tegen NTLM-relay."),
    "ntlmv1": dict(t="NTLMv1-authenticatie", e="hoog", c="versleuteling",
        a="Weiger NTLMv1 (LmCompatibilityLevel 5 / ntlm auth = ntlmv2-only)."),
    "kerberos-rc4": dict(t="Kerberos met RC4 (etype 23)", e="laag", c="versleuteling",
        a="Zet AES-etypes aan voor accounts en services en schakel RC4 uit waar het kan."),
    "llmnr": dict(t="LLMNR actief", e="middel", c="naamresolutie",
        a="Schakel LLMNR uit (GPO 'Turn off multicast name resolution', systemd-resolved LLMNR=no)."),
    "nbns": dict(t="NetBIOS-naamopzoeking actief", e="middel", c="naamresolutie",
        a="Schakel NetBIOS over TCP/IP uit (of 'disable netbios = yes' in Samba)."),
    "mdns": dict(t="mDNS actief", e="info", c="naamresolutie",
        a="Uitschakelen op servers die geen mDNS nodig hebben (avahi-daemon, systemd-resolved MulticastDNS=no)."),
    "wpad": dict(t="WPAD-opzoeking", e="middel", c="naamresolutie",
        a="Zet 'automatisch proxy detecteren' uit of registreer zelf een wpad-record/-blokkade in DNS."),
    "dns-axfr": dict(t="DNS-zoneoverdracht (AXFR) toegestaan", e="hoog", c="netwerk",
        a="Sta zoneoverdracht enkel toe naar de secundaire DNS-servers (allow-transfer/TSIG)."),
    "dhcp-meerdere-servers": dict(t="Meer dan één DHCP-server", e="hoog", c="netwerk",
        a="Zoek de onbekende DHCP-server en zet DHCP snooping aan op de switch."),
    "arp-dubbel-ip": dict(t="IP-adres met meerdere MAC-adressen (ARP)", e="hoog", c="netwerk",
        a="Controleer op ARP-spoofing of een IP-conflict; zet Dynamic ARP Inspection aan waar mogelijk."),
    "ipv6-ra": dict(t="IPv6 Router Advertisement", e="info", c="netwerk",
        a="Gebruik je geen IPv6: zet het uit of blokkeer RA's met RA Guard; anders: alleen van je eigen router."),
    "ipv6-ra-meerdere": dict(t="Meer dan één IPv6-router kondigt zich aan", e="middel", c="netwerk",
        a="Zoek de onbekende router en zet RA Guard aan op de switch."),
    "cdp-lldp": dict(t="CDP/LLDP lekt netwerkinfo", e="laag", c="netwerk",
        a="Zet CDP/LLDP uit op poorten naar eindtoestellen en servers."),
    "routing-auth-klaretekst": dict(t="Routerprotocol met wachtwoord in klare tekst", e="middel", c="netwerk",
        a="Gebruik MD5/SHA-authenticatie (of geen redundantieprotocol op dit segment) en een eigen sleutel."),
    "db-wachtwoord-klaretekst": dict(t="Databasewachtwoord in klare tekst", e="hoog", c="klaretekst",
        a="Verplicht TLS (hostssl in pg_hba.conf) en scram-sha-256 i.p.v. password; wijzig het wachtwoord."),
    "db-zonder-tls": dict(t="Databaseverkeer zonder TLS", e="middel", c="klaretekst",
        a="Verplicht TLS voor clients (require_secure_transport / hostssl)."),
    "vnc-klaretekst": dict(t="VNC zonder tunnel", e="middel", c="klaretekst",
        a="Open VNC enkel via een SSH-tunnel of VPN en bind het op localhost."),
    "rdp-standaard-beveiliging": dict(t="RDP zonder TLS/NLA", e="middel", c="versleuteling",
        a="Verplicht NLA en TLS voor RDP."),
    "ssh-v1": dict(t="SSH protocol 1", e="hoog", c="versleuteling",
        a="Sta enkel SSH protocol 2 toe en werk de SSH-server bij."),
    "tftp": dict(t="TFTP in gebruik", e="laag", c="klaretekst",
        a="Beperk TFTP tot het provisioning-VLAN en zet het uit als het niet nodig is."),
    "syslog-klaretekst": dict(t="Syslog over UDP in klare tekst", e="info", c="klaretekst",
        a="Stuur logs via TLS (RFC 5425) of over een apart beheer-VLAN."),
    # 19-12: extra regels (Jonas: "nog extra pentest scans")
    "ftp-anoniem": dict(t="Anonieme FTP-login", e="laag", c="klaretekst",
        a="Zet anonieme FTP uit, tenzij de server bewust publieke bestanden aanbiedt (dan enkel lezen)."),
    "dns-extern": dict(t="DNS rechtstreeks naar een publieke resolver", e="laag", c="naamresolutie",
        a="Laat hosts enkel je eigen resolver gebruiken en blokkeer uitgaand verkeer op poort 53 naar buiten."),
    "tls-cert-zwak": dict(t="Zwak TLS-certificaat in de handshake", e="middel", c="tls",
        a="Vervang het certificaat door één met RSA 2048+ of ECDSA en een SHA-256-handtekening."),
    "snmp-schrijven": dict(t="SNMP SET in klare tekst", e="hoog", c="klaretekst",
        a="Zet schrijftoegang (rw-community) uit of gebruik SNMPv3 met authPriv voor beheer."),
    "ntp-beheer": dict(t="NTP beantwoordt beheerqueries (mode 6/7)", e="middel", c="netwerk",
        a="Zet 'restrict default noquery' (ntpd) of gebruik chrony; mode 6/7 is bruikbaar voor amplificatie."),
    "ssdp": dict(t="UPnP/SSDP actief", e="laag", c="netwerk",
        a="Zet UPnP uit op servers en op de router (automatisch poorten openzetten)."),
    "ntlm-anoniem": dict(t="Anonieme NTLM-sessie", e="middel", c="versleuteling",
        a="Weiger anonieme sessies (RestrictAnonymous / 'restrict anonymous = 2' in Samba)."),
    "sip-klaretekst": dict(t="SIP zonder TLS", e="middel", c="klaretekst",
        a="Gebruik SIP over TLS (5061) en SRTP; beperk SIP tot het VoIP-VLAN."),
    "mqtt-login-klaretekst": dict(t="MQTT-wachtwoord in klare tekst", e="hoog", c="klaretekst",
        a="Gebruik MQTT over TLS (8883), sluit poort 1883 en wijzig het wachtwoord dat over de lijn ging."),
    "mqtt-klaretekst": dict(t="MQTT zonder TLS", e="middel", c="klaretekst",
        a="Gebruik MQTT over TLS (8883) en ACL's per client."),
    "redis-klaretekst": dict(t="Redis zonder TLS", e="middel", c="klaretekst",
        a="Bind Redis op localhost of een beheernet, zet TLS aan (tls-port) en gebruik ACL-gebruikers."),
    "docker-api-klaretekst": dict(t="Docker-API via http (zonder TLS)", e="hoog", c="beheer",
        a="Sluit poort 2375; gebruik de Unix-socket, SSH (docker -H ssh://) of TLS met clientcertificaten (2376)."),
    "nfs-auth-sys": dict(t="NFS met AUTH_SYS (geen Kerberos)", e="laag", c="beheer",
        a="Exporteer enkel naar vaste IP's met root_squash, of gebruik sec=krb5p."),
}


# =============================================================================
# 1) Invoer en scope
# =============================================================================
def valideer(ruw: dict) -> tuple[dict, list[str]]:
    hosts = k.ip_lijst(ruw.get("hosts", ""), config.VERKEER_ALLOWLIST, maximum=MAX_HOSTS)
    if not hosts:
        raise k.InfraError("geef minstens één IP op")
    iface = (ruw.get("interface") or "").strip() or config.VERKEER_INTERFACE
    if not _INTERFACE.fullmatch(iface):
        raise k.InfraError("interface: letters, cijfers en . _ : @ - (max 32 tekens)")
    return {"hosts": hosts, "interface": iface}, hosts


def capture_filter(hosts: list[str], zwaar: bool) -> str:
    """BPF-filter: enkel verkeer van/naar de (gevalideerde) doelen. Zwaar: ook ARP,
    DHCP en ICMPv6 van het segment (vreemde DHCP-server/router, ARP-spoofing).
    De hosts zijn hier al door controleer_ip gegaan: enkel IP-adressen, geen tekst
    die het filter kan uitbreiden."""
    deel = " or ".join(f"host {ipaddress.ip_address(h)}" for h in hosts)
    if zwaar:
        return f"({deel}) or arp or udp port 67 or udp port 68 or icmp6"
    return deel


# =============================================================================
# 2) Commando's (argv-lijsten, nooit een shell)
# =============================================================================
def cmd_vang(iface: str, bpf: str, pad: str, duur: int) -> list[str]:
    """dumpcap: passief, begrensd in tijd, pakketten, bestandsgrootte en snaplen."""
    return ["timeout", str(duur + 30), "dumpcap", "-q", "-i", iface, "-f", bpf,
            "-s", str(config.VERKEER_SNAPLEN), "-a", f"duration:{duur}",
            "-a", f"filesize:{config.VERKEER_MAX_MB * 1024}", "-c", str(config.VERKEER_MAX_PAKKETTEN),
            "-w", pad]


def cmd_plugin(pad: str) -> list[str]:
    velden = [x for v in _PLUGIN_VELDEN for x in ("-e", v)]
    return ["timeout", "600", "tshark", "-n", "-X", f"lua_script:{PLUGIN}", "-r", pad, "-Y", "pentest",
            "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", f"aggregator={_AGGREGATOR}",
            *velden]


def cmd_protocollen(pad: str) -> list[str]:
    return ["timeout", "600", "tshark", "-n", "-r", pad, "-q", "-z", "io,phs"]


# =============================================================================
# 3) Parsers
# =============================================================================
def parse_plugin(uitvoer: str) -> list[dict]:
    """tshark-velden van de plugin -> één dict per treffer (een pakket kan er meer
    hebben: de velden zijn dan met '|' samengevoegd, in dezelfde volgorde)."""
    uit = []
    for regel in (uitvoer or "").splitlines():
        kolommen = regel.split("\t")
        if len(kolommen) < len(_PLUGIN_VELDEN):
            continue
        lijsten = [c.split(_AGGREGATOR) for c in kolommen[:len(_PLUGIN_VELDEN)]]
        for i, check in enumerate(lijsten[0]):
            def deel(j):
                return lijsten[j][i] if i < len(lijsten[j]) else ""
            poort = deel(3)
            uit.append({"check": check.strip(), "ernst": deel(1).strip(), "host": deel(2).strip(),
                        "poort": int(poort) if poort.isdigit() else 0, "detail": deel(4).strip()[:200]})
    return uit


_PHS = re.compile(r"^(\s*)([A-Za-z0-9_.\-]+)\s+frames:(\d+)\s+bytes:(\d+)")


def parse_protocollen(uitvoer: str) -> list[list[str]]:
    """'tshark -z io,phs' -> rijen [protocol (ingesprongen), pakketten, bytes]."""
    rijen = []
    for regel in (uitvoer or "").splitlines():
        m = _PHS.match(regel)
        if m:
            diepte = len(m.group(1)) // 2
            rijen.append([("› " * diepte) + m.group(2), m.group(3), m.group(4)])
    return rijen[:MAX_PROTOCOLLEN]


def _toon_host(host: str) -> str:
    """Het adres als het binnen de scope van de module valt (of link-local is, zoals
    een IPv6-router), anders leeg: hosts buiten de allowlist komen niet in het rapport."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if ip.is_link_local:
        return str(ip)
    try:
        return k.controleer_ip(str(ip), config.VERKEER_ALLOWLIST)
    except k.ScopeFout:
        return ""


def verwerk(r: k.Run, treffers: list[dict]) -> None:
    """Treffers samenvatten per (check, host, poort) en als bevinding registreren.
    Onbekende check-id's (bv. een nieuwere plugin) gaan naar de notities."""
    groepen: dict[tuple, dict] = {}
    onbekend = set()
    for t in treffers:
        if t["check"] not in CATALOGUS:
            onbekend.add(t["check"][:40])
            continue
        host = _toon_host(t["host"])
        sleutel = (t["check"], host, t["poort"])
        g = groepen.setdefault(sleutel, {"n": 0, "detail": t["detail"], "ernst": None, "buiten": not host})
        g["n"] += 1
        ernst = t["ernst"] if t["ernst"] in k.ERNSTEN else None
        if ernst and (g["ernst"] is None or k.ERNSTEN.index(ernst) < k.ERNSTEN.index(g["ernst"])):
            g["ernst"] = ernst
    for (check, host, poort), g in sorted(groepen.items()):
        # Eén f-string per vorm (geen zinnen aan elkaar plakken): zo vertaalt i18n.reden()
        # de hele zin, en de vaste uitleg van de plugin erin (docs/vertalen.md, ronde 4).
        d, n = g["detail"], g["n"]
        if poort and g["buiten"]:
            detail = f"poort {poort}: {d} ({n} pakketten, host buiten scope)"
        elif poort:
            detail = f"poort {poort}: {d} ({n} pakketten)"
        elif g["buiten"]:
            detail = f"{d} ({n} pakketten, host buiten scope)"
        else:
            detail = f"{d} ({n} pakketten)"
        r.vind(check, host, f"poort {poort}" if poort else "", detail, ernst=g["ernst"])
    if onbekend:
        r.notities.append(f"Onbekende plugin-checks overgeslagen: {', '.join(sorted(onbekend))}")


# =============================================================================
# 4) De run
# =============================================================================
def _wis(container: str, pad: str) -> None:
    try:
        scanner._docker().containers.get(container).exec_run(cmd=["rm", "-f", pad])
    except Exception:
        pass


def _exec(container: str, argv: list[str], doel: str, stop) -> tuple[int, str]:
    try:
        return scanner.voer_uit(container, argv, doel=doel, stop=stop)
    except scanner.ScannerGestopt as e:
        raise k.Gestopt(str(e))
    except scanner.ScannerFout as e:
        raise k.Mislukt(str(e))


def checks(r: k.Run) -> None:
    d = r.doel
    container = config.VERKEER_CONTAINER
    hosts = [k.controleer_ip(h, r.mod.allowlist()) for h in d["hosts"]]   # scope opnieuw, vlak voor de vangst
    stop = r.net._stop
    if stand := stop():
        raise k.Gestopt(hartslag.stop_reden(stand))
    status = scanner.container_status(container)
    if status != "running":
        raise k.Mislukt(f"wiresharkcontainer {container} draait niet ({status})")
    duur = config.VERKEER_DUUR_ZWAAR_SEC if r.zwaar else config.VERKEER_DUUR_SEC
    pad = f"/tmp/verkeer-{uuid.uuid4().hex}.pcapng"
    doelnaam = ",".join(hosts)[:200]
    try:
        code, _ = _exec(container, cmd_vang(d["interface"], capture_filter(hosts, r.zwaar), pad, duur),
                        doelnaam, stop)
        if code not in (0, 124):   # 124 = 'timeout' greep in; de vangst tot dan is bruikbaar
            raise k.Mislukt(f"dumpcap stopte met exit {code} (interface of capture-rechten?)")
        code, uitvoer = _exec(container, cmd_plugin(pad), doelnaam, stop)
        if code != 0:
            raise k.Mislukt(f"tshark met de plugin stopte met exit {code}")
        treffers = parse_plugin(uitvoer)
        _, phs = _exec(container, cmd_protocollen(pad), doelnaam, stop)
    finally:
        _wis(container, pad)   # de vangst kan wachtwoorden bevatten: altijd weg
    verwerk(r, treffers)
    rijen = parse_protocollen(phs)
    totaal = rijen[0][1] if rijen else "0"
    r.waarnemingen["tabel"] = {"titel": "Verkeer per protocol", "kop": ["Protocol", "Pakketten", "Bytes"],
                               "rijen": rijen}
    r.notities.append(f"{duur} s geluisterd op {d['interface']}: {totaal} pakketten van/naar {len(hosts)} host(s).")
    if not rijen:
        r.notities.append("Geen verkeer gezien. Op een switch zie je enkel verkeer van en naar deze box "
                          "en broadcasts; gebruik een mirror-/SPAN-poort voor het verkeer tussen andere hosts.")


MODULE = k.registreer(k.Module(
    slug="verkeer",
    naam="Verkeer (Wireshark)",
    beschrijving="Luistert passief mee en zoekt wachtwoorden in klare tekst, zwakke versleuteling en LAN-risico's.",
    allowlist=lambda: config.VERKEER_ALLOWLIST,
    velden=[
        k.Veld("hosts", "IP's om mee te luisteren (max 32)", "tekst", True,
               "Enkel verkeer van en naar deze hosts wordt gevangen (capture-filter).", "10.0.20.10 10.0.20.11"),
        k.Veld("interface", "Netwerkinterface (leeg = standaard uit de config)", "tekst", False,
               "Interface van de box, bv. de mirror-/SPAN-poort.", "eth1"),
    ],
    catalogus=CATALOGUS,
    valideer=valideer,
    checks=checks,
    licht_uitleg="Luistert passief mee (standaard 60 s) met het verkeer van en naar de doelen en ontleedt het met de Wireshark-plugin; er wordt niets verstuurd.",
    zwaar_uitleg="+ langer luisteren (standaard 10 min) en ook ARP/DHCP/ICMPv6 van het hele segment (vreemde DHCP-server of router).",
))
