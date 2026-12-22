# =============================================================================
# backend/infra_ssh.py  -  Module SSH/hosts
# =============================================================================
# WAT:   Controleert Jonas' eigen Linux-hosts:
#          netwerk (zonder login):
#            - SSH-banner -> OpenSSH-versie (CPE, regreSSHion-bereik, heel oud);
#            - SSH_MSG_KEXINIT (die stuurt elke server vóór de login) -> zwakke kex-,
#              hostkey-, cipher- en MAC-algoritmes, Terrapin-gevoeligheid;
#            - open poorten per host (licht: korte lijst, zwaar: ruimer) met
#              gevaarlijke diensten (telnet, ftp, rpcbind, SMB, RDP, VNC, Redis, ...);
#            - zwaar: Redis/memcached zonder wachtwoord (enkel PING / version);
#          host-inventaris (scripts/host-inventaris.py, door Jonas op de host gedraaid
#          en geplakt): effectieve sshd-config (sshd -T: rootlogin, wachtwoordlogin,
#          lege wachtwoorden, X11, MaxAuthTries, algoritmes), sudo-regels met
#          NOPASSWD, luisterende poorten op alle interfaces, automatische updates.
# WAAROM: Jonas' voorstel 1 (13-12). Inloggen met geraden wachtwoorden doen we
#        bewust NIET: of wachtwoordlogin aan staat lees je betrouwbaar uit sshd -T.
# VEILIG: de SSH-verbinding stopt na het lezen van KEXINIT (geen sleuteluitwisseling,
#        geen login). De inventaris bevat geen geheimen (geen hashes, geen keys).
# =============================================================================
from __future__ import annotations

import json
import re
import struct

from . import infrakern as k
from .config import config

# Logreview 13-12: 10050 (Zabbix-agent) erbij in licht; 10051 (Zabbix-server/proxy) en
# 2586 (veelgebruikte poort van een zelf-gehoste ntfy) in zwaar.
LICHT_POORTEN = [21, 22, 23, 25, 80, 111, 139, 443, 445, 2049, 3389, 5900, 6379, 8080, 10050, 11211]
ZWARE_EXTRA = [53, 110, 135, 143, 161, 389, 512, 513, 514, 873, 993, 995, 1433, 1521, 2375, 2586, 3000, 3306,
               5000, 5432, 5601, 5985, 6000, 8000, 8006, 8443, 8888, 9000, 9090, 9200, 10000, 10051, 27017]
GEVAARLIJK = {21: "FTP", 23: "telnet", 111: "rpcbind", 139: "NetBIOS", 445: "SMB", 512: "rexec", 513: "rlogin",
              514: "rsh", 2049: "NFS", 3389: "RDP", 5900: "VNC", 6000: "X11", 6379: "Redis", 11211: "memcached"}
ZWAK = {
    "kex": ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
            "gss-group1-sha1-", "gss-gex-sha1-"),
    "hostkey": ("ssh-dss", "ssh-rsa"),
    "cipher": ("3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "arcfour",
               "rijndael-cbc@lysator.liu.se"),
    "mac": ("hmac-md5", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com", "hmac-md5-etm@openssh.com",
            "hmac-md5-96-etm@openssh.com", "umac-64-etm@openssh.com", "hmac-sha1"),
}

CATALOGUS = {
    "ssh-versie-oud": dict(t="Zeer oude OpenSSH-versie", e="hoog", c="versie",
        a="Update OpenSSH (apt upgrade openssh-server); versies vóór 7.4 krijgen nergens nog fixes."),
    # Aanvulling 3 (13-12): enkel de banner -> INFO (distro's backporten de fix zonder het
    # versienummer te verhogen; .112.167 bleek zo'n vals positief).
    "ssh-regresshion": dict(t="OpenSSH-versie in het bereik van regreSSHion (CVE-2024-6387), enkel volgens de banner",
        e="info", c="versie",
        a="Controleer of je distributie de fix heeft (Debian 12: 1:9.2p1-2+deb12u3, Ubuntu 22.04: 1:8.9p1-3ubuntu0.10) "
          "of zet LoginGraceTime 0 als tijdelijke maatregel.", r="CVE-2024-6387"),
    "ssh-zwakke-kex": dict(t="Zwakke sleuteluitwisseling aangeboden", e="middel", c="ssh",
        a="KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group16-sha512 in sshd_config."),
    "ssh-zwakke-hostkey": dict(t="Zwak hostkey-algoritme aangeboden", e="laag", c="ssh",
        a="HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256 (ssh-rsa = SHA-1-handtekening, ssh-dss = DSA)."),
    "ssh-zwakke-cipher": dict(t="Zwakke SSH-cipher aangeboden", e="middel", c="ssh",
        a="Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr."),
    "ssh-zwakke-mac": dict(t="Zwakke SSH-MAC aangeboden", e="laag", c="ssh",
        a="MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com."),
    "ssh-terrapin": dict(t="Gevoelig voor Terrapin (CVE-2023-48795)", e="middel", c="ssh",
        a="Update OpenSSH naar 9.6+ (strict kex) of schakel chacha20-poly1305 en *-etm-MAC's met CBC uit.",
        r="CVE-2023-48795"),
    "dienst-gevaarlijk": dict(t="Gevaarlijke dienst bereikbaar", e="hoog", c="netwerk",
        a="Zet deze dienst uit of beperk ze in de firewall tot de hosts die ze echt nodig hebben."),
    "dienst-onbekend": dict(t="Open poort met een andere dienst dan verwacht", e="info", c="netwerk",
        a="Controleer welke dienst hier luistert (ss -ltnp op de host) en of die open hoort te staan."),
    "zabbix-agent-open": dict(t="Zabbix-agent beantwoordt verzoeken van een andere host dan de Zabbix-server",
        e="middel", c="netwerk",
        a="Zet in zabbix_agentd.conf Server= (en ServerActive=) enkel op het IP van je Zabbix-server/proxy, "
          "laat EnableRemoteCommands/AllowKey=system.run uit en beperk 10050 in de firewall tot die server."),
    "dienst-zonder-auth": dict(t="Dienst antwoordt zonder wachtwoord", e="kritiek", c="netwerk",
        a="Redis: requirepass/ACL + bind op 127.0.0.1; memcached: -l 127.0.0.1 en geen UDP."),
    "root-login": dict(t="SSH laat root inloggen met een wachtwoord", e="hoog", c="ssh",
        a="PermitRootLogin prohibit-password (of no) in sshd_config; beheer via een eigen gebruiker + sudo.",
        r="CIS Linux 5.2"),
    "wachtwoordlogin": dict(t="SSH-wachtwoordlogin staat aan", e="middel", c="ssh",
        a="PasswordAuthentication no en KbdInteractiveAuthentication no; enkel sleutels (liefst met een passphrase).",
        r="CIS Linux 5.2"),
    "lege-wachtwoorden": dict(t="SSH aanvaardt lege wachtwoorden", e="kritiek", c="ssh",
        a="PermitEmptyPasswords no."),
    "x11-forwarding": dict(t="X11Forwarding staat aan", e="laag", c="ssh", a="X11Forwarding no (tenzij echt nodig)."),
    "maxauthtries": dict(t="MaxAuthTries is hoog", e="laag", c="ssh", a="MaxAuthTries 3 of 4."),
    "sudo-nopasswd": dict(t="sudo zonder wachtwoord voor alles", e="middel", c="host",
        a="Vermijd 'NOPASSWD: ALL'; beperk NOPASSWD tot specifieke commando's (of laat het weg)."),
    "luistert-overal": dict(t="Dienst luistert op alle interfaces", e="info", c="netwerk",
        a="Bind diensten die enkel lokaal nodig zijn op 127.0.0.1 (of het juiste interne IP)."),
    "geen-auto-updates": dict(t="Geen automatische beveiligingsupdates", e="laag", c="host",
        a="apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades (of een eigen patchritme)."),
}


# --- invoer ------------------------------------------------------------------
def valideer(ruw: dict) -> tuple[dict, list[str]]:
    hosts = k.ip_lijst(ruw.get("hosts", ""), config.SSH_ALLOWLIST, maximum=64)
    if not hosts:
        raise k.InfraError("geef minstens één host op")
    poorten = k.poortlijst(ruw.get("ssh_poort", "")) or [22]
    if len(poorten) != 1:
        raise k.InfraError("geef één SSH-poort op")
    inventaris = []
    tekst = (ruw.get("inventaris") or "").strip()
    if tekst:
        inventaris = lees_inventaris(tekst, hosts)
    return {"hosts": hosts, "ssh_poort": poorten[0], "inventaris": inventaris}, hosts


def lees_inventaris(tekst: str, hosts: list[str]) -> list[dict]:
    """Uitvoer van scripts/host-inventaris.py: één JSON-object per host, of een lijst.
    Enkel bekende velden; het IP moet een van de opgegeven hosts zijn."""
    try:
        data = json.loads(tekst)
    except ValueError:
        raise k.InfraError("inventaris: geen geldige JSON")
    data = data if isinstance(data, list) else [data]
    if len(data) > 64:
        raise k.InfraError(f"inventaris: te veel onderdelen ({len(data)}, hoogstens 64)")
    uit = []
    for d in data:
        if not isinstance(d, dict):
            continue
        ip = str(d.get("ip") or "")
        if ip not in hosts:
            raise k.InfraError(f"inventaris: host {ip[:40]!r} staat niet bij de hosts van dit doel")
        sshd = {str(a).lower(): str(b)[:400] for a, b in (d.get("sshd") or {}).items()} if isinstance(d.get("sshd"), dict) else {}
        uit.append({"ip": ip, "sshd": sshd,
                    "sudo_nopasswd": [str(x)[:120] for x in d.get("sudo_nopasswd") or [] if isinstance(x, str)][:50],
                    "luistert": [str(x)[:60] for x in d.get("luistert") or [] if isinstance(x, str)][:200],
                    "auto_updates": d.get("auto_updates") if isinstance(d.get("auto_updates"), bool) else None})
    return uit


# --- SSH-protocol: banner + KEXINIT ------------------------------------------
def parse_kexinit(pakket: bytes) -> dict | None:
    """Binary packet (zonder MAC, nog onversleuteld) -> algoritmelijsten."""
    if len(pakket) < 6:
        return None
    lengte, pad = struct.unpack(">IB", pakket[:5])
    payload = pakket[5:4 + lengte - pad]
    if not payload or payload[0] != 20:   # SSH_MSG_KEXINIT
        return None
    i = 1 + 16   # cookie
    lijsten = []
    for _ in range(10):
        if i + 4 > len(payload):
            return None
        n = struct.unpack(">I", payload[i:i + 4])[0]
        lijsten.append(payload[i + 4:i + 4 + n].decode("ascii", "replace").split(",") if n else [])
        i += 4 + n
    return {"kex": lijsten[0], "hostkey": lijsten[1], "cipher": sorted(set(lijsten[2]) | set(lijsten[3])),
            "mac": sorted(set(lijsten[4]) | set(lijsten[5]))}


def ssh_handshake(net: k.Net, host: str, poort: int) -> dict:
    """Banner lezen, eigen banner sturen, KEXINIT van de server lezen, verbreken."""
    s = net.verbind(host, poort)
    if s is None:
        return {"fout": "poort dicht"}
    try:
        data = b""
        while b"\n" not in data and len(data) < 4096:
            stuk = s.recv(256)
            if not stuk:
                break
            data += stuk
        regel, _, rest = data.partition(b"\n")
        banner = regel.strip().decode("ascii", "replace")[:200]
        if not banner.startswith("SSH-"):
            return {"fout": "geen SSH-banner"}
        s.sendall(b"SSH-2.0-pentest-orchestrator-audit\r\n")
        while len(rest) < 5:
            stuk = s.recv(4096)
            if not stuk:
                break
            rest += stuk
        if len(rest) >= 4:
            nodig = 4 + struct.unpack(">I", rest[:4])[0]
            while len(rest) < min(nodig, 65536):
                stuk = s.recv(4096)
                if not stuk:
                    break
                rest += stuk
        return {"banner": banner, "algoritmes": parse_kexinit(rest)}
    except OSError as e:
        return {"fout": type(e).__name__}
    finally:
        s.close()


def openssh_versie(banner: str) -> tuple[str, str] | None:
    """'SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3' -> ('9.2', 'p1')."""
    m = re.search(r"OpenSSH_(\d+\.\d+)(p\d+)?", banner or "")
    return (m.group(1), m.group(2) or "") if m else None


def _vt(v: str) -> tuple[int, int]:
    a, b = v.split(".")[:2]
    return int(a), int(b)


def beoordeel_ssh(r: k.Run, host: str, hs: dict) -> None:
    v = openssh_versie(hs.get("banner", ""))
    if v:
        versie, patch = v
        r.software_toevoegen("openssh", versie + patch,
                             f"cpe:2.3:a:openbsd:openssh:{versie}:{patch or '-'}:*:*:*:*:*:*", f"{host} banner")
        if _vt(versie) < (7, 4):
            r.vind("ssh-versie-oud", host, "openssh", f"OpenSSH {versie}{patch}")
        elif (8, 5) <= _vt(versie) < (9, 8):
            r.vind("ssh-regresshion", host, "openssh", f"OpenSSH {versie}{patch} (banner; distro-backports mogelijk)")
    alg = hs.get("algoritmes")
    if not alg:
        if hs.get("banner"):
            r.notities.append(f"{host}: SSH-algoritmes niet te lezen")
        return
    for soort, check in (("kex", "ssh-zwakke-kex"), ("hostkey", "ssh-zwakke-hostkey"),
                         ("cipher", "ssh-zwakke-cipher"), ("mac", "ssh-zwakke-mac")):
        zwak = [a for a in alg[soort] if a in ZWAK[soort] or any(a.startswith(z) for z in ZWAK[soort] if z.endswith("-"))
                or (soort == "cipher" and a.startswith("arcfour"))]
        if zwak:
            r.vind(check, host, soort, ", ".join(zwak)[:200])
    chacha = "chacha20-poly1305@openssh.com" in alg["cipher"]
    etm_cbc = any(m.endswith("-etm@openssh.com") for m in alg["mac"]) and any(c.endswith("-cbc") for c in alg["cipher"])
    if (chacha or etm_cbc) and "kex-strict-s-v00@openssh.com" not in alg["kex"]:
        r.vind("ssh-terrapin", host, "kex", "chacha20-poly1305 of etm+CBC zonder strict kex")


# --- poorten + diensten ------------------------------------------------------
def check_poorten(r: k.Run, host: str) -> list[int]:
    lijst = LICHT_POORTEN + (ZWARE_EXTRA if r.zwaar else [])
    open_ = [p for p in lijst if r.net.tcp_open(host, p, timeout=min(2, r.net.timeout))]
    for p in open_:
        if p in GEVAARLIJK:
            # Security-bundel 13-12 ronde 2: 3389 werd blind als RDP gemeld, terwijl het hier
            # de Authentik-LDAP-outpost was. Voor poorten met een betrouwbare, onschuldige
            # herkenning (zie DIENST_PROBES) eerst bevestigen; anders enkel 'onbekende dienst'.
            if p in DIENST_PROBES and not _bevestig_dienst(r, host, p):
                r.vind("dienst-onbekend", host, str(p),
                       f"poort {p} open, maar geen {GEVAARLIJK[p]}-antwoord (andere dienst?)")
                continue
            r.vind("dienst-gevaarlijk", host, str(p), f"{GEVAARLIJK[p]} op poort {p}",
                   ernst="middel" if p in (139, 445, 2049, 111) else None)
    if 10050 in open_:
        check_zabbix_agent(r, host)
    if r.zwaar:
        if 6379 in open_:
            antw = _vraag(r, host, 6379, b"PING\r\n")
            if antw.startswith(b"+PONG"):
                r.vind("dienst-zonder-auth", host, "6379", "Redis antwoordt op PING zonder AUTH")
        if 11211 in open_:
            antw = _vraag(r, host, 11211, b"version\r\n")
            if antw.startswith(b"VERSION"):
                r.vind("dienst-zonder-auth", host, "11211", "memcached antwoordt zonder authenticatie")
    return open_


# Zabbix-agent (logreview 13-12): één passief verzoek om het item 'agent.version'
# (read-only, voert niets uit). Een goed ingestelde agent (Server=) sluit de verbinding
# zonder antwoord voor elke andere host dan de Zabbix-server. Protocol: "ZBXD\x01" +
# lengte (8 bytes, little-endian) + de itemnaam.
_ZBX_ITEM = b"agent.version"
_ZBX_VERZOEK = b"ZBXD\x01" + struct.pack("<Q", len(_ZBX_ITEM)) + _ZBX_ITEM


def check_zabbix_agent(r: k.Run, host: str) -> None:
    antw = _vraag(r, host, 10050, _ZBX_VERZOEK)
    if not antw.startswith(b"ZBXD"):
        r.notities.append(f"{host}: Zabbix-agent op 10050 weigert de orchestrator (Server=-lijst werkt).")
        return
    data = antw[13:].decode("ascii", "replace").strip()
    versie = data if re.fullmatch(r"\d+\.\d+\.\d+", data) else ""
    r.vind("zabbix-agent-open", host, "10050", f"agent.version -> {versie or 'antwoord'}")
    if versie:
        r.software_toevoegen("Zabbix agent", versie, f"cpe:2.3:a:zabbix:zabbix:{versie}:*:*:*:*:*:*:*",
                             "Zabbix-agent 10050")


# Herkenning per poort: (verzoek of None = enkel de banner lezen, test op het antwoord).
# RDP: een X.224 Connection Request (zelfde als nmap -sV, geen login); een RDP-server
# antwoordt met TPKT (03 00) + Connection Confirm (0xD0). VNC stuurt zelf "RFB ...".
_RDP_VERZOEK = bytes.fromhex("030000130ee000000000000100080003000000")
DIENST_PROBES = {
    3389: (_RDP_VERZOEK, lambda a: len(a) >= 6 and a[:2] == b"\x03\x00" and a[5] == 0xD0),
    5900: (None, lambda a: a.startswith(b"RFB ")),
}


def _bevestig_dienst(r: k.Run, host: str, poort: int) -> bool:
    verzoek, test = DIENST_PROBES[poort]
    antw = _vraag(r, host, poort, verzoek) if verzoek else (r.net.banner(host, poort, 64) or b"")
    return bool(test(antw))


def _vraag(r: k.Run, host: str, poort: int, verzoek: bytes) -> bytes:
    s = r.net.verbind(host, poort)
    if s is None:
        return b""
    try:
        s.sendall(verzoek)
        return s.recv(64)
    except OSError:
        return b""
    finally:
        s.close()


# --- inventaris --------------------------------------------------------------
def beoordeel_inventaris(r: k.Run, inv: dict) -> None:
    h, c = inv["ip"], inv["sshd"]
    if c:
        root, ww = c.get("permitrootlogin", ""), c.get("passwordauthentication", "")
        if root == "yes":
            r.vind("root-login", h, "permitrootlogin", f"PermitRootLogin {root}",
                   ernst="hoog" if ww == "yes" else "middel")
        if ww == "yes" or c.get("kbdinteractiveauthentication") == "yes":
            r.vind("wachtwoordlogin", h, "passwordauthentication", f"PasswordAuthentication {ww or '?'}")
        if c.get("permitemptypasswords") == "yes":
            r.vind("lege-wachtwoorden", h, "permitemptypasswords")
        if c.get("x11forwarding") == "yes":
            r.vind("x11-forwarding", h, "x11forwarding")
        if c.get("maxauthtries", "").isdigit() and int(c["maxauthtries"]) > 4:
            r.vind("maxauthtries", h, "maxauthtries", f"MaxAuthTries {c['maxauthtries']}")
        alg = {"kex": c.get("kexalgorithms", "").split(","), "hostkey": c.get("hostkeyalgorithms", "").split(","),
               "cipher": c.get("ciphers", "").split(","), "mac": c.get("macs", "").split(",")}
        if any(alg.values()):
            beoordeel_ssh(r, h, {"algoritmes": {a: [x for x in b if x] for a, b in alg.items()}})
    for regel in inv["sudo_nopasswd"]:
        if re.search(r"NOPASSWD:\s*ALL\b", regel) and not regel.lstrip().startswith(("root", "#")):
            r.vind("sudo-nopasswd", h, regel.split()[0] if regel.split() else "?", regel[:120])
    overal = sorted({x for x in inv["luistert"] if re.match(r"(0\.0\.0\.0|\*|\[::\]|::):\d+$", x)})
    if overal:
        r.vind("luistert-overal", h, "ss", ", ".join(overal)[:200])
    if inv["auto_updates"] is False:
        r.vind("geen-auto-updates", h, "apt")


def checks(r: k.Run) -> None:
    rijen = []
    for host in r.doel["hosts"]:
        open_ = check_poorten(r, host)
        hs = {}
        if r.doel["ssh_poort"] in open_ or r.doel["ssh_poort"] not in LICHT_POORTEN + (ZWARE_EXTRA if r.zwaar else []):
            hs = ssh_handshake(r.net, host, r.doel["ssh_poort"])
            if hs.get("fout") and hs["fout"] != "poort dicht":
                r.notities.append(f"{host}: SSH niet te lezen ({hs['fout']})")
            beoordeel_ssh(r, host, hs)
        rijen.append([host, (hs.get("banner") or "—")[:60], ", ".join(map(str, open_)) or "—"])
    for inv in r.doel.get("inventaris") or []:
        beoordeel_inventaris(r, inv)
    if not r.doel.get("inventaris"):
        r.notities.append("Geen host-inventaris: rootlogin, wachtwoordlogin en sudo zijn niet gecontroleerd. "
                          "Plak de uitvoer van scripts/host-inventaris.py.")
    r.waarnemingen["tabel"] = {"titel": "Hosts", "kop": ["Host", "SSH-banner", "Open poorten"], "rijen": rijen}


MODULE = k.registreer(k.Module(
    slug="ssh",
    naam="SSH/hosts",
    beschrijving="sshd-config, zwakke algoritmes, wachtwoordlogin, sudo en open poorten per host.",
    allowlist=lambda: config.SSH_ALLOWLIST,
    velden=[
        k.Veld("hosts", "Hosts (IP's)", "tekst", True, "", "10.0.20.11, 10.0.20.12"),
        k.Veld("ssh_poort", "SSH-poort (leeg = 22)", "tekst", False),
        k.Veld("inventaris", "Host-inventaris (uitvoer van scripts/host-inventaris.py, optioneel)", "tekstvak", False,
               "Draai het script als root op elke host en plak de uitvoer (één object per host of een lijst).",
               maximum=1_000_000),
    ],
    catalogus=CATALOGUS,
    valideer=valideer,
    checks=checks,
    licht_uitleg=f"{len(LICHT_POORTEN)} poorten, SSH-banner en -algoritmes (geen login); sshd/sudo uit de geplakte inventaris.",
    zwaar_uitleg=f"+ {len(ZWARE_EXTRA)} extra poorten en een PING/version naar Redis/memcached (antwoorden ze zonder wachtwoord?).",
))
