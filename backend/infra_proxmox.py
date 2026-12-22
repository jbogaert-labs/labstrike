# =============================================================================
# backend/infra_proxmox.py  -  Module Proxmox-API
# =============================================================================
# WAT:   Controleert Jonas' eigen Proxmox VE-cluster:
#          netwerk (zonder token): TLS van de API op 8006, spiceproxy (3128) en
#            rpcbind (111) bereikbaar; zwaar ook pvedaemon (85, hoort enkel lokaal)
#            en VNC (5900);
#          API (met een READ-ONLY API-token dat Jonas zelf invult):
#            - versie (CPE + einde ondersteuning: PVE 7 sinds 07-2024, PVE 8 sinds 08-2026);
#            - gebruikers zonder 2FA (root@pam = hoog), tokens zonder privilege-
#              scheiding of zonder vervaldatum;
#            - ACL's: Administrator op '/' voor wie geen root is, brede rechten op
#              back-upopslag (/storage);
#            - firewall van de cluster uit of met inkomend beleid ACCEPT;
#            - PBS-opslag zonder client-side encryptie;
#            - zwaar: firewall per VM/CT en openstaande pakketupdates per node.
# WAAROM: Jonas' voorstel 2 (13-12). Wie de Proxmox-API heeft, heeft elke VM.
# VEILIG: enkel GET-verzoeken. Nooit inloggen met een wachtwoord, nooit /access/ticket.
#        Aanrader: een token met de rol PVEAuditor op '/', privilege-scheiding aan.
#        Het token staat in een 600-bestand (kern) en gaat enkel als header mee; de
#        API gebruikt meestal een zelfondertekend certificaat, daarom wordt het
#        certificaat niet geverifieerd: gebruik dus enkel een leestoken.
# =============================================================================
from __future__ import annotations

import datetime as dt
import re
from urllib.parse import quote

from . import infrakern as k
from .config import config

API_POORT = 8006
LICHT_POORTEN = {3128: "spiceproxy", 111: "rpcbind"}
ZWARE_EXTRA = {85: "pvedaemon", 5900: "VNC"}
# Einde ondersteuning per hoofdversie (Proxmox-lifecycle).
EOL = {5: dt.date(2020, 7, 31), 6: dt.date(2022, 9, 30), 7: dt.date(2024, 7, 31), 8: dt.date(2026, 8, 31)}
BREDE_ROLLEN = {"Administrator", "PVEAdmin", "PVEDatastoreAdmin"}
MAX_VMS = 200
# Token-vorm per deel gecontroleerd (één regex over het geheel is niet lineair, zie test_regex_lineair).
_DEEL = re.compile(r"[\w.\-]{1,64}")
_UUID = re.compile(r"[0-9a-fA-F\-]{36}")
_NODE = re.compile(r"[\w.\-]{1,64}")

CATALOGUS = {
    "pve-eol": dict(t="Proxmox VE-versie zonder ondersteuning", e="hoog", c="versie",
        a="Upgrade naar de huidige hoofdversie (pve8to9 controleert de upgrade vooraf)."),
    "root-zonder-2fa": dict(t="root@pam heeft geen tweede factor", e="hoog", c="auth",
        a="Datacenter > Permissions > Two Factor: zet TOTP of WebAuthn voor root@pam (en bewaar herstelcodes)."),
    "gebruiker-zonder-2fa": dict(t="Gebruiker zonder tweede factor", e="middel", c="auth",
        a="Zet TOTP/WebAuthn of laat de gebruiker via een SSO-realm met MFA inloggen."),
    "token-zonder-privsep": dict(t="API-token zonder privilege-scheiding", e="middel", c="auth",
        a="Maak het token opnieuw met 'Privilege Separation' aan en geef het enkel de rollen die het nodig heeft."),
    "token-verloopt-niet": dict(t="API-token zonder vervaldatum", e="laag", c="auth",
        a="Geef tokens een vervaldatum en roteer ze."),
    "admin-acl": dict(t="Administrator-rechten op '/' voor een andere gebruiker of token", e="middel", c="rechten",
        a="Geef enkel de rollen op de paden die nodig zijn (bv. PVEVMUser op /vms/<id>)."),
    "opslag-acl-breed": dict(t="Brede rechten op back-upopslag", e="laag", c="rechten",
        a="Beperk rechten op /storage tot PVEDatastoreUser voor wie back-ups maakt; verwijderen enkel voor beheer."),
    "cluster-firewall-uit": dict(t="Firewall van de cluster staat uit", e="middel", c="firewall",
        a="Datacenter > Firewall > Options: Firewall = Yes (eerst een regel voor 8006/22 vanaf het beheer-VLAN!)."),
    "firewall-beleid-accept": dict(t="Inkomend firewallbeleid is ACCEPT", e="laag", c="firewall",
        a="Zet Input Policy op DROP en sta enkel toe wat nodig is."),
    "vm-firewall-uit": dict(t="Firewall uit op VM's/containers", e="laag", c="firewall",
        a="Zet per VM/CT de firewall aan (Firewall > Options) met een security group."),
    "pbs-zonder-encryptie": dict(t="Proxmox Backup Server-opslag zonder encryptie", e="middel", c="backup",
        a="Stel een encryptiesleutel in op de PBS-opslag (Datacenter > Storage > Encryption) en bewaar die offline."),
    "updates-open": dict(t="Openstaande pakketupdates op een node", e="laag", c="versie",
        a="apt update && apt dist-upgrade (of via de UI: Node > Updates)."),
    "dienst-open": dict(t="Proxmox-dienst bereikbaar van buitenaf", e="laag", c="netwerk",
        a="Beperk met de node-firewall tot het beheer-VLAN; pvedaemon (85) hoort enkel op localhost."),
    **k.TLS_CATALOGUS,
}


# --- invoer ------------------------------------------------------------------
def valideer(ruw: dict) -> tuple[dict, list[str]]:
    hosts = k.ip_lijst(ruw.get("hosts", ""), config.PROXMOX_ALLOWLIST, maximum=16)
    if not hosts:
        raise k.InfraError("geef minstens één node (IP) op")
    return {"hosts": hosts}, hosts


# --- API ---------------------------------------------------------------------
class Api:
    """Enkel GET naar /api2/json op de eerste node die antwoordt."""
    def __init__(self, r: k.Run, host: str):
        self.r, self.host, self.geweigerd = r, host, []

    def get(self, pad: str):
        a = self.r.net.http(self.host, API_POORT, "/api2/json" + pad,
                            headers={"Authorization": f"PVEAPIToken={self.r.geheim}"})
        if a is None:
            raise ConnectionError(pad)
        if a.status == 401:
            raise PermissionError("token geweigerd")
        if a.status != 200:
            self.geweigerd.append(pad.split("?")[0])
            return None
        data = a.json()
        return data.get("data") if isinstance(data, dict) else None


def token_geldig(token: str) -> bool:
    """'gebruiker@realm!tokennaam=<uuid>'."""
    gebruiker, _, rest = token.partition("@")
    realm_naam, _, uuid = rest.partition("=")
    realm, _, naam = realm_naam.partition("!")
    return all(_DEEL.fullmatch(x) for x in (gebruiker, realm, naam)) and bool(_UUID.fullmatch(uuid))


def _lijst(x) -> list[dict]:
    return [d for d in x if isinstance(d, dict)] if isinstance(x, list) else []


def check_versie(r: k.Run, api: Api, vandaag: dt.date) -> None:
    v = api.get("/version")
    if not isinstance(v, dict) or not re.fullmatch(r"\d+\.\d+(\.\d+)?", str(v.get("version", ""))):
        return
    versie = str(v["version"])
    r.software_toevoegen("proxmox-ve", versie, f"cpe:2.3:a:proxmox:virtual_environment:{versie}:*:*:*:*:*:*:*",
                         f"{api.host} API")
    hoofd = int(versie.split(".")[0])
    einde = EOL.get(hoofd)
    if (einde and einde < vandaag) or hoofd < min(EOL):
        r.vind("pve-eol", api.host, "versie", f"Proxmox VE {versie} (ondersteuning tot {einde})" if einde else f"Proxmox VE {versie}")


def check_gebruikers(r: k.Run, api: Api) -> None:
    tfa = {d.get("userid") for d in _lijst(api.get("/access/tfa")) if d.get("entries")}
    gebruikers = _lijst(api.get("/access/users?full=1"))
    andere_realm = 0
    for g in gebruikers:
        uid = str(g.get("userid") or "")[:80]
        if g.get("enable") in (0, "0"):
            continue
        realm = uid.rsplit("@", 1)[-1]
        if realm not in ("pam", "pve"):
            andere_realm += 1      # SSO-realm: MFA hoort bij de identity provider
        elif uid not in tfa:
            r.vind("root-zonder-2fa" if uid == "root@pam" else "gebruiker-zonder-2fa", api.host, uid)
        for t in _lijst(g.get("tokens")):
            tid = f"{uid}!{str(t.get('tokenid') or '?')[:40]}"
            if t.get("privsep") in (0, "0"):
                r.vind("token-zonder-privsep", api.host, tid)
            if not t.get("expire"):
                r.vind("token-verloopt-niet", api.host, tid)
    if andere_realm:
        r.notities.append(f"{andere_realm} gebruiker(s) uit een SSO-realm: 2FA niet beoordeeld (zie de Authentik-module).")


def check_acl(r: k.Run, api: Api) -> None:
    for a in _lijst(api.get("/access/acl")):
        wie, pad, rol = str(a.get("ugid") or "")[:80], str(a.get("path") or ""), str(a.get("roleid") or "")
        if pad == "/" and rol == "Administrator" and wie != "root@pam":
            r.vind("admin-acl", api.host, wie, f"{rol} op / ({a.get('type', '?')})")
        elif pad.startswith("/storage") and rol in BREDE_ROLLEN:
            r.vind("opslag-acl-breed", api.host, f"{wie} {pad}"[:120], rol)


def check_firewall(r: k.Run, api: Api) -> None:
    opt = api.get("/cluster/firewall/options")
    if isinstance(opt, dict):
        if str(opt.get("enable", 0)) != "1":
            r.vind("cluster-firewall-uit", api.host, "cluster")
        elif str(opt.get("policy_in", "DROP")).upper() == "ACCEPT":
            r.vind("firewall-beleid-accept", api.host, "cluster")
    if not r.zwaar:
        return
    uit = []
    for vm in _lijst(api.get("/cluster/resources?type=vm"))[:MAX_VMS]:
        node, soort, vmid = str(vm.get("node", "")), vm.get("type"), str(vm.get("vmid", ""))
        if not (_NODE.fullmatch(node) and soort in ("qemu", "lxc") and vmid.isdigit()):
            continue
        o = api.get(f"/nodes/{quote(node)}/{soort}/{vmid}/firewall/options")
        if isinstance(o, dict) and str(o.get("enable", 0)) != "1":
            uit.append(vmid)
    if uit:
        r.vind("vm-firewall-uit", api.host, "vms", f"{len(uit)} VM/CT: " + ", ".join(uit[:20]))


def check_opslag(r: k.Run, api: Api) -> None:
    for s in _lijst(api.get("/storage")):
        if s.get("type") == "pbs" and not s.get("encryption-key"):
            r.vind("pbs-zonder-encryptie", api.host, str(s.get("storage") or "?")[:60])


def check_updates(r: k.Run, api: Api) -> None:
    for n in _lijst(api.get("/nodes")):
        node = str(n.get("node", ""))
        if not _NODE.fullmatch(node) or n.get("status") not in (None, "online"):
            continue
        pakketten = api.get(f"/nodes/{quote(node)}/apt/update")
        if isinstance(pakketten, list) and pakketten:
            veilig = sum(1 for p in _lijst(pakketten) if "security" in str(p.get("Origin", "")).lower())
            r.vind("updates-open", api.host, node, f"{len(pakketten)} pakketten ({veilig} beveiliging)",
                   ernst="middel" if veilig else None)


def checks(r: k.Run, vandaag: dt.date | None = None) -> None:
    vandaag = vandaag or dt.date.today()
    rijen, api_host = [], None
    poorten = LICHT_POORTEN | (ZWARE_EXTRA if r.zwaar else {})
    for host in r.doel["hosts"]:
        api_open = r.net.tcp_open(host, API_POORT)
        if api_open:
            k.beoordeel_tls(r, host, r.net.tls(host, API_POORT), str(API_POORT))
            api_host = api_host or host
        open_ = [p for p in poorten if r.net.tcp_open(host, p, timeout=min(2, r.net.timeout))]
        for p in open_:
            r.vind("dienst-open", host, str(p), f"{poorten[p]} (poort {p})", ernst="middel" if p in (85, 5900) else None)
        rijen.append([host, "open" if api_open else "dicht", ", ".join(map(str, open_)) or "—"])
    r.waarnemingen["tabel"] = {"titel": "Nodes", "kop": ["Node", "API 8006", "Andere open poorten"], "rijen": rijen}
    if not r.geheim:
        r.notities.append("Geen API-token: enkel netwerkchecks. Vul een leestoken in (rol PVEAuditor op '/').")
        return
    if not token_geldig(r.geheim):
        r.notities.append("API-token heeft niet de vorm gebruiker@realm!tokennaam=<uuid>: API-checks overgeslagen.")
        return
    if not api_host:
        r.notities.append("Geen node met een bereikbare API op 8006: API-checks overgeslagen.")
        return
    api = Api(r, api_host)
    try:
        check_versie(r, api, vandaag)
        check_gebruikers(r, api)
        check_acl(r, api)
        check_firewall(r, api)
        check_opslag(r, api)
        if r.zwaar:
            check_updates(r, api)
    except PermissionError:
        r.notities.append("De API weigerde het token (401): controleer het token en de vervaldatum.")
    except ConnectionError as e:
        r.notities.append(f"API-verbinding verbroken bij {str(e)[:60]}.")
    if api.geweigerd:
        geweigerd = ", ".join(sorted(set(api.geweigerd))[:10])
        r.notities.append(f"Geen rechten voor: {geweigerd} (geef het token PVEAuditor op '/').")


MODULE = k.registreer(k.Module(
    slug="proxmox",
    naam="Proxmox-API",
    beschrijving="Tokenrechten, 2FA, API-poort 8006, firewall per VM en de rechten op back-upopslag.",
    allowlist=lambda: config.PROXMOX_ALLOWLIST,
    velden=[
        k.Veld("hosts", "Nodes (IP's)", "tekst", True, "", "10.0.10.50"),
        k.Veld("token", "API-token (optioneel, alleen-lezen)", "geheim", False,
               "Vorm: gebruiker@pve!audit=<uuid>. Maak het aan met de rol PVEAuditor op '/' en privilege-scheiding aan."),
    ],
    catalogus=CATALOGUS,
    valideer=valideer,
    checks=checks,
    licht_uitleg="TLS op 8006, spiceproxy/rpcbind; met token: versie, 2FA, tokens, ACL's, clusterfirewall, PBS-encryptie (enkel GET).",
    zwaar_uitleg="+ pvedaemon/VNC-poort, de firewall van elke VM/CT en openstaande updates per node (ook enkel GET).",
))
