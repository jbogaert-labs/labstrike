# =============================================================================
# backend/infra_npm.py  -  Module NPM/TLS (Nginx Proxy Manager)
# =============================================================================
# WAT:   Controleert Jonas' eigen Nginx Proxy Manager en de sites erachter:
#          zonder login: versie via /api/ (CPE), beheer-UI op 81 zonder TLS;
#          per domein (uit de API of handmatig opgegeven): TLS via SNI (protocol,
#            cipher, vervaldatum, naam in het certificaat) en of http naar https
#            doorstuurt;
#          met de NPM-login die Jonas zelf invult (enkel lezen na het inloggen):
#            - proxyhosts zonder certificaat, zonder 'Force SSL', zonder HSTS,
#              zonder 'Block common exploits';
#            - beheerdiensten (Proxmox, Portainer, NPM zelf, ...) zonder access list;
#            - TCP-streams naar beheerpoorten (SSH, databases, ...);
#            - het standaardaccount admin@example.com bestaat nog;
#          zwaar: opent een site zonder login (GET / via http met Host-header:
#            200 zonder wachtwoordveld en zonder doorsturen = waarschijnlijk open).
# WAAROM: Jonas' voorstel 4 (13-12). NPM is de deur naar buiten (Cloudflare): een
#        beheer-UI zonder access list of een site zonder TLS staat zo online.
# VEILIG: de login is Jonas' eigen account (POST /api/tokens, het gedocumenteerde
#        loginpunt); daarna enkel GET. Nooit standaardwachtwoorden proberen: of
#        admin@example.com nog bestaat lezen we uit de gebruikerslijst.
# =============================================================================
from __future__ import annotations

import json
import re

from . import infrakern as k
from .config import config

MAX_DOMEINEN = 30
_HOSTNAAM = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
BEHEERPOORTEN = {22: "SSH", 81: "NPM-beheer", 2375: "Docker-API", 3306: "MariaDB", 5432: "PostgreSQL",
                 6443: "Kubernetes-API", 8006: "Proxmox", 8007: "PBS", 9000: "Portainer", 9443: "Portainer/Authentik"}
_BEHEERNAAM = re.compile(r"(^|[.-])(admin|beheer|proxmox|pve|pbs|portainer|npm|traefik|grafana|router|unifi)([.-]|$)")
_WACHTWOORDVELD = re.compile(r"""type\s*=\s*["']?password""", re.I)

CATALOGUS = {
    "beheer-ui-zonder-tls": dict(t="NPM-beheer-UI bereikbaar zonder TLS", e="middel", c="beheer",
        a="Beperk poort 81 in de firewall tot het beheer-VLAN en open de UI via een eigen proxyhost met TLS."),
    "standaard-admin": dict(t="Standaardaccount admin@example.com bestaat nog", e="hoog", c="beheer",
        a="Maak een eigen beheeraccount (sterk wachtwoord, 2FA waar mogelijk) en verwijder admin@example.com."),
    "geen-certificaat": dict(t="Proxyhost zonder TLS-certificaat", e="middel", c="tls",
        a="Vraag een Let's Encrypt-certificaat aan (of gebruik een Cloudflare-origin-certificaat) en zet Force SSL aan."),
    "geen-force-ssl": dict(t="Proxyhost zonder 'Force SSL'", e="laag", c="tls",
        a="Zet 'Force SSL' aan zodat http altijd naar https doorstuurt."),
    "geen-hsts": dict(t="Proxyhost zonder HSTS", e="laag", c="tls",
        a="Zet 'HSTS Enabled' aan (pas na een werkende https-configuratie)."),
    "geen-block-exploits": dict(t="'Block common exploits' staat uit", e="info", c="beheer",
        a="Zet 'Block Common Exploits' aan op de proxyhost."),
    "beheer-zonder-acl": dict(t="Beheerdienst via de proxy zonder access list", e="hoog", c="beheer",
        a="Hang een access list (enkel beheer-IP's of basic auth) of Authentik forward-auth aan deze proxyhost."),
    "stream-beheerpoort": dict(t="TCP-stream naar een beheerpoort", e="middel", c="beheer",
        a="Verwijder de stream of beperk ze in de firewall; SSH en databases horen niet via de proxy naar buiten."),
    "geen-https-redirect": dict(t="http stuurt niet door naar https", e="laag", c="tls",
        a="Zet 'Force SSL' aan op de proxyhost."),
    "site-zonder-login": dict(t="Site antwoordt zonder login", e="laag", c="beheer",
        a="Controleer of dit een publieke site hoort te zijn; zo niet: access list of Authentik forward-auth."),
    **k.TLS_CATALOGUS,
}


# --- invoer ------------------------------------------------------------------
def domeinlijst(tekst: str) -> list[str]:
    namen = [n for n in re.split(r"[\s,]+", (tekst or "").strip().lower()) if n]
    if len(namen) > MAX_DOMEINEN or any(not _HOSTNAAM.fullmatch(n) for n in namen):
        raise k.InfraError(f"domeinen: max {MAX_DOMEINEN} geldige DNS-namen (geen wildcards)")
    return namen


def valideer(ruw: dict) -> tuple[dict, list[str]]:
    hosts = k.ip_lijst(ruw.get("host", ""), config.NPM_ALLOWLIST, maximum=1)
    if len(hosts) != 1:
        raise k.InfraError("geef één IP op (de NPM-server)")
    poorten = k.poortlijst(ruw.get("beheerpoort", "")) or [81]
    if len(poorten) != 1:
        raise k.InfraError("geef één beheerpoort op")
    return {"host": hosts[0], "beheerpoort": poorten[0], "domeinen": domeinlijst(ruw.get("domeinen", ""))}, hosts


# --- API ---------------------------------------------------------------------
class Api:
    def __init__(self, r: k.Run):
        self.r, self.jwt, self.geweigerd = r, None, []

    def _http(self, pad, **kw):
        return self.r.net.http(self.r.doel["host"], self.r.doel["beheerpoort"], pad, https=False, **kw)

    def login(self) -> bool:
        """POST /api/tokens met Jonas' eigen login (identity:secret in het geheim)."""
        email, _, wachtwoord = (self.r.geheim or "").partition(":")
        # PT-16 (security review 21-12): de beheerpoort van NPM is gewoon http; het
        # wachtwoord ging zo bij elke scan leesbaar over het netwerk naar wie op dat
        # adres antwoordt. Enkel nog na een bewuste keuze (INFRA_NPM_HTTP_LOGIN=true).
        if email and wachtwoord and not config.INFRA_NPM_HTTP_LOGIN:
            self.r.notities.append("NPM-login niet verstuurd: de beheerpoort is http. Zet "
                                   "INFRA_NPM_HTTP_LOGIN=true om de API-checks met login toe te laten.")
            return False
        if not email or not wachtwoord:
            self.r.notities.append("De login heeft niet de vorm e-mail:wachtwoord: API-checks overgeslagen.")
            return False
        a = self._http("/api/tokens", methode="POST", headers={"Content-Type": "application/json"},
                       content=json.dumps({"identity": email, "secret": wachtwoord}).encode())
        data = a.json() if a is not None and a.status == 200 else None
        if not isinstance(data, dict) or not isinstance(data.get("token"), str):
            self.r.notities.append("Inloggen op NPM lukte niet: controleer de login (geen nieuwe poging).")
            return False
        self.jwt = data["token"]
        return True

    def get(self, pad: str) -> list[dict]:
        a = self._http("/api" + pad, headers={"Authorization": f"Bearer {self.jwt}"})
        if a is None:
            raise ConnectionError(pad)
        if a.status != 200:
            self.geweigerd.append(pad.split("?")[0])
            return []
        data = a.json()
        return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []


def _namen(ph: dict) -> list[str]:
    return [str(n).lower()[:253] for n in ph.get("domain_names") or [] if isinstance(n, str)]


def check_proxyhosts(r: k.Run, api: Api) -> list[str]:
    h, domeinen = r.doel["host"], []
    for ph in api.get("/nginx/proxy-hosts"):
        namen = _namen(ph)
        if not namen or ph.get("enabled") in (0, False):
            continue
        naam = namen[0]
        domeinen += [n for n in namen if _HOSTNAAM.fullmatch(n)]
        if not ph.get("certificate_id"):
            r.vind("geen-certificaat", h, naam)
        else:
            if not ph.get("ssl_forced"):
                r.vind("geen-force-ssl", h, naam)
            if not ph.get("hsts_enabled"):
                r.vind("geen-hsts", h, naam)
        if not ph.get("block_exploits"):
            r.vind("geen-block-exploits", h, naam)
        poort = ph.get("forward_port")
        beheer = BEHEERPOORTEN.get(poort) if isinstance(poort, int) else None
        if not beheer and any(_BEHEERNAAM.search(n.split(".")[0]) for n in namen):
            beheer = "beheer (naam)"
        if beheer and not ph.get("access_list_id"):
            r.vind("beheer-zonder-acl", h, naam, f"{beheer} -> poort {poort}")
    return domeinen


def check_streams(r: k.Run, api: Api) -> None:
    for s in api.get("/nginx/streams"):
        poort = s.get("forwarding_port")
        if isinstance(poort, int) and poort in BEHEERPOORTEN and s.get("enabled") not in (0, False):
            r.vind("stream-beheerpoort", r.doel["host"], f"stream {s.get('incoming_port')}",
                   f"{BEHEERPOORTEN[poort]} -> poort {poort}")


def check_gebruikers(r: k.Run, api: Api) -> None:
    for u in api.get("/users"):
        if str(u.get("email") or "").lower() == "admin@example.com" and not u.get("is_disabled"):
            r.vind("standaard-admin", r.doel["host"], "admin@example.com")


# --- per domein --------------------------------------------------------------
def check_domein(r: k.Run, naam: str) -> list:
    h = r.doel["host"]
    t = r.net.tls(h, 443, sni=naam)
    k.beoordeel_tls(r, h, t, naam, naam)
    a = r.net.http(h, 80, "/", https=False, headers={"Host": naam})
    if a is None:
        status = "—"
    else:
        status = str(a.status)
        if not (300 <= a.status < 400 and a.header("location").startswith("https://")):
            r.vind("geen-https-redirect", h, naam, f"http -> {a.status}")
            if r.zwaar and a.status == 200 and not _WACHTWOORDVELD.search(a.body.decode("latin-1")):
                r.vind("site-zonder-login", h, naam, "GET / via http: 200 zonder wachtwoordveld (heuristiek)")
    return [naam, t.get("protocol") or t.get("fout") or "—",
            "—" if t.get("dagen_geldig") is None else str(t["dagen_geldig"]), status]


def checks(r: k.Run) -> None:
    d = r.doel
    a = r.net.http(d["host"], d["beheerpoort"], "/api/", https=False)
    info = a.json() if a is not None and a.status == 200 else None
    if isinstance(info, dict) and isinstance(info.get("version"), dict):
        v = info["version"]
        versie = ".".join(str(v.get(x, 0)) for x in ("major", "minor", "revision"))
        if re.fullmatch(r"\d+\.\d+\.\d+", versie):
            r.software_toevoegen("nginx-proxy-manager", versie,
                                 f"cpe:2.3:a:jc21:nginx_proxy_manager:{versie}:*:*:*:*:*:*:*", "/api/")
        r.vind("beheer-ui-zonder-tls", d["host"], str(d["beheerpoort"]))
    elif a is None:
        r.notities.append(f"Beheer-UI op {d['beheerpoort']} niet bereikbaar (goed als dat bewust is).")
    domeinen = list(d["domeinen"])
    if r.geheim:
        api = Api(r)
        try:
            if api.login():
                domeinen += check_proxyhosts(r, api)
                check_streams(r, api)
                check_gebruikers(r, api)
        except ConnectionError as e:
            r.notities.append(f"API-verbinding verbroken bij {str(e)[:60]}.")
        if api.geweigerd:
            r.notities.append(f"Geen rechten voor: {', '.join(sorted(set(api.geweigerd)))}")
    else:
        r.notities.append("Geen NPM-login: proxyhosts, streams en gebruikers niet gecontroleerd.")
    domeinen = list(dict.fromkeys(domeinen))
    if len(domeinen) > MAX_DOMEINEN:
        r.notities.append(f"{len(domeinen)} domeinen: enkel de eerste {MAX_DOMEINEN} getest.")
    rijen = [check_domein(r, n) for n in domeinen[:MAX_DOMEINEN]]
    r.waarnemingen["tabel"] = {"titel": "Domeinen", "kop": ["Domein", "TLS", "Dagen geldig", "http"], "rijen": rijen}


MODULE = k.registreer(k.Module(
    slug="npm",
    naam="NPM/TLS",
    beschrijving="Certificaten, proxyhosts die zonder login openstaan, en de beheer-UI op 81.",
    allowlist=lambda: config.NPM_ALLOWLIST,
    velden=[
        k.Veld("host", "IP van Nginx Proxy Manager", "tekst", True, "", "10.0.20.40"),
        k.Veld("beheerpoort", "Beheerpoort (leeg = 81)", "tekst", False),
        k.Veld("domeinen", "Extra domeinen om te testen (optioneel)", "tekst", False,
               "Zonder login test de module enkel deze domeinen; met login komen de proxyhosts uit NPM erbij.",
               "media.example.com"),
        k.Veld("login", "NPM-login (optioneel): e-mail:wachtwoord", "geheim", False,
               "Liefst een aparte NPM-gebruiker met enkel 'view'-rechten op hosts en streams."),
    ],
    catalogus=CATALOGUS,
    valideer=valideer,
    checks=checks,
    licht_uitleg="Versie + beheer-UI, TLS en http->https per domein; met login: proxyhosts, streams en gebruikers (enkel lezen).",
    zwaar_uitleg="+ GET / per site via http om te zien of ze zonder login opent (heuristiek, niets ingevuld).",
))
