# =============================================================================
# backend/infra_docker.py  -  Module Docker/containers
# =============================================================================
# WAT:   Controleert Jonas' eigen Docker-hosts:
#          netwerk (zonder login):
#            - Docker-API op 2375 zonder TLS (= root op de host voor iedereen op het net);
#            - Docker-API op 2376 met TLS maar zonder verplicht clientcertificaat;
#            - registry (5000) zonder login, Portainer (9000/9443) bereikbaar,
#              kubelet (10250/10255) zonder login;
#          containerconfiguratie (uit een open API in het zware profiel, of uit het
#          inventarisscript dat Jonas op de host draait en plakt):
#            - privileged, gevaarlijke capabilities, host-netwerk/-PID/-IPC,
#            - docker.sock of / van de host gemount, schrijfbare gevoelige mounts,
#            - draait als root, seccomp/AppArmor uit,
#            - poorten op 0.0.0.0, image zonder vaste versie (latest),
#            - herkende image-versies -> CPE -> CVE-cache.
# WAAROM: Jonas' voorstel 5 (13-12): een open Docker-socket of een privileged container
#        geeft in één stap de hele host (en vaak de cluster).
# VEILIG: enkel GET's (/version, /containers/json, /containers/{id}/json, /v2/,
#        /pods); nooit exec/create/start/pull. Omgevingsvariabelen (vaak met secrets)
#        worden NOOIT gelezen of bewaard: enkel de securityvelden hieronder.
# =============================================================================
from __future__ import annotations

import json
import re

from . import infrakern as k
from .config import config

GEVAARLIJKE_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_RAWIO",
                    "ALL", "BPF", "PERFMON", "SYS_BOOT"}
GEVOELIGE_MOUNTS = ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock")
HOST_PADEN = ("/", "/etc", "/root", "/var/lib/docker", "/proc", "/sys", "/dev", "/boot", "/home")
# image-naam (laatste deel) -> CPE vendor:product. Enkel bekende, vaste namen.
IMAGE_CPE = {"nginx": "f5:nginx", "postgres": "postgresql:postgresql", "mariadb": "mariadb:mariadb",
             "mysql": "oracle:mysql", "redis": "redis:redis", "httpd": "apache:http_server",
             "traefik": "traefik:traefik", "grafana": "grafana:grafana", "gitea": "gitea:gitea",
             "nextcloud": "nextcloud:nextcloud_server", "jenkins": "jenkins:jenkins",
             "mongo": "mongodb:mongodb", "rabbitmq": "vmware:rabbitmq", "memcached": "memcached:memcached",
             "haproxy": "haproxy:haproxy", "caddy": "caddyserver:caddy", "vaultwarden": "dani-garcia:vaultwarden",
             "authentik": "goauthentik:authentik", "portainer-ce": "portainer:portainer",
             "nginx-proxy-manager": "jc21:nginx_proxy_manager"}

CATALOGUS = {
    "api-open": dict(t="Docker-API zonder TLS bereikbaar (2375)", e="kritiek", c="netwerk",
        a="Wie deze poort bereikt is root op de host. Zet dockerd -H tcp://... uit (enkel de unix-socket) "
          "of gebruik 2376 met --tlsverify en clientcertificaten; firewall de poort.",
        r="Docker docs: Protect the Docker daemon socket"),
    "api-tls-zonder-clientcert": dict(t="Docker-API op 2376 aanvaardt verbindingen zonder clientcertificaat",
        e="kritiek", c="netwerk", a="Start dockerd met --tlsverify --tlscacert=... zodat enkel clients met een "
                                     "door jouw CA ondertekend certificaat binnen mogen."),
    "registry-open": dict(t="Container-registry zonder login", e="hoog", c="netwerk",
        a="Zet authenticatie op de registry (htpasswd/token) en TLS; anders kan iedereen images lezen of vervangen."),
    "portainer-bereikbaar": dict(t="Portainer-beheer-UI bereikbaar vanaf de orchestrator", e="middel", c="netwerk",
        a="Beperk Portainer tot het beheer-VLAN/VPN en zet MFA aan."),
    "kubelet-open": dict(t="Kubelet-API zonder login", e="kritiek", c="netwerk",
        a="Zet --anonymous-auth=false en --authorization-mode=Webhook; sluit 10255 (read-only port)."),
    "privileged": dict(t="Container draait privileged", e="kritiek", c="container",
        a="Haal privileged: true weg; geef enkel de capabilities en devices die echt nodig zijn.",
        r="CIS Docker Benchmark 5.4"),
    "cap-gevaarlijk": dict(t="Container met gevaarlijke capability", e="hoog", c="container",
        a="Haal deze cap_add weg (SYS_ADMIN, NET_ADMIN, SYS_PTRACE, ... geven vaak een uitbraak naar de host).",
        r="CIS Docker Benchmark 5.3"),
    "docker-sock": dict(t="Docker-socket in een container gemount", e="kritiek", c="container",
        a="Wie in deze container binnenraakt is root op de host. Gebruik een socket-proxy met enkel lezende "
          "endpoints (bv. tecnativa/docker-socket-proxy) of geen socket.", r="CIS Docker Benchmark 5.31"),
    "host-pad": dict(t="Gevoelig pad van de host in een container gemount", e="hoog", c="container",
        a="Mount enkel de mappen die de app nodig heeft, liefst read-only (:ro)."),
    "host-namespace": dict(t="Container deelt een namespace met de host", e="hoog", c="container",
        a="Vermijd network_mode/pid/ipc: host; publiceer enkel de nodige poorten."),
    "root-gebruiker": dict(t="Container draait als root", e="laag", c="container",
        a="Zet user: \"1000:1000\" (of een eigen gebruiker in de Dockerfile).", r="CIS Docker Benchmark 4.1"),
    "beveiliging-uit": dict(t="Seccomp of AppArmor uitgeschakeld", e="hoog", c="container",
        a="Haal security_opt: seccomp=unconfined / apparmor=unconfined weg."),
    "poort-alle-interfaces": dict(t="Containerpoort gepubliceerd op alle interfaces", e="laag", c="netwerk",
        a="Bind op het juiste IP (\"10.0.x.y:8080:8080\") of 127.0.0.1 achter een reverse proxy."),
    "image-latest": dict(t="Image zonder vaste versie (latest)", e="laag", c="versie",
        a="Pin een versie (en liefst een digest) zodat updates bewust en controleerbaar gebeuren."),
}


# --- invoer ------------------------------------------------------------------
def valideer(ruw: dict) -> tuple[dict, list[str]]:
    hosts = k.ip_lijst(ruw.get("hosts", ""), config.DOCKER_ALLOWLIST, maximum=32)
    if not hosts:
        raise k.InfraError("geef minstens één Docker-host op")
    inventaris = []
    tekst = (ruw.get("inventaris") or "").strip()
    if tekst:
        inventaris = lees_inventaris(tekst)
    return {"hosts": hosts, "inventaris": inventaris}, hosts


def lees_inventaris(tekst: str) -> list[dict]:
    """Uitvoer van scripts/docker-inventaris.py (JSON-lijst). Enkel de bekende velden
    worden overgenomen; al de rest (ook een per ongeluk meegeplakte env) valt weg."""
    try:
        data = json.loads(tekst)
    except ValueError:
        raise k.InfraError("inventaris: geen geldige JSON")
    if not isinstance(data, list):
        raise k.InfraError("inventaris: verwacht een lijst containers")
    if len(data) > 500:
        raise k.InfraError(f"inventaris: te veel onderdelen ({len(data)}, hoogstens 500)")
    return [normaliseer(c) for c in data if isinstance(c, dict)]


def _lijst(v) -> list:
    return v if isinstance(v, list) else []


def normaliseer(c: dict) -> dict:
    """Uit 'docker inspect'-vorm (HostConfig/Config/Mounts) of uit de compacte vorm van
    het script naar één vorm. Enkel securityvelden; NOOIT Env/Cmd/Labels."""
    hc = c.get("HostConfig") if isinstance(c.get("HostConfig"), dict) else {}
    cfg = c.get("Config") if isinstance(c.get("Config"), dict) else {}
    mounts = []
    for m in _lijst(c.get("Mounts")) or _lijst(c.get("mounts")):
        if isinstance(m, dict):
            mounts.append({"bron": str(m.get("Source", m.get("bron", "")))[:200],
                           "doel": str(m.get("Destination", m.get("doel", "")))[:200],
                           "rw": bool(m.get("RW", m.get("rw", True)))})
    poorten = []
    for _cp, binds in (hc.get("PortBindings") or {}).items() if isinstance(hc.get("PortBindings"), dict) else []:
        for b in binds or []:
            if isinstance(b, dict):
                poorten.append({"ip": str(b.get("HostIp") or ""), "poort": str(b.get("HostPort") or "")})
    for p in _lijst(c.get("poorten")):
        if isinstance(p, dict):
            poorten.append({"ip": str(p.get("ip") or ""), "poort": str(p.get("poort") or "")})
    naam = str(c.get("Name", c.get("naam", "")) or "").lstrip("/")[:80]
    return {
        "naam": naam,
        "image": str(cfg.get("Image", c.get("image", "")) or "")[:200],
        "privileged": bool(hc.get("Privileged", c.get("privileged", False))),
        "cap_add": [str(x).upper().removeprefix("CAP_") for x in _lijst(hc.get("CapAdd")) or _lijst(c.get("cap_add"))][:40],
        "network_mode": str(hc.get("NetworkMode", c.get("network_mode", "")) or ""),
        "pid_mode": str(hc.get("PidMode", c.get("pid_mode", "")) or ""),
        "ipc_mode": str(hc.get("IpcMode", c.get("ipc_mode", "")) or ""),
        "user": str(cfg.get("User", c.get("user", "")) or ""),
        "security_opt": [str(x) for x in _lijst(hc.get("SecurityOpt")) or _lijst(c.get("security_opt"))][:20],
        "mounts": mounts[:100], "poorten": poorten[:100],
    }


# --- beoordeling -------------------------------------------------------------
def image_versie(image: str) -> tuple[str, str]:
    """'ghcr.io/x/nginx:1.25.3-alpine@sha256:..' -> ('nginx', '1.25.3-alpine')."""
    zonder = image.split("@", 1)[0]
    naam, _, tag = zonder.rpartition(":") if ":" in zonder.rsplit("/", 1)[-1] else (zonder, "", "")
    return naam.rsplit("/", 1)[-1].lower(), tag


def beoordeel_container(r: k.Run, host: str, c: dict) -> None:
    wie = c["naam"] or c["image"] or "?"
    if c["privileged"]:
        r.vind("privileged", host, wie, f"container {wie}")
    caps = sorted(set(c["cap_add"]) & GEVAARLIJKE_CAPS)
    if caps:
        r.vind("cap-gevaarlijk", host, wie, f"{wie}: " + ", ".join(caps))
    for m in c["mounts"]:
        bron = m["bron"].rstrip("/") or "/"
        if bron in GEVOELIGE_MOUNTS:
            r.vind("docker-sock", host, wie, f"{wie}: {bron}" if m["rw"] else f"{wie}: {bron} (ro, nog steeds root via API)")
        elif bron in HOST_PADEN:
            r.vind("host-pad", host, f"{wie}:{bron}", f"{wie}: {bron} -> {m['doel']}" + (" (rw)" if m["rw"] else " (ro)"),
                   ernst=None if m["rw"] else "middel")
    gedeeld = [n for n, v in (("network", c["network_mode"]), ("pid", c["pid_mode"]), ("ipc", c["ipc_mode"]))
               if v == "host"]
    if gedeeld:
        r.vind("host-namespace", host, wie, f"{wie}: " + ", ".join(gedeeld) + " = host",
               ernst="middel" if gedeeld == ["network"] else None)
    if c["user"] in ("", "0", "root", "0:0", "root:root"):
        r.vind("root-gebruiker", host, wie, f"container {wie}")
    if any(re.search(r"(seccomp|apparmor)[=:]unconfined", s, re.I) for s in c["security_opt"]):
        r.vind("beveiliging-uit", host, wie, f"container {wie}")
    for p in c["poorten"]:
        if p["ip"] in ("", "0.0.0.0", "::"):
            r.vind("poort-alle-interfaces", host, f"{wie}:{p['poort']}", f"{wie}: poort {p['poort']}")
    naam, tag = image_versie(c["image"])
    if c["image"] and tag in ("", "latest"):
        r.vind("image-latest", host, wie, f"{wie}: {c['image'][:80]}")
    m = re.match(r"v?(\d+(?:\.\d+){1,3})", tag or "")
    if naam in IMAGE_CPE and m:
        r.software_toevoegen(naam, m.group(1), f"cpe:2.3:a:{IMAGE_CPE[naam]}:{m.group(1)}:*:*:*:*:*:*:*",
                             f"{host} {wie}")


def check_api(r: k.Run, host: str) -> list[dict]:
    """2375 (http) en 2376 (https zonder clientcert). Geeft containers terug als de API
    open is EN het profiel zwaar is (lezende GET's)."""
    containers = []
    for poort, https in ((2375, False), (2376, True)):
        if not r.net.tcp_open(host, poort):
            continue
        a = r.net.http(host, poort, "/version", https=https)
        j = a.json() if a is not None and a.status == 200 else None
        if not (isinstance(j, dict) and "ApiVersion" in j):
            continue
        r.vind("api-open" if not https else "api-tls-zonder-clientcert", host, str(poort),
               f"Docker {str(j.get('Version', '?'))[:20]}, API {str(j.get('ApiVersion'))[:10]}")
        if r.zwaar and not containers:
            lijst = r.net.http(host, poort, "/containers/json", https=https)
            for item in (lijst.json() if lijst is not None and lijst.status == 200 else None) or []:
                cid = str(item.get("Id", ""))[:64] if isinstance(item, dict) else ""
                if not re.fullmatch(r"[0-9a-f]{12,64}", cid):
                    continue
                d = r.net.http(host, poort, f"/containers/{cid}/json", https=https)
                if d is not None and d.status == 200 and isinstance(d.json(), dict):
                    containers.append(normaliseer(d.json()))
                if len(containers) >= 50:
                    r.notities.append(f"{host}: enkel de eerste 50 containers zijn nagekeken.")
                    break
    return containers


def check_bijdiensten(r: k.Run, host: str) -> None:
    if r.net.tcp_open(host, 5000):
        a = r.net.http(host, 5000, "/v2/_catalog", https=False) or r.net.http(host, 5000, "/v2/_catalog")
        if a is not None and a.status == 200 and isinstance(a.json(), dict) and "repositories" in a.json():
            r.vind("registry-open", host, "5000", f"{len(a.json()['repositories'] or [])} repositories (namen niet bewaard)")
    for poort in (9000, 9443):
        if r.net.tcp_open(host, poort):
            a = r.net.http(host, poort, "/api/status", https=poort == 9443)
            if a is not None and a.status == 200 and isinstance(a.json(), dict) and "Version" in a.json():
                r.vind("portainer-bereikbaar", host, str(poort), f"Portainer {str(a.json()['Version'])[:20]}")
    for poort, https in ((10250, True), (10255, False)):
        if r.net.tcp_open(host, poort):
            a = r.net.http(host, poort, "/pods", https=https)
            if a is not None and a.status == 200 and isinstance(a.json(), dict) and "items" in a.json():
                r.vind("kubelet-open", host, str(poort), f"{len(a.json()['items'] or [])} pods (inhoud niet bewaard)")


def checks(r: k.Run) -> None:
    rijen = []
    for host in r.doel["hosts"]:
        containers = check_api(r, host)
        check_bijdiensten(r, host)
        for c in containers:
            beoordeel_container(r, host, c)
        rijen += [[host, c["naam"], c["image"], "ja" if c["privileged"] else "nee"] for c in containers]
    for c in r.doel.get("inventaris") or []:
        beoordeel_container(r, "inventaris", c)
        rijen.append(["inventaris", c["naam"], c["image"], "ja" if c["privileged"] else "nee"])
    if not r.zwaar and not r.doel.get("inventaris"):
        r.notities.append("Licht profiel zonder inventaris: enkel de netwerkkant. Plak de uitvoer van "
                          "scripts/docker-inventaris.py voor de containerchecks.")
    if rijen:
        r.waarnemingen["tabel"] = {"titel": "Containers", "kop": ["Host", "Container", "Image", "Privileged"],
                                   "rijen": rijen[:300]}


MODULE = k.registreer(k.Module(
    slug="docker",
    naam="Docker/containers",
    beschrijving="Blootgestelde Docker-API/-socket, privileged containers, gevaarlijke mounts en images met bekende CVE's.",
    allowlist=lambda: config.DOCKER_ALLOWLIST,
    velden=[
        k.Veld("hosts", "Docker-hosts (IP's)", "tekst", True, "", "10.0.20.21, 10.0.20.22"),
        k.Veld("inventaris", "Inventaris (uitvoer van scripts/docker-inventaris.py, optioneel)", "tekstvak", False,
               "Draai het script op de host: enkel securityvelden, nooit omgevingsvariabelen.",
               maximum=1_000_000),
    ],
    catalogus=CATALOGUS,
    valideer=valideer,
    checks=checks,
    licht_uitleg="poorten 2375/2376/5000/9000/9443/10250/10255 en enkel /version-achtige GET's; containerchecks uit de geplakte inventaris.",
    zwaar_uitleg="+ als de Docker-API open staat: containerlijst en -configuratie lezen (GET, max 50 containers).",
))
