# =============================================================================
# backend/proxmox.py  -  Proxmox-API-client: snapshots maken, terugrollen, testen
# =============================================================================
# WAT:   Praat met de Proxmox-API (VE) om VÓÓR een destructieve aanval een
#        snapshot te maken, en er na afloop eventueel naar terug te rollen.
#        Ook een read-only testfunctie (GET /version) om te bevestigen dat de
#        token werkt zonder iets te veranderen.
# WAAROM: Dit is de HARDE poort van fase 2. De regel is: geen snapshot = geen
#        destructieve aanval. De orchestrator (main.py) roept create_snapshot()
#        aan vóór hij een intrusive/exploit-run toelaat; lukt dat niet, dan gaat
#        de aanval NIET door. Zo kan je altijd terug naar de staat van vóór.
#
# AUTH:   Proxmox-API-token. De header is:
#           Authorization: PVEAPIToken=USER@REALM!TOKENID=SECRET
#         De SECRET lezen we uit een bestand (rechten 600), nooit uit git/logs.
# =============================================================================
from __future__ import annotations

import functools
import ipaddress
import re
import threading
import time
from pathlib import Path

import httpx

from .config import config
from . import actielog


class ProxmoxError(RuntimeError):
    """Elke fout in de communicatie met Proxmox. De aanroeper vertaalt dit naar
    'aanval geblokkeerd', zodat een snapshot-probleem NOOIT stil wordt genegeerd.

    U3: de tekst wordt bij het maken al geredigeerd (actielog.redigeer). WAAROM: de
    melding gaat ongefilterd naar /proxmox/test, de Proxmox-status op het dashboard
    en de reden van een geblokkeerde run (attack_runs.command). Echode een proxy of
    foutpagina ooit de Authorization-header, dan stond het token daar leesbaar."""

    def __init__(self, *args):
        if args:
            args = (actielog.redigeer(args[0]),) + args[1:]
        super().__init__(*args)


# -----------------------------------------------------------------------------
# De secret één keer uit het bestand lezen (en in het geheugen houden).
# WAAROM uit een bestand: zo staat de geheime waarde niet in config.env of in
# git, enkel in een bestand met rechten 600 dat in de container gemount wordt.
# -----------------------------------------------------------------------------
def _token_secret() -> str:
    pad = config.PROXMOX_TOKEN_SECRET_FILE
    try:
        secret = Path(pad).read_text().strip()
    except OSError as e:
        raise ProxmoxError(
            f"Proxmox-token-bestand niet leesbaar ({pad}): {e}. "
            "Zonder token kan er geen snapshot gemaakt worden."
        )
    if not secret:
        raise ProxmoxError(f"Proxmox-token-bestand {pad} is leeg.")
    return secret


def _auth_header() -> dict:
    return {"Authorization": f"PVEAPIToken={config.PROXMOX_TOKEN_ID}={_token_secret()}"}


def _base_url() -> str:
    return f"https://{config.PROXMOX_HOST}:{config.PROXMOX_PORT}/api2/json"


def _client() -> httpx.Client:
    # verify=PROXMOX_VERIFY_TLS: bij een zelf-ondertekend Proxmox-cert kan je dit
    # op 'false' zetten in config.env (alleen in je eigen LAN verantwoord).
    return httpx.Client(
        base_url=_base_url(),
        headers=_auth_header(),
        verify=config.PROXMOX_VERIFY_TLS,
        timeout=config.PROXMOX_TIMEOUT,
    )


# -----------------------------------------------------------------------------
# Padstukken controleren vóór ze in een API-pad belanden (backlog H10).
# WAT:   node = hostnaamvorm (letters, cijfers, '-', '.'), vm_id = positief getal,
#        snapshotnaam = Proxmox-vorm (letter, dan letters/cijfers/'_'/'-', max 40).
# WAAROM: node en vm_id komen uit de DB (CF-sync, doelpagina) en bij /proxmox/test
#        rechtstreeks uit de URL. Ze gaan als f-string in het pad; een node als
#        '../access/acl' of 'pve1/qemu/101/status/stop?' zou met de token van de
#        orchestrator een ander API-pad raken dan bedoeld. Liever weigeren dan
#        hopen dat httpx of pveproxy het opvangt.
# -----------------------------------------------------------------------------
_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_SNAP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,39}$")


# Backlog N1: een taak-id (UPID) zoals Proxmox het teruggeeft, bv.
# UPID:pve1:000A1B2C:0F3D2E1A:6745F0A1:vzsnapshot:9103:root@pam!orch:
# Bewust ruim op de VORM (velden verschillen per versie) maar streng op de TEKENS: geen
# '/', '?', '#', '%' of witruimte, zodat het id nooit een ander URL-pad kan maken.
# WAAROM niet strenger: een echt id dat we weigeren, laat ook de ROLLBACK na een aanval
# falen. Dat risico is groter dan het risico dat we hier afdekken.
_UPID_RE = re.compile(r"UPID:[A-Za-z0-9:._@!-]{1,250}")


def _data(r: httpx.Response, standaard):
    """Het 'data'-veld van een Proxmox-antwoord, met het verwachte type.
    Backlog N2: een antwoord zonder JSON (HTML-foutpagina van een proxy, lege body)
    gaf een ValueError, en een JSON-lijst een AttributeError. Die vielen buiten elke
    'except ProxmoxError': na een aanval kon zo de ROLLBACK, het herstarten of het
    opruimen van de snapshot met een vreemde fout afbreken. Nu altijd ProxmoxError."""
    try:
        body = r.json()
    except ValueError:
        raise ProxmoxError(f"Proxmox gaf geen JSON (HTTP {r.status_code})")
    if not isinstance(body, dict):
        raise ProxmoxError("Proxmox gaf geen JSON-object")
    data = body.get("data", standaard)
    if data is None:
        return standaard
    if standaard is not None and not isinstance(data, type(standaard)):
        raise ProxmoxError(f"onverwacht Proxmox-antwoord ({type(data).__name__})")
    return data


def _controleer_pad(node, vm_id=None, snapname=None) -> None:
    """Gooit ProxmoxError als een padstuk niet de verwachte vorm heeft.
    Backlog N1: fullmatch i.p.v. match met '$'. WAAROM: '$' laat een regeleinde aan
    het einde toe; 'pve1\n' uit de DB of CF-inventaris kwam zo door de controle."""
    if not isinstance(node, str) or not _NODE_RE.fullmatch(node):
        raise ProxmoxError(f"ongeldige Proxmox-node {str(node)[:40]!r}")
    if vm_id is not None and not (isinstance(vm_id, int) and not isinstance(vm_id, bool) and vm_id > 0):
        raise ProxmoxError(f"ongeldig vm_id {str(vm_id)[:20]!r}")
    if snapname is not None and (not isinstance(snapname, str) or not _SNAP_RE.fullmatch(snapname)):
        raise ProxmoxError(f"ongeldige snapshotnaam {str(snapname)[:50]!r}")


def _controleer_upid(upid) -> str:
    """Het taak-id komt uit het antwoord van Proxmox en gaat terug in een URL-pad.
    Backlog N1: enkel de vaste UPID-vorm, zodat een vreemd antwoord (proxy, verkeerde
    host, '../') ons nooit een ander API-pad laat opvragen."""
    if not isinstance(upid, str) or not _UPID_RE.fullmatch(upid):
        raise ProxmoxError(f"onverwacht taak-id van Proxmox {str(upid)[:60]!r}")
    return upid


# -----------------------------------------------------------------------------
# qemu (VM) of lxc (container)? De API-paden verschillen. We leiden het af uit
# het vm_type van het target; standaard 'qemu' (een gewone VM).
# -----------------------------------------------------------------------------
def _kind_path(vm_type: str | None) -> str:
    return "lxc" if (vm_type or "qemu").lower() == "lxc" else "qemu"


# -----------------------------------------------------------------------------
# READ-ONLY test: werkt de token? Verandert NIETS op Proxmox.
# -----------------------------------------------------------------------------
def test_connection() -> dict:
    """GET /version. Geeft bij succes de Proxmox-versie terug; anders ProxmoxError."""
    try:
        with _client() as c:
            r = c.get("/version")
            r.raise_for_status()
            return _data(r, {})
    except httpx.HTTPError as e:
        raise ProxmoxError(f"Testcall naar Proxmox mislukt: {e}")


# -----------------------------------------------------------------------------
# GECACHTE READ-ONLY GEZONDHEIDSCHECK (voor het dashboard).
# WAAROM gecached + achtergrond: test_connection() is een netwerk-call (tot
# PROXMOX_TIMEOUT). Die mag de dashboard-render NOOIT ophouden. Daarom tonen we de
# laatst bekende status meteen en verversen we 'm in de achtergrond als hij oud is.
# Verandert NIETS op Proxmox: enkel GET /version.
# -----------------------------------------------------------------------------
_HEALTH_TTL = 60  # seconden dat een gecachte status 'vers' blijft
_health_cache = {"ok": None, "info": "nog niet gecontroleerd", "ts": 0.0}
_health_lock = threading.Lock()
_health_refreshing = threading.Event()


def _refresh_health() -> None:
    """Doet de echte (read-only) check en schrijft het resultaat in de cache."""
    if not config.PROXMOX_HOST:
        with _health_lock:
            _health_cache.update(ok=None, info="niet geconfigureerd (PROXMOX_HOST leeg)", ts=time.time())
        return
    try:
        versie = test_connection()
        v = versie.get("version") or versie.get("release") or "ok"
        with _health_lock:
            _health_cache.update(ok=True, info=f"Proxmox {v}", ts=time.time())
    except ProxmoxError as e:
        with _health_lock:
            _health_cache.update(ok=False, info=str(e)[:200], ts=time.time())


def health(max_age: int = _HEALTH_TTL) -> dict:
    """Geeft de (gecachte) Proxmox-gezondheid terug: {ok, info, ts}. Is de cache
    ouder dan max_age, dan wordt hij in de ACHTERGROND ververst (één tegelijk) en
    krijg je nu nog de vorige waarde. ok=True (bereikbaar), False (fout) of
    None (nog niet gecontroleerd / niet geconfigureerd)."""
    with _health_lock:
        snapshot = dict(_health_cache)
    if (time.time() - snapshot["ts"]) > max_age and not _health_refreshing.is_set():
        _health_refreshing.set()

        def _bg() -> None:
            try:
                _refresh_health()
            finally:
                _health_refreshing.clear()

        threading.Thread(target=_bg, name="proxmox-health", daemon=True).start()
    return snapshot


def list_nodes() -> list[str]:
    """Read-only: de namen van de nodes van dit cluster (GET /nodes, vast pad)."""
    try:
        with _client() as c:
            r = c.get("/nodes")
            r.raise_for_status()
            return [str(n["node"]) for n in _data(r, []) if isinstance(n, dict) and n.get("node")]
    except httpx.HTTPError as e:
        raise ProxmoxError(f"nodes opvragen mislukt: {e}")


def list_vms(node: str) -> list[dict]:
    """Read-only: alle VM's én containers op een node (handig om vm_id's te vinden)."""
    _controleer_pad(node)
    out: list[dict] = []
    try:
        with _client() as c:
            for kind in ("qemu", "lxc"):
                r = c.get(f"/nodes/{node}/{kind}")
                r.raise_for_status()
                for vm in _data(r, []):
                    if not isinstance(vm, dict):
                        continue
                    vm["vm_type"] = kind
                    out.append(vm)
    except httpx.HTTPError as e:
        raise ProxmoxError(f"VM-lijst ophalen van node '{node}' mislukt: {e}")
    return out


# -----------------------------------------------------------------------------
# Taken in Proxmox zijn asynchroon: een snapshot-call geeft een UPID terug en je
# moet pollen tot de taak 'stopped' is. Dit wacht daarop en controleert dat ze
# echt met exitstatus 'OK' eindigde.
# -----------------------------------------------------------------------------
def list_snapshots(node: str, vm_id: int, vm_type: str | None) -> list[dict]:
    """Read-only: alle snapshots van een VM/CT. Elk item heeft o.a. 'name' en
    'snaptime' (epoch-seconden). WAAROM: nodig om verlaten orchestrator-snapshots
    (naam 'preattack-*') op te sporen en op te ruimen (fase 5)."""
    _controleer_pad(node, vm_id)
    kind = _kind_path(vm_type)
    try:
        with _client() as c:
            r = c.get(f"/nodes/{node}/{kind}/{vm_id}/snapshot")
            r.raise_for_status()
            # Proxmox geeft ook een 'current'-pseudo-snapshot terug; die filteren we eruit.
            # (Enkel dicts: een vreemd element in de lijst mag de opruimsweep niet breken.)
            return [s for s in _data(r, []) if isinstance(s, dict) and s.get("name") != "current"]
    except httpx.HTTPError as e:
        raise ProxmoxError(f"Snapshot-lijst van {kind} {vm_id} op '{node}' mislukt: {e}")


# -----------------------------------------------------------------------------
# ACTIELOGBOEK voor elke Proxmox-schrijfactie (snapshot, start, rollback, delete).
# WAT:   Vóór de API-call een '<actie>.start'-regel (STRENG: lukt die niet, dan gaat
#        de call niet door -> ProxmoxError, zelfde pad als een mislukte call), en
#        erna een '<actie>.einde'-regel met 'ok' of de foutmelding.
# WAAROM hier en niet in de runner: zo valt élke weg naar Proxmox eronder, ook de
#        snapshot-cleanup (cleanup.py) en toekomstige aanroepers. Een rollback stopt
#        + herstart een VM/CT (zie incident 23-11): die moet altijd traceerbaar zijn.
# -----------------------------------------------------------------------------
_API_SJABLONEN = {
    "proxmox.snapshot": "POST /nodes/{node}/{kind}/{vm_id}/snapshot snapname={snap}",
    "proxmox.start": "POST /nodes/{node}/{kind}/{vm_id}/status/start",
    "proxmox.rollback": "POST /nodes/{node}/{kind}/{vm_id}/snapshot/{snap}/rollback",
    "proxmox.snapshot_verwijderen": "DELETE /nodes/{node}/{kind}/{vm_id}/snapshot/{snap}",
}


def _doel_voor_vm(node: str, vm_id: int) -> tuple[int | None, str | None]:
    """Zoekt het doel (target_id, ip) bij deze vm_id, zodat de logregel ook op de
    doelpagina/filter verschijnt. Nooit-fataal: geen match = enkel de vm in de log."""
    try:
        from . import db
        rij = db.query(
            "SELECT id, ip FROM targets WHERE vm_id = %s "
            "AND (proxmox_node = %s OR proxmox_node IS NULL) ORDER BY id LIMIT 1",
            (vm_id, node),
        )
        if rij:
            return rij[0]["id"], str(rij[0]["ip"])
    except Exception:
        pass
    return None, None


# -----------------------------------------------------------------------------
# PT-07 (security review 21-12): snapshot en rollback werkten op een opgeslagen vm_id
# die nooit met het doeladres vergeleken werd. Een tikfout, een verschoven import of
# een waarde uit ClusterForge was genoeg om een ANDERE gast terug te rollen.
#   1. PROXMOX_VMID_RANGE: buiten dit bereik geen enkele schrijfactie (alle callers).
#   2. Vóór de snapshot: het adres van de gast zelf (LXC-config/interfaces, QEMU-
#      guest-agent of cloud-init) moet het doeladres zijn. Niet te bepalen = weigeren.
# -----------------------------------------------------------------------------
def _vmid_bereik() -> tuple[int, int] | None:
    ruw = str(getattr(config, "PROXMOX_VMID_RANGE", "") or "").strip()
    if not ruw:
        return None
    try:
        lo, hi = (int(x) for x in ruw.split("-", 1))
    except ValueError:
        # Fail-closed: een onleesbaar bereik laat niets door.
        raise ProxmoxError(f"PROXMOX_VMID_RANGE onleesbaar ({ruw[:30]!r}); verwacht bv. 9100-9199")
    return (lo, hi) if lo <= hi else (hi, lo)


def _controleer_bereik(vm_id) -> None:
    bereik = _vmid_bereik()
    if bereik and not (bereik[0] <= int(vm_id) <= bereik[1]):
        raise ProxmoxError(f"vm_id {vm_id} ligt buiten PROXMOX_VMID_RANGE {bereik[0]}-{bereik[1]}")


_IP_IN_NET = re.compile(r"(?:^|,)ip6?=([0-9A-Fa-f.:]+)(?:/\d+)?(?:,|$)")


def _adressen_uit_tekst(waarde) -> set[str]:
    """'name=eth0,bridge=vmbr0,ip=10.0.250.9/24' of 'ip=10.0.250.9/24,gw=...' -> {ip}."""
    uit: set[str] = set()
    for m in _IP_IN_NET.finditer(str(waarde or "")):
        try:
            uit.add(str(ipaddress.ip_address(m.group(1))))
        except ValueError:
            pass
    return uit


def adressen_van(node: str, vm_id: int, vm_type: str | None) -> set[str]:
    """Read-only: de IP-adressen die Proxmox van deze gast kent. Leeg = onbekend."""
    _controleer_pad(node, vm_id)
    kind = _kind_path(vm_type)
    uit: set[str] = set()
    try:
        with _client() as c:
            r = c.get(f"/nodes/{node}/{kind}/{vm_id}/config")
            r.raise_for_status()
            conf = _data(r, {})
            for k, v in conf.items():
                if re.fullmatch(r"(net|ipconfig)\d+", str(k)):
                    uit |= _adressen_uit_tekst(v)
            if uit:
                return uit
            # DHCP of geen statisch adres: vraag het de draaiende gast.
            if kind == "lxc":
                r = c.get(f"/nodes/{node}/lxc/{vm_id}/interfaces")
                if r.status_code == 200:
                    for nic in _data(r, []):
                        if isinstance(nic, dict):
                            for veld in ("inet", "inet6"):
                                adres = str(nic.get(veld) or "").split("/")[0]
                                try:
                                    uit.add(str(ipaddress.ip_address(adres)))
                                except ValueError:
                                    pass
            else:
                r = c.get(f"/nodes/{node}/qemu/{vm_id}/agent/network-get-interfaces")
                if r.status_code == 200:
                    res = _data(r, {}).get("result") or []
                    for nic in res if isinstance(res, list) else []:
                        for a in (nic.get("ip-addresses") or []) if isinstance(nic, dict) else []:
                            try:
                                uit.add(str(ipaddress.ip_address(str(a.get("ip-address", "")))))
                            except ValueError:
                                pass
    except httpx.HTTPError as e:
        raise ProxmoxError(f"adres van {kind} {vm_id} op '{node}' niet leesbaar: {e}")
    return {a for a in uit if not ipaddress.ip_address(a).is_loopback}


def controleer_vm(node: str, vm_id: int, vm_type: str | None, verwacht_ip: str) -> None:
    """PT-07: gooit ProxmoxError als de gast buiten PROXMOX_VMID_RANGE valt of het
    doeladres niet zelf draagt. Onbepaalbaar adres = weigeren (fail-closed)."""
    _controleer_pad(node, vm_id)
    _controleer_bereik(vm_id)
    verwacht = str(ipaddress.ip_address(str(verwacht_ip)))
    adressen = adressen_van(node, vm_id, vm_type)
    if not adressen:
        raise ProxmoxError(f"adres van vm {vm_id} niet te bepalen (geen statisch IP en geen "
                           "guest-agent/interfaces): snapshot geweigerd")
    if verwacht not in adressen:
        raise ProxmoxError(f"vm {vm_id} op '{node}' heeft niet het doeladres {verwacht} "
                           f"(wel: {', '.join(sorted(adressen))[:120]}): snapshot geweigerd")


def _gelogd(actie: str):
    """Decorator: logt start (streng) + einde rond een Proxmox-schrijfactie."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(node, vm_id, vm_type, *args, **kwargs):
            kind = _kind_path(vm_type)
            snap = args[0] if args else kwargs.get("snapname", "")
            # Eerst de padstukken (H10): een ongeldige node of naam bereikt Proxmox
            # nooit. ProxmoxError = zelfde pad als een mislukte call (aanval geblokkeerd).
            _controleer_pad(node, vm_id, snap if actie != "proxmox.start" else None)
            # PT-07: elke schrijfactie enkel binnen PROXMOX_VMID_RANGE (als ingesteld).
            _controleer_bereik(vm_id)
            commando = _API_SJABLONEN[actie].format(node=node, kind=kind, vm_id=vm_id, snap=snap)
            target_id, ip = _doel_voor_vm(node, vm_id)
            doel = f"{ip} ({kind} {vm_id} op {node})" if ip else f"{kind} {vm_id} op {node}"
            try:
                start_id = actielog.log_actie(f"{actie}.start", doel=doel, target_id=target_id,
                                              commando=commando, streng=True)
            except actielog.ActielogFout as e:
                raise ProxmoxError(str(e))
            try:
                uitkomst = fn(node, vm_id, vm_type, *args, **kwargs)
            except Exception as e:
                actielog.log_actie(f"{actie}.einde", doel=doel, target_id=target_id,
                                   commando=commando, resultaat=f"FOUT: {e}",
                                   details={"start_id": start_id})
                raise
            actielog.log_actie(f"{actie}.einde", doel=doel, target_id=target_id,
                               commando=commando, resultaat="ok",
                               details={"start_id": start_id})
            return uitkomst
        return wrapper
    return deco


def _wait_for_task(client: httpx.Client, node: str, upid: str) -> None:
    upid = _controleer_upid(upid)
    deadline = time.time() + config.PROXMOX_TASK_TIMEOUT
    while time.time() < deadline:
        r = client.get(f"/nodes/{node}/tasks/{upid}/status")
        r.raise_for_status()
        data = _data(r, {})
        if data.get("status") == "stopped":
            exit_status = data.get("exitstatus", "")
            if exit_status != "OK":
                raise ProxmoxError(f"Proxmox-taak eindigde met fout: {exit_status}")
            return
        time.sleep(2)
    raise ProxmoxError(f"Proxmox-taak {upid} duurde te lang (> {config.PROXMOX_TASK_TIMEOUT}s)")


# -----------------------------------------------------------------------------
# SNAPSHOT MAKEN  -  de kern van fase 2.
# WAAROM vmstate=0: we nemen een snapshot van de schijf, niet van het RAM. Dat is
# sneller en volstaat om terug te rollen naar de staat van vóór de aanval.
# -----------------------------------------------------------------------------
@_gelogd("proxmox.snapshot")
def create_snapshot(node: str, vm_id: int, vm_type: str | None, snapname: str,
                    beschrijving: str = "", verwacht_ip: str | None = None) -> str:
    """Maakt een snapshot en wacht tot hij klaar is. Geeft de snapshotnaam terug
    bij succes; gooit ProxmoxError als er ook maar iets misgaat (= geen aanval).
    verwacht_ip (PT-07): eerst controleren dat de gast dit adres draagt."""
    if verwacht_ip is not None:
        controleer_vm(node, vm_id, vm_type, verwacht_ip)
    kind = _kind_path(vm_type)
    # WAAROM vmstate alleen voor QEMU: bij een VM bepaalt vmstate of ook het RAM
    # mee in de snapshot gaat (0 = enkel schijf). LXC-containers kennen die
    # parameter niet; Proxmox weigert de call dan met HTTP 400 ("property is not
    # defined in schema"). Dus voor een container sturen we vmstate NIET mee.
    data = {"snapname": snapname, "description": beschrijving or "orchestrator pre-attack"}
    if kind == "qemu":
        data["vmstate"] = 0
    try:
        with _client() as c:
            r = c.post(f"/nodes/{node}/{kind}/{vm_id}/snapshot", data=data)
            r.raise_for_status()
            upid = _data(r, None)
            if not upid:
                raise ProxmoxError("Proxmox gaf geen taak-id (UPID) terug voor de snapshot.")
            _wait_for_task(c, node, upid)
    except httpx.HTTPError as e:
        raise ProxmoxError(f"Snapshot maken van {kind} {vm_id} op '{node}' mislukt: {e}")
    return snapname


# -----------------------------------------------------------------------------
# TERUGROLLEN  -  na een destructieve aanval terug naar de snapshot.
# -----------------------------------------------------------------------------
@_gelogd("proxmox.start")
def start_vm(node: str, vm_id: int, vm_type: str | None) -> None:
    """Start een VM/CT. WAAROM nodig: een rollback naar een schijf-snapshot (zonder
    RAM-state) laat de VM/CT GESTOPT achter. Na een rollback moeten we het doel dus
    opnieuw starten, anders vindt de volgende aanval-run het doel offline."""
    kind = _kind_path(vm_type)
    try:
        with _client() as c:
            r = c.post(f"/nodes/{node}/{kind}/{vm_id}/status/start")
            r.raise_for_status()
            upid = _data(r, None)
            if upid:
                _wait_for_task(c, node, upid)
    except httpx.HTTPError as e:
        raise ProxmoxError(f"Starten van {kind} {vm_id} op '{node}' mislukt: {e}")


@_gelogd("proxmox.rollback")
def rollback_snapshot(node: str, vm_id: int, vm_type: str | None, snapname: str) -> None:
    kind = _kind_path(vm_type)
    try:
        with _client() as c:
            r = c.post(f"/nodes/{node}/{kind}/{vm_id}/snapshot/{snapname}/rollback")
            r.raise_for_status()
            upid = _data(r, None)
            if upid:
                _wait_for_task(c, node, upid)
    except httpx.HTTPError as e:
        raise ProxmoxError(f"Terugrollen naar snapshot '{snapname}' mislukt: {e}")


# -----------------------------------------------------------------------------
# SNAPSHOT OPRUIMEN  -  optioneel, als je de staat NIET terugrolt maar wel de
# snapshot wil weggooien om schijfruimte vrij te maken.
# -----------------------------------------------------------------------------
@_gelogd("proxmox.snapshot_verwijderen")
def delete_snapshot(node: str, vm_id: int, vm_type: str | None, snapname: str) -> None:
    kind = _kind_path(vm_type)
    try:
        with _client() as c:
            r = c.delete(f"/nodes/{node}/{kind}/{vm_id}/snapshot/{snapname}")
            r.raise_for_status()
            upid = _data(r, None)
            if upid:
                _wait_for_task(c, node, upid)
    except httpx.HTTPError as e:
        raise ProxmoxError(f"Snapshot '{snapname}' verwijderen mislukt: {e}")
