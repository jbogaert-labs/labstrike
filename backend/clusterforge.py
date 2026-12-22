# =============================================================================
# backend/clusterforge.py  -  Scan-resultaten doorsturen naar ClusterForge
# =============================================================================
# WAT:   Uploadt nmap-XML van een run naar het ClusterForge-import-endpoint, zodat
#        de ClusterForge-agents de fixes kunnen toepassen (met kopie/rollback,
#        gelogd). ClusterForge is een EXTRA bestemming: alle info blijft ook in de
#        eigen orchestrator-DB/web-UI staan.
# WAAROM apart bestand: de upload-logica staat los van de aanval-engine, en kan
#        uitgezet worden (CLUSTERFORGE_ENABLED) zonder de rest te raken.
#
# AUTH:  Bearer-token. Dat staat in een beschermd bestand (600) op de box, nooit
#        in git. Pad = CLUSTERFORGE_TOKEN_FILE.
# =============================================================================
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

import httpx

from . import db
from .config import config
from .logging_setup import log

_log = log("clusterforge")


def log_sync(soort: str, ok: bool, samenvatting: str = "", *,
             run_id: int | None = None, target_id: int | None = None) -> None:
    """Schrijft één regel in cf_sync_log (voedt het CF-sync-paneel in de UI).
    WAAROM: zo zie je in het dashboard wanneer de laatste inventaris-sync, import of
    findings-push was en waarom die eventueel faalde, zonder in de containerlog te
    moeten zoeken. NIET-FATAAL: ontbreekt de tabel nog (schema.sql niet herladen) of
    faalt de DB, dan loggen we enkel een waarschuwing — de CF-actie zelf mag hier
    nooit op stuklopen. Schrijf hier nooit tokens of payloads in, enkel tellingen."""
    try:
        db.execute(
            """INSERT INTO cf_sync_log (soort, ok, samenvatting, run_id, target_id)
               VALUES (%s, %s, %s, %s, %s)""",
            (soort, bool(ok), (samenvatting or "")[:500], run_id, target_id),
        )
    except Exception as e:  # tabel ontbreekt / DB-fout: niet fataal
        _log.warning("cf_sync_log schrijven mislukt (%s): %s", soort, e)
    # Ook in het onveranderlijke actielogboek: gegevens die naar/van ClusterForge
    # gingen zijn een actie met gevolgen buiten deze box. Lazy import om een
    # import-kring te vermijden; niet-fataal (log_actie gooit niet zonder streng).
    from . import actielog
    actielog.log_actie(f"cf.{soort}", target_id=target_id, run_id=run_id,
                       resultaat=("ok" if ok else "FOUT") + (f": {samenvatting}" if samenvatting else ""))


class ClusterForgeError(RuntimeError):
    """Een upload naar ClusterForge mislukte. Niet-fataal: de run zelf en de eigen
    DB blijven intact; we loggen enkel dat het doorsturen niet lukte."""


def _token() -> str:
    return Path(config.CLUSTERFORGE_TOKEN_FILE).read_text().strip()


def _auth_headers() -> dict:
    """Auth-header in de stijl die CF verwacht. ClusterForge accepteert zowel
    'Authorization: Bearer cfi_…' als 'X-API-Key: cfi_…'; CLUSTERFORGE_AUTH_STYLE
    bepaalt welke we sturen. WAAROM uit config: zodat je niet in de code hoeft als
    CF de ene of de andere stijl wil."""
    token = _token()
    if config.CLUSTERFORGE_AUTH_STYLE == "apikey":
        return {"X-API-Key": token}
    return {"Authorization": f"Bearer {token}"}


def _alleen_https(request: httpx.Request) -> None:
    """PT-06 (security review 21-12): elke CF-call draagt een sleutel (cfi_/cfa_). Over
    http:// gaat die leesbaar over het netwerk, en kan wie meeluistert ook de inventaris
    (doeltype, toestemmingen, vm_id) vervalsen. Enkel https, tenzij bewust anders."""
    if request.url.scheme != "https" and not config.CLUSTERFORGE_HTTP_TOESTAAN:
        raise ClusterForgeError(
            f"ClusterForge-URL gebruikt {request.url.scheme}:// - sleutel niet verstuurd. "
            "Gebruik https:// (of zet CLUSTERFORGE_HTTP_TOESTAAN=true, enkel in een vertrouwd LAN).")


def _cf_client() -> httpx.Client:
    return httpx.Client(timeout=config.CLUSTERFORGE_TIMEOUT,
                        event_hooks={"request": [_alleen_https]})


def enabled() -> bool:
    """Alleen uploaden als het aanstaat, er een URL is én het token-bestand bestaat."""
    return bool(
        config.CLUSTERFORGE_ENABLED
        and config.CLUSTERFORGE_URL
        and Path(config.CLUSTERFORGE_TOKEN_FILE).exists()
    )


def upload_nmap_xml(xml_paths: list[str]) -> dict:
    """Stuurt één of meer nmap-XML-bestanden als multipart naar het import-endpoint.
    Bij succes (201) geeft CF JSON terug met o.a. 'run_id'; die lezen we uit en geven
    we mee terug, zodat we later met GET /runs/{id} de patch-status kunnen opvragen.
    Gooit ClusterForgeError bij een fout, zodat de aanroeper het netjes kan loggen
    zonder te crashen.

    Teruggave: {status, run_id, hosts_up, open_ports, findings, url, body}.
    """
    try:
        headers = _auth_headers()
    except OSError as e:
        raise ClusterForgeError(f"ClusterForge-token niet leesbaar: {e}")

    files = []
    for p in xml_paths:
        pad = Path(p)
        if pad.exists() and pad.stat().st_size > 0:
            # Veldnaam 'file' zoals in Jonas' import-curl (-F file=@...).
            files.append(("file", (pad.name, pad.read_bytes(), "application/xml")))
    if not files:
        raise ClusterForgeError("geen (niet-lege) XML-bestanden om te uploaden")

    try:
        with _cf_client() as c:
            r = c.post(config.CLUSTERFORGE_URL, headers=headers, files=files)
            r.raise_for_status()
    except httpx.HTTPStatusError as e:
        # 401 = foute sleutel, 429 = te veel pogingen: expliciet melden voor de log.
        code = e.response.status_code
        hint = {401: "foute/ontbrekende importsleutel", 429: "te veel pogingen (rate-limit)"}.get(code, "")
        raise ClusterForgeError(f"CF-import gaf HTTP {code}{(' - ' + hint) if hint else ''}")
    except httpx.HTTPError as e:
        raise ClusterForgeError(f"upload naar ClusterForge mislukt: {e}")

    # 201-antwoord uitlezen. Defensief: als het geen (verwachte) JSON is, geven we
    # nog steeds de status + ruwe body terug i.p.v. te crashen.
    data = {}
    try:
        data = r.json()
    except ValueError:
        pass
    return {
        "status": r.status_code,
        "run_id": data.get("run_id"),
        "hosts_up": data.get("hosts_up"),
        "open_ports": data.get("open_ports"),
        "findings": data.get("findings"),
        "url": data.get("url"),
        "body": r.text[:500],
    }


_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def run_status(cf_run_id) -> dict:
    """Leest van ClusterForge terug wat er na een import automatisch gefixt is, via
    GET /api/import/v1/runs/{id}. Geeft de JSON van CF terug (ruw, genormaliseerd
    met 'ok'). WAAROM: dit sluit de patch->hertest-lus — we zien wat CF aan zijn
    kant deed, en bevestigen het daarna zelf met een herscan.

    Gooit ClusterForgeError bij een fout. Doet niets (ok=False) als het endpoint
    nog niet geconfigureerd is (CLUSTERFORGE_RUN_STATUS_URL leeg)."""
    url_sjabloon = config.CLUSTERFORGE_RUN_STATUS_URL
    if not url_sjabloon or cf_run_id in (None, ""):
        return {"ok": False, "reden": "geen run-status-URL of run_id geconfigureerd"}
    try:
        headers = _auth_headers()
    except OSError as e:
        raise ClusterForgeError(f"ClusterForge-token niet leesbaar: {e}")

    # Backlog I1: de run-id komt uit een eerder CF-antwoord (bewaard in de DB) en gaat
    # in het URL-pad. Enkel letters, cijfers, '-' en '_' (CF geeft een getal of een
    # korte code). WAAROM: zelfde soort gat als de Proxmox-node (H10); een id als
    # '../../v1/pentest/nodes' of 'x?scope=…' zou met onze sleutel een ander CF-pad
    # raken. Liever een duidelijke fout dan een call naar een pad dat we niet bedoelden.
    run_id = str(cf_run_id)
    if not _RUN_ID_RE.match(run_id):
        raise ClusterForgeError(f"ongeldige CF-run-id {run_id[:40]!r}")
    url = url_sjabloon.replace("{id}", run_id)
    try:
        with _cf_client() as c:
            r = c.get(url, headers=headers)
            r.raise_for_status()
            data = r.json()
    except httpx.HTTPStatusError as e:
        raise ClusterForgeError(f"CF run-status gaf HTTP {e.response.status_code}")
    except (httpx.HTTPError, ValueError) as e:
        raise ClusterForgeError(f"CF run-status ophalen mislukt: {e}")
    # N7: CF hoort een JSON-object te geven. Een lijst of getal gaf hier een
    # TypeError die de hertest (vangt enkel ClusterForgeError) liet crashen.
    if not isinstance(data, dict):
        raise ClusterForgeError(f"CF run-status gaf geen JSON-object ({type(data).__name__})")
    data["ok"] = True
    return data


# Sleutels waaronder CF (of een latere versie ervan) de lijst gefixte items kan
# zetten. WAAROM meerdere: het run-status-endpoint wordt nog opgeleverd en het
# exacte schema ligt niet vast; we willen niet breken op een naamverschil.
_CF_LIJST_SLEUTELS = ("fixed", "patched", "remediations", "fixes", "resolved",
                      "findings", "results", "items")
_CF_GEFIXT_WOORDEN = ("fixed", "patched", "resolved", "remediated", "gefixt", "opgelost", "done")
# N7: ontkenningen. 'unfixed', 'not_patched', 'unresolved', 'fix_failed' of 'niet
# opgelost' bevatten ook een gefixt-woord en telden zo als gefixt. Een status met
# een van deze stukken is NOOIT gefixt (bij twijfel: niet gefixt).
_CF_NIET_GEFIXT_RE = re.compile(
    r"(^|[^a-z])(un|not|non|niet|nog|no|never|nooit)([^a-z]|(?=fix|patch|resol|remed|done))"
    r"|fail|pending|partial|wacht|bezig|progress|todo|open")


def _status_gefixt(status: str) -> bool:
    """True enkel als de CF-status een gefixt-woord bevat en geen ontkenning."""
    return (any(w in status for w in _CF_GEFIXT_WOORDEN)
            and not _CF_NIET_GEFIXT_RE.search(status))


# R8: grenzen op wat CF ons teruggeeft. WAAROM: een antwoord met 100.000 items (of
# één titel van een megabyte) werd volledig in cf_patchstatus bewaard en per
# bevinding doorzocht: de doelpagina werd traag of liep vast.
MAX_CF_ITEMS = 1000
MAX_CF_VELD = 300


def _cf_veld(waarde) -> str:
    """R8: één veld uit een CF-item als korte tekst (lijst/object/getal -> tekst)."""
    return str(waarde if waarde is not None else "")[:MAX_CF_VELD]


def normaliseer_cf_status(raw: dict | None) -> dict:
    """Maakt van het (nog niet vast-gevormde) CF run-status-antwoord één vaste,
    veilige samenvatting, zodat de hertest-lus er iets mee kan zonder te crashen op
    een onbekend veld. CF is CONTEXT, geen bewijs: deze functie markeert NIETS als
    opgelost — dat doet alleen onze eigen herscan (findings.markeer_opgelost_...).

    Teruggave: {ok, status, aantal_gefixt, gefixt:[{host,port,titel,cve,status}]}.
    """
    # N7: een niet-object (lijst, tekst) is 'geen CF-status', geen crash.
    if not isinstance(raw, dict):
        raw = None
    if not raw or not raw.get("ok"):
        reden = (raw or {}).get("reden") or (raw or {}).get("fout") or "geen CF-status"
        return {"ok": False, "status": reden, "aantal_gefixt": 0, "gefixt": []}

    # Zoek de lijst met (gefixte) items onder een van de gangbare sleutels.
    kandidaten: list = []
    for sleutel in _CF_LIJST_SLEUTELS:
        v = raw.get(sleutel)
        if isinstance(v, list):
            kandidaten = v
            break

    gefixt, gezien, afgekapt = [], set(), 0
    for item in kandidaten:
        if not isinstance(item, dict):
            continue
        status = _cf_veld(item.get("status") or item.get("state")).lower()
        # Is er een status-veld, neem dan enkel de echt-gefixte mee; zonder status-
        # veld nemen we het item aan zoals het is (de lijst heet dan al 'fixed').
        if status and not _status_gefixt(status):
            continue
        nieuw = {
            "host": _cf_veld(item.get("host") or item.get("ip") or item.get("target")),
            "port": _cf_veld(item.get("port") or item.get("poort")),
            "titel": _cf_veld(item.get("title") or item.get("titel") or item.get("name") or item.get("vuln")),
            "cve": _cf_veld(item.get("cve") or item.get("cve_id")),
            "status": status or "gefixt",
        }
        # R8: hetzelfde item twee keer telt één keer; boven MAX_CF_ITEMS kappen we af.
        sleutel = (nieuw["host"], nieuw["port"], nieuw["titel"].lower(), nieuw["cve"].upper())
        if sleutel in gezien:
            continue
        if len(gefixt) >= MAX_CF_ITEMS:
            afgekapt += 1
            continue
        gezien.add(sleutel)
        gefixt.append(nieuw)

    uit = {
        "ok": True,
        "status": _cf_veld(raw.get("status") or raw.get("state") or "klaar"),
        "aantal_gefixt": len(gefixt),
        "gefixt": gefixt,
    }
    if afgekapt:
        uit["afgekapt"] = afgekapt
        _log.warning("CF-status: %s item(s) boven de grens van %s genegeerd", afgekapt, MAX_CF_ITEMS)
    return uit


# =============================================================================
# Inventaris-sync  -  doelen + doeltype uit de CF-cluster-topologie halen
# =============================================================================
# WAT:   Haalt (als CLUSTERFORGE_INVENTORY_URL gezet is) de nodelijst van CF op en
#        werkt daarmee de 'targets'-tabel bij: een gekloonde template-VM wordt
#        'wegwerp' (aanvalbaar), al het andere 'productie' (enkel scans).
# WAAROM: CF kent de topologie, de orchestrator niet. Zo hoeft Jonas doelen niet
#        dubbel te onderhouden. De sync is TOLERANT (onbekend schema breekt niet) en
#        FAIL-SAFE (alles wat niet expliciet een kloon is -> productie).
#
# VEILIG — twee harde grenzen die de sync NOOIT overschrijdt:
#   1. Nooit auto-in_scope: de sync vult/actualiseert doelen, maar zet in_scope
#      NOOIT op TRUE. Of een doel überhaupt aangeraakt mag worden blijft Jonas'
#      handmatige keuze (toggle in de UI). Een verkeerde CF-respons kan dus geen
#      doel 'live' zetten.
#   2. Doeltype fail-safe: alleen een expliciet als kloon gemarkeerde node wordt
#      'wegwerp'; elke andere of onbekende node_type wordt 'productie'.
#   3. PT-06: voor een BESTAAND doel trekt de sync rechten enkel IN. Meer rechten
#      (wegwerp, aanval, rollback) of een andere vm_id/node komen in cf_voorstel; de
#      beheerder beslist. Zo kan een CF-antwoord een productiedoel niet aanvalbaar
#      maken en niet kiezen welke gast teruggerold wordt.
# =============================================================================

def _inventory_auth_headers() -> dict:
    """Auth voor de inventaris-read. CF levert de inventaris op de IMPORT-ingang
    (GET /api/import/v1/nodes) achter de cfi_-importsleutel die de orchestrator al
    heeft — dus standaard gebruiken we die (zoals de nmap-/findings-push). Staat er
    tóch een apart leestoken ingesteld (voor een latere /api/v1-route met een CF
    api-token), dan sturen we dat als Bearer. Zo werkt beide."""
    if Path(config.CLUSTERFORGE_INVENTORY_TOKEN_FILE).exists():
        token = Path(config.CLUSTERFORGE_INVENTORY_TOKEN_FILE).read_text().strip()
        return {"Authorization": f"Bearer {token}"}
    return _auth_headers()


def inventory_enabled() -> bool:
    """Alleen syncen als er een inventaris-URL én een bruikbare sleutel is: de
    cfi_-importsleutel (CF's import-ingang) óf een apart leestoken. Zonder sleutel
    mag de sync niet aan."""
    return bool(
        config.CLUSTERFORGE_INVENTORY_URL
        and (Path(config.CLUSTERFORGE_TOKEN_FILE).exists()
             or Path(config.CLUSTERFORGE_INVENTORY_TOKEN_FILE).exists())
    )


# node_type-waarden die CF geeft voor een gekloonde wegwerp-template-VM. Jonas'
# contract: CF levert production | template-clone | unknown, waarbij 'unknown' als
# productie telt (fail-safe). Alleen 'template-clone' -> wegwerp; al het andere,
# inclusief 'unknown' en 'production', -> productie. Tolerant (extra synoniemen),
# want het CF-schema is nog in ontwerp.
_CF_KLOON_WOORDEN = ("template-clone", "clone", "kloon", "wegwerp", "disposable", "ephemeral")
# PT-06: exact vergelijken. Vroeger telde een deelstring, zodat ook 'clone-source' of
# 'non-ephemeral' als wegwerp-kloon doorging.


def _cf_vlag(node: dict, *sleutels: str) -> tuple[bool, str]:
    """Leest een CF-toestemmingsveld (pentest_allowed / rollback_allowed) tolerant.
    CF kan dit als bool geven, of als object {enabled/allowed: true, window/venster: '…'}.
    Fail-safe: alles wat niet duidelijk TRUE is -> FALSE. Teruggave (toegestaan, venster)."""
    for s in sleutels:
        if s not in node:
            continue
        v = node[s]
        if isinstance(v, bool):
            return v, ""
        if isinstance(v, dict):
            aan = bool(v.get("enabled") or v.get("allowed") or v.get("toegestaan"))
            venster = str(v.get("window") or v.get("venster") or "")
            return aan, venster
        if isinstance(v, str):
            return v.strip().lower() in ("true", "ja", "1", "yes", "allowed", "aan"), ""
    return False, ""


def haal_inventory() -> dict:
    """Haalt de rauwe CF-inventaris op (GET op CLUSTERFORGE_INVENTORY_URL, met het
    aparte leestoken als Bearer). Geeft de JSON terug met 'ok'. Gooit
    ClusterForgeError bij een echte fout; geeft ok=False als het uit staat."""
    if not config.CLUSTERFORGE_INVENTORY_URL:
        return {"ok": False, "reden": "CLUSTERFORGE_INVENTORY_URL niet gezet"}
    try:
        headers = _inventory_auth_headers()
    except OSError as e:
        raise ClusterForgeError(f"CF-leestoken niet leesbaar: {e}")
    try:
        with _cf_client() as c:
            r = c.get(config.CLUSTERFORGE_INVENTORY_URL, headers=headers)
            r.raise_for_status()
            data = r.json()
    except httpx.HTTPStatusError as e:
        raise ClusterForgeError(f"CF-inventaris gaf HTTP {e.response.status_code}")
    except (httpx.HTTPError, ValueError) as e:
        raise ClusterForgeError(f"CF-inventaris ophalen mislukt: {e}")
    if isinstance(data, dict):
        data["ok"] = True
        return data
    # CF gaf een kale lijst i.p.v. {nodes:[...]} terug? Ook dat accepteren we.
    return {"ok": True, "nodes": data if isinstance(data, list) else []}


def _nodelijst(raw: dict | None) -> list:
    """Haalt de node-lijst uit het rauwe antwoord, onder de gangbare sleutels."""
    if not raw:
        return []
    nodes = raw.get("nodes")
    if not isinstance(nodes, list):
        for sleutel in ("hosts", "targets", "items", "machines"):
            if isinstance(raw.get(sleutel), list):
                nodes = raw[sleutel]
                break
    return nodes if isinstance(nodes, list) else []


def levert_node_type(raw: dict | None) -> bool:
    """Draagt het CF-antwoord het veiligheidsveld 'node_type'? Jonas' volgorde: de
    sync mag pas aan als CF node_type levert (stap 1). Zonder dat weigeren we, zodat
    we niet stilletjes alles op 'productie' zetten op een CF die de velden nog mist.
    Een node mag 'node_type' leeg laten, zolang het veld maar bestaat."""
    return any(isinstance(n, dict) and "node_type" in n for n in _nodelijst(raw))


def _heel_getal(waarde, maximum: int) -> int | None:
    """Een geheel getal van 0 t/m maximum, of None: rommel in één veld mag de sync niet breken."""
    try:
        n = int(waarde)
    except (TypeError, ValueError, OverflowError):
        return None
    return n if 0 <= n <= maximum and not isinstance(waarde, bool) else None


def normaliseer_inventory(raw: dict | None) -> list[dict]:
    """Maakt van het (nog niet vast-gevormde) CF-inventaris-antwoord een vaste lijst
    doelen. TOLERANT: onbekende/extra velden worden genegeerd, ontbrekende velden
    vallen fail-safe terug. Teruggave per node:
      {ip, hostname, vlan, rol, proxmox_node, vm_id, vm_type, doeltype}.
    Alleen rijen met een bruikbaar IP komen mee."""
    if not raw or not raw.get("ok"):
        return []
    nodes = raw.get("nodes")
    if not isinstance(nodes, list):
        # Val terug op andere gangbare sleutels.
        for sleutel in ("hosts", "targets", "items", "machines"):
            if isinstance(raw.get(sleutel), list):
                nodes = raw[sleutel]
                break
    if not isinstance(nodes, list):
        return []

    uit: list[dict] = []
    for n in nodes:
        if not isinstance(n, dict):
            continue
        # Echte CF-Node (API v0.1, /api/v1/nodes) gebruikt 'primary_ip'; oudere/
        # alternatieve vormen ('ip', 'address') blijven werken.
        ip = str(n.get("ip") or n.get("primary_ip") or n.get("address") or n.get("ip_address") or "").strip()
        if not ip:
            continue
        # Eén node met een onleesbaar adres brak vroeger de hele sync af.
        try:
            ip = str(ipaddress.ip_interface(ip).ip)
        except ValueError:
            _log.warning("CF-inventaris: node %.60s overgeslagen, ongeldig IP %.60r",
                         str(n.get("hostname") or n.get("name") or "?"), ip)
            continue
        # FAIL-SAFE doeltype: alleen een expliciet als kloon ('template-clone')
        # gemarkeerde node wordt 'wegwerp'. 'production', 'unknown' en al het andere
        # -> 'productie'. CF levert dit straks als 'node_type'; zolang dat veld er nog
        # niet is kan Jonas een kloon NU al markeren via de bestaande 'tags'-lijst
        # (bv. tag 'template-clone' of 'wegwerp'). We matchen alleen de expliciete
        # kloon-woorden, nooit een losse 'pentest'-tag.
        node_type = str(n.get("node_type") or n.get("kind") or "unknown").lower()
        rauwe_tags = n.get("tags")
        tags = [str(t).lower() for t in rauwe_tags] if isinstance(rauwe_tags, list) else []
        wegwerp = (node_type.strip() in _CF_KLOON_WOORDEN
                   or any(t.strip() in _CF_KLOON_WOORDEN for t in tags))
        prox = n.get("proxmox") if isinstance(n.get("proxmox"), dict) else {}
        # Echte NodeProxmox: 'type' (qemu/lxc), 'vmid', 'host'. Oudere vormen ook.
        vm_type_ruw = str(prox.get("type") or prox.get("vm_type") or n.get("vm_type") or "").lower()
        vm_type = "lxc" if vm_type_ruw in ("lxc", "ct", "container") else "qemu"
        # CF-gestuurde aanval-toestemmingen (standaard uit; CF zet ze expliciet aan).
        # NOOIT op een niet-wegwerp doel: productie/unknown kan per definitie niet
        # pentest_allowed/rollback_allowed krijgen, wat CF ook stuurt.
        pentest_aan, venster = _cf_vlag(n, "pentest_allowed", "pentest", "aanval_toegestaan")
        rollback_aan, _ = _cf_vlag(n, "rollback_allowed", "rollback", "terugrollen_toegestaan")
        # CF levert het venster als een apart 'pentest_window'-stringveld (naast de
        # bool), niet genest — dus hier expliciet uitlezen als _cf_vlag niets gaf.
        if not venster:
            venster = str(n.get("pentest_window") or n.get("pentest_venster") or "")
        if not wegwerp:
            pentest_aan = rollback_aan = False
            venster = ""
        uit.append({
            "ip": ip,
            "hostname": n.get("hostname") or n.get("name") or "",
            "vlan": _heel_getal(n.get("vlan"), 4095),
            "rol": n.get("role") or n.get("rol") or "",
            "proxmox_node": prox.get("node") or prox.get("host") or n.get("proxmox_node") or "",
            "vm_id": _heel_getal(prox.get("vmid") or prox.get("vm_id") or n.get("vm_id"), 999_999_999),
            "vm_type": vm_type,
            "vm_type_bekend": bool(vm_type_ruw),   # zonder opgave is 'qemu' maar een aanname
            "doeltype": "wegwerp" if wegwerp else "productie",
            "pentest_allowed": pentest_aan,
            "pentest_venster": venster,
            "rollback_allowed": rollback_aan,
            "cf_node_id": str(n.get("id") or n.get("node_id") or n.get("cf_node_id") or ""),
        })
    return uit


def markeer_verdwenen(gezien_ips: list[str]) -> int:
    """Zet cf_verdwenen_sinds op CF-doelen (cf_node_id gezet, niet gearchiveerd) die
    niet in gezien_ips staan, en wist het bij doelen die er wel (weer) in staan.
    Geeft het aantal doelen terug dat nu als verdwenen gemarkeerd staat."""
    db.execute("UPDATE targets SET cf_verdwenen_sinds = NULL WHERE host(ip) = ANY(%s)",
               (list(gezien_ips),))
    db.execute("""UPDATE targets SET cf_verdwenen_sinds = COALESCE(cf_verdwenen_sinds, now())
                  WHERE cf_node_id IS NOT NULL AND NOT COALESCE(gearchiveerd, FALSE)
                    AND NOT (host(ip) = ANY(%s))""", (list(gezien_ips),))
    r = db.query("""SELECT COUNT(*) AS n FROM targets WHERE cf_verdwenen_sinds IS NOT NULL
                    AND NOT COALESCE(gearchiveerd, FALSE)""")
    return int(r[0]["n"]) if r else 0


def sync_targets_vanuit_cf() -> dict:
    """Haalt de CF-inventaris op en werkt de 'targets'-tabel bij (upsert op IP).

    REGELS (zie veiligheids-blok hierboven):
      - Nieuw doel  -> toegevoegd met in_scope=FALSE (NOOIT automatisch live).
      - Bestaand doel-> hostname/vlan/rol/proxmox-velden + doeltype bijgewerkt;
                        in_scope wordt NIET aangeraakt (blijft Jonas' keuze).
      - doeltype volgt CF fail-safe: kloon -> wegwerp, al het andere -> productie.

    Teruggave: {ok, opgehaald, nieuw, bijgewerkt, wegwerp, productie, fout?}.
    Niet-fataal: een fout wordt gelogd en als {ok:False, fout:…} teruggegeven."""
    # HARDE EIS 1 (Jonas): zonder geconfigureerd leestoken mag de sync niet aan.
    if not inventory_enabled():
        # Ook in het paneel zichtbaar maken (anders bleef het 'nog geen contact').
        if config.CLUSTERFORGE_INVENTORY_URL:
            log_sync("inventaris", False, "geen sleutelbestand gevonden (token-file)")
        return {"ok": False, "fout": "inventaris-sync uit: geen URL of leestoken geconfigureerd"}

    try:
        ruw = haal_inventory()
    except ClusterForgeError as e:
        _log.warning("CF-inventaris-sync overgeslagen: %s", e)
        log_sync("inventaris", False, str(e))  # zichtbaar in het CF-sync-paneel
        return {"ok": False, "fout": str(e)}

    # HARDE EIS 2 (Jonas): CF moet node_type leveren (stap 1 van zijn volgorde). Levert
    # CF dat nog niet, dan weigeren we de hele sync — we zetten liever niets dan alles
    # fail-safe op 'productie' te raden op een CF die de veiligheidsvelden nog mist.
    if not levert_node_type(ruw):
        _log.warning("CF-inventaris-sync geweigerd: antwoord bevat geen node_type-veld")
        log_sync("inventaris", False, "geweigerd: CF levert nog geen node_type")
        return {"ok": False,
                "fout": "CF levert nog geen node_type — sync geweigerd (veiligheid). "
                        "Lever node_type (+ pentest_allowed/rollback_allowed) op /api/v1/nodes."}

    doelen = normaliseer_inventory(ruw)
    nieuw = bijgewerkt = n_wegwerp = n_productie = 0
    for d in doelen:
        if d["doeltype"] == "wegwerp":
            n_wegwerp += 1
        else:
            n_productie += 1
        bestaat = db.query("""SELECT id, doeltype, pentest_allowed, rollback_allowed,
                                     vm_id, proxmox_node, vm_type, pentest_venster FROM targets WHERE ip = %s""", (d["ip"],))
        if bestaat:
            # PT-06 (security review 21-12): CF STELT VOOR, de beheerder BESLIST.
            # Vroeger overschreef de sync doeltype, aanval- en rollbackrecht, vm_id en
            # node van een bestaand doel (ook een doel dat al in scope stond). Nu:
            #   - INTREKKEN mag automatisch (kloon -> productie, recht aan -> uit);
            #   - TOEKENNEN nooit: dat komt in cf_voorstel en de beheerder zet het zelf
            #     aan op de doelpagina (komt dan in het actielogboek);
            #   - vm_id, proxmox_node, vm_type en pentest_venster enkel invullen als ze
            #     nog leeg zijn (de eerste drie kiezen welke gast snapshot en rollback
            #     raken). vm_type is nooit leeg in de DB (standaard 'qemu'): zolang er
            #     geen vm_id staat, is het nog niet ingevuld.
            oud = bestaat[0]
            oud_wegwerp = (oud.get("doeltype") or "productie") == "wegwerp"
            doeltype = "wegwerp" if (oud_wegwerp and d["doeltype"] == "wegwerp") else "productie"
            pentest = bool(oud.get("pentest_allowed")) and d["pentest_allowed"] and doeltype == "wegwerp"
            rollback = bool(oud.get("rollback_allowed")) and d["rollback_allowed"] and doeltype == "wegwerp"
            voorstel = {}
            if d["doeltype"] == "wegwerp" and doeltype != "wegwerp":
                voorstel["doeltype"] = "wegwerp"
            if d["pentest_allowed"] and not pentest:
                voorstel["pentest_allowed"] = True
            if d["rollback_allowed"] and not rollback:
                voorstel["rollback_allowed"] = True
            vm_type = oud.get("vm_type") or "qemu"
            if d.get("vm_type_bekend") and d["vm_type"] != vm_type:
                if oud.get("vm_id"):
                    voorstel["vm_type"] = d["vm_type"]
                elif d["vm_id"]:
                    vm_type = d["vm_type"]
            for veld in ("vm_id", "proxmox_node", "pentest_venster"):
                if d[veld] and oud.get(veld) and str(d[veld]) != str(oud.get(veld)):
                    voorstel[veld] = d[veld]
            db.execute(
                """UPDATE targets
                   SET hostname = COALESCE(NULLIF(%s,''), hostname),
                       vlan = COALESCE(%s, vlan),
                       rol = COALESCE(NULLIF(%s,''), rol),
                       proxmox_node = COALESCE(proxmox_node, NULLIF(%s,'')),
                       vm_id = COALESCE(vm_id, %s),
                       vm_type = %s,
                       doeltype = %s,
                       pentest_allowed = %s,
                       pentest_venster = COALESCE(NULLIF(pentest_venster,''), NULLIF(%s,'')),
                       rollback_allowed = %s,
                       cf_node_id = COALESCE(NULLIF(%s,''), cf_node_id),
                       cf_voorstel = %s
                   WHERE ip = %s""",
                (d["hostname"], d["vlan"], d["rol"], d["proxmox_node"],
                 d["vm_id"], vm_type, doeltype,
                 pentest, d["pentest_venster"], rollback,
                 d["cf_node_id"], json.dumps(voorstel) if voorstel else None, d["ip"]),
            )
            if voorstel:
                _log.info("CF stelt voor doel %s meer rechten of een andere gast voor (%s); niet "
                          "toegepast, beheerder beslist", oud["id"], ", ".join(sorted(voorstel)))
            bijgewerkt += 1
        else:
            # Nieuw doel: toevoegen, maar NOOIT auto-in_scope (fail-safe).
            db.execute(
                """INSERT INTO targets (ip, hostname, vlan, rol, proxmox_node, vm_id,
                                        vm_type, doeltype, pentest_allowed, pentest_venster,
                                        rollback_allowed, cf_node_id, in_scope, notes)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,NULLIF(%s,''),%s,NULLIF(%s,''),
                           FALSE, 'gesynct uit ClusterForge')""",
                (d["ip"], d["hostname"], d["vlan"], d["rol"], d["proxmox_node"],
                 d["vm_id"], d["vm_type"], d["doeltype"], d["pentest_allowed"],
                 d["pentest_venster"], d["rollback_allowed"], d["cf_node_id"]),
            )
            nieuw += 1

    # Backlog B2: CF-doelen die niet meer in de inventaris staan markeren (zoals
    # Plex-media2). Enkel markeren: het dashboard stelt archiveren voor, maar we
    # halen nooit iets automatisch weg. Een lege inventaris markeert NIETS: dat is
    # eerder een CF-storing dan "alles is weg".
    verdwenen = markeer_verdwenen([d["ip"] for d in doelen]) if doelen else 0

    _log.info("CF-inventaris-sync: %s opgehaald, %s nieuw, %s bijgewerkt (%s wegwerp, %s productie), "
              "%s niet meer in CF", len(doelen), nieuw, bijgewerkt, n_wegwerp, n_productie, verdwenen)
    # Resultaat ook in cf_sync_log, zodat de UI 'laatste sync' kan tonen.
    # Tweetaligheid (16-12): twee volledige zinnen i.p.v. een losse staart, zodat
    # i18n.reden() ze als geheel herkent en vertaalt.
    log_sync("inventaris", True,
             f"{len(doelen)} opgehaald, {nieuw} nieuw, {bijgewerkt} bijgewerkt "
             f"({n_wegwerp} wegwerp / {n_productie} productie), {verdwenen} niet meer in CF"
             if verdwenen else
             f"{len(doelen)} opgehaald, {nieuw} nieuw, {bijgewerkt} bijgewerkt "
             f"({n_wegwerp} wegwerp / {n_productie} productie)")
    return {
        "verdwenen": verdwenen,
        "ok": True,
        "opgehaald": len(doelen),
        "nieuw": nieuw,
        "bijgewerkt": bijgewerkt,
        "wegwerp": n_wegwerp,
        "productie": n_productie,
    }


# =============================================================================
# Findings-push  -  gestructureerde tracker-findings (JSON) naar ClusterForge
# =============================================================================
# WAT:   Pusht de bevindingen van een run als JSON (met de CF-node-id van het doel)
#        naar het findings-ingest-endpoint, met de ruwe nmap-XML als bijlage. Zo kan
#        CF per node/host/poort gericht patchen i.p.v. enkel op ruwe XML.
# WAAROM naast de nmap-push: de nmap-XML blijft gaan (CLUSTERFORGE_URL); dit is een
#        RIJKERE, optionele push. Default uit tot CF het endpoint levert.
# VEILIG: niet-fataal (faalt stil met een log), geen secrets (findings.evidence is al
#        geredigeerd; we sturen enkel titel/host/poort/severity/status/score mee).
# =============================================================================

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def findings_enabled() -> bool:
    """Alleen pushen als er een findings-URL én een leesbaar token is."""
    return bool(
        config.CLUSTERFORGE_FINDINGS_URL
        and Path(config.CLUSTERFORGE_TOKEN_FILE).exists()
    )


def _cve_uit_refs(refs) -> str:
    """Haalt een CVE-id uit het vrije 'refs'-veld (findings heeft geen aparte cve-kolom)."""
    m = _CVE_RE.search(str(refs or ""))
    return m.group(0).upper() if m else ""


def push_findings(target: dict, finding_ids: list[str], xml_pad: str | None = None) -> dict:
    """Pusht de genoemde findings als JSON naar CF (POST CLUSTERFORGE_FINDINGS_URL),
    met de nmap-XML als multipart-bijlage (veld 'file') en de JSON in veld 'findings'
    (zo leest CF's importFindings het). De JSON bevat de CF-node-id van het doel, als
    die bekend is, zodat CF de node herkent.

    Teruggave: {ok, run_id, aantal, ...} of {ok:False, reden/fout}. Niet-fataal."""
    if not config.CLUSTERFORGE_FINDINGS_URL:
        return {"ok": False, "reden": "findings-push uit (geen URL)"}
    if not finding_ids:
        return {"ok": False, "reden": "geen findings om te pushen"}
    try:
        headers = _auth_headers()
    except OSError as e:
        raise ClusterForgeError(f"ClusterForge-token niet leesbaar: {e}")

    rows = db.query(
        """SELECT id, host, port, proto, service, severity, title, status, refs, ai_score
           FROM findings WHERE id = ANY(%s)""",
        (list(finding_ids),),
    )
    findings_json = [{
        "id": r["id"],
        "host": str(r["host"]),
        "port": r["port"],
        "proto": r["proto"],
        "service": r["service"] or "",
        "severity": r["severity"],
        "title": r["title"],
        "cve": _cve_uit_refs(r.get("refs")),
        "status": r["status"],
        "ai_score": float(r["ai_score"]) if r.get("ai_score") is not None else None,
    } for r in rows]
    if not findings_json:
        return {"ok": False, "reden": "findings niet (meer) in DB"}

    # CF leest de JSON uit het multipart-veld 'findings' (niet 'payload'); cf_node_id
    # is bij CF een UUID, dus laten we 'm WEG als die leeg is (anders faalt de parse).
    payload: dict = {"findings": findings_json}
    cf_node_id = (target.get("cf_node_id") or "").strip()
    if cf_node_id:
        payload["cf_node_id"] = cf_node_id
    data = {"findings": json.dumps(payload)}
    files = []
    if xml_pad:
        pad = Path(xml_pad)
        if pad.exists() and pad.stat().st_size > 0:
            files.append(("file", (pad.name, pad.read_bytes(), "application/xml")))

    try:
        with _cf_client() as c:
            r = c.post(config.CLUSTERFORGE_FINDINGS_URL, headers=headers,
                       data=data, files=files or None)
            r.raise_for_status()
    except httpx.HTTPStatusError as e:
        raise ClusterForgeError(f"CF findings-ingest gaf HTTP {e.response.status_code}")
    except httpx.HTTPError as e:
        raise ClusterForgeError(f"findings-push naar ClusterForge mislukt: {e}")

    antwoord = {}
    try:
        antwoord = r.json()
    except ValueError:
        pass
    _log.info("findings-push: %s findings naar CF (node %s), HTTP %s",
              # .get: cf_node_id staat er bewust NIET in als het doel er geen heeft
              # (zie hierboven). Met ["cf_node_id"] crashte dit ná een geslaagde push
              # en sloeg de runner de rollback over (gevonden door test E2).
              len(findings_json), payload.get("cf_node_id") or "?", r.status_code)
    return {"ok": True, "run_id": antwoord.get("run_id"), "aantal": len(findings_json),
            "status": r.status_code}


# =============================================================================
# Periodieke inventaris-sync (achtergrond)
# =============================================================================
# WAT:   Een daemon-thread die sync_targets_vanuit_cf() elke CF_SYNC_INTERVAL_MIN
#        minuten draait (eerste keer ~1 min na de start).
# WAAROM (testronde 30/11): het CF-paneel bleef op 'inventaris aan, nog geen
#        contact' staan. De sync werd enkel via de knop '⟳ Sync uit ClusterForge'
#        gestart; zonder klik gebeurde er nooit iets en volgden doeltype en
#        pentest_allowed de CF-stand niet.
# VEILIG: de sync LEEST CF en werkt metadata/doeltype/toestemmingen bij volgens de
#        bestaande fail-safe regels; ze zet NOOIT in_scope aan en start geen aanval.
#        Elke poging (ook een fout) komt in cf_sync_log, dus zichtbaar in de UI.
import threading as _threading  # noqa: E402  (enkel voor deze achtergrond-thread)

_sync_stop = _threading.Event()
_sync_thread: _threading.Thread | None = None


def _sync_lus(interval_min: int) -> None:
    # Korte aanloop zodat de DB en de rest van de app eerst opgestart zijn.
    if _sync_stop.wait(60):
        return
    while not _sync_stop.is_set():
        try:
            sync_targets_vanuit_cf()
        except Exception as e:  # nooit de thread laten sterven
            _log.warning("periodieke CF-sync mislukt: %s", e)
            log_sync("inventaris", False, f"periodieke sync mislukt: {e}")
        _sync_stop.wait(interval_min * 60)


def start_periodieke_sync() -> None:
    """Start de achtergrond-sync als de inventaris ingesteld is en het interval > 0.
    Idempotent."""
    global _sync_thread
    interval = config.CF_SYNC_INTERVAL_MIN
    if interval <= 0 or not inventory_enabled():
        if config.CLUSTERFORGE_INVENTORY_URL and interval > 0:
            _log.warning("ClusterForge inventory URL set but no key file: periodic sync is off")
        return
    if _sync_thread and _sync_thread.is_alive():
        return
    interval = max(5, interval)  # ondergrens: CF niet bestoken
    _sync_stop.clear()
    _sync_thread = _threading.Thread(target=_sync_lus, args=(interval,),
                                     name="cf-periodieke-sync", daemon=True)
    _sync_thread.start()
    _log.info("periodic ClusterForge inventory sync started (every %s min)", interval)


def stop_periodieke_sync() -> None:
    _sync_stop.set()
