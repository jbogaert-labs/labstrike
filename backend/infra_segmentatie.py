# =============================================================================
# backend/infra_segmentatie.py  -  Module netwerksegmentatie (VLAN's/firewall)
# =============================================================================
# WAT:   Vergelijkt wat er ECHT bereikbaar is tussen jouw VLAN's met wat zijn
#        BELEID zegt. De beheerder beschrijft:
#          - zones: naam + CIDR + een paar proefhosts per zone (bv. de gateway, een
#            server), geen sweep van het hele net;
#          - beleid: welke zone naar welke zone mag, op welke poorten (alles/geen/lijst);
#            niet vermeld = geen (default deny);
#          - de eigen zone van de orchestrator (het meetpunt).
#        De run probeert vanaf het meetpunt een TCP-verbinding naar elke proefhost in
#        de andere zones op een vaste poortlijst en meldt elke open poort die het
#        beleid niet toestaat. Extra meetpunten: scripts/segmentatie-meetpunt.py op
#        een host in een ander VLAN, resultaat plakken op de modulepagina.
# WAAROM: voorstel 6 (13-12): een segmentatiefout (beheer-VLAN bereikbaar vanuit
#        het IoT- of DMZ-VLAN) is het grootste risico in een homelab; dat zie je niet
#        door één host te scannen, enkel door bereikbaarheid tussen zones te meten.
# VEILIG: enkel TCP-connect (SYN + afbreken), geen payload. Proefhosts moeten in hun
#        zone EN in SEGMENT_ALLOWLIST liggen; de AI-box is nooit een proefhost.
# =============================================================================
from __future__ import annotations

import ipaddress
import json
import re

from . import infrakern as k
from .config import config

# Logreview 13-12: Zabbix-agent (10050) in licht; Zabbix-server (10051) en ntfy (2586) in zwaar.
LICHT_POORTEN = [22, 53, 80, 443, 445, 2375, 2379, 3306, 3389, 5432, 6443, 8006, 8080, 9100, 10050]
ZWARE_EXTRA = [21, 23, 25, 111, 135, 139, 389, 636, 873, 1883, 2049, 2376, 2586, 4444, 4567, 5000, 5900,
               5985, 6379, 8000, 8008, 8443, 8500, 9000, 9090, 9200, 10051, 10250, 11434, 27017]
# Poorten waarlangs je een host of de cluster overneemt: open zonder beleid = hoog.
# 10050: een Zabbix-agent met remote commands is een shell op de host.
BEHEERPOORTEN = {22, 23, 111, 139, 445, 2049, 2375, 2376, 2379, 3306, 3389, 5432, 5900, 5985, 6379,
                 6443, 8006, 9200, 10050, 10250, 11434, 27017}
_ZONENAAM = re.compile(r"[a-z0-9][a-z0-9_-]{0,30}")
_BEHEER = re.compile(r"(beheer|mgmt|management|admin|infra)", re.I)

CATALOGUS = {
    "segmentatie-lek": dict(t="Poort bereikbaar die het beleid niet toestaat", e="middel", c="segmentatie",
        a="Blokkeer dit verkeer in de firewall tussen de VLAN's (OPNsense/pfSense: regel op de interface "
          "van de bron-VLAN, default deny) of pas het beleid aan als het bewust is."),
    "zone-bereikbaar": dict(t="Zone bereikbaar terwijl het beleid 'geen' zegt", e="hoog", c="segmentatie",
        a="Er hoort helemaal geen verkeer van deze bron naar deze zone. Controleer of de VLAN's echt "
          "gescheiden zijn (inter-VLAN-routing, ontbrekende block-regel, 'allow any' bovenaan)."),
    "beleid-te-ruim": dict(t="Beleid laat alles toe naar een beheerzone", e="middel", c="beleid",
        a="Beperk verkeer naar beheer-VLAN's tot de beheerposten en de nodige poorten (bv. 22, 8006)."),
    "beleid-alles": dict(t="Beleidsregel 'alles' tussen zones", e="info", c="beleid",
        a="'alles' maakt de scheiding tussen deze zones zinloos; overweeg een poortlijst."),
    "beleid-leeg": dict(t="Geen beleid opgegeven: open poorten enkel ter info", e="info", c="beleid",
        a="Vul het beleid in (van -> naar : alles|geen|poorten) zodat de meting iets betekent; zie de "
          "notities voor een voorstel op basis van je zones. Zonder beleid weet de module niet wat mag."),
    "zones-overlappen": dict(t="Zones met overlappende netwerken", e="laag", c="beleid",
        a="Elke zone hoort een eigen, niet-overlappend subnet te hebben; anders klopt de meting niet."),
}


# --- invoer ------------------------------------------------------------------
def _parse_zones(tekst: str) -> list[dict]:
    zones = []
    for nr, regel in enumerate((tekst or "").splitlines(), 1):
        regel = regel.split("#", 1)[0].strip()
        if not regel:
            continue
        delen = regel.split()
        if len(delen) < 3:
            # Ook de zone van de orchestrator zelf heeft een proefhost nodig (13-12: duidelijker).
            raise k.InfraError(f"zones regel {nr}: 'naam CIDR proefhost[,proefhost]' verwacht "
                               "(elke zone, ook die van de orchestrator, heeft minstens één proefhost)")
        naam = delen[0].lower()
        if not _ZONENAAM.fullmatch(naam):
            raise k.InfraError(f"zones regel {nr}: ongeldige zonenaam")
        try:
            net = ipaddress.ip_network(delen[1], strict=False)
        except ValueError:
            raise k.InfraError(f"zones regel {nr}: ongeldig CIDR")
        if not net.is_private:
            raise k.InfraError(f"zones regel {nr}: {net} is geen privé-net")
        hosts = k.ip_lijst(" ".join(delen[2:]), config.SEGMENT_ALLOWLIST, maximum=8)
        for h in hosts:
            if ipaddress.ip_address(h) not in net:
                raise k.InfraError(f"zones regel {nr}: proefhost {h} ligt niet in {net}")
        if any(z["naam"] == naam for z in zones):
            raise k.InfraError(f"zones regel {nr}: zone {naam} staat er dubbel in")
        zones.append({"naam": naam, "cidr": str(net), "proefhosts": hosts})
    if len(zones) < 2:
        raise k.InfraError("geef minstens twee zones op")
    if len(zones) > 16:
        raise k.InfraError("hooguit 16 zones")
    return zones


def _parse_beleid(tekst: str, namen: set[str]) -> list[dict]:
    regels = []
    for nr, regel in enumerate((tekst or "").splitlines(), 1):
        regel = regel.split("#", 1)[0].strip()
        if not regel:
            continue
        m = re.fullmatch(r"(\S+)\s*->\s*(\S+)\s*:\s*(.+)", regel)
        if not m:
            raise k.InfraError(f"beleid regel {nr}: 'van -> naar : alles|geen|22,443' verwacht")
        van, naar, wat = m.group(1).lower(), m.group(2).lower(), m.group(3).strip().lower()
        for z in (van, naar):
            if z != "*" and z not in namen:
                raise k.InfraError(f"beleid regel {nr}: onbekende zone {z}")
        # Tweetaligheid (16-12): ook 'all'/'none' (Engelse UI); intern blijft het NL.
        wat = {"all": "alles", "none": "geen"}.get(wat, wat)
        poorten = wat if wat in ("alles", "geen") else k.poortlijst(wat)
        regels.append({"van": van, "naar": naar, "poorten": poorten})
    return regels


def valideer(ruw: dict) -> tuple[dict, list[str]]:
    zones = _parse_zones(ruw.get("zones", ""))
    namen = {z["naam"] for z in zones}
    beleid = _parse_beleid(ruw.get("beleid", ""), namen)
    eigen = (ruw.get("eigen_zone") or "").strip().lower()
    if eigen not in namen:
        # 13-12: duidelijkere melding; de beheerder liep vast op deze eis. De eigen zone moet
        # zelf een regel in de zonelijst zijn (met CIDR + minstens één proefhost).
        raise k.InfraError(
            f"de eigen zone van de orchestrator ({eigen or 'leeg'}) staat niet in de zonelijst: voeg een regel "
            f"'{eigen or 'naam'} CIDR proefhost' toe voor het VLAN waarin de orchestrator staat "
            "(proefhost bv. de gateway van dat VLAN; die wordt vanaf de orchestrator niet gemeten)")
    poorten = k.poortlijst(ruw.get("poorten", "")) or list(LICHT_POORTEN)
    ips = [h for z in zones for h in z["proefhosts"]]
    return {"zones": zones, "beleid": beleid, "eigen_zone": eigen, "poorten": poorten}, ips


# --- beoordeling -------------------------------------------------------------
def toegestaan(beleid: list[dict], van: str, naar: str, poort: int) -> bool | None:
    """True/False volgens de MEEST SPECIFIEKE regel (exacte zones gaan voor '*').
    None = niet vermeld (default deny, maar zonder 'geen'-regel)."""
    def score(r):
        return (r["van"] != "*") + (r["naar"] != "*")
    passend = sorted([r for r in beleid if r["van"] in (van, "*") and r["naar"] in (naar, "*")],
                     key=score, reverse=True)
    if not passend:
        return None
    r = passend[0]
    if r["poorten"] == "alles":
        return True
    if r["poorten"] == "geen":
        return False
    return poort in r["poorten"]


def beleid_checks(r: k.Run) -> None:
    zones = r.doel["zones"]
    for regel in r.doel["beleid"]:
        if regel["poorten"] == "alles":
            if regel["van"] != regel["naar"] and _BEHEER.search(regel["naar"]) and not _BEHEER.search(regel["van"]):
                r.vind("beleid-te-ruim", "", f"{regel['van']}->{regel['naar']}")
            else:
                r.vind("beleid-alles", "", f"{regel['van']}->{regel['naar']}")
    for i, a in enumerate(zones):
        for b in zones[i + 1:]:
            if ipaddress.ip_network(a["cidr"]).overlaps(ipaddress.ip_network(b["cidr"])):
                r.vind("zones-overlappen", "", f"{a['naam']}/{b['naam']}", f"{a['cidr']} / {b['cidr']}")


def beoordeel(r: k.Run, bron: str, metingen: list[dict]) -> None:
    """metingen = [{zone, host, poort, open}] vanaf zone 'bron'. Vult bevindingen +
    een matrix (waarnemingen['tabel'])."""
    beleid = r.doel["beleid"]
    # Security-bundel 13-12 ronde 2: zonder beleid werd elke open poort hoog/middel (default
    # deny), wat bij een eerste meting enkel ruis gaf. Leeg beleid = alles INFO + één
    # bevinding 'beleid-leeg' met een voorgesteld standaardbeleid in de notities.
    zonder_beleid = not beleid
    if zonder_beleid:
        r.vind("beleid-leeg", "", "beleid", "geen enkele beleidsregel opgegeven")
        voorstel = " | ".join(standaardbeleid(r.doel["zones"], bron))
        r.notities.append(f"Voorstel beleid (pas aan en plak in het veld Beleid): {voorstel}")
    # Aanvulling 3 (13-12): poort 53 'open' op ELKE gemeten proefhost (over minstens twee
    # zones) is bijna altijd een DNS-redirect van de firewall (NAT naar de eigen resolver),
    # geen lek per host. Dan geen bevinding per host, wel één notitie.
    dns = [m for m in metingen if m["poort"] == 53]
    dns_redirect = (len(dns) >= 3 and all(m["open"] for m in dns)
                    and len({m["zone"] for m in dns}) >= 2)
    if dns_redirect:
        r.notities.append(f"Vanaf {bron}: poort 53 antwoordt op elke proefhost -> waarschijnlijk een "
                          "DNS-redirect van de firewall (NAT naar de eigen resolver), niet als lek geteld. "
                          "Controleer met 'dig @<proefhost> example.com' of het echt de firewall is.")
    per_zone: dict[str, list[str]] = {}
    for m in metingen:
        if not m["open"] or (dns_redirect and m["poort"] == 53):
            continue
        mag = toegestaan(beleid, bron, m["zone"], m["poort"])
        if mag:
            continue
        per_zone.setdefault(m["zone"], []).append(f"{m['host']}:{m['poort']}")
        ernst = "info" if zonder_beleid else ("hoog" if m["poort"] in BEHEERPOORTEN else None)
        r.vind("segmentatie-lek", m["host"], f"{bron}->{m['zone']}:{m['poort']}",
               f"{bron} -> {m['zone']} ({m['host']}) poort {m['poort']} open; beleid: geen"
               if mag is False else
               f"{bron} -> {m['zone']} ({m['host']}) poort {m['poort']} open; niet in het beleid",
               ernst=ernst)
    for zone, lijst in per_zone.items():
        if _regel_is_geen(beleid, bron, zone):
            r.vind("zone-bereikbaar", "", f"{bron}->{zone}", f"{len(lijst)} open poort(en)")
    # Toegestaan maar dicht: geen bevinding, wel een notitie (kan een dienst zijn die uit staat).
    dicht = {(m["zone"], m["poort"]) for m in metingen if not m["open"]
             and toegestaan(beleid, bron, m["zone"], m["poort"]) is True
             and isinstance(_regel(beleid, bron, m["zone"]).get("poorten"), list)}
    if dicht:
        lijst = ", ".join(f"{z}:{p}" for z, p in sorted(dicht))[:400]
        r.notities.append(f"Vanaf {bron} toegestaan maar dicht: {lijst}")
    rijen = []
    for z in r.doel["zones"]:
        if z["naam"] == bron:
            continue
        for h in z["proefhosts"]:
            open_ = sorted(m["poort"] for m in metingen if m["host"] == h and m["open"])
            lek = [p for p in open_ if not toegestaan(beleid, bron, z["naam"], p)]
            rijen.append([z["naam"], h, ", ".join(map(str, open_)) or "—", ", ".join(map(str, lek)) or "—"])
    r.waarnemingen["tabel"] = {"titel": f"Bereikbaarheid vanaf {bron}",
                               "kop": ["Zone", "Proefhost", "Open poorten", "Buiten beleid"], "rijen": rijen}
    r.waarnemingen["meetpunt"] = bron


def standaardbeleid(zones: list[dict], eigen: str) -> list[str]:
    """Voorstel voor een eerste beleid: beheerzones (en de zone van de orchestrator)
    mogen overal heen, de andere zones nooit naar een beheerzone, en web (80/443) naar
    zones met 'dmz' of 'web' in de naam. Enkel een voorstel: de beheerder past het aan."""
    beheer = [z["naam"] for z in zones if _BEHEER.search(z["naam"]) or z["naam"] == eigen]
    regels = [f"{b} -> * : alles" for b in beheer]
    for z in zones:
        if z["naam"] in beheer:
            continue
        regels += [f"{z['naam']} -> {b} : geen" for b in beheer]
    regels += [f"* -> {z['naam']} : 80,443" for z in zones if re.search(r"(dmz|web)", z["naam"])]
    return regels


def _regel(beleid, van, naar) -> dict:
    passend = [x for x in beleid if x["van"] in (van, "*") and x["naar"] in (naar, "*")]
    passend.sort(key=lambda x: (x["van"] != "*") + (x["naar"] != "*"), reverse=True)
    return passend[0] if passend else {}


def _regel_is_geen(beleid, van, naar) -> bool:
    return _regel(beleid, van, naar).get("poorten") == "geen"


def poorten_voor(r: k.Run) -> list[int]:
    p = list(r.doel["poorten"])
    if r.zwaar:
        p += [x for x in ZWARE_EXTRA if x not in p]
    return p


def checks(r: k.Run) -> None:
    beleid_checks(r)
    bron = r.doel["eigen_zone"]
    te_meten = [(z["naam"], h, p) for z in r.doel["zones"] if z["naam"] != bron
                for h in z["proefhosts"] for p in poorten_voor(r)]
    metingen = []
    try:
        for zone, h, p in te_meten:
            metingen.append({"zone": zone, "host": h, "poort": p,
                             "open": r.net.tcp_open(h, p, timeout=min(2, r.net.timeout))})
    except k.Gestopt:
        # Wat wel gemeten is, telt: een lek dat al gevonden was, ging anders verloren.
        r.notities.append(f"Meting gestopt na {len(metingen)} van {len(te_meten)} poorten; de rest is niet beoordeeld.")
        if metingen:
            beoordeel(r, bron, metingen)
        raise
    beoordeel(r, bron, metingen)


# --- extern meetpunt ---------------------------------------------------------
def plan(schoon: dict, zwaar: bool = False) -> dict:
    """Wat een extern meetpunt moet meten (voor scripts/segmentatie-meetpunt.py)."""
    poorten = list(schoon["poorten"]) + ([x for x in ZWARE_EXTRA if x not in schoon["poorten"]] if zwaar else [])
    return {"versie": 1, "zones": [{"naam": z["naam"], "proefhosts": z["proefhosts"]} for z in schoon["zones"]],
            "poorten": poorten,
            # De harde nooit-lijst (AI-server) + SCOPE_NEVER_TOUCH; geen vaste adressen in de code.
            "nooit": [str(n) for n in list(k._ALTIJD_NOOIT) + list(config.SCOPE_NEVER_TOUCH)]}


def verwerk_extern(schoon: dict, tekst: str) -> tuple[str, k.Run]:
    """Valideert het geplakte resultaat van een extern meetpunt. Enkel hosts en
    poorten uit het plan worden aanvaard (geen vrije invoer in het rapport)."""
    try:
        data = json.loads(tekst or "")
    except ValueError:
        raise k.InfraError("geen geldige JSON")
    if not isinstance(data, dict) or not isinstance(data.get("metingen"), list):
        raise k.InfraError("verwacht {'zone': ..., 'metingen': [...]}")
    bron = str(data.get("zone") or "").lower()
    zones = {z["naam"]: z for z in schoon["zones"]}
    if bron not in zones:
        raise k.InfraError("onbekende meetpuntzone")
    toegelaten_poorten = set(schoon["poorten"]) | set(ZWARE_EXTRA)
    host_zone = {h: z["naam"] for z in schoon["zones"] for h in z["proefhosts"]}
    metingen = []
    for m in data["metingen"][:5000]:
        if not isinstance(m, dict):
            continue
        h, p = str(m.get("host")), m.get("poort")
        if h not in host_zone or not isinstance(p, int) or p not in toegelaten_poorten:
            continue
        if host_zone[h] == bron:
            continue
        metingen.append({"zone": host_zone[h], "host": h, "poort": p, "open": m.get("open") is True})
    if not metingen:
        raise k.InfraError("geen bruikbare metingen (hosts/poorten moeten uit het plan komen)")
    r = k.Run(MODULE, _GeenNet(), schoon, "licht")
    beleid_checks(r)
    beoordeel(r, bron, metingen)
    return bron, r


class _GeenNet:
    """Een extern resultaat maakt geen verbindingen vanaf de orchestrator."""
    verbindingen = 0


MODULE = k.registreer(k.Module(
    slug="segmentatie",
    naam="Netwerksegmentatie",
    beschrijving="Welke VLAN's elkaar kunnen bereiken in vergelijking met je beleid (vanaf meerdere meetpunten).",
    allowlist=lambda: config.SEGMENT_ALLOWLIST,
    velden=[
        k.Veld("zones", "Zones (één per regel: naam CIDR proefhost[,proefhost])", "tekstvak", True,
               "Een paar proefhosts per zone (gateway, een server), geen heel net.",
               "beheer 10.0.10.0/24 10.0.10.1,10.0.10.50\niot 10.0.30.0/24 10.0.30.1"),
        k.Veld("beleid", "Beleid (één per regel: van -> naar : alles|geen|22,443)", "tekstvak", False,
               "Niet vermeld = geen (default deny). '*' = elke zone; de meest specifieke regel wint.",
               "beheer -> * : alles\niot -> beheer : geen\n* -> dmz : 80,443"),
        k.Veld("eigen_zone", "Zone van de orchestrator (meetpunt)", "tekst", True,
               "Naam van een zone hierboven: het VLAN waarin de orchestrator draait. Die zone moet "
               "zelf ook een regel met minstens één proefhost hebben (bv. de gateway).", "beheer"),
        k.Veld("poorten", "Poorten (leeg = standaardlijst)", "tekst", False,
               "Standaard: " + ", ".join(map(str, LICHT_POORTEN))),
    ],
    catalogus=CATALOGUS,
    valideer=valideer,
    checks=checks,
    licht_uitleg="TCP-connect naar de proefhosts op de standaard- (of eigen) poortlijst.",
    zwaar_uitleg="+ " + str(len(ZWARE_EXTRA)) + " extra poorten (databases, Kubernetes, Docker, Ollama, ...).",
    extra={"extern_meetpunt": True},
))
