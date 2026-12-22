# =============================================================================
# backend/doelimport.py  -  Doelen van een opdracht importeren via CSV (backlog D8)
# =============================================================================
# WAT:   CSV (geplakt of geüpload) met per regel een doel: ip[,hostname[,rol[,vm_id
#        [,proxmox_node[,vm_type]]]]], kopregel optioneel. Twee stappen:
#          1. beoordeel(): elke regel door de GLOBALE scope-poort (scope.py) én de
#             scope/uitsluitingen van DEZE opdracht; voorbeeld met per regel nieuw /
#             koppelen / geweigerd + reden. Er wordt niets opgeslagen.
#          2. importeer(): bij bevestigen alles OPNIEUW beoordelen (de tekst komt
#             terug uit een formulier en is dus niet te vertrouwen) en enkel de
#             goedgekeurde regels opslaan.
# WAAROM: bij een klantopdracht met tientallen hosts was één-voor-één invoeren
#        traag en foutgevoelig. Het voorbeeld laat zien wat er zou gebeuren vóór het
#        gebeurt.
# VEILIG: nieuwe doelen komen ALTIJD als 'productie' (enkel read-only scans), en
#        enkel 'in scope' als dat expliciet aangevinkt is. Bestaande doelen worden
#        enkel aan de opdracht gekoppeld (niets anders wijzigt), en nooit weggehaald
#        bij een andere opdracht. Max. MAX_REGELS regels.
# =============================================================================
from __future__ import annotations

import csv
import io
import ipaddress
import re

from . import db, engagements, proxmox, scope

MAX_REGELS = 500
MAX_BYTES = 256 * 1024
KOLOMMEN = ("ip", "hostname", "rol", "vm_id", "proxmox_node", "vm_type")
_HOST_OK = re.compile(r"[A-Za-z0-9._-]{0,100}")       # O3: altijd met fullmatch
# O3: rol is vrije tekst, maar kort en zonder stuurtekens (NUL gaf een DB-fout).
_ROL_OK = re.compile(r"[^\x00-\x1f\x7f]{0,50}")
# O3: Proxmox-vmid's lopen van 100 tot 999.999.999; groter past niet in de kolom.
_VMID_MAX = 999_999_999


def lees(tekst: str) -> tuple[list[dict], str | None]:
    """CSV-tekst -> regels (dicts met KOLOMMEN + 'regel'), of (…, fout).
    Komma of puntkomma als scheiding (Excel in NL/BE gebruikt ';')."""
    if len(tekst.encode("utf-8", "replace")) > MAX_BYTES:
        return [], f"bestand te groot (max {MAX_BYTES // 1024} KB)"
    tekst = tekst.lstrip("\ufeff")  # BOM van Excel
    # Scheidingsteken uit de eerste niet-lege regel: meer ';' dan ',' = puntkomma.
    # WAAROM niet csv.Sniffer: die gokt verkeerd bij regels met een verschillend
    # aantal kolommen (enkel een IP naast volledige regels).
    eerste = next((r for r in tekst.splitlines() if r.strip()), "")
    scheiding = ";" if eerste.count(";") > eerste.count(",") else ","
    try:
        return _lees_rijen(tekst, scheiding)
    except csv.Error as e:
        # O3: een cel boven csv.field_size_limit (128 KB) of een kapot aanhalingsteken
        # gaf een 500. Nu een gewone melding.
        return [], f"onleesbare CSV ({str(e)[:80]})"


def _lees_rijen(tekst: str, scheiding: str) -> tuple[list[dict], str | None]:
    regels = []
    for nr, rij in enumerate(csv.reader(io.StringIO(tekst), delimiter=scheiding, strict=True),
                             start=1):
        cellen = [c.strip() for c in rij]
        if not any(cellen) or cellen[0].startswith("#"):
            continue
        if nr == 1 and cellen[0].lower() in ("ip", "ip-adres", "adres", "address"):
            continue  # kopregel
        regels.append({"regel": nr, **{k: (cellen[i] if i < len(cellen) else "")
                                        for i, k in enumerate(KOLOMMEN)}})
        if len(regels) > MAX_REGELS:
            return [], f"te veel regels (max {MAX_REGELS})"
    if not regels:
        return [], "geen doelen gevonden"
    return regels, None


def beoordeel(regels: list[dict], eid: int) -> list[dict]:
    """Per regel: status 'nieuw' | 'koppelen' | 'al-gekoppeld' | 'geweigerd' + reden.
    Leest enkel."""
    e = engagements.get(eid)
    if not e:
        raise ValueError("onbekende opdracht")
    bestaand = {str(t["ip"]): t for t in db.query(
        """SELECT t.id, host(t.ip) AS ip, t.engagement_id, e.naam AS opdracht
           FROM targets t LEFT JOIN engagements e ON e.id = t.engagement_id""")}
    gezien: set[str] = set()
    uit = []
    for r in regels:
        b = dict(r)
        reden = None
        try:
            adres = ipaddress.ip_address(r["ip"])
            # O3: '::ffff:10.0.250.5' is hetzelfde toestel als 10.0.250.5. Zonder
            # omzetting werd het als IPv6-doel bewaard, naast (dubbel met) het IPv4-doel.
            if isinstance(adres, ipaddress.IPv6Address) and adres.ipv4_mapped:
                adres = adres.ipv4_mapped
            ip = str(adres)
        except ValueError:
            ip, reden = r["ip"], "geen geldig IP-adres"
        b["ip"] = ip
        if not reden and ip in gezien:
            reden = "dubbel in dit bestand"
        if not reden:
            reden = scope.waarom_geblokkeerd(ip)            # globale harde poort
        if not reden:
            uitgesloten = engagements._in_netten(ipaddress.ip_address(ip), e.get("scope_uitsluiten"))
            if uitgesloten:
                reden = f"uitgesloten in deze opdracht ({uitgesloten})"
            elif not engagements._in_netten(ipaddress.ip_address(ip), e.get("scope_subnets")):
                reden = "valt buiten de scope-subnetten van deze opdracht"
        if not reden and not _HOST_OK.fullmatch(r["hostname"]):
            reden = "hostnaam bevat ongeldige tekens"
        if not reden and not _ROL_OK.fullmatch(r["rol"]):
            reden = "rol is te lang of bevat ongeldige tekens"
        # O3: isascii() erbij: '٣' (Arabisch cijfer) is ook isdigit().
        if not reden and r["vm_id"] and not (r["vm_id"].isascii() and r["vm_id"].isdigit()
                                             and 0 < int(r["vm_id"]) <= _VMID_MAX):
            reden = "vm_id moet een getal van 1 tot 999999999 zijn"
        # O3: zelfde vorm als proxmox._controleer_pad, zodat een node als
        # '../access/acl' niet eens in de DB komt (de Proxmox-client weigerde hem al).
        if not reden and r["proxmox_node"] and not proxmox._NODE_RE.fullmatch(r["proxmox_node"]):
            reden = "Proxmox-node heeft een ongeldige vorm"
        if not reden and r["vm_type"] and r["vm_type"].lower() not in ("qemu", "lxc"):
            reden = "vm_type moet qemu of lxc zijn"
        if not reden:
            t = bestaand.get(ip)
            if t and t["engagement_id"] == eid:
                b["status"] = "al-gekoppeld"
            elif t and t["engagement_id"]:
                reden = f"hoort al bij opdracht '{t['opdracht']}' (eerst daar loskoppelen)"
            elif t:
                b["status"], b["target_id"] = "koppelen", t["id"]
            else:
                b["status"] = "nieuw"
        if reden:
            b["status"], b["reden"] = "geweigerd", reden
        gezien.add(ip)
        uit.append(b)
    return uit


def telling(beoordeling: list[dict]) -> dict:
    t = {"nieuw": 0, "koppelen": 0, "al-gekoppeld": 0, "geweigerd": 0}
    for b in beoordeling:
        t[b["status"]] += 1
    return t


def importeer(tekst: str, eid: int, in_scope: bool, door: str) -> dict:
    """Beoordeelt opnieuw en slaat enkel 'nieuw' en 'koppelen' op. Geeft de telling."""
    regels, fout = lees(tekst)
    if fout:
        raise ValueError(fout)
    beoordeling = beoordeel(regels, eid)
    gemist = {"nieuw": 0, "koppelen": 0}     # intussen door iets anders toegevoegd of gekoppeld
    for b in beoordeling:
        if b["status"] == "nieuw":
            vlan = int(b["ip"].split(".")[2]) if b["ip"].count(".") == 3 else None
            # ON CONFLICT DO NOTHING: kwam het IP intussen toch binnen (CF-sync), dan
            # wijzigen we dat bestaande doel hier niet.
            rij = db.execute(
                """INSERT INTO targets (ip, hostname, vlan, rol, in_scope, proxmox_node, vm_id,
                                        vm_type, doeltype, engagement_id)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'productie', %s)
                   ON CONFLICT (ip) DO NOTHING RETURNING id""",
                (b["ip"], b["hostname"] or None, vlan, b["rol"] or None, bool(in_scope),
                 b["proxmox_node"] or None, int(b["vm_id"]) if b["vm_id"] else None,
                 (b["vm_type"] or "qemu").lower(), eid))
            gemist["nieuw"] += not rij
        elif b["status"] == "koppelen":
            # Enkel koppelen als het doel nog steeds bij geen enkele opdracht hoort.
            rij = db.execute("UPDATE targets SET engagement_id = %s WHERE id = %s AND engagement_id IS NULL "
                             "RETURNING id", (eid, b["target_id"]))
            gemist["koppelen"] += not rij
    # Tellen wat echt gebeurde, niet wat de beoordeling vooraf verwachtte.
    t = telling(beoordeling)
    for soort, n in gemist.items():
        t[soort] -= n
    engagements._event(eid, "doelen-geimporteerd",
                       f"{t['nieuw']} nieuw, {t['koppelen']} gekoppeld, {t['geweigerd']} geweigerd"
                       f"{' (in scope)' if in_scope else ''}", door)
    return t
