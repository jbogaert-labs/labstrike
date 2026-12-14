# =============================================================================
# backend/cleanup.py  -  Verlaten snapshots opruimen (fase 5, robuustheid)
# =============================================================================
# WAT:   Ruimt orchestrator-snapshots op die zijn blijven staan — bijvoorbeeld
#        omdat een rollback faalde — door per in-scope doel bij Proxmox de
#        snapshots op te vragen en die met onze prefix ('preattack-') die ouder
#        zijn dan SNAPSHOT_MAX_AGE_HOURS te verwijderen.
# WAAROM: De normale weg ruimt een snapshot al op na een geslaagde rollback
#        (runner._rollback). Maar als er iets misging blijft er een snapshot staan;
#        die stapelen op en vreten schijfruimte op de Proxmox-node. Deze sweep is
#        het vangnet daarvoor.
#
# VEILIG: we raken UITSLUITEND snapshots aan waarvan de naam met onze prefix
#        begint (standaard 'preattack-'). Snapshots die jij zelf maakte blijven
#        ongemoeid. 'current' (de live-staat) wordt door list_snapshots al
#        weggefilterd en kan sowieso niet verwijderd worden.
#        Backlog E4 (gevonden bij het testen), ook altijd laten staan:
#          - een snapshot zonder (geldige) snaptime: leeftijd onbekend = niet oud.
#            Vroeger gold "geen snaptime" als oud genoeg en werd hij gewist.
#          - de snapshot van een run die nog 'bezig' is: dat is het terugrolpunt
#            van een aanval die nog loopt (ook een lange of hangende run).
# =============================================================================
from __future__ import annotations

import math
import re
import time

from . import db
from . import proxmox
from .config import config
from .logging_setup import log

_log = log("cleanup")

# R4: ondergrens voor de leeftijd. WAAROM: SNAPSHOT_MAX_AGE_HOURS=0 (of negatief)
# maakte elke eigen snapshot "oud", ook die van een run die net gemaakt is maar nog
# niet als 'bezig' in de DB staat (tussen snapshot en run-insert): het terugrolpunt
# van een aanval kon zo verdwijnen vlak voor de aanval.
MIN_LEEFTIJD_UUR = 1
_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{3,40}-")


def _snaptime(waarde) -> float | None:
    """R4: epoch-seconden als eindig, positief getal; anders None (= leeftijd
    onbekend = beschermd). WAAROM: float('nan') is noch <= 0 noch > grens en werd
    dus GEWIST; True telde als 1 (1970) en werd ook gewist."""
    if isinstance(waarde, bool):
        return None
    try:
        f = float(waarde)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) and f > 0 else None


def ruim_verlaten_snapshots() -> dict:
    """Doorloopt alle snapshot-bare in-scope doelen en verwijdert verlaten
    orchestrator-snapshots ouder dan de ingestelde grens. Geeft een telling terug.
    Niet-fataal: een fout op één doel stopt de rest niet."""
    if not config.SNAPSHOT_CLEANUP_ENABLED:
        return {"ok": False, "reden": "snapshot-cleanup staat uit"}

    prefix = config.SNAPSHOT_PREFIX
    # R4: een lege of te algemene prefix ('', 'p', 'a-') zou snapshots van anderen
    # raken (alles begint met ''). Fail-closed: dan ruimen we niets op.
    if not isinstance(prefix, str) or not _PREFIX_RE.fullmatch(prefix):
        _log.error("SNAPSHOT_PREFIX %r is te algemeen (nodig: letter, 4-41 tekens, eindigt "
                   "op '-') -> snapshot-cleanup slaat over", prefix)
        return {"ok": False, "reden": "SNAPSHOT_PREFIX te algemeen"}
    uren = max(MIN_LEEFTIJD_UUR, config.SNAPSHOT_MAX_AGE_HOURS)
    grens = time.time() - uren * 3600
    verwijderd = 0
    bekeken = 0
    beschermd = 0

    targets = db.query(
        """SELECT id, ip, proxmox_node, vm_id, vm_type, rollback_fout, rollback_fout_snap
           FROM targets
           WHERE in_scope = TRUE AND vm_id IS NOT NULL"""
    )
    for t in targets:
        # R4: een onverwachte fout op één doel (vm_id dat geen getal is, rare rij)
        # stopt de rest niet meer.
        try:
            v, b, n = _ruim_doel(t, prefix, grens)
        except Exception as e:
            _log.warning("snapshot-cleanup voor doel %s overgeslagen: %s", t.get("id"), type(e).__name__)
            continue
        verwijderd, bekeken, beschermd = verwijderd + v, bekeken + b, beschermd + n

    _log.info("snapshot-cleanup klaar: %s van %s bekeken snapshots verwijderd (%s beschermd)",
              verwijderd, bekeken, beschermd)
    return {"ok": True, "verwijderd": verwijderd, "bekeken": bekeken, "beschermd": beschermd}


def _ruim_doel(t: dict, prefix: str, grens: float) -> tuple[int, int, int]:
    """Eén doel: (verwijderd, bekeken, beschermd)."""
    verwijderd = bekeken = beschermd = 0
    node = t.get("proxmox_node") or config.PROXMOX_NODE
    if not node:
        return 0, 0, 0
    try:
        snaps = proxmox.list_snapshots(node, int(t["vm_id"]), t.get("vm_type"))
    except proxmox.ProxmoxError as e:
        _log.warning("snapshots ophalen mislukt voor %s (vm %s): %s", t["ip"], t["vm_id"], e)
        return 0, 0, 0
    if not isinstance(snaps, list):
        return 0, 0, 0
    # Snapshots van runs die nog lopen (zie VEILIG hierboven).
    lopend = {r["proxmox_snapname"] for r in db.query(
        """SELECT s.proxmox_snapname FROM snapshots s
           JOIN attack_runs r ON r.snapshot_id = s.id
           WHERE s.target_id = %s AND r.status = 'bezig'""", (t["id"],))}
    # U2: het terugrolpunt van een mislukte rollback blijft staan tot "Nagekeken".
    # WAAROM: de cleanup wiste het na SNAPSHOT_MAX_AGE_HOURS, en dan kon je het half
    # aangevallen doel niet meer met de hand terugrollen.
    if t.get("rollback_fout") and t.get("rollback_fout_snap"):
        lopend.add(t["rollback_fout_snap"])
    for s in snaps:
        naam = s.get("name") if isinstance(s, dict) else None
        # R4: enkel een tekst die met onze prefix begint en er niet enkel uit bestaat.
        if not isinstance(naam, str) or not naam.startswith(prefix) or naam == prefix:
            continue  # niet van ons: nooit aanraken
        bekeken += 1
        snaptime = _snaptime(s.get("snaptime"))
        if snaptime is None or naam in lopend:
            beschermd += 1
            continue  # leeftijd onbekend of run loopt nog -> nooit wissen
        if snaptime > grens:
            continue  # nog te jong -> laten staan (kan nog nodig zijn)
        try:
            proxmox.delete_snapshot(node, int(t["vm_id"]), t.get("vm_type"), naam)
            verwijderd += 1
            _log.info("verlaten snapshot opgeruimd: %s (vm %s op %s)", naam, t["vm_id"], node)
            # DB bijwerken als we deze snapshot kennen.
            db.execute(
                """UPDATE snapshots SET rolled_back = TRUE, rolled_back_at = now()
                   WHERE target_id = %s AND proxmox_snapname = %s AND rolled_back = FALSE""",
                (t["id"], naam),
            )
        except proxmox.ProxmoxError as e:
            _log.warning("snapshot %s verwijderen mislukt: %s", naam, e)
    return verwijderd, bekeken, beschermd
