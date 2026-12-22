# =============================================================================
# backend/startscherm.py  -  Wat het dashboard toont per editie en bij een eerste start
# =============================================================================
# WAT:   (1) editie_licht(): draait dit zonder scheduler én zonder Docker-toegang? Dat is
#            de installatie met één regel (en de plugin): enkel de lees-modules;
#        (2) modules(): per module (web, database, infra) het aantal runs en de laatste;
#        (3) aan_de_slag(): is er nog nooit gescand, dan toont het dashboard een kaart met
#            de eerste stappen.
# WAAROM: een verse installatie toonde rode meldingen over onderdelen die er in die editie
#        bewust niet zijn. Wie de volledige stack draait en zijn attacker kwijt is, moet
#        dat rood net wél zien; daarom kijkt dit naar de opzet, niet naar de toestand.
# VEILIG: enkel weergave. Geen enkele poort hangt hiervan af.
# =============================================================================
from __future__ import annotations

import logging
import os

from . import db
from .config import config

_log = logging.getLogger("orchestrator.startscherm")
DOCKER_SOCKET = "/var/run/docker.sock"

# (sleutel, pagina, tabel): vaste namen, nooit invoer van buiten.
_MODULES = (
    ("web", "/webpentest", "webpentest_runs"),
    ("db", "/dbpentest", "dbpentest_runs"),
    ("infra", "/infra", "infra_runs"),
)


def editie_licht() -> bool:
    """Geen scheduler en geen weg naar Docker: dan kan er geen aanvalscontainer zijn."""
    # Address of the Docker socket or proxy (standard Docker variable; the source stack sets it).
    docker_host = os.environ.get("DOCKER_HOST", "")
    return not config.SCHEDULER_ENABLED and not docker_host and not os.path.exists(DOCKER_SOCKET)


def modules() -> list[dict]:
    """Aantal runs en de laatste run per module, een afgeronde eerst. Een ontbrekende
    tabel telt als leeg."""
    uit = []
    for sleutel, pagina, tabel in _MODULES:
        rij = None
        try:
            rijen = db.query(
                f"""SELECT id, status, oordeel->>'cijfer' AS cijfer, aangemaakt_op, bevindingen,
                           count(*) OVER () AS aantal
                    FROM {tabel} ORDER BY (status = 'klaar') DESC, id DESC LIMIT 1""")
            rij = rijen[0] if rijen else None
        except Exception as e:
            _log.warning("laatste run van %s niet leesbaar: %s", tabel, e)
        uit.append({"sleutel": sleutel, "url": pagina, "laatste": rij,
                    "aantal": rij["aantal"] if rij else 0})
    return uit


def laatste_bevindingen(mods: list[dict], maximum: int = 10) -> dict:
    """De ergste bevindingen uit de laatste run van elke module. WAAROM: de tabel 'Open
    bevindingen' kent enkel de aanvalsruns; zonder dit zei het dashboard van de lichte
    editie 'geen open bevindingen' naast een rapport met een D."""
    rijen = [{**b, "module": m["sleutel"], "run_url": f"{m['url']}/runs/{m['laatste']['id']}"}
             for m in mods if m["laatste"] for b in (m["laatste"]["bevindingen"] or [])]
    volgorde = ("kritiek", "hoog", "middel", "laag")
    rijen.sort(key=lambda b: volgorde.index(b["ernst"]) if b.get("ernst") in volgorde else len(volgorde))
    return {"rijen": rijen[:maximum], "totaal": len(rijen)}


def aan_de_slag(mods: list[dict], heeft_runs: bool, opdracht) -> dict | None:
    """Stappen voor de kaart 'Aan de slag', of None zodra er één scan gedaan is."""
    if heeft_runs or any(m["aantal"] for m in mods):
        return None
    return {
        "web_ok": bool(config.WEBPENTEST_ALLOWLIST or config.WEBPENTEST_LAN_VIPS),
        "scope_ok": bool(config.SCOPE_ALLOWED_SUBNETS),
        "opdracht_ok": bool(opdracht),
    }
