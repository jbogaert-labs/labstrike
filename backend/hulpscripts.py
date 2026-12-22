# =============================================================================
# backend/hulpscripts.py  -  Hulpscripts voor op eigen hosts downloaden (versie + sha256)
# =============================================================================
# WAT:   Vaste lijst van de drie hulpscripts die de beheerder op een host draait en waarvan
#        hij de uitvoer in een infra-module plakt (segmentatie-meetpunt, docker- en
#        host-inventaris). Per script: versie (kopregel '# VERSIE: x.y.z'), sha256 en
#        de inhoud voor de download op /infra.
# WAAROM (14-12): wie een script uit de UI haalt, moet kunnen nagaan of het de juiste
#        versie is en onderweg niet gewijzigd werd (sha256 naast de download).
# VEILIG: enkel deze drie namen (geen pad uit de URL), enkel lezen.
# =============================================================================
from __future__ import annotations

import hashlib
import re
from pathlib import Path

# In de image staan ze in /app/scripts (Dockerfile.orchestrator), in de repo in scripts/.
MAP = Path(__file__).resolve().parent.parent / "scripts"
NAMEN = ("segmentatie-meetpunt.py", "docker-inventaris.py", "host-inventaris.py")
_VERSIE = re.compile(r"^#\s*VERSIE:\s*([0-9A-Za-z.\-+]{1,32})", re.M)


def inhoud(naam: str) -> bytes | None:
    """Bytes van het script, of None als de naam niet op de lijst staat of ontbreekt."""
    if naam not in NAMEN:
        return None
    try:
        return (MAP / naam).read_bytes()
    except OSError:
        return None


def lijst() -> list[dict]:
    """Per script: naam, versie, sha256 (of beschikbaar=False als het bestand ontbreekt)."""
    uit = []
    for naam in NAMEN:
        data = inhoud(naam)
        if data is None:
            uit.append({"naam": naam, "beschikbaar": False, "versie": "", "sha256": ""})
            continue
        m = _VERSIE.search(data[:4096].decode("utf-8", "replace"))
        uit.append({"naam": naam, "beschikbaar": True, "versie": m.group(1) if m else "",
                    "sha256": hashlib.sha256(data).hexdigest()})
    return uit
