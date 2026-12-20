# =============================================================================
# backend/stabiliteit.py  -  Welke plugins (modules) nog experimenteel zijn
# =============================================================================
# WAT:   één lijst met de plugins die in de app het label 'Experimental' krijgen
#        (web/templates/_experimenteel.html), plus de Jinja-global experimenteel(naam).
#        Namen: 'web', 'db', 'infra:<slug>' (bv. 'infra:docker').
# WAAROM: Jonas 14-12 (publieke release): wat nog niet stabiel is, moet dat in de UI
#        zeggen. Nieuwe modules beginnen experimenteel; een module wordt stabiel door ze
#        hier weg te halen (na echte runs op meerdere installaties), nergens anders.
# HUIDIGE KEUZE (14-12): de zes infra-modules en de database-module zijn op 13-12
#        gebouwd en enkel in tests en op één installatie gedraaid -> experimenteel. De
#        web-pentestmodule ging door drie webcheck-rondes -> stabiel.
# =============================================================================
from __future__ import annotations

EXPERIMENTEEL: frozenset[str] = frozenset({
    "db",
    "infra:segmentatie",
    "infra:docker",
    "infra:ssh",
    "infra:proxmox",
    "infra:authentik",
    "infra:npm",
    # Verkeer (Wireshark, v0.10.0): nieuw en passief, maar nog niet breed getest.
    "infra:verkeer",
})


def experimenteel(naam: str) -> bool:
    """True als de plugin 'naam' het label 'Experimental' moet krijgen."""
    return naam in EXPERIMENTEEL

