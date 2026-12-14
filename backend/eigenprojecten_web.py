# =============================================================================
# backend/eigenprojecten_web.py  -  Kleine API voor de eigen-projecten-plugin
# =============================================================================
# WAT:   JSON-routes rond backend/eigenprojecten.py:
#          GET  /api/eigenprojecten              -> alle projecten + registratie-stand
#          GET  /api/eigenprojecten/{slug}/plan  -> het voorbereide aanvalsplan
#          POST /api/eigenprojecten/{slug}/doel  -> een project fail-safe registreren
#                                                   als target (veld ip, optioneel host)
# WAAROM apart van main.py: houdt main.py klein en de logica op één plek
#        (backend/eigenprojecten.py). Deze routes beslissen NIETS over aanvallen; de
#        harde poort zit in eigenprojecten.registreer_doel (fail-safe) en, voor het
#        echt uitvoeren, in de DB-trigger + runner.
#
# VEILIG: GET is read-only. De POST (registreren) is fail-safe (doeltype 'productie',
#        in_scope FALSE) maar vergt tóch beheerrechten als login aan staat - zoals de
#        andere wijzig-acties. Zo kan een alleen-lezen bezoeker niets toevoegen.
# =============================================================================
from __future__ import annotations

import logging

from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse

from . import auth, eigenprojecten
from .config import config

router = APIRouter()
_log = logging.getLogger("orchestrator.eigenprojecten")


def _mag_wijzigen(request: Request) -> bool:
    """True als deze bezoeker mag wijzigen. Staat login uit, dan mag iedereen (zoals
    de rest van de app in de open stand); staat login aan, dan enkel een beheerder."""
    return (not config.AUTH_ENABLED) or auth.mag_beheren_request(request)


@router.get("/api/eigenprojecten")
def api_lijst():
    """Alle eigen projecten met hun registratie-stand (read-only)."""
    return JSONResponse(eigenprojecten.status())


@router.get("/api/eigenprojecten/{slug}/plan")
def api_plan(slug: str):
    """Het voorbereide aanvalsplan voor één project (read-only)."""
    try:
        return JSONResponse(eigenprojecten.aanvalsplan(slug))
    except eigenprojecten.ProjectError as e:
        return JSONResponse({"fout": str(e)}, status_code=400)


@router.post("/api/eigenprojecten/{slug}/doel")
def api_registreer(slug: str, request: Request, ip: str = Form(...), hostname: str = Form("")):
    """Registreert een project fail-safe als target (doeltype 'productie', in_scope
    FALSE). Vergt beheerrechten als login aan staat."""
    if not _mag_wijzigen(request):
        return JSONResponse({"fout": "geen beheerrechten"}, status_code=403)
    door = (auth.huidige_gebruiker(request) or {}).get("naam") or "onbekend"
    try:
        resultaat = eigenprojecten.registreer_doel(slug, ip, door=door, hostname=hostname)
    except eigenprojecten.ProjectError as e:
        return JSONResponse({"fout": str(e)}, status_code=400)
    _log.info("eigen project %s: doel %s %s door %s", slug, resultaat["ip"], resultaat["actie"], door)
    return JSONResponse(resultaat)
