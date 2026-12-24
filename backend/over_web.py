# =============================================================================
# backend/over_web.py  -  Routes van de plugin "Over & updates" + taalkiezer
# =============================================================================
# WAT:   GET  /beheer/over                 -> pagina Over & updates (iedereen ingelogd)
#        GET  /api/over                    -> versie, beheer-modus, updatestatus (JSON)
#        GET  /api/over/updatelog?vanaf=N  -> live uitvoer van de host-updater (JSON)
#        POST /beheer/over/controleer      -> nu op GitHub Releases kijken
#        POST /beheer/over/update          -> zelfupdate aanvragen (veld tag; beheer)
#        POST /beheer/over/instellingen    -> koffie_url / sponsor_url / docs_url bewaren (beheer)
#        POST /taal                        -> eigen taal kiezen (cookie), terug naar 'terug'
# WAAROM apart van main.py: plugin-stijl zoals eigenprojecten_web.py; main.py hoeft
#        enkel de router op te nemen. De logica zit in backend/over.py en i18n.py.
# VEILIG: elke POST gaat door de bestaande middleware (CSRF-controle, login, rol-
#        regel en het actielogboek). Wijzigen en updaten vragen daarbovenop expliciet
#        beheerrechten. Meldingen in de URL zijn enkel bekende i18n-sleutels, zodat
#        niemand via een link willekeurige tekst op de pagina kan zetten.
# =============================================================================
from __future__ import annotations

import logging
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import auth, i18n, over
from .config import config
from .uiterlijk_web import eigen_pad

router = APIRouter()
_log = logging.getLogger("orchestrator.over")

# Meldingen die via ?m=... op de pagina mogen komen (alles anders wordt genegeerd).
MELDINGEN = {
    "over.melding.gecontroleerd", "over.melding.update_gevraagd", "over.melding.opgeslagen",
    "over.melding.geen_rechten", "over.melding.ongeldige_url",
    "over.reden.clusterforge", "over.reden.geen_map", "over.reden.tag",
    "over.reden.niet_nieuwer", "over.reden.bezig", "over.melding.fout",
    "over.melding.geannuleerd", "over.melding.niets_te_annuleren",
}


def _mag_wijzigen(request: Request) -> bool:
    """Zoals eigenprojecten_web: login uit = open stand (zoals de rest van de app);
    login aan = enkel een beheerder."""
    return (not config.AUTH_ENABLED) or auth.mag_beheren_request(request)


def _terug(m: str, ok: bool = True) -> RedirectResponse:
    return RedirectResponse("/beheer/over?" + urlencode({"m": m, "ok": "1" if ok else "0"}),
                            status_code=303)


def _door(request: Request) -> str:
    return (auth.huidige_gebruiker(request) or {}).get("naam") or "ui"


def _status_vertaald(request: Request) -> dict:
    """De updatestand met de stap in de taal van de bezoeker. WAAROM hier: de updater op
    de host schrijft vaste Nederlandse stappen (deploy/self-update.sh); hun vertaling staat
    als 'w.<zin>' in web/locales. Een onbekende stap blijft zoals hij is."""
    status = over.update_status()
    if status.get("stap"):
        status["stap"] = i18n.reden(status["stap"], i18n.taal_van(request))
    return status


@router.get("/beheer/over", response_class=HTMLResponse)
def over_pagina(request: Request, m: str = "", ok: str = "1"):
    from .main import TEMPLATES  # laat: main importeert deze router
    status = _status_vertaald(request)
    kan, reden = over.kan_zelf_updaten()
    return TEMPLATES.TemplateResponse(request, "over.html", {
        "info": over.versie_info(),
        "modus": over.beheer_modus(),
        "cf_url": over.cf_ui_url(),
        "cf": over.cf_stappen(),
        "check": over.laatste_check(),
        "status": status,
        "bezig": over.bezig(status),
        "kan_updaten": kan,
        "reden": reden,
        "releases_url": over.veilige_url(config.UPDATE_RELEASES_URL) or "",
        "koffie": over.koffie_url(),
        # Sponsorknop (14-12): enkel uit de omgeving (SPONSOR_URL), enkel https.
        "sponsor": over.sponsor_url(),
        "updatelog": over.update_log(),
        "docs": over.docs_url(),
        "backup": over.laatste_backup(),
        "mag_wijzigen": _mag_wijzigen(request),
        "melding": m if m in MELDINGEN else "",
        "melding_ok": ok == "1",
    }, headers={"Cache-Control": "no-store"})


@router.get("/api/over")
def api_over():
    """Versie en updatestand als JSON (zelfde login als de rest van de API)."""
    status = over.update_status()
    return JSONResponse({**over.versie_info(), "beheer": over.beheer_modus(),
                         "laatste_check": over.laatste_check(), "update": status,
                         "bezig": over.bezig(status)},
                        headers={"Cache-Control": "no-store"})


@router.get("/api/over/updatelog")
def api_updatelog(request: Request, vanaf: int = 0):
    """Live updatelog voor de pagina (app.js vraagt dit elke 2 s zolang een update
    loopt): enkel de regels na byte 'vanaf', plus de fase uit status.json. Leest enkel
    wat de host-updater in UPDATE_DIR schreef; elke ingelogde gebruiker mag kijken,
    net zoals naar de status op de pagina."""
    status = _status_vertaald(request)
    return JSONResponse({**over.update_log(vanaf), "fase": status.get("fase", ""),
                         "stap": status.get("stap", ""), "bezig": over.bezig(status),
                         "versie": over.huidige_versie()},
                        headers={"Cache-Control": "no-store"})


@router.post("/beheer/over/controleer")
def over_controleer():
    """Nu op GitHub Releases kijken. Mag iedereen die ingelogd is: het leest enkel, en
    over.controleer_nu() begrenst hoe vaak GitHub echt gevraagd wordt."""
    r = over.controleer_nu()
    return _terug("over.melding.gecontroleerd" if r.get("ok") else "over.melding.fout", r.get("ok"))


@router.post("/beheer/over/update")
def over_update(request: Request, tag: str = Form("")):
    if not _mag_wijzigen(request):
        return _terug("over.melding.geen_rechten", False)
    try:
        over.vraag_update_aan(tag, _door(request))
    except over.UpdateFout as e:
        return _terug(str(e), False)
    except OSError as e:
        _log.error("zelfupdate: verzoek niet geschreven: %s", type(e).__name__)
        return _terug("over.reden.geen_map", False)
    return _terug("over.melding.update_gevraagd")


@router.post("/beheer/over/annuleer")
def over_annuleer(request: Request):
    """Een verzoek dat de host-updater nog niet oppakte weer weghalen."""
    if not _mag_wijzigen(request):
        return _terug("over.melding.geen_rechten", False)
    try:
        weg = over.annuleer_verzoek(_door(request))
    except OSError as e:
        _log.error("zelfupdate: verzoek niet weggehaald: %s", type(e).__name__)
        return _terug("over.reden.geen_map", False)
    return _terug("over.melding.geannuleerd" if weg else "over.melding.niets_te_annuleren", weg)


@router.post("/beheer/over/instellingen")
def over_instellingen(request: Request, koffie_url: str = Form(""), sponsor_url: str = Form(""),
                      docs_url: str = Form("")):
    if not _mag_wijzigen(request):
        return _terug("over.melding.geen_rechten", False)
    waarden = {"koffie_url": koffie_url, "sponsor_url": sponsor_url, "docs_url": docs_url}
    try:
        # Eerst alles valideren, dan pas bewaren: niets half opslaan.
        for w in waarden.values():
            if w.strip() and not over.veilige_url(w):
                raise over.InstellingFout("ongeldige_url")
        for sleutel, w in waarden.items():
            over.zet_instelling(sleutel, w, _door(request))
    except over.InstellingFout:
        return _terug("over.melding.ongeldige_url", False)
    return _terug("over.melding.opgeslagen")


@router.post("/taal")
def kies_taal(taal: str = Form(""), terug: str = Form("/")):
    """Eigen taal kiezen. Bewaard in een cookie (per gebruiker/browser, 1 jaar).
    'terug' moet een eigen pad zijn (geen open redirect naar een andere site)."""
    r = RedirectResponse(eigen_pad(terug), status_code=303)
    code = i18n.geldig(taal)
    if code:
        r.set_cookie(i18n.COOKIE, code, max_age=365 * 24 * 3600, httponly=True, samesite="lax",
                     secure=config.AUTH_COOKIE_SECURE)
    return r
