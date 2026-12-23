# =============================================================================
# backend/uiterlijk_web.py  -  Routes van de huisstijl en de themakiezer
# =============================================================================
# WAT:   GET  /beheer/huisstijl                     -> het blok Huisstijl
#        POST /beheer/huisstijl/accent              -> accentkleur bewaren (beheer)
#        POST /beheer/huisstijl/beeld/{deel}        -> logo of achtergrond uploaden (beheer)
#        POST /beheer/huisstijl/achtergrond-stand   -> achtergrond aan of uit (beheer)
#        POST /beheer/huisstijl/standaard/{deel}    -> één onderdeel terugzetten (beheer)
#        GET  /huisstijl.css, /huisstijl/logo, /huisstijl/achtergrond -> ook zonder login,
#                                                      want de loginpagina toont ze
#        POST /thema                                -> eigen thema kiezen (cookie)
# VEILIG: elke POST gaat door de bestaande middleware (CSRF, login, actielogboek).
#        Meldingen in de URL zijn enkel bekende sleutels. Een beeld gaat naar buiten met
#        het type uit de eerste bytes, nosniff en een CSP die niets toelaat.
# =============================================================================
from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from . import auth, uiterlijk
from .config import config

router = APIRouter()

MELDINGEN = {"stijl.bewaard", "stijl.hersteld", "stijl.geen_rechten", "stijl.fout.kleur", "stijl.fout.leeg",
             "stijl.fout.type", "stijl.fout.groot_logo", "stijl.fout.groot_achtergrond", "stijl.fout.onbekend"}
_CACHE = {"Cache-Control": "public, max-age=31536000, immutable"}


def _mag_wijzigen(request: Request) -> bool:
    return (not config.AUTH_ENABLED) or auth.mag_beheren_request(request)


def _terug(m: str, ok: bool = True) -> RedirectResponse:
    return RedirectResponse("/beheer/huisstijl?" + urlencode({"m": m, "ok": "1" if ok else "0"}), status_code=303)


def _wijzig(request: Request, werk, klaar: str = "stijl.bewaard") -> RedirectResponse:
    if not _mag_wijzigen(request):
        return _terug("stijl.geen_rechten", False)
    try:
        werk(auth.actor(request))
    except uiterlijk.UiterlijkFout as e:
        return _terug(str(e), False)
    return _terug(klaar)


@router.get("/beheer/huisstijl", response_class=HTMLResponse)
def pagina(request: Request, m: str = "", ok: str = "1"):
    from .main import TEMPLATES  # laat: main importeert deze router
    i = uiterlijk.instellingen()
    return TEMPLATES.TemplateResponse(request, "huisstijl.html", {
        "request": request, "s": i, "accent": i["accent"] or uiterlijk.STANDAARD_ACCENT,
        "standaard_accent": uiterlijk.STANDAARD_ACCENT, "mag_wijzigen": _mag_wijzigen(request),
        "melding": m if m in MELDINGEN else "", "melding_ok": ok == "1"})


@router.post("/beheer/huisstijl/accent")
def accent(request: Request, kleur: str = Form("")):
    return _wijzig(request, lambda door: uiterlijk.zet_accent(kleur, door))


@router.post("/beheer/huisstijl/beeld/{deel}")
def upload(request: Request, deel: str, bestand: UploadFile = File(...)):
    # Eén byte meer dan de grens lezen volstaat om "te groot" te weten.
    grens = uiterlijk.MAX_BYTES.get(deel, 0)
    return _wijzig(request, lambda door: uiterlijk.zet_beeld(deel, bestand.file.read(grens + 1), door))


@router.post("/beheer/huisstijl/achtergrond-stand")
def stand(request: Request, aan: str = Form("")):
    return _wijzig(request, lambda door: uiterlijk.zet_achtergrond_aan(aan == "1", door))


@router.post("/beheer/huisstijl/standaard/{deel}")
def standaard(request: Request, deel: str):
    return _wijzig(request, lambda door: uiterlijk.herstel(deel, door), "stijl.hersteld")


@router.get("/huisstijl.css")
def stylesheet():
    # Zonder versie in de link (de loginpagina, een bladwijzer) mag de browser niets bewaren.
    return Response(uiterlijk.css(), media_type="text/css", headers={"Cache-Control": "no-cache"})


@router.get("/huisstijl/{deel}")
def beeld(deel: str, v: str = ""):
    b = uiterlijk.beeld(deel)
    if not b:
        return Response(status_code=404)
    return Response(b[0], media_type=b[1], headers=_CACHE if v else {"Cache-Control": "no-cache"})


def eigen_pad(terug: str) -> str:
    """Het adres als het een pad op deze site is, anders het dashboard. WAAROM: anders kan
    een formulier van elders de browser naar een andere site sturen. Een browser leest '\\'
    als '/' en laat tabs en regeleinden weg, dus die gaan er eerst uit."""
    pad = "".join(c for c in terug.replace("\\", "/") if c.isprintable())
    if not pad.startswith("/") or pad.startswith("//"):
        return "/"
    # Altijd met één eigen '/' vooraan opgebouwd: zo wijst het nooit naar een andere site.
    return "/" + pad[1:]


@router.post("/thema")
def kies_thema(thema: str = Form(""), terug: str = Form("/")):
    """Eigen thema, bewaard in een cookie zoals de taal. 'terug' moet een eigen pad zijn."""
    r = RedirectResponse(eigen_pad(terug), status_code=303)
    # De waarde komt uit onze eigen lijst, niet uit het formulier.
    keuze = next((t for t in uiterlijk.THEMAS if t == thema), None)
    if keuze:
        r.set_cookie(uiterlijk.COOKIE, keuze, max_age=365 * 24 * 3600, httponly=True, samesite="lax",
                     secure=config.AUTH_COOKIE_SECURE)
    return r
