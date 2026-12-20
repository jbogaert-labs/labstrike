# =============================================================================
# backend/crashrapport_web.py  -  Routes van Beheer > Crashrapporten
# =============================================================================
# WAT:   GET  /beheer/crashrapport              -> overzicht, instellingen, export, bug melden
#        GET  /beheer/crashrapport/export       -> crashrapport-<versie>-<datum>.txt (download)
#        POST /beheer/crashrapport/instellingen -> aan/uit + aantal logregels (beheer)
#        POST /beheer/crashrapport/test         -> testcrash vastleggen (beheer)
#        POST /beheer/crashrapport/wissen       -> alle rapporten wissen (beheer)
# WAAROM: Jonas 19-12. Logica in backend/crashrapport.py; zelfde plugin-stijl als
#        over_web.py (eigen router, main.py neemt hem enkel op).
# VEILIG: elke POST gaat door de middleware (CSRF, login, rol, actielogboek) en vraagt
#        daarbovenop beheerrechten. De export bevat tracebacks (paden, foutmeldingen):
#        enkel een beheerder mag hem downloaden. Meldingen in de URL zijn enkel bekende
#        i18n-sleutels (geen vrije tekst via een link).
# =============================================================================
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

from . import auth, crashrapport, over, webbeveiliging
from .config import config

router = APIRouter()
_log = logging.getLogger("orchestrator.crashrapport")

MELDINGEN = {"crash.melding.opgeslagen", "crash.melding.test", "crash.melding.gewist",
             "crash.melding.geen_rechten", "crash.melding.fout", "crash.melding.uit"}


def _mag_beheren(request: Request) -> bool:
    return (not config.AUTH_ENABLED) or auth.mag_beheren_request(request)


def _door(request: Request) -> str:
    return (auth.huidige_gebruiker(request) or {}).get("naam") or "ui"


def _terug(m: str, ok: bool = True) -> RedirectResponse:
    return RedirectResponse("/beheer/crashrapport?" + urlencode({"m": m, "ok": "1" if ok else "0"}),
                            status_code=303)


@router.get("/beheer/crashrapport", response_class=HTMLResponse)
def crash_pagina(request: Request, m: str = "", ok: str = "1"):
    from .main import TEMPLATES  # laat: main importeert deze router
    beheer = _mag_beheren(request)
    crashes = crashrapport.lijst() if beheer else []
    return TEMPLATES.TemplateResponse(request, "crashrapport.html", {
        "beheer": beheer,
        "aan": crashrapport.is_aan(vers=True),
        "logregels": crashrapport.logregels(),
        "logregels_max": crashrapport.LOGREGELS_MAX,
        "crashes": crashes,
        "issue_url": crashrapport.issue_url(),
        "issue_urls": {c["id"]: crashrapport.issue_url(c) for c in crashes if c.get("id")},
        "info": over.versie_info(),
        "melding": m if m in MELDINGEN else "",
        "melding_ok": ok == "1",
    }, headers={"Cache-Control": "no-store"})


@router.get("/beheer/crashrapport/export")
def crash_export(request: Request, maskeren: str = "1"):
    if not _mag_beheren(request):
        return _terug("crash.melding.geen_rechten", False)
    tekst = crashrapport.export(maskeren=maskeren != "0")
    versie = re.sub(r"[^0-9A-Za-z.-]", "", over.huidige_versie())[:30] or "onbekend"
    naam = f"crashrapport-{versie}-{datetime.now(timezone.utc):%Y%m%d-%H%M}.txt"
    # Gedeelde header-bouwer (backlog M4): nooit handgemaakte Content-Disposition.
    return PlainTextResponse(tekst, headers={
        **webbeveiliging.bijlage(naam),
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.post("/beheer/crashrapport/instellingen")
def crash_instellingen(request: Request, aan: str = Form(""), logregels: str = Form("")):
    if not _mag_beheren(request):
        return _terug("crash.melding.geen_rechten", False)
    try:
        n = int(logregels) if logregels.strip() else crashrapport.LOGREGELS_STANDAARD
        crashrapport.zet_instellingen(aan == "1", n, _door(request))
    except ValueError:
        return _terug("crash.melding.fout", False)
    except Exception as e:
        _log.error("crash-instellingen niet bewaard: %s", type(e).__name__)
        return _terug("crash.melding.fout", False)
    return _terug("crash.melding.opgeslagen")


@router.post("/beheer/crashrapport/test")
def crash_test(request: Request):
    if not _mag_beheren(request):
        return _terug("crash.melding.geen_rechten", False)
    if not crashrapport.is_aan(vers=True):
        return _terug("crash.melding.uit", False)
    vid = crashrapport.test_crash(_door(request))
    return _terug("crash.melding.test" if vid else "crash.melding.fout", bool(vid))


@router.post("/beheer/crashrapport/wissen")
def crash_wissen(request: Request):
    if not _mag_beheren(request):
        return _terug("crash.melding.geen_rechten", False)
    try:
        crashrapport.wis()
    except OSError as e:
        _log.error("crashrapporten niet gewist: %s", type(e).__name__)
        return _terug("crash.melding.fout", False)
    return _terug("crash.melding.gewist")
