# =============================================================================
# backend/opdrachten_web.py  -  Web-UI + kleine API voor opdrachten (engagements)
# =============================================================================
# WAT:   Pagina /opdrachten: opdrachten aanmaken/wijzigen, toestemmingsdocument
#        uploaden/downloaden, activeren/stoppen, doelen aan een opdracht hangen en
#        de audit-trail bekijken. Plus GET /api/opdrachten(/actief) als JSON voor
#        andere onderdelen (rapport, bevindingen).
# WAAROM apart van main.py: houdt main.py klein en de opdracht-logica op één plek
#        (backend/engagements.py). Deze routes beslissen zelf niets over aanvallen;
#        de harde poort zit in runner.py/engagements.check_run.
# =============================================================================
from __future__ import annotations

import logging
import os
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import db
from . import auth
from . import engagements
from . import doelimport
from . import huisstijl
from . import tijdzone
from . import webbeveiliging
from . import i18n  # meertaligheid in de gebruikersbalk (Over & updates, 13-12)
from .config import config

router = APIRouter()
_log = logging.getLogger("orchestrator.opdrachten")

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "web" / "templates"))
_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)
# Integratie login: dezelfde template-globals als main.py, zodat /opdrachten ook de
# gebruikersbalk (ingelogd als / alleen-lezen / login uit) kan tonen.
TEMPLATES.env.globals["gebruiker"] = auth.huidige_gebruiker
TEMPLATES.env.globals["auth_aan"] = lambda: config.AUTH_ENABLED
# Vergrendeld (login niet ingesteld, stand auto): amberen balk + knoppen werken niet.
TEMPLATES.env.globals["vergrendeld"] = auth.vergrendeld
TEMPLATES.env.globals["mag_beheren"] = auth.mag_beheren_request
# Versie (git-commit) rechtsboven op elke pagina, zie Dockerfile.orchestrator.
# Zelfde versielabel als het dashboard (webcheck 13-12 punt 4: hier stond "onbekend").
def _versie_label() -> str:
    from . import over
    return over.versie_label()


TEMPLATES.env.globals["versie"] = _versie_label
# Meertaligheid + koffie-/docs-link in de gebruikersbalk (zelfde als main.py).
i18n.registreer(TEMPLATES.env)


def _be(dt, fmt: str = "%d-%m-%Y %H:%M") -> str:
    """Tijd in de ingestelde tijdzone tonen (zelfde idee als de 'bt'-filter in main.py)."""
    if not dt:
        return "—"
    try:
        return dt.astimezone(_TZ).strftime(fmt)
    except Exception:
        return str(dt)


def _invoer(dt) -> str:
    """Waarde voor een datetime-local-veld (in de ingestelde tijdzone, zonder seconden)."""
    return dt.astimezone(_TZ).strftime("%Y-%m-%dT%H:%M") if dt else ""


TEMPLATES.env.filters["be"] = _be
TEMPLATES.env.filters["invoer"] = _invoer


def _terug(query: str) -> RedirectResponse:
    return RedirectResponse(f"/opdrachten?{query}", status_code=303)


@router.get("/opdrachten", response_class=HTMLResponse)
def opdrachten_pagina(request: Request, bewerk: int | None = None):
    lijst = engagements.alle()
    actief = next((e for e in lijst if e["actief"]), None)
    # Per opdracht: kan ze geactiveerd worden, en zo nee waarom (getoond naast de knop).
    # Webcheck 20-12 point 5: the reason is a Dutch sentence from engagements.py;
    # translate it into the visitor's language (i18n.reden; unknown = unchanged).
    taal = i18n.taal_van(request)
    activeerbaar = {e["id"]: i18n.reden(engagements.waarom_niet_activeerbaar(e), taal) for e in lijst}
    doelen = db.query(
        """SELECT t.id, t.ip, t.hostname, t.in_scope, t.doeltype, t.engagement_id, e.naam AS opdracht
           FROM targets t LEFT JOIN engagements e ON e.id = t.engagement_id ORDER BY t.ip""")
    return TEMPLATES.TemplateResponse(request, "opdrachten.html", {
        "request": request,
        "opdrachten": lijst,
        "actief": actief,
        # Mag er nu iets draaien, en zo nee wanneer weer (voor de banner).
        "nu_open": engagements.nu_open(actief),
        "activeerbaar": activeerbaar,
        "bewerk": engagements.get(bewerk) if bewerk else None,
        "doelen": doelen,
        "events": engagements.events(limiet=40),
        "globale_scope": " ".join(config.SCOPE_ALLOWED_SUBNETS),
        "destructiviteit": engagements.DESTRUCTIVITEIT,
        "toegestane_ext": ", ".join(sorted(engagements.TOEGESTANE_EXT)),
        "melding": request.query_params.get("ok"),
        "fout": request.query_params.get("fout"),
    })


def _velden(**kw) -> dict:
    """Checkbox-velden komen als 'aan' of ontbreken; omzetten naar bool."""
    kw["autonoom_toegestaan"] = kw.get("autonoom_toegestaan") == "aan"
    kw["eigen_omgeving"] = kw.get("eigen_omgeving") == "aan"
    return kw


# door=auth.actor(request): de ingelogde Authentik-gebruiker ('ui:<naam>') komt zo
# in engagement_events; zonder login blijft het 'ui' zoals voorheen.
def _melding(e: Exception) -> str:
    """N6: een leesbare foutmelding i.p.v. de ruwe tekst van Python of PostgreSQL
    ('invalid literal for int()', 'duplicate key value … DETAIL …'). De ruwe fout gaat
    enkel naar de containerlog."""
    tekst = str(e)
    if "engagements_naam_key" in tekst:
        return "er bestaat al een opdracht met die naam"
    if "NUL (0x00)" in tekst:
        return "ongeldig teken in de invoer"
    if "invalid literal for int()" in tekst:
        return "ongeldig nummer"
    if "isoformat" in tekst or "must be in" in tekst:
        return "ongeldige datum of tijd"
    if not isinstance(e, ValueError):
        _log.warning("opdracht-actie mislukt: %s", tekst[:300])
        return "opslaan mislukt (zie de containerlog)"
    return tekst[:300]


def _nummer(eid: str) -> str:
    """Enkel cijfers terug in de bewerk-link; rommel uit het formulier valt weg."""
    return eid.strip() if eid.strip().isdigit() else ""


@router.post("/opdrachten")
def opdracht_opslaan(
    request: Request, eid: str = Form(""), naam: str = Form(...), klant: str = Form(""),
    scope_subnets: str = Form(""), scope_uitsluiten: str = Form(""),
    max_destructiveness: str = Form("read-only"), autonoom_toegestaan: str = Form(""),
    regels: str = Form(""), venster_start: str = Form(""), venster_eind: str = Form(""),
    dag_start: str = Form(""), dag_eind: str = Form(""),
    contact_naam: str = Form(""), contact_email: str = Form(""), contact_telefoon: str = Form(""),
    eigen_omgeving: str = Form(""), toestemming_notitie: str = Form(""),
):
    velden = _velden(naam=naam, klant=klant, scope_subnets=scope_subnets,
                     scope_uitsluiten=scope_uitsluiten, max_destructiveness=max_destructiveness,
                     autonoom_toegestaan=autonoom_toegestaan, regels=regels,
                     venster_start=venster_start, venster_eind=venster_eind,
                     dag_start=dag_start, dag_eind=dag_eind, contact_naam=contact_naam,
                     contact_email=contact_email, contact_telefoon=contact_telefoon,
                     eigen_omgeving=eigen_omgeving, toestemming_notitie=toestemming_notitie)
    try:
        nieuw_id = engagements.opslaan(velden, int(eid) if eid.strip() else None,
                                       door=auth.actor(request))
    except Exception as e:  # ValueError (invoer) of DB-fout (bv. dubbele naam)
        return _terug(f"fout={quote(_melding(e))}" + (f"&bewerk={_nummer(eid)}" if _nummer(eid) else ""))
    return _terug(f"ok={quote('Opdracht opgeslagen')}&bewerk={nieuw_id}")


@router.post("/opdrachten/{eid}/activeer")
def opdracht_activeer(request: Request, eid: int):
    try:
        engagements.activeer(eid, door=auth.actor(request))
    except Exception as e:
        return _terug(f"fout={quote(str(e)[:300])}")
    return _terug(f"ok={quote('Opdracht actief: aanvallen gebruiken nu deze scope')}")


@router.post("/opdrachten/{eid}/stop")
def opdracht_stop(request: Request, eid: int):
    try:
        engagements.stop(eid, door=auth.actor(request))
    except Exception as e:
        return _terug(f"fout={quote(_melding(e))}")
    return _terug(f"ok={quote('Opdracht gestopt: er draait niets tot een opdracht actief is')}")


# De uploadroutes zijn gewone functies (geen async): FastAPI draait ze dan in een thread.
# Ze schrijven naar schijf en database, en op de event-loop zou dat de hele app ophouden,
# STOP inbegrepen.
@router.post("/opdrachten/{eid}/toestemming")
def opdracht_toestemming(request: Request, eid: int, document: UploadFile = File(...)):
    inhoud = document.file.read(engagements.MAX_DOC_BYTES + 1)
    try:
        sha = engagements.bewaar_toestemming(eid, document.filename or "", inhoud,
                                             door=auth.actor(request))
    except Exception as e:
        # T10: _melding i.p.v. str(e). WAAROM: een OSError bij het wegschrijven
        # (schijf vol, rechten) toonde het serverpad van de opslagmap in de UI;
        # een ValueError (leeg, te groot, verkeerde inhoud) blijft leesbaar zoals hij is.
        return _terug(f"fout={quote(_melding(e))}&bewerk={eid}")
    return _terug(f"ok={quote('Toestemming bewaard (sha256 ' + sha[:12] + '…)')}&bewerk={eid}")


# Doelen importeren via CSV. Stap 1 'voorbeeld' toont per regel wat er
# zou gebeuren (niets opgeslagen); stap 2 'opslaan' beoordeelt ALLES opnieuw (de tekst
# komt terug uit het formulier) en slaat enkel goedgekeurde regels op. Nieuwe doelen
# altijd 'productie'; 'in scope' enkel als expliciet aangevinkt.
@router.post("/opdrachten/{eid}/doelen-import")
def opdracht_doelen_import(request: Request, eid: int, actie: str = Form("voorbeeld"),
                           tekst: str = Form(""), in_scope: str = Form(""),
                           bestand: UploadFile | None = File(None)):
    if bestand is not None and bestand.filename:
        ruw = bestand.file.read(doelimport.MAX_BYTES + 1)
        tekst = ruw.decode("utf-8", "replace")
    e = engagements.get(eid)
    if not e:
        return _terug(f"fout={quote('onbekende opdracht')}")
    if actie == "opslaan":
        try:
            t = doelimport.importeer(tekst, eid, in_scope == "aan", door=auth.actor(request))
        except Exception as fout:
            return _terug(f"fout={quote(str(fout)[:300])}&bewerk={eid}")
        melding = f"Import: {t['nieuw']} nieuw, {t['koppelen']} gekoppeld, {t['geweigerd']} geweigerd"
        return _terug(f"ok={quote(melding)}&bewerk={eid}")
    regels, fout = doelimport.lees(tekst)
    beoordeling = doelimport.beoordeel(regels, eid) if not fout else []
    return TEMPLATES.TemplateResponse(request, "doelimport.html", {
        "request": request, "e": e, "tekst": tekst, "fout": fout, "beoordeling": beoordeling,
        "telling": doelimport.telling(beoordeling), "in_scope": in_scope == "aan",
        "max_regels": doelimport.MAX_REGELS,
    })


# Rapport in klantstijl. Puur cosmetisch, dus ook bij een actieve
# opdracht toegestaan. Logo optioneel; "logo_weg" haalt het huidige logo weg.
@router.post("/opdrachten/{eid}/huisstijl")
def opdracht_huisstijl(request: Request, eid: int, kleur: str = Form(""),
                       label: str = Form(""), opsteller: str = Form(""),
                       logo_weg: str = Form(""), logo: UploadFile | None = File(None)):
    inhoud = logo.file.read(huisstijl.MAX_LOGO_BYTES + 1) if logo and logo.filename else None
    try:
        huisstijl.bewaar(eid, kleur=kleur, label=label, opsteller=opsteller, logo=inhoud,
                         logo_weg=logo_weg == "aan", door=auth.actor(request))
    except Exception as e:
        # P1: leesbare melding via _melding (N6). WAAROM: str(e) toonde ruwe DB-fouten
        # of een OSError met het serverpad van de opslagmap in de UI.
        return _terug(f"fout={quote(_melding(e))}&bewerk={eid}")
    return _terug(f"ok={quote('Huisstijl van het rapport bewaard')}&bewerk={eid}")


@router.get("/opdrachten/{eid}/toestemming")
def opdracht_toestemming_download(request: Request, eid: int):
    e = engagements.get(eid)
    if not e or not e.get("toestemming_bestand") or not os.path.isfile(e["toestemming_bestand"]):
        return _terug(f"fout={quote('geen toestemmingsdocument')}")
    # Wie haalde welk getekend document op? Een GET logt de middleware
    # niet vanzelf (zelfde reden als bij het archief hieronder). Naam + hash, nooit
    # het serverpad. Niet-streng: net als het archief mag een logfout de download
    # niet blokkeren; de fout komt dan als waarschuwing in de containerlog.
    from . import actielog
    actielog.log_actie("opdracht.toestemming_download", actor=auth.actor(request),
                       doel=f"opdracht {eid}", resultaat=e.get("toestemming_naam") or "toestemming",
                       details={"opdracht_id": eid, "sha256": e.get("toestemming_sha256")})
    # Altijd als download (attachment): nooit inline renderen in de UI-origin.
    return FileResponse(e["toestemming_bestand"], filename=e.get("toestemming_naam") or "toestemming",
                        content_disposition_type="attachment")


@router.post("/opdrachten/doel")
def opdracht_doel(request: Request, target_id: int = Form(...), eid: str = Form("")):
    try:
        engagements.koppel_doel(target_id, int(eid) if eid.strip() else None,
                                door=auth.actor(request))
    except Exception as e:
        return _terug(f"fout={quote(_melding(e))}")
    return _terug(f"ok={quote('Doel gekoppeld')}")


# -----------------------------------------------------------------------------
# Opdracht-archief (backend/archief.py): één zip met rapport, bevindingen, runs,
# actielogboek, toestemming en een SHA-256-manifest. Een GET, dus de middleware
# logt hem niet vanzelf; daarom expliciet in het actielogboek (wie haalde welk
# klantdossier op, met welke hash).
# -----------------------------------------------------------------------------
@router.get("/opdrachten/{eid}/archief.zip")
def opdracht_archief(request: Request, eid: int):
    import hashlib
    from fastapi.responses import Response
    from . import actielog, archief, rapport
    try:
        data, naam = archief.bouw(eid)
    except rapport.RapportFout as e:
        return _terug(f"fout={quote(str(e)[:300])}")
    actielog.log_actie("opdracht.archief", actor=auth.actor(request), doel=f"opdracht {eid}",
                       resultaat=f"{len(data)} bytes",
                       details={"opdracht_id": eid, "sha256": hashlib.sha256(data).hexdigest()})
    return Response(data, media_type="application/zip",
                    headers=webbeveiliging.bijlage(naam))


# -----------------------------------------------------------------------------
# JSON voor andere onderdelen (rapport, bevindingen). Bevat geen bestandspaden.
# -----------------------------------------------------------------------------
def _publiek(e: dict | None) -> dict | None:
    if not e:
        return None
    # Serverpaden (toestemming, logo) niet naar buiten: enkel naam + hash.
    uit = {k: v for k, v in e.items() if k not in ("toestemming_bestand", "rapport_logo")}
    for k, v in list(uit.items()):
        if hasattr(v, "isoformat"):
            uit[k] = v.isoformat()
    return uit


@router.get("/api/opdrachten")
def api_opdrachten():
    return JSONResponse([_publiek(e) for e in engagements.alle()])


@router.get("/api/opdrachten/actief")
def api_opdracht_actief():
    return JSONResponse(_publiek(engagements.actief()))
