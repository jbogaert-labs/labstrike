# =============================================================================
# backend/infra_web.py  -  UI + API van de infra-pentestmodules (gedeelde kern)
# =============================================================================
# WAT:   GET  /infra                          -> overzicht van alle infra-modules
#        GET  /infra/{module}                 -> doelen, doel bewerken, starten, runs
#        POST /infra/{module}/doelen          -> doel opslaan (incl. geheim -> 600-bestand)
#        POST /infra/doelen/{id}/verwijder | /geheim-wissen
#        POST /infra/start | /infra/stop
#        GET  /infra/runs/{id}[.md]           -> rapport (A-F, prioriteit, fixadvies)
#        GET  /api/infra/runs[/{id}]          -> JSON
#        Segmentatie: GET /api/infra/segmentatie/doelen/{id}/plan (voor een extern
#        meetpunt) en POST /infra/segmentatie/doelen/{id}/meetpunt (resultaat plakken).
# WAAROM: één set routes en templates voor zeven modules (zie backend/infrakern.py).
# VEILIG: elke POST vraagt beheerrechten als login aan staat (middleware + tweede slot
#        hier) en komt in het actielogboek. Dat bewaart formuliervelden, maar velden
#        met soort "geheim" worden altijd als *** gelogd (actielog._veld_geheim, PT-03).
#        Geheimen worden nooit teruggetoond; de pagina toont enkel de laatste 4 tekens,
#        en die enkel aan wie mag beheren.
# =============================================================================
from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response

from . import auth, foutpagina, geheimkluis, i18n, infrakern as k, webbeveiliging
from . import infra_segmentatie  # noqa: F401  (registreert de module)
from . import infra_docker  # noqa: F401  (registreert de module)
from . import infra_ssh  # noqa: F401  (registreert de module)
from . import infra_proxmox  # noqa: F401  (registreert de module)
from . import infra_authentik  # noqa: F401  (registreert de module)
from . import infra_npm  # noqa: F401  (registreert de module)
from . import infra_verkeer  # noqa: F401  (registreert de module)
from .config import config
from .webpentest_web import TEMPLATES, _json

router = APIRouter()


def _terug(slug: str = "", **kw) -> RedirectResponse:
    pad = f"/infra/{slug}" if slug in k.MODULES else "/infra"
    return RedirectResponse(pad + "?" + urlencode({a: str(b)[:300] for a, b in kw.items()}), status_code=303)


def _mag(request: Request) -> bool:
    return not config.AUTH_ENABLED or auth.mag_beheren_request(request)


@router.get("/infra", response_class=HTMLResponse)
def overzicht(request: Request):
    k.ruim_wezen_op()
    # Lichte scans (13-12): toont wat de box zelf autonoom scant en hoe je het via de
    # CLI start, zodat de beheerder zonder login ziet dat (en wanneer) er gescand wordt.
    from . import hulpscripts, lichtescans
    return TEMPLATES.TemplateResponse(request, "infra.html", {
        "request": request, "modules": k.overzicht(), "runs": k.runs(limiet=20), "bezig": k.bezig(),
        "licht": lichtescans.status(), "licht_inst": lichtescans.instellingen(),
        "hulpscripts": hulpscripts.lijst()})


# Hulpscripts (14-12): download met versie + sha256 op /infra. Enkel de vaste lijst
# uit backend/hulpscripts.py; een andere naam = 404 (geen pad uit de URL).
@router.get("/infra/scripts/{naam}")
def hulpscript(naam: str):
    from . import hulpscripts
    data = hulpscripts.inhoud(naam)
    if data is None:
        return PlainTextResponse(i18n.waarde("onbekend script", None), status_code=404)
    return Response(data, media_type="text/x-python; charset=utf-8",
                    headers=webbeveiliging.bijlage(naam))


@router.get("/infra/runs/{run_id}.md")
def rapport_md(run_id: int, request: Request):
    run = k.get_run(run_id)
    if not run:
        return PlainTextResponse(i18n.waarde("onbekende run", i18n.taal_van(request)), status_code=404)
    return PlainTextResponse(k.rapport_markdown(run, i18n.taal_van(request)), media_type="text/markdown",
                             headers=webbeveiliging.bijlage(f"infra-{run['module']}-{run_id}-{run['doel_naam']}.md"))


@router.get("/infra/runs/{run_id}", response_class=HTMLResponse)
def rapport(request: Request, run_id: int):
    run = k.get_run(run_id)
    if not run:
        return foutpagina.niet_gevonden(request, "onbekende run")
    return TEMPLATES.TemplateResponse(request, "infra_run.html", {
        "request": request, "run": run, "m": k.MODULES.get(run["module"]), "ernsten": k.ERNSTEN})


# Ruimer dan elke veldgrens (Veld.maximum), zodat een te groot veld onze eigen melding
# krijgt en niet de kale 400 van het framework. WEB_MAX_BODY_BYTES begrenst het geheel.
MAX_VELD = 4 * 1024 * 1024


async def _ruim_formulier(request: Request):
    """Enkel het lezen van het formulier gebeurt op de event-loop; de route zelf is een
    gewone functie en draait in een thread (database en controles)."""
    return await request.form(max_part_size=MAX_VELD)


@router.get("/infra/{slug}", response_class=HTMLResponse)
def modulepagina(request: Request, slug: str, ok: str = "", fout: str = "", bewerk: int = 0):
    m = k.MODULES.get(slug)
    if m is None:
        return foutpagina.niet_gevonden(request, "onbekende module")
    k.ruim_wezen_op()
    b = k.get_doel(bewerk) if bewerk else None
    per_doel = k.per_doel(slug)
    if not _mag(request):
        geheimkluis.verberg_hints([*per_doel, b])
    return TEMPLATES.TemplateResponse(request, "infra_module.html", {
        "request": request, "m": m, "per_doel": per_doel, "runs": k.runs(slug, 30),
        "bezig": k.bezig(), "allowlist": m.allowlist(), "bewerk": b if b and b["module"] == slug else None,
        "max_verbindingen": config.INFRA_MAX_VERBINDINGEN, "ok": ok[:200], "fout": fout[:300]})


@router.post("/infra/{slug}/doelen")
def doel_opslaan(request: Request, slug: str, form=Depends(_ruim_formulier)):
    if not _mag(request):
        return _terug(slug, fout="geen beheerrechten")
    try:
        m = k.module(slug)
        waarden = {v.sleutel: str(form.get(v.sleutel) or "") for v in m.velden}
        for v in m.velden:
            if len(waarden[v.sleutel]) > v.maximum:
                raise k.InfraError(f"{v.label}: te groot ({len(waarden[v.sleutel])} tekens, hoogstens {v.maximum})")
        doel_id = str(form.get("doel_id") or "")
        did = k.bewaar_doel(slug, str(form.get("naam") or ""), waarden,
                            doel_id=int(doel_id) if doel_id.isdigit() else None)
    except k.InfraError as e:
        return _terug(slug, fout=str(e))
    except Exception as e:   # bv. dubbele naam: nooit formulierwaarden in de melding
        return _terug(slug, fout=f"opslaan mislukt ({type(e).__name__})")
    return _terug(slug, ok=f"doel opgeslagen (#{did})")


@router.post("/infra/doelen/{doel_id}/verwijder")
def doel_verwijderen(request: Request, doel_id: int):
    d = k.get_doel(doel_id)
    slug = d["module"] if d else ""
    if not _mag(request):
        return _terug(slug, fout="geen beheerrechten")
    k.verwijder_doel(doel_id)
    return _terug(slug, ok="doel en opgeslagen geheim verwijderd")


@router.post("/infra/doelen/{doel_id}/geheim-wissen")
def geheim_wissen(request: Request, doel_id: int):
    d = k.get_doel(doel_id)
    slug = d["module"] if d else ""
    if not _mag(request):
        return _terug(slug, fout="geen beheerrechten")
    k.wis_geheim(doel_id)
    return _terug(slug, ok="geheim gewist")


@router.post("/infra/start")
def start(request: Request, doel_id: str = Form(""), profiel: str = Form("licht"),
          bevestig_naam: str = Form(""), eigen_doel: str = Form(""), zwaar_bevestigd: str = Form("")):
    d = k.get_doel(int(doel_id)) if doel_id.strip().isdigit() else None
    slug = d["module"] if d else ""
    if not _mag(request):
        return _terug(slug, fout="geen beheerrechten")
    if not d:
        return _terug(slug, fout="kies een doel")
    try:
        run_id = k.start(d["id"], profiel=profiel, door=auth.actor(request), bevestig_naam=bevestig_naam,
                         eigen_doel=eigen_doel == "aan", zwaar_bevestigd=zwaar_bevestigd == "aan")
    except k.InfraError as e:
        return _terug(slug, fout=str(e))
    return RedirectResponse(f"/infra/runs/{run_id}", status_code=303)


@router.post("/infra/stop")
def stop_knop():
    k.stop_en_ruim_op()   # 13-12: ook 'bezig'-wezen opruimen
    return _terug(ok="stop gevraagd")


# --- segmentatie: extern meetpunt ---------------------------------------------
def _seg_doel(doel_id: int):
    d = k.get_doel(doel_id)
    if not d or d["module"] != "segmentatie":
        return None, None
    try:
        schoon, _ = infra_segmentatie.valideer({a: str(b) for a, b in d["instellingen"].items()})
    except (k.InfraError, k.ScopeFout):
        return d, None
    return d, schoon


@router.get("/api/infra/segmentatie/doelen/{doel_id}/plan")
def seg_plan(doel_id: int, zwaar: int = 0):
    d, schoon = _seg_doel(doel_id)
    if schoon is None:
        return JSONResponse({"fout": "onbekend of ongeldig doel"}, status_code=404)
    return JSONResponse(infra_segmentatie.plan(schoon, zwaar=bool(zwaar)),
                        headers=webbeveiliging.bijlage(f"segmentatie-plan-{d['naam']}.json"))


@router.post("/infra/segmentatie/doelen/{doel_id}/meetpunt")
def seg_meetpunt(request: Request, doel_id: int, form=Depends(_ruim_formulier)):
    if not _mag(request):
        return _terug("segmentatie", fout="geen beheerrechten")
    d, schoon = _seg_doel(doel_id)
    if schoon is None:
        return _terug("segmentatie", fout="onbekend of ongeldig doel")
    try:
        resultaat = str(form.get("resultaat") or "")
        bron, r = infra_segmentatie.verwerk_extern(schoon, resultaat[:2_000_000])
    except k.InfraError as e:
        return _terug("segmentatie", fout=str(e))
    run_id = k.bewaar_extern(doel_id, bron, auth.actor(request), k.resultaat(r))
    return RedirectResponse(f"/infra/runs/{run_id}", status_code=303)


@router.get("/api/infra/runs")
def api_runs():
    return JSONResponse(_json(k.runs()))


@router.get("/api/infra/runs/{run_id}")
def api_run(run_id: int):
    run = k.get_run(run_id)
    if not run:
        return JSONResponse({"fout": "onbekende run"}, status_code=404)
    return JSONResponse(_json(run))
