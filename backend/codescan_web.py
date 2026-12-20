# =============================================================================
# backend/codescan_web.py  -  UI + API of the code-scan module
# =============================================================================
# WHAT:  GET  /codescan                  -> per project: scope, latest bundle, start button
#        POST /codescan/start            -> start a code scan of one project (admin)
#        POST /codescan/stop             -> stop the running code scan
#        GET  /codescan/runs/{id}[.md]   -> findings of one run (HTML or Markdown)
#        GET  /api/codescan              -> JSON: projects + latest run each
#        GET  /api/codescan/runs/{id}    -> JSON: one run including findings
# WHY apart: same layout as webpentest_web.py / dbpentest_web.py; the logic is in
#        backend/codescan.py.
# SAFE:  every POST requires admin rights when login is on (middleware + second check
#        here) and lands in the action log. No form value ever reaches a command:
#        the project slug selects an entry whose repository/images are scope-checked
#        again in codescan.start.
# =============================================================================
from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from . import auth, codescan, i18n, webbeveiliging
from .config import config
from .webpentest_web import TEMPLATES, _json

router = APIRouter()


def _terug(**kw) -> RedirectResponse:
    return RedirectResponse("/codescan?" + urlencode({k: str(v)[:300] for k, v in kw.items()}), status_code=303)


def _mag(request: Request) -> bool:
    return not config.AUTH_ENABLED or auth.mag_beheren_request(request)


def _container() -> str:
    from . import scanner
    return scanner.container_status(config.CODESCAN_CONTAINER)


@router.get("/codescan", response_class=HTMLResponse)
def overzicht(request: Request, ok: str = "", fout: str = ""):
    codescan.ruim_wezen_op()
    return TEMPLATES.TemplateResponse(request, "codescan.html", {
        "request": request, "projecten": codescan.per_project(), "runs": codescan.runs(limiet=20),
        "bezig": codescan.bezig(), "container": _container(), "tools": config.CODESCAN_TOOLS,
        "eigenaars": config.CODESCAN_EIGENAARS, "prefixen": config.CODESCAN_IMAGE_PREFIXEN,
        "token": bool(config.CODESCAN_GITHUB_TOKEN_FILE), "ernsten": codescan.ERNST,
        "ok": ok[:200], "fout": fout[:300]})


@router.post("/codescan/start")
def start(request: Request, project: str = Form("")):
    if not _mag(request):
        return _terug(fout="geen beheerrechten")
    try:
        run_id = codescan.start(project.strip(), door=auth.actor(request))
    except codescan.CodescanFout as e:
        return _terug(fout=str(e))
    return RedirectResponse(f"/codescan/runs/{run_id}", status_code=303)


@router.post("/codescan/stop")
def stop_knop(request: Request):
    if not _mag(request):
        return _terug(fout="geen beheerrechten")
    codescan.stop_en_ruim_op()
    return _terug(ok="stop gevraagd")


@router.get("/codescan/runs/{run_id}.md")
def rapport_md(run_id: int, request: Request):
    run = codescan.get_run(run_id)
    if not run:
        return PlainTextResponse(i18n.waarde("onbekende run", i18n.taal_van(request)), status_code=404)
    return PlainTextResponse(codescan.markdown(run), media_type="text/markdown",
                             headers=webbeveiliging.bijlage(f"codescan-{run_id}-{run['project']}.md"))


@router.get("/codescan/runs/{run_id}", response_class=HTMLResponse)
def rapport(request: Request, run_id: int):
    run = codescan.get_run(run_id)
    if not run:
        return HTMLResponse(i18n.waarde("onbekende run", i18n.taal_van(request)), status_code=404)
    return TEMPLATES.TemplateResponse(request, "codescan_run.html", {
        "request": request, "run": run, "ernsten": codescan.ERNST, "bezig": codescan.bezig()})


@router.get("/api/codescan")
def api_overzicht():
    return JSONResponse(_json({"bezig": codescan.bezig(), "projecten": codescan.per_project()}))


@router.get("/api/codescan/runs/{run_id}")
def api_run(run_id: int):
    run = codescan.get_run(run_id)
    if not run:
        return JSONResponse({"fout": "onbekende run"}, status_code=404)
    return JSONResponse(_json(run))
