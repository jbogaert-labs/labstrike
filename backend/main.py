# =============================================================================
# backend/main.py  -  De web-UI + API van de orchestrator (FastAPI)
# =============================================================================
# WAT:   Toont het dashboard (doelen, exploits, scores, recente runs), laat je
#        een doel toevoegen en één aanval starten, en bewaart het resultaat.
# WAAROM fase 1 bewust klein: we laten het hele pad werken (UI -> engine ->
#        attacker-container -> DB -> UI) met ALLEEN read-only checks. Snapshots,
#        destructieve aanvallen en de AI-analyse komen in de volgende fases.
# =============================================================================
import html
import ipaddress
import os
import threading
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (HTMLResponse, JSONResponse, RedirectResponse, Response,
                               PlainTextResponse, StreamingResponse)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware


from . import achtergrond
from . import db
from . import export
from . import gezondheid
from . import opruimen
from . import foutpagina
from . import sla
from . import tijdzone
from . import jsonveilig
from . import stuurtekens
from . import risico
from . import huisstijl
from . import kpi
from . import startscherm
from . import metrics
from . import herstel
from . import vergelijk
from . import weekoverzicht
from . import ntfy  # instellingenblok "Meldingen (ntfy)" + testknop
from . import meldproblemen  # open meldingsproblemen op /instellingen/meldingen
from . import proxmox
from . import engine
from . import runner
from . import hertest
from . import ai
from . import scheduler
from . import lichtescans
from . import cleanup
from . import watchdog
from . import scope
from . import clusterforge
from . import cfpatch
from . import rapportjob
from . import webbeveiliging
from . import webscope
from . import cve
from . import findings as findings_mod
from . import ontdubbel
from . import auth
from . import engagements
from .opdrachten_web import router as opdrachten_router
from .eigenprojecten_web import router as eigenprojecten_router
from .webpentest_web import router as webpentest_router  # web-pentestmodule eigen servers
from .dbpentest_web import router as dbpentest_router  # database-pentestmodule eigen clusters
from .codescan_web import router as codescan_router  # code-scan module: own repositories and images
from .infra_web import router as infra_router  # infra-pentestmodules (segmentatie, Docker, SSH, ...)
from .over_web import router as over_router
from .uiterlijk_web import router as uiterlijk_router
from .crashrapport_web import router as crashrapport_router
from . import crashrapport
from . import i18n
from . import rapport
from . import actielog
from . import geheimkluis
from .config import config
from .engine import attacker_bereikbaar
from .logging_setup import setup as _log_setup, log

_log = log("web")

# Opstarten en afsluiten via een lifespan i.p.v. de on_event-hooks, die in
# FastAPI/Starlette verouderd zijn (waarschuwing bij elke start en in elke testrun) en
# in een volgende versie verdwijnen. De volgorde en inhoud van _startup/_shutdown
# (lager in dit bestand) blijven dezelfde. WAAROM try/finally: ook als de app met
# een fout stopt, worden de achtergrond-threads netjes gestopt.
@asynccontextmanager
async def _lifespan(_app):
    _startup()
    try:
        yield
    finally:
        _shutdown()


# Webcheck 13-12 punt 5: Swagger/ReDoc/OpenAPI standaard uit (API_DOCS=false). Zonder
# login waren ze voor iedereen open en tonen ze de volledige route-kaart.
_docs_aan = config.API_DOCS
app = FastAPI(title="LabStrike", lifespan=_lifespan,
              docs_url="/docs" if _docs_aan else None,
              redoc_url="/redoc" if _docs_aan else None,
              openapi_url="/openapi.json" if _docs_aan else None)
# Onveranderlijk actielogboek: elke POST/PUT/PATCH/DELETE wordt automatisch gelogd
# (wie, pad, velden geredigeerd, resultaat). WAAROM als middleware: ook routes die
# later bijkomen vallen er vanzelf onder; niemand kan er een vergeten.
app.add_middleware(actielog.ActieLogMiddleware)

# -----------------------------------------------------------------------------
# Login via Authentik (zie auth.py). Volgorde telt: de LAATST toegevoegde
# middleware draait als EERSTE. SessionMiddleware moet de cookie al gelezen
# hebben voor AuthMiddleware kijkt of je ingelogd bent, dus Auth eerst toevoegen.
# WAAROM middleware i.p.v. een check per route: zo valt ELKE route eronder, ook
# routes die later bijkomen en FastAPI's eigen /docs en /openapi.json.
# -----------------------------------------------------------------------------
app.add_middleware(auth.AuthMiddleware)
# Eerst de sleutelmap (SLEUTEL_DIR): bestaande sleutels overnemen vóór de sessiesleutel
# hieronder gelezen wordt.
geheimkluis.bereid_voor()
app.add_middleware(
    SessionMiddleware,
    secret_key=auth.sessie_sleutel(),
    session_cookie="pentest_sessie",
    max_age=config.AUTH_SESSION_MAX_UUR * 3600,
    same_site="lax",          # cross-site POST-formulieren krijgen de cookie niet (CSRF)
    https_only=config.AUTH_COOKIE_SECURE,
)
# Buitenste laag: cross-site POST weigeren + beveiligingsheaders op elk antwoord
# (zie webbeveiliging.py). WAAROM buitenste: een vervalste request van een andere
# site moet tegengehouden worden vóór sessie, login of logboek er iets mee doen.
app.add_middleware(webbeveiliging.WebBeveiligingMiddleware)
# Antwoorden comprimeren: het dashboard is honderden kB tekst.
app.add_middleware(GZipMiddleware, minimum_size=1000, compresslevel=5)
app.include_router(auth.router)
# Opdrachten (engagements): eigen routes in backend/opdrachten_web.py.
app.include_router(opdrachten_router)
# Eigen-projecten-plugin: /api/eigenprojecten (je eigen projecten als doelen +
# voorbereide aanvalsplannen). Zie backend/eigenprojecten_web.py.
app.include_router(eigenprojecten_router)
# Web-pentestmodule eigen servers (13-12): /webpentest + /api/webpentest. Zie
# backend/webpentest_web.py (UI) en backend/webpentest.py (checks + scope-poort).
app.include_router(webpentest_router)
# Database-pentestmodule eigen clusters (13-12): /dbpentest + /api/dbpentest. Zie
# backend/dbpentest_web.py (UI) en backend/dbpentest.py (checks + scope via dbscope.py).
app.include_router(dbpentest_router)
# Code-scan module (20-12): /codescan + /api/codescan. Semgrep, gitleaks, Trivy, Grype,
# pip-audit, npm audit, govulncheck and Scorecard on our own repositories and images.
# See backend/codescan_web.py (UI) and backend/codescan.py (scope, commands, parsers).
app.include_router(codescan_router)
# Infra-pentestmodules (13-12): /infra + /api/infra, gedeelde kern in backend/infrakern.py,
# één bestand per module (backend/infra_*.py). Zie docs/infra-pentest.md.
app.include_router(infra_router)
# Plugin "Over & updates" (Beheer): versie, release-check, zelfupdate, koffie- en
# docs-link, plus de taalkiezer (POST /taal). Zie backend/over_web.py.
app.include_router(over_router)
# Huisstijl van de app (Beheer > Huisstijl) en het thema per gebruiker (POST /thema).
app.include_router(uiterlijk_router)
# Crashreporter (Beheer > Crashrapporten, 19-12): onverwachte fouten lokaal
# bewaren, exporteren en als bug melden. Zie backend/crashrapport.py. Een request die
# crasht, komt binnen via de logregel van webbeveiliging.py (die maakt de nette 500).
app.include_router(crashrapport_router)

def _wil_pagina(request: Request) -> bool:
    """Vraagt een browser om een pagina? Scripts, app.js en de API krijgen JSON."""
    return ("text/html" in request.headers.get("accept", "")
            and not request.url.path.startswith("/api/"))


# Een adres dat niet bestaat, een verkeerde methode of een ongeldig veld gaf in de browser
# kale Engelse JSON. Een browser krijgt nu een pagina in de eigen taal; wie JSON vraagt,
# krijgt hetzelfde antwoord als voorheen. Gewone functies: Starlette draait ze in een
# thread, want de pagina leest de huisstijl uit de database.
_FOUT_SLEUTEL = {404: "niet_gevonden", 405: "niet_zo"}


@app.exception_handler(StarletteHTTPException)
def _http_fout(request: Request, fout: StarletteHTTPException):
    sleutel = _FOUT_SLEUTEL.get(fout.status_code, "ongeldig" if fout.status_code in (400, 422) else None)
    if sleutel and _wil_pagina(request):
        r = webbeveiliging._foutpagina(request.scope, sleutel, fout.status_code)
        r.headers.update(fout.headers or {})      # bv. Allow bij een 405
        return r
    return JSONResponse({"detail": fout.detail}, status_code=fout.status_code, headers=fout.headers)


@app.exception_handler(RequestValidationError)
def _veld_fout(request: Request, fout: RequestValidationError):
    if _wil_pagina(request):
        return webbeveiliging._foutpagina(request.scope, "ongeldig", 422)
    return JSONResponse({"detail": jsonable_encoder(fout.errors())}, status_code=422)


TEMPLATES = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "web" / "templates"))
# Al het JavaScript staat in web/static/app.js (geen inline scripts), zodat
# de CSP script-src 'self' kan zijn zonder 'unsafe-inline'.
app.mount("/static", StaticFiles(directory=str(Path(__file__).resolve().parent.parent / "web" / "static")),
          name="static")

# -----------------------------------------------------------------------------
# Jinja-filters voor leesbare weergave in de UI.
# WAAROM: de UI toonde tijden als rauwe ISO-timestamps mét microseconden en in UTC
# ('2026-11-22 23:30:00.123456+00:00'), en een VLAN van NULL rendert in Jinja als de
# letterlijke tekst 'None'. Deze twee filters maken dat leesbaar zonder de data te
# veranderen: puur presentatie.
# -----------------------------------------------------------------------------
_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)


def _fmt_be(dt, fmt: str = "%d-%m %H:%M") -> str:
    """Formatteert een datetime in de ingestelde tijdzone als 'dd-mm HH:MM' (geen micro-
    seconden). None/leeg -> '—'. Een naïeve datetime (zonder tz) nemen we aan als
    UTC, want zo bewaart de DB ze. Nooit-fataal: bij een rare waarde tonen we 'm ruw."""
    if not dt:
        return "—"
    try:
        if getattr(dt, "tzinfo", None) is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(_TZ).strftime(fmt)
    except Exception:
        return str(dt)


def _vlan_toon(t: dict) -> str:
    """Leesbare VLAN voor een doel-rij: het opgeslagen vlan-nummer, of anders het
    derde IP-octet (de VLAN-conventie), of '—'. WAAROM: een doel met vlan NULL (bv.
    10.0.250.10) toonde letterlijk 'None'; het derde octet (250) is de bedoelde
    waarde en is altijd af te leiden uit het IP."""
    v = t.get("vlan")
    if v is not None:
        return str(v)
    delen = str(t.get("ip") or "").split(".")
    return delen[2] if len(delen) == 4 and delen[2].isdigit() else "—"


TEMPLATES.env.filters["bt"] = _fmt_be
TEMPLATES.env.filters["vlan"] = _vlan_toon
# In elke template: wie is ingelogd (of None) en staat de login aan? WAAROM: zo
# toont elke pagina 'ingelogd als …' + uitlogknop, of een rode balk als login uit staat.
TEMPLATES.env.globals["gebruiker"] = auth.huidige_gebruiker
TEMPLATES.env.globals["auth_aan"] = lambda: config.AUTH_ENABLED
# Vergrendeld (login niet ingesteld, stand auto): amberen balk + knoppen werken niet.
TEMPLATES.env.globals["vergrendeld"] = auth.vergrendeld
# Rollen: toont 'alleen-lezen' in de gebruikersbalk (knoppen werken dan niet).
TEMPLATES.env.globals["mag_beheren"] = auth.mag_beheren_request
# Actieve opdracht in elke template beschikbaar (banner bovenaan het dashboard).
TEMPLATES.env.globals["actieve_opdracht"] = engagements.actief
# "Nu open / Nu dicht" ook op het dashboard (zelfde berekening als
# op /opdrachten, F8). Puur weergave.
TEMPLATES.env.globals["opdracht_nu_open"] = engagements.nu_open
# Versie (git-commit) rechtsboven op elke pagina, zie Dockerfile.orchestrator.
# Versie in de balk: semver (VERSION / release-tag) plus de korte commit als die bekend
# is. WAAROM: "onbekend" alleen (geen commit in een lokale build) oogde als een fout.
def _versie_label() -> str:
    from . import over
    return over.versie_label()


TEMPLATES.env.globals["versie"] = _versie_label
# Webcheck 13-12 punt 2: doel op de nooit-aanraken-lijst krijgt dat label i.p.v.
# "productie" (het doeltype zegt dan niets meer: er mag sowieso niets).
# Zonder scheduler en aanvalscontainer (installatie met één regel): geen Start/Hertest.
TEMPLATES.env.globals["editie_licht"] = startscherm.editie_licht
TEMPLATES.env.globals["nooit_aanraken"] = scope.in_nooit_aanraken
# Meertaligheid + Over & updates: _t/_th/ui_taal/ui_talen en koffie_url/docs_url in
# elke template (zie i18n.registreer; ook opdrachten_web.py gebruikt dezelfde functie).
i18n.registreer(TEMPLATES.env)
# Standaard/maximale duur van een risico-acceptatie (triage-formulieren).
TEMPLATES.env.globals["risico_max_dagen"] = config.RISICO_MAX_DAGEN


def _meld_ongeldige_config() -> None:
    """U8: ongeldige getallen in config.env (leeg telt niet: dat is de standaard).
    WAAROM luid: de orchestrator draait dan met de standaardwaarde, niet met wat je
    dacht te zetten. De ruwe waarde staat er bewust niet bij (kan een geheim zijn)."""
    from .config import ONGELDIGE_WAARDEN
    for melding in ONGELDIGE_WAARDEN:
        _log.warning("config.env: %s", melding)
    # Security-bundel 13-12: dubbele sleutels in config.env (bv. SCHEDULER_ENABLED en
    # SCHEDULER_INCLUDE_DESTRUCTIVE twee keer na een env-merge). Docker neemt stil de
    # laatste; luid melden met enkel de sleutelnaam (nooit de waarde).
    for sleutel, nrs in _dubbele_config_sleutels().items():
        _log.warning("config.env: %s is set %s times (lines %s); the last one counts. Clean up: "
                     "python3 scripts/config_ontdubbel.py config/config.env --schrijf",
                     sleutel, len(nrs), ", ".join(map(str, nrs)))


def _dubbele_config_sleutels(pad: str = "/app/config/config.env") -> dict:
    """Dubbele sleutels in het (read-only gemounte) config.env; {} als het er niet is."""
    import re
    try:
        with open(pad, encoding="utf-8") as fh:
            regels = fh.read().splitlines()
    except OSError:
        return {}
    gezien: dict = {}
    for nr, regel in enumerate(regels, 1):
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", regel)
        if m:
            gezien.setdefault(m.group(1), []).append(nr)
    return {k: v for k, v in gezien.items() if len(v) > 1}


def _startup():
    # Centrale logging eerst, zodat alles vanaf nu leesbaar in de containerlog komt.
    _log_setup()
    # Crashreporter meteen na de logging: ook een fout tijdens het opstarten telt.
    crashrapport.installeer()
    _log.info("LabStrike is starting")
    _meld_ongeldige_config()
    # PT-08: toon de effectieve harde nooit-aanraken-lijst (AI-server + eigen adressen);
    # leeg = waarschuwen, want dan hangt alles af van SCOPE_NEVER_TOUCH.
    harde = webscope.harde_nooit()
    if harde:
        _log.info("fixed never-touch list (AI server + this app): %s", ", ".join(harde))
    else:
        _log.warning("the fixed never-touch list is EMPTY (OLLAMA_URL does not resolve, own addresses "
                     "not readable): put the AI server and this host in SCOPE_NEVER_TOUCH")
    if webscope.host_onbeschermd():
        _log.error("WARNING: the fixed never-touch list has no address within SCOPE_ALLOWED_SUBNETS, "
                   "so the host this app runs on is not protected: put its LAN address(es) in "
                   "SCOPE_HOST_ADDRESSES.")
    # PT-22: bevindingen gaan naar het taalmodel; over gewoon http naar een andere host
    # gaan ze leesbaar over het netwerk.
    from urllib.parse import urlsplit as _us
    _ai = _us(config.OLLAMA_URL or "")
    if _ai.scheme == "http" and (_ai.hostname or "") not in ("localhost", "127.0.0.1", "::1",
                                                              "host.docker.internal", "ollama"):
        _log.warning("OLLAMA_URL uses http to another host: findings cross the network unencrypted. "
                     "Use https or a model on the same host.")
    # Wacht tot de database klaar is voor we requests afhandelen.
    db.wait_until_ready()
    # Luid melden of de login aan/uit/onvolledig is (zie auth.py). Pas nu: of er een lokaal
    # account is, staat in de database.
    auth.log_status_bij_opstart()
    # Eenmalige migratie: de homelab wordt opdracht 'Homelab' (idempotent, niet-fataal).
    try:
        engagements.migreer_homelab()
    except Exception as e:
        _log.error("preparing the engagements failed (fail-safe: nothing runs without an active engagement): %s", e)
    # MFA-geheimen van lokale accounts van vóór de versleuteling nu versleutelen.
    try:
        from . import lokale_accounts
        lokale_accounts.versleutel_bestaande()
    except Exception as e:
        _log.warning("MFA secrets not checked: %s", type(e).__name__)
    # Oude toestemmingsdocumenten/logo's (van vóór #97) op 600/700 zetten.
    try:
        engagements.beveilig_opslag()
    except Exception as e:
        _log.warning("permissions of the engagement storage not checked: %s", e)
    # Q9: vervangen/verwijderde huisstijl-logo's van vroeger opruimen (niet-fataal).
    try:
        huisstijl.ruim_alle_oude_logos()
    except Exception as e:
        _log.warning("old logos not cleaned up: %s", e)
    # Sanity-check op de scope: luid waarschuwen bij een misconfiguratie.
    _waarschuw_scope_mismatch()
    # Actielogboek: keten controleren en de kop (laatste id + hash) in de containerlog
    # zetten. WAAROM: de containerlog is een tweede, losse bewaarplek; staat daar een
    # kop-hash die later niet meer in de DB-keten voorkomt, dan is de keten herschreven.
    # In de achtergrond: de hele keten nalopen duurt langer naarmate het logboek groeit, en
    # zolang antwoordde de app (ook /health) niet.
    threading.Thread(target=_actielog_bij_start, name="actielog-controle", daemon=True).start()
    # Start de autonome scheduler (doet niets als SCHEDULER_ENABLED=false).
    scheduler.start()
    # Start de autonome LICHTE scans (web + infra, enkel lezen; LICHTE_SCANS_ENABLED).
    # WAAROM los van de scheduler: de beheerder wil dat de box die zelf draait, ook
    # als de aanvalscyclus (SCHEDULER_ENABLED) uit staat.
    lichtescans.start()
    # Start de periodieke AI-sweep (doet niets als AI_SWEEP_INTERVAL_MIN=0).
    ai.start_periodieke_sweep()
    # Start de run-watchdog: breekt runs zonder voortgang af na RUN_WATCHDOG_MIN
    # minuten (status 'afgebroken' + reden). Raakt nooit snapshots/VM's aan.
    watchdog.start()
    # Start de CVE-/EPSS-verrijking (achtergrond; doet niets als CVE_ENRICH_ENABLED=false).
    cve.start()
    # Periodieke CF-inventaris-sync (doet niets zonder inventaris-URL + sleutel, of
    # met CF_SYNC_INTERVAL_MIN=0). Leest enkel; zet nooit scope aan.
    clusterforge.start_periodieke_sync()
    # Wekelijkse hardening-samenvatting; enkel lezen + één melding.
    weekoverzicht.start()
    # Meldingen: gebundelde bevindingen alsnog versturen, afgehandelde problemen sluiten.
    meldproblemen.start()
    # Dagelijks oude ruwe run-output opruimen (0 dagen = uit).
    opruimen.start()
    # Elk uur verlopen risico-acceptaties heropenen (enkel administratie).
    risico.start()


def _actielog_bij_start() -> None:
    """Controleert de hash-keten bij het opstarten en logt de kop. Nooit-fataal."""
    try:
        v = actielog.verifieer_keten()
        if v["ok"]:
            _log.info("ACTION LOG ANCHOR: chain intact, %s lines, head #%s hash %s",
                      v["aantal"], v["laatste_id"], v["laatste_hash"])
        else:
            _log.error("ACTION LOG: CHAIN BROKEN at line #%s: %s", v["breuk_id"], i18n.reden(str(v["reden"]), "en"))
        actielog.log_actie("systeem.start", actor="systeem",
                           resultaat="keten intact" if v["ok"] else f"KETEN GEBROKEN bij #{v['breuk_id']}",
                           details={"kop_id": v["laatste_id"], "kop_hash": v["laatste_hash"],
                                    "aantal": v["aantal"]})
    except Exception as e:
        _log.warning("action log check at start-up skipped: %s", e)


def _waarschuw_scope_mismatch() -> None:
    """Belt-and-suspenders bij het opstarten: log een luide WAARSCHUWING voor elk
    target dat in_scope=TRUE staat terwijl de harde scope-poort (scope.py) het toch
    zou weigeren — typisch de AI-box of een ander nooit-aanraken-adres dat per
    ongeluk in_scope gezet is. De poort blokkeert zo'n doel sowieso nog steeds; deze
    check maakt de misconfiguratie alleen meteen zichtbaar in de log i.p.v. stil.
    Nooit-fataal: een probleem hier mag het opstarten niet tegenhouden."""
    try:
        rijen = db.query("SELECT ip FROM targets WHERE in_scope = TRUE")
    except Exception as e:  # DB nog niet 100% klaar of query-fout: niet fataal
        _log.warning("scope check at start-up skipped (database error): %s", e)
        return
    for r in rijen:
        reden = scope.waarom_geblokkeerd(str(r["ip"]))
        if reden:
            _log.warning(
                "SCOPE-MISMATCH: target %s is marked in scope but the scope gate refuses it "
                "(%s). Mark it out of scope or change the scope settings.",
                r["ip"], i18n.reden(reden, "en"),
            )


def _shutdown():
    # Stop de scheduler-thread netjes bij het afsluiten.
    scheduler.stop()
    # En de lus van de lichte scans.
    lichtescans.stop()
    # Stop ook de periodieke AI-sweep-thread.
    ai.stop_periodieke_sweep()
    # En de run-watchdog.
    watchdog.stop()
    # En de CVE-verrijkingsthread.
    cve.stop()
    weekoverzicht.stop()
    meldproblemen.stop()
    opruimen.stop()
    risico.stop()
    # E5: de CF-sync werd gestart maar nooit gestopt bij het afsluiten.
    clusterforge.stop_periodieke_sync()
    # Als laatste: de threads hierboven kunnen nog een vraag afronden.
    db.sluit_pools()


# -----------------------------------------------------------------------------
# Dashboard
# -----------------------------------------------------------------------------
# Vaste redencodes voor overgeslagen hertest-checks (zie hertest.py).
_HERTEST_REDENEN = {
    "killswitch": "kill-switch staat aan",
    "venster": "niet read-only en buiten het pentest-venster",
    "uit": "check staat uit in de catalogus",
    "weg": "check staat niet meer in de catalogus",
    "anders": "andere reden",
}


def _fout_html(request: Request, zin: str, status: int, terug: bool = False, **velden) -> HTMLResponse:
    """Korte foutpagina in de taal van de bezoeker (tweetaligheid 16-12). 'zin' is de
    NL-sleutel (w.<zin> in web/locales); vrije redenen gaan door i18n.reden."""
    taal = i18n.taal_van(request)
    velden = {k: i18n.reden(str(v), taal) for k, v in velden.items()}
    tekst = html.escape(i18n.sjabloon(zin, taal, **velden))
    staart = f"<p><a href='/'>{html.escape(i18n.t('auth.terug', taal))}</a></p>" if terug else ""
    titel = i18n.t("fout.pagina_titel", taal)
    return foutpagina.pagina(titel, f"<p>{tekst}</p>{staart}", status, taal)


def _dashboard_melding(request: Request) -> dict | None:
    """Vertaalt de redirect-query-params (?fout=, ?cyclus=, ?hertest=, ?beoordeel=,
    ?opgeruimd=) naar één leesbare flash-melding voor bovenaan het dashboard.
    WAAROM: de handlers redirecten na een actie met een reden in de URL, maar die
    was nergens zichtbaar — een geblokkeerde aanval leek zo 'gewoon niks'.
    Webcheck 14-12 (tweetaligheid): elke zin gaat door m() = i18n.sjabloon: de NL-zin
    is de sleutel (w.<zin> in web/locales), velden worden pas na het vertalen ingevuld."""
    q = request.query_params
    taal = i18n.taal_van(request)

    def m(zin: str, **velden) -> str:
        # Vrije redenen (f-strings uit de backend) ook vertalen: i18n.reden herkent ze
        # aan hun sjabloon in web/locales.
        if "reden" in velden:
            velden["reden"] = i18n.reden(velden["reden"], taal)
        return i18n.sjabloon(zin, taal, **velden)

    if "fout" in q:
        return {"soort": "fout", "tekst": m("Actie geblokkeerd of mislukt: {reden}", reden=q["fout"])}
    if q.get("cyclus") == "klaar":
        return {"soort": "ok", "tekst": m("Cyclus klaar.")}
    if q.get("cyclus") == "gestart":
        return {"soort": "info", "tekst": m("Cyclus gestart (draait in de achtergrond).")}
    if q.get("run") in ("gestart", "bezig"):
        return {"soort": "info", "tekst": m("Check gestart (draait in de achtergrond).") if q["run"] == "gestart"
                else m("Niets extra gestart: deze check loopt al op dit doel.")}
    if q.get("cyclus") == "bezig":   # U5
        return {"soort": "info",
                "tekst": m("Niets extra gestart: er loopt al een cyclus. Die draait gewoon verder.")}
    if q.get("cyclus") == "killswitch":
        return {"soort": "fout",
                "tekst": m("Niets gedraaid: de kill-switch staat aan. Zet 'm uit om weer te mogen draaien.")}
    if q.get("cyclus") == "geen-vlan250":
        # De route weigerde, net als de uitgeschakelde knop.
        return {"soort": "fout",
                "tekst": m("Niets gedraaid: er is geen in-scope wegwerp-doel in {netten}.",
                           netten=scheduler.destructieve_netten())}
    if q.get("ai") == "hervat":
        return {"soort": "ok", "tekst": m("AI-sweep hervat: de volgende ronde start vanzelf.")}
    if "killswitch" in q:
        aan = q["killswitch"] == "aan"
        return {"soort": "fout" if aan else "ok",
                "tekst": (m("KILL-SWITCH AAN — de autonome scheduler ligt per direct stil (geen autonome runs).")
                          if aan else m("Kill-switch uit — de scheduler mag weer draaien (binnen het venster)."))}
    if q.get("hertest") in ("gestart", "bezig"):
        return {"soort": "info", "tekst": m("Hertest gestart (draait in de achtergrond). De uitkomst staat straks "
                                            "bij de runs en bij elke bevinding.") if q["hertest"] == "gestart"
                else m("Niets extra gestart: de hertest van dit doel loopt al.")}
    if q.get("hertest") == "klaar":
        return {"soort": "ok", "tekst": m("Hertest klaar.")}
    if str(q.get("hertest", "")).startswith("fout:"):
        return {"soort": "fout", "tekst": m("Hertest niet gestart: {reden}", reden=q["hertest"][5:])}
    if str(q.get("hertest", "")).startswith("klaar:"):
        # O2: 'klaar:<gedraaid>|<overgeslagen>|<opgelost>'.
        delen = (q["hertest"][6:].split("|") + ["0", "0", "0"])[:3]
        gedraaid, overgeslagen, opgelost = (int(d) if d.isdigit() else 0 for d in delen)
        tekst = m("Hertest klaar: {gedraaid} check(s) gedraaid, {opgelost} bevinding(en) opgelost.",
                  gedraaid=gedraaid, opgelost=opgelost)
        # T2: vierde deel 'code=n,code=n' met de redenen. Enkel bekende codes tellen;
        # een oude link zonder dat deel krijgt de algemene uitleg.
        redenen = []
        for stuk in (q["hertest"][6:].split("|") + ["", "", "", ""])[3].split(","):
            code, _, n = stuk.partition("=")
            if code in _HERTEST_REDENEN and n.isdigit() and int(n) > 0:
                redenen.append(f"{m(_HERTEST_REDENEN[code])}: {int(n)}")
        if overgeslagen and redenen:
            tekst += " " + m("{n} check(s) overgeslagen ({redenen}).", n=overgeslagen,
                             redenen="; ".join(redenen))
        elif overgeslagen:
            tekst += " " + m("{n} check(s) overgeslagen (kill-switch, of niet read-only buiten het "
                             "pentest-venster).", n=overgeslagen)
        return {"soort": "info" if overgeslagen else "ok", "tekst": tekst}
    if "beoordeel" in q:
        bezig = q["beoordeel"] != "gestart"
        return {"soort": "info",
                "tekst": m("AI-beoordeling loopt al.") if bezig
                else m("AI-beoordeling gestart (draait in de achtergrond).")}
    if "bulk" in q:
        # "<gewijzigd>|<overgeslagen>|<status>" na een bulk-triage.
        delen = q["bulk"].split("|", 2)
        if len(delen) == 3 and delen[0].isdigit() and delen[1].isdigit():
            n, over, st = int(delen[0]), int(delen[1]), delen[2]
            tekst = m("{n} bevinding(en) op '{status}' gezet", n=n, status=i18n.waarde(st, taal))
            if over:
                tekst += m(", {n} overgeslagen (al die status of opgelost via hertest)", n=over)
            return {"soort": "ok" if n else "info",
                    "tekst": tekst + m(". Elke wijziging staat apart in de historiek.")}
    if "cfpatch" in q:
        # Resultaat van "CF-patchstatus ophalen" op de doelpagina.
        v = q["cfpatch"]
        if v.startswith("fout:"):
            return {"soort": "fout", "tekst": m("CF-patchstatus niet opgehaald: {reden}", reden=v[5:])}
        return {"soort": "info", "tekst": m("CF-patchstatus opgehaald: CF meldt {n} item(s) gefixt. "
                                            "Dit is wat CF zegt; pas een hertest bevestigt het.", n=v)}
    if "opgeruimd" in q:
        return {"soort": "info", "tekst": m("{n} verlaten snapshot(s) opgeruimd.", n=q["opgeruimd"])}
    if "triage" in q:
        v = q["triage"]
        if v.startswith("fout:"):
            return {"soort": "fout", "tekst": m("Triage mislukt: {reden}", reden=v[5:])}
        # v = de nieuwe status (eventueel gevolgd door '|afsluitend'); tonen we terug.
        status = v.split("|", 1)[0]
        afsluitend = v.endswith("|afsluitend")
        return {"soort": "ok" if afsluitend else "info",
                "tekst": (m("Bevinding op '{status}' gezet", status=i18n.waarde(status, taal))
                          + (m(" — afgesloten, telt niet meer mee in de score.") if afsluitend
                             else m(" (blijft open).")))}
    if "opvolging" in q:
        v = q["opvolging"]
        if v.startswith("fout:"):
            return {"soort": "fout", "tekst": m("Opvolging niet opgeslagen: {reden}", reden=v[5:])}
        return {"soort": "ok" if v == "ok" else "info",
                "tekst": m("Eigenaar/deadline opgeslagen.") if v == "ok" else m("Niets gewijzigd.")}
    if "dubbel" in q:
        # Ontdubbelen: 'ok', 'ok:<aantal>' (automatisch identieke) of 'fout:reden'.
        v = q["dubbel"]
        if v.startswith("fout:"):
            return {"soort": "fout", "tekst": m("Niet samengevoegd: {reden}", reden=v[5:])}
        if v.startswith("ok:"):
            return {"soort": "ok", "tekst": m("{n} identieke dubbel(s) samengevoegd.", n=v[3:])}
        return {"soort": "ok",
                "tekst": m("Bevinding als dubbel gemarkeerd; het werk loopt verder op de hoofdbevinding.")}
    # O1: foutmeldingen van de doelknoppen (onbekend doel, pentest op een productie-
    # doel). Vóór de gewone meldingen, anders toonde "pentest=fout:…" als "uit".
    for sleutel, wat in (("archief", "Archiveren"), ("doeltype", "Doeltype"),
                         ("pentest", "Aanval-toestemming"), ("rollback", "Rollback"), ("scope", "Scope")):
        if str(q.get(sleutel, "")).startswith("fout:"):
            return {"soort": "fout", "tekst": m("{wat} niet gewijzigd: {reden}", wat=m(wat),
                                                reden=q[sleutel][5:])}
    if "rollbacknagekeken" in q:   # U2
        if str(q["rollbacknagekeken"]).startswith("fout:"):
            return {"soort": "fout", "tekst": m("Niet gewijzigd: {reden}", reden=q["rollbacknagekeken"][5:])}
        return {"soort": "ok", "tekst": m("Rollback als nagekeken gemarkeerd: destructieve runs mogen weer.")}
    if "scope" in q:
        return ({"soort": "info", "tekst": m("Doel in scope gezet: read-only scans mogen nu, ook autonoom.")}
                if q["scope"] == "aan" else
                {"soort": "ok", "tekst": m("Doel buiten scope gezet: er start niets meer op dit doel.")})
    if "archief" in q:
        return {"soort": "ok", "tekst": (
            m("Doel uit de lijst gehaald en buiten scope gezet. Historiek blijft bewaard; "
              "terugzetten kan onder 'Gearchiveerde doelen'.") if q["archief"] == "weg" else
            m("Doel teruggezet. Scope en aanval-toestemming staan nog uit: zet ze zelf weer aan."))}
    if "hertest_f" in q:
        # Resultaat van de gerichte hertest-knop: 'resultaat|finding_id' of 'fout:reden'.
        v = q["hertest_f"]
        if v.startswith("fout:"):
            return {"soort": "fout", "tekst": m("Hertest niet gestart: {reden}", reden=v[5:])}
        resultaat, _, fid = v.partition("|")
        soort = {"opgelost": "ok", "nog aanwezig": "fout", "geblokkeerd": "fout",
                 "mislukt": "fout"}.get(resultaat, "info")
        return {"soort": soort, "tekst": m("Hertest {id}: {resultaat}.", id=fid,
                                           resultaat=i18n.waarde(resultaat, taal))}
    if q.get("doeltype") == "wegwerp":
        return {"soort": "info",
                "tekst": m("Doel op 'wegwerp' gezet — destructieve aanvallen (met snapshot) nu toegestaan op dit doel.")}
    if q.get("doeltype") == "productie":
        return {"soort": "ok", "tekst": m("Doel op 'productie' gezet — alleen read-only scans.")}
    if "pentest" in q:
        aan = q["pentest"] == "aan"
        return {"soort": "info" if aan else "ok",
                "tekst": (m("Aanval-toestemming AAN — destructieve aanvallen (met snapshot) nu toegestaan op dit wegwerp-doel.")
                          if aan else m("Aanval-toestemming uit — geen destructieve aanvallen op dit doel."))}
    if "rollback" in q:
        aan = q["rollback"] == "aan"
        return {"soort": "info",
                "tekst": (m("Rollback AAN — na een aanval rolt de orchestrator dit doel terug (stopt+herstart de VM/CT).")
                          if aan else m("Rollback uit — na een aanval blijft de snapshot staan (geen automatische herstart)."))}
    if "cve" in q:
        return ({"soort": "info", "tekst": m("CVE-/EPSS-verrijking gestart (draait in de achtergrond; ververs over een paar minuten).")}
                if q["cve"] == "gestart" else
                {"soort": "fout", "tekst": m("CVE-verrijking staat uit (CVE_ENRICH_ENABLED=false of interval 0).")})
    if "cf_sync" in q:
        v = q["cf_sync"]
        if v == "uit":
            return {"soort": "info",
                    "tekst": m("CF-inventaris-sync staat uit (CLUSTERFORGE_INVENTORY_URL niet gezet).")}
        if v.startswith("fout:"):
            return {"soort": "fout", "tekst": m("CF-inventaris-sync mislukt: {reden}", reden=v[5:])}
        return {"soort": "ok", "tekst": m("CF-inventaris-sync klaar: {n} (nieuwe doelen staan niet-in-scope).", n=v)}
    return None


_GEEN = object()  # sentinel: "opdracht niet meegegeven, zelf ophalen"


def _poort_status(t: dict, opdracht=_GEEN) -> dict:
    """Vat per doel samen wat de veiligheidspoorten NU zouden toelaten, in de
    volgorde van runner.execute_run: scope -> doeltype -> aanval-toestemming ->
    snapshot (VMID/node). Teruggave: {niveau, label, uitleg, stappen}.
      niveau: 'geblokkeerd' (geen enkele run), 'scans' (enkel read-only) of
              'aanvalbaar' (destructief toegestaan, met snapshot).
    WAAROM: de toggles stonden verspreid over meerdere kolommen; de operator moest
    zelf uitrekenen of een doel nu wel of niet aangevallen kan worden. Dit maakt
    dat in één oogopslag zichtbaar (en waarom).
    LET OP: puur INFORMATIEF. De echte, harde poorten blijven in runner.py, de
    scheduler en de DB-trigger; deze functie beslist niets en laat niets toe.
    opdracht: de actieve opdracht, als de aanroeper die al heeft.
    WAAROM: het dashboard riep dit per doel aan en elke aanroep haalde de opdracht
    opnieuw uit de DB: één query per doel (N+1). Nu haalt het dashboard ze één keer
    op en geeft ze mee; los aangeroepen (detailpagina) halen we ze nog zelf op."""
    stappen = []  # (naam, ok, tekst) — voor de detailpagina
    ip = str(t.get("ip"))

    # 1. Scope: in_scope-vlag + harde scope-poort (subnetten, nooit-aanraken-lijst).
    reden_scope = scope.waarom_geblokkeerd(ip)
    in_scope = bool(t.get("in_scope"))
    stappen.append(("Scope", in_scope and not reden_scope,
                    reden_scope or ("in scope" if in_scope else "staat niet op in_scope")))
    if not in_scope or reden_scope:
        uitleg = reden_scope or "doel staat buiten scope (in_scope uit)"
        if t.get("bevestiging_vereist"):
            uitleg = f"{uitleg} · wacht op jouw bevestiging als twijfeldoel"   # sjabloon in locales
        return {"niveau": "geblokkeerd", "label": "⊘ geen runs", "uitleg": uitleg, "stappen": stappen}

    # 1b. Opdracht: hoort het doel bij de actieve opdracht en valt het in haar scope/
    #     venster? We checken met 'read-only' (de laagste lat); de destructiviteits-
    #     grens van de opdracht tonen we in de stap-tekst.
    if opdracht is _GEEN:
        opdracht = engagements.actief()
    reden_opdr = engagements.waarom_niet(opdracht, t, "read-only")
    stappen.append(("Opdracht", not reden_opdr,
                    reden_opdr or f"{opdracht['naam']} (max {opdracht['max_destructiveness']})"))
    if reden_opdr:
        return {"niveau": "geblokkeerd", "label": "⊘ geen runs", "uitleg": reden_opdr, "stappen": stappen}
    max_read_only = opdracht.get("max_destructiveness") == "read-only"

    # 2. Doeltype: productie = enkel read-only, hoe dan ook.
    wegwerp = (t.get("doeltype") or "productie") == "wegwerp"
    stappen.append(("Doeltype", wegwerp, "wegwerp (template-kloon)" if wegwerp else "productie: enkel scans"))
    if not wegwerp:
        return {"niveau": "scans", "label": "🛡 enkel scans",
                "uitleg": "productie-doel: alleen read-only scans", "stappen": stappen}

    # 3. Aanval-toestemming (lokaal of via CF).
    pa = bool(t.get("pentest_allowed"))
    stappen.append(("Aanval-toestemming", pa,
                    ("aan" + (f" ({t['pentest_venster']})" if t.get("pentest_venster") else "")) if pa else "uit"))
    if not pa:
        return {"niveau": "scans", "label": "🛡 enkel scans",
                "uitleg": "wegwerp, maar aanval-toestemming staat uit", "stappen": stappen}

    # 3b. U2: mislukte de vorige rollback, dan enkel scans tot "Nagekeken".
    if t.get("rollback_fout"):
        stappen.append(("Vorige rollback", False, "mislukt: eerst nakijken"))
        return {"niveau": "scans", "label": "🛡 enkel scans",
                "uitleg": "vorige rollback mislukte: kijk het doel na en klik 'Nagekeken'",
                "stappen": stappen}

    # 4. Snapshot-poort: zonder VMID/node geen snapshot -> geen destructieve run.
    node = t.get("proxmox_node") or config.PROXMOX_NODE
    snap_ok = bool(t.get("vm_id")) and bool(node)
    stappen.append(("Snapshot", snap_ok,
                    f"{node} · {t.get('vm_type') or 'qemu'} {t.get('vm_id')}" if snap_ok else "geen VMID/node"))
    if not snap_ok:
        return {"niveau": "scans", "label": "🛡 enkel scans",
                "uitleg": "wegwerp + toestemming, maar geen VMID/node voor een snapshot", "stappen": stappen}

    if max_read_only:
        return {"niveau": "scans", "label": "🛡 enkel scans",
                "uitleg": f"opdracht '{opdracht['naam']}' staat enkel read-only toe", "stappen": stappen}

    rb = bool(t.get("rollback_allowed"))
    stappen.append(("Rollback", rb, "rolt terug na aanval" if rb else "uit: snapshot blijft staan"))
    return {"niveau": "aanvalbaar", "label": "⚠ aanvalbaar",
            "uitleg": "destructieve aanvallen toegestaan, altijd na een Proxmox-snapshot"
                      + (" + automatische rollback" if rb else " (geen auto-rollback)"),
            "stappen": stappen}


def _snapshot_historiek(target_id: int | None = None, limiet: int = 15) -> list[dict]:
    """Laatste orchestrator-snapshots met de run die erbij hoort en of ze al
    teruggerold/opgeruimd zijn. Optioneel gefilterd op één doel.
    WAAROM: 'welke snapshots staan nog open en van welke aanval komen ze' was
    enkel per run zichtbaar; dit geeft het overzicht voor rollback/opruimen."""
    filter_sql = "WHERE s.target_id = %s" if target_id is not None else ""
    params = (target_id, limiet) if target_id is not None else (limiet,)
    return db.query(
        f"""SELECT s.id, s.proxmox_snapname, s.created_at, s.rolled_back, s.rolled_back_at, s.opgeruimd_at,
                   t.id AS target_id, t.ip, t.hostname, t.vm_id, t.vm_type, t.proxmox_node,
                   r.id AS run_id, r.status AS run_status, e.naam AS exploit_naam
            FROM snapshots s
            JOIN targets t ON t.id = s.target_id
            LEFT JOIN attack_runs r ON r.snapshot_id = s.id
            LEFT JOIN exploit_catalog e ON e.id = r.exploit_id
            {filter_sql}
            ORDER BY s.created_at DESC
            LIMIT %s""",
        params,
    )


def _cf_sync_status() -> dict:
    """Laatste CF-contact per soort (inventaris / nmap-import / findings-push) plus
    de recente historiek. Nooit-fataal: bestaat cf_sync_log nog niet (schema.sql
    nog niet herladen), dan geven we een lege status terug i.p.v. de pagina te breken."""
    try:
        laatste = db.query(
            """SELECT DISTINCT ON (soort) soort, ok, samenvatting, created_at, run_id
               FROM cf_sync_log ORDER BY soort, created_at DESC""")
        recent = db.query(
            """SELECT l.*, t.ip FROM cf_sync_log l
               LEFT JOIN targets t ON t.id = l.target_id
               ORDER BY l.created_at DESC LIMIT 10""")
    except Exception as e:  # tabel ontbreekt of DB-fout
        _log.warning("CF-sync-status niet leesbaar: %s", e)
        return {"beschikbaar": False, "laatste": {}, "recent": []}
    return {"beschikbaar": True, "laatste": {r["soort"]: r for r in laatste}, "recent": recent}


def _heeft_vlan250_doel(targets: list[dict]) -> bool:
    """Is er minstens één in-scope wegwerp-doel in het destructieve subnet (VLAN 250)?
    WAAROM een helper: het dashboard zet er de knop 'Cyclus nu draaien' mee uit, en
    de route /scheduler/run-now weigert er ook mee. Zo zeggen de
    knop en de server altijd hetzelfde, ook voor wie de route rechtstreeks aanroept."""
    return any(
        (t.get("doeltype") == "wegwerp") and t.get("in_scope")
        and scheduler._in_destructief_subnet(str(t.get("ip")))
        for t in targets
    )


def _live(doel: int | None = None) -> dict:
    """Wat er nu loopt (op één doel, of overal), voor het statusblok. 'stempel' verandert
    zodra er een run bijkomt of eindigt: dan is de rest van de pagina verouderd."""
    runs = db.query(
        """SELECT r.id, r.started_at, r.voortgang_fase, host(t.ip) AS ip, e.naam AS exploit_naam
           FROM attack_runs r
           JOIN targets t ON t.id = r.target_id
           JOIN exploit_catalog e ON e.id = r.exploit_id
           WHERE r.status = 'bezig' AND (%s::int IS NULL OR r.target_id = %s)
           ORDER BY r.id LIMIT 20""", (doel, doel))
    sweep = ai.sweep_status() if doel is None else {"bezig": False}
    sweep = sweep if sweep["bezig"] else None
    stempel = "-".join(str(r["id"]) for r in runs) + ("-ai" if sweep else "")
    return {"runs": runs, "sweep": sweep, "actief": bool(runs or sweep), "stempel": stempel}


@app.get("/live", response_class=HTMLResponse)
def live_blok(request: Request, doel: int | None = None):
    """Enkel het statusblok (zie _live.html), voor app.js. Leest niets anders op dan de
    lopende runs, zodat elke 8 s vragen niets kost."""
    live = _live(doel)
    return TEMPLATES.TemplateResponse(request, "_live.html", {"live": live},
                                      headers={"X-Live-Stempel": live["stempel"]})


# This view counts every run of every target, so it gets slower as the history grows. The
# dashboard only needs it to be half a minute accurate; a target page reads it fresh.
_FASE_CACHE_SEC = 30
_fase_cache: dict = {}


def _fase_dekking() -> list[dict]:
    if not _fase_cache or time.monotonic() - _fase_cache["ts"] > _FASE_CACHE_SEC:
        rijen = db.query("SELECT * FROM v_fase_dekking")
        _fase_cache.update(ts=time.monotonic(), rijen=rijen)
    return _fase_cache["rijen"]


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    # Gearchiveerde doelen ('uit de lijst gehaald') apart: niet in de doelenlijst,
    # matrix of scores, wel onderaan terug te zetten.
    alle_targets = db.query("SELECT * FROM targets ORDER BY ip")
    targets = [t for t in alle_targets if not t.get("gearchiveerd")]
    gearchiveerde_targets = [t for t in alle_targets if t.get("gearchiveerd")]
    exploits = db.query("SELECT * FROM exploit_catalog WHERE enabled = TRUE ORDER BY categorie, naam")
    runs = db.query(
        """
        SELECT r.id, r.status, r.ai_oordeel, r.score, r.is_hertest,
               r.started_at, r.finished_at, r.command, r.snapshot_id, r.afbreek_reden,
               s.proxmox_snapname, s.rolled_back, s.opgeruimd_at,
               t.ip, t.hostname, e.naam AS exploit_naam
        FROM attack_runs r
        JOIN targets t ON t.id = r.target_id
        JOIN exploit_catalog e ON e.id = r.exploit_id
        LEFT JOIN snapshots s ON s.id = r.snapshot_id
        ORDER BY r.created_at DESC
        LIMIT 25
        """
    )
    # Loopt er nu een aanval of een AI-sweep? Dan ververst app.js het statusblok (/live).
    live = _live()
    live_actief = live["actief"]
    scores = db.query("SELECT * FROM v_hardening_score ORDER BY score ASC")

    # Open bevindingen (de tracker): wat vraagt nog aandacht, met AI-oordeel/score.
    # t.in_scope meenemen zodat we hieronder de verweesde / buiten-scope bevindingen
    # kunnen afsplitsen (data-hygiëne): die horen niet tussen de 'echte' werklijst.
    alle_open = db.query(
        """SELECT f.*, t.ip, t.hostname, t.in_scope AS tgt_in_scope,
                  host(t.ip) AS tgt_ip, t.gearchiveerd AS tgt_gearchiveerd
           FROM v_open_findings f
           LEFT JOIN targets t ON t.id = f.target_id
           ORDER BY
             CASE f.severity WHEN 'KRITIEK' THEN 0 WHEN 'HOOG' THEN 1
                             WHEN 'MIDDEL' THEN 2 WHEN 'LAAG' THEN 3 ELSE 4 END,
             f.updated_at DESC"""
    )
    # Verweesd = geen target (target_id NULL), of een target dat NIET in scope staat.
    # WAAROM apart: zulke bevindingen komen uit runs die daar niet hadden mogen draaien
    # of uit een losgekoppeld doel; ze vertroebelen de werklijst en de score. Ze blijven
    # zichtbaar (en handmatig te archiveren via triage), maar in hun eigen sectie.
    # Webcheck 13-12 punt 1: ook doelen op de nooit-aanraken-lijst of gearchiveerd
    # tellen niet mee (scope.finding_telt_mee), zelfde regel als rapport en /metrics.
    open_findings = [f for f in alle_open if scope.telt_in_kerncijfers(f)]
    # Termijn per open bevinding (handmatige deadline, anders SLA per
    # ernst) + de lijst "over termijn", langst over eerst. Enkel berekend.
    over_termijn = sla.verrijk(open_findings, datetime.now(_TZ).date())
    # "mijn bevindingen" = eigenaar is (een naam van) de ingelogde
    # gebruiker. Enkel een filter op de tabel; tellers, KPI en score blijven alles.
    mijn_namen = auth.eigen_namen(auth.huidige_gebruiker(request))
    mijn_lijst = [f for f in open_findings if auth.is_van(f.get("eigenaar"), mijn_namen)]
    mijn = request.query_params.get("mijn") == "1"
    # Bevindingen van een GEARCHIVEERD doel horen niet meer in de verweesde-lijst:
    # het doel bestaat niet meer, ze blijven enkel als historiek op de doelpagina.
    archief_ids = {t["id"] for t in gearchiveerde_targets}
    verweesde_findings = [f for f in alle_open
                          if (not f.get("target_id") or not f.get("tgt_in_scope"))
                          and f.get("target_id") not in archief_ids
                          # Nooit-aanraken-doel (oud wegwerp-lab): historiek, geen werk.
                          and not scope.in_nooit_aanraken(f.get("tgt_ip"))]

    # Dekkingsmatrix: pivot v_coverage naar {target_id: {exploit_id: cel}} zodat de
    # template een raster target × exploit kan tonen (wat is getest + met welk resultaat).
    cov_rows = db.query("SELECT * FROM v_coverage")
    matrix: dict = {}
    for c in cov_rows:
        matrix.setdefault(c["target_id"], {})[c["exploit_id"]] = c

    # Fasen-dekking (aanvalsplan §5): pivot v_fase_dekking naar {target_id: {fase: rij}}
    # zodat de UI per doel de fasen A-recon / B-bevestigen / C-uitbuiten kan tonen.
    fase_rows = _fase_dekking()
    fase_matrix: dict = {}
    for fr in fase_rows:
        fase_matrix.setdefault(fr["target_id"], {})[fr["fase"]] = fr
    # Fase D (hertest OK) = aantal bevestigd-opgeloste bevindingen per doel.
    opgelost_rows = db.query(
        "SELECT target_id, COUNT(*) AS n FROM findings WHERE status = 'Opgelost' GROUP BY target_id"
    )
    opgelost_per_target = {r["target_id"]: r["n"] for r in opgelost_rows}

    # Laatste autonome/handmatige cycli (scheduler-historiek).
    cycli = db.query("SELECT * FROM scheduler_log ORDER BY started_at DESC LIMIT 8")

    # Scope-mismatch voor de veiligheidsbanner: doelen die in_scope=TRUE staan maar
    # door de harde scope-poort (scope.py) tóch geweigerd zouden worden — typisch de
    # AI-box of een ander nooit-aanraken-adres dat per ongeluk in_scope gezet is.
    # WAAROM bovenaan tonen: dezelfde check draait al bij het opstarten (zie
    # _waarschuw_scope_mismatch), maar die waarschuwing stond alleen in de log; hier
    # maken we ze zichtbaar op het dashboard zodat een foute scope meteen opvalt.
    scope_mismatches = []
    for t in targets:
        if t.get("in_scope"):
            reden = scope.waarom_geblokkeerd(str(t["ip"]))
            if reden:
                scope_mismatches.append({"ip": t["ip"], "reden": reden})
    # -------------------------------------------------------------------------
    # DATA-HYGIËNE: hangende/verweesde runs & cycli zichtbaar maken (geen opruiming).
    # WAAROM: een run of cyclus die op 'bezig' blijft staan (container weg, crash tijdens
    # een run) blijft anders voor altijd 'live' lijken. We markeren ze als 'verweesd'
    # zodat ze opvallen. Drempel = ruim boven een normale run (ATTACK_TIMEOUT), zodat
    # een écht lopende run niet ten onrechte verweesd heet. Dit RUIMT NIETS op — het
    # maakt enkel zichtbaar; het echte opruimen (bv. run #122, snapshot op een testcontainer) loopt
    # apart en bewust buiten deze weergave.
    _hang_drempel = datetime.now(timezone.utc) - timedelta(
        seconds=max(config.ATTACK_TIMEOUT * 2, 1800)
    )
    hangende_runs = db.query(
        """SELECT r.id, r.status, r.started_at, r.is_hertest,
                  t.ip, t.hostname, e.naam AS exploit_naam
           FROM attack_runs r
           JOIN targets t ON t.id = r.target_id
           JOIN exploit_catalog e ON e.id = r.exploit_id
           WHERE r.status = 'bezig' AND r.started_at < %s
           ORDER BY r.started_at ASC""",
        (_hang_drempel,),
    )
    hangende_cycli = db.query(
        """SELECT id, trigger, started_at FROM scheduler_log
           WHERE finished_at IS NULL AND started_at < %s
           ORDER BY started_at ASC""",
        (_hang_drempel,),
    )

    # Door de watchdog afgebroken runs (laatste 10), met hun reden. WAAROM apart:
    # zo'n run kan ouder zijn dan de 25 'recente runs' (bv. #122) en de reden moet
    # dan toch zichtbaar zijn. Puur weergave.
    afgebroken_runs = db.query(
        """SELECT r.id, r.started_at, r.finished_at, r.afbreek_reden, r.is_hertest,
                  t.ip, t.hostname, e.naam AS exploit_naam
           FROM attack_runs r
           JOIN targets t ON t.id = r.target_id
           JOIN exploit_catalog e ON e.id = r.exploit_id
           WHERE r.status = 'afgebroken'
           ORDER BY r.finished_at DESC NULLS LAST
           LIMIT 10"""
    )

    # Volledige exploit-catalogus (ook uitgeschakelde), gegroepeerd per categorie, voor
    # een apart overzichtspaneel. WAAROM: de dekkingsmatrix toont enkel INGESCHAKELDE
    # exploits en met afgekorte id's; de web-exploits (categorie 'web') waren zo nergens
    # expliciet te zien. Dit paneel toont wat er in de catalogus zit en of het aanstaat.
    cat_rows = db.query("SELECT * FROM exploit_catalog ORDER BY categorie, destructiveness, naam")
    exploit_catalogus: dict = {}
    for e in cat_rows:
        exploit_catalogus.setdefault(e["categorie"], []).append(e)

    # Is er minstens één in-scope wegwerp-doel in het wegwerp-VLAN (250)? Zo niet, dan
    # heeft 'Cyclus nu draaien' geen enkel destructief doel en zetten we de knop uit
    # (review-punt 3): voorkomt een per ongeluk gestarte brede cyclus.
    heeft_vlan250_doel = _heeft_vlan250_doel(targets)

    # Per doel: wat laten de poorten nu effectief toe (scope/doeltype/toestemming/snapshot)?
    # S2: de actieve opdracht één keer ophalen i.p.v. één query per doel.
    _opdracht = engagements.actief()
    poorten = {t["id"]: _poort_status(t, _opdracht) for t in targets}
    # Teller voor het scope-overzicht bovenaan (hoeveel geblokkeerd / scans / aanvalbaar).
    poort_telling = {"geblokkeerd": 0, "scans": 0, "aanvalbaar": 0}
    for p in poorten.values():
        poort_telling[p["niveau"]] += 1
    # Hoeveel open bevindingen wachten nog op een AI-oordeel (voor het AI-paneel).
    # Over ALLE open bevindingen (ook verweesde), want de AI-sweep beoordeelt die ook.
    onbeoordeeld = sum(1 for f in alle_open if f["ai_oordeel"] == "nog-niet-beoordeeld")

    # Dekking per doel: hoeveel van de ingeschakelde exploits zijn al eens getest?
    # WAAROM: de hardening-score start op 100 en daalt pas bij een vondst, dus een
    # doel dat amper getest is (bv. 2/12) toont misleidend '100'. Met deze telling kan
    # de UI 'onvoldoende dekking' tonen i.p.v. een valse groene score.
    totaal_exploits = len(exploits)
    # Testronde 30/11 ('—', dekking 2/17): de noemer telde ALLE exploits, ook de
    # destructieve die op een productiedoel nooit mogen draaien, en een geblokkeerde
    # of mislukte run telde als 'getest'. Nu: noemer = wat op dit doel MAG (productie
    # = enkel read-only), teller = enkel geslaagde runs van die exploits.
    n_read_only = sum(1 for e in exploits if e.get("destructiveness") == "read-only")
    toegestaan_ids = {
        "wegwerp": {e["id"] for e in exploits},
        "productie": {e["id"] for e in exploits if e.get("destructiveness") == "read-only"},
    }
    dekking_noemer = {
        t["id"]: (totaal_exploits if (t.get("doeltype") or "productie") == "wegwerp" else n_read_only)
        for t in targets
    }
    dekking_per_target = {
        t["id"]: sum(1 for eid, cel in matrix.get(t["id"], {}).items()
                     if cel.get("last_run_status") == "geslaagd"
                     and eid in toegestaan_ids["wegwerp" if (t.get("doeltype") or "productie") == "wegwerp" else "productie"])
        for t in targets
    }

    # KPI-kop, berekend uit wat hierboven al opgehaald is (geen extra query).
    kerncijfers = kpi.bereken(open_findings, over_termijn, scores, dekking_per_target,
                              dekking_noemer, totaal_exploits, cycli,
                              {t["id"] for t in targets if t.get("in_scope")})

    mods = startscherm.modules()
    return TEMPLATES.TemplateResponse(
        request, "index.html",
        {
            "request": request,
            "licht": startscherm.editie_licht(),
            "modules": mods,
            "module_bevindingen": startscherm.laatste_bevindingen(mods),
            # Kaart met de eerste stappen, tot de eerste scan (None = niet tonen).
            "aan_de_slag": startscherm.aan_de_slag(mods, bool(runs), _opdracht),
            "targets": targets,
            "exploits": exploits,
            "runs": runs,
            "scores": scores,
            "kpi": kerncijfers,
            "open_findings": open_findings,
            # Zonder login is er geen "mijn": dan gewoon alles (met uitleg in de pagina).
            "open_tabel": mijn_lijst if (mijn and mijn_namen) else open_findings,
            "mijn": mijn,
            "mijn_aantal": len(mijn_lijst),
            "mijn_ingelogd": bool(mijn_namen),
            "matrix": matrix,
            "cycli": cycli,
            "scheduler_aan": config.SCHEDULER_ENABLED,
            # Webcheck 20-12 point 3: why the scheduler is idle (None = all is well).
            "scheduler_stil": scheduler.stilval(),
            "attacker_ok": attacker_bereikbaar(),
            # Read-only, gecachte Proxmox-gezondheid (snapshot-poort). Blokkeert de
            # render niet: health() ververst in de achtergrond als de cache oud is.
            "proxmox_health": proxmox.health(),
            # Flash-melding na een redirect (geblokkeerde aanval, cyclus klaar, ...).
            "melding": _dashboard_melding(request),
            # Aanvalsplan-UI: fasen-dekking, hertest-telling, twijfeldoelen, venster.
            "fase_matrix": fase_matrix,
            "fasen": ["A-recon", "B-bevestigen", "C-uitbuiten"],
            "opgelost_per_target": opgelost_per_target,
            "venster": _venster_status(),
            "scheduler_destructief": config.SCHEDULER_INCLUDE_DESTRUCTIVE,
            # Doelen die in_scope staan maar door de scope-poort geweigerd worden
            # (veiligheidsbanner). Leeg = geen mismatch.
            "scope_mismatches": scope_mismatches,
            "host_onbeschermd": webscope.host_onbeschermd(),
            # Kill-switch: ligt de scheduler per direct stil (bestand óf DB-vlag)?
            "killswitch_aan": scheduler.killswitch_actief(),
            # Wegwerp-VLAN('s) waarbinnen autonoom destructief überhaupt mag.
            "wegwerp_vlan": ", ".join(config.SCHEDULER_DESTRUCTIVE_SUBNETS),
            # Ververst de pagina vanzelf zolang er een run 'bezig' is (live-status).
            "live_actief": live_actief,
            "live": live,
            # Staat de CF-inventaris-sync aan (URL + token aanwezig)? Bepaalt of de
            # sync-knop iets doet; uit = knop toont enkel een uitleg-melding.
            "cf_sync_actief": clusterforge.inventory_enabled(),
            # Nieuw: effectieve poort-status per doel + telling voor het scope-overzicht.
            "poorten": poorten,
            "poort_telling": poort_telling,
            # IDs van de doelen die nu destructief aanvalbaar zijn (expliciet opgesomd).
            "aanvalbaar_ids": [tid for tid, p in poorten.items() if p["niveau"] == "aanvalbaar"],
            # Nieuw: snapshot/rollback-historiek (laatste 15 over alle doelen).
            "snapshots": _snapshot_historiek(),
            # Nieuw: CF-sync-status (laatste contact per soort + historiek).
            "cf_status": _cf_sync_status(),
            "cf_import_aan": clusterforge.enabled(),
            "cf_findings_aan": clusterforge.findings_enabled(),
            # Nieuw: live voortgang van de AI-sweep + #onbeoordeelde open bevindingen.
            "sweep": ai.sweep_status(),
            "ai_aan": config.AI_ENABLED,
            "onbeoordeeld": onbeoordeeld,
            # Nieuw: de door-een-mens-toe-te-kennen statussen voor de triage-knoppen.
            "triage_statussen": findings_mod.TOEGESTANE_TRIAGE_STATUSSEN,
            "triage_afsluitend": findings_mod.AFSLUITENDE_STATUSSEN,
            # Opvolgen: eigenaar/deadline tonen + verlopen deadlines markeren (Brussel).
            "vandaag": datetime.now(_TZ).date(),
            # Over termijn = verlopen deadline óf verlopen SLA.
            "verlopen_deadlines": len(over_termijn),
            "over_termijn": over_termijn,
            "sla_beleid": sla.sla_dagen(),
            # Dashboard-review bijsturing:
            "verweesde_findings": verweesde_findings,   # buiten-scope / losgekoppeld
            "dekking_per_target": dekking_per_target,    # #getest per doel
            "totaal_exploits": totaal_exploits,          # alle ingeschakelde exploits
            "dekking_noemer": dekking_noemer,            # per doel: wat er MAG draaien
            "gearchiveerde_targets": gearchiveerde_targets,
            # Doelen die ClusterForge niet meer kent (voorstel: archiveren).
            "cf_verdwenen": [t for t in targets if t.get("cf_verdwenen_sinds")],
            "cf_sync_interval": config.CF_SYNC_INTERVAL_MIN,
            "hangende_runs": hangende_runs,              # 'bezig' + te oud = verweesd
            "hangende_cycli": hangende_cycli,
            "afgebroken_runs": afgebroken_runs,          # watchdog: afgebroken + reden
            "watchdog_min": watchdog.drempel_min(),      # 0 = watchdog uit
            "exploit_catalogus": exploit_catalogus,      # volledige catalogus per categorie
            "destructieve_netten": scheduler.destructieve_netten(),
            "heeft_vlan250_doel": heeft_vlan250_doel,    # bepaalt of 'Cyclus nu' mag
            # Rapport per opdracht: keuzelijst (zonder opdrachten-model: enkel Homelab).
            "rapport_opdrachten": _rapport_opdrachten(),
        },
    )


def _venster_status() -> dict:
    """Huidige staat van het aanvalsvenster (standaard :45-:00), voor het planning-paneel.
    WAAROM: zo zie je in de UI meteen of autonome runs nú zouden mogen starten."""
    from datetime import datetime, timezone
    nu = datetime.now(timezone.utc)
    return {
        "open": scheduler.in_venster(nu),
        "tekst": scheduler.venster_tekst(),
        "start": config.SCHEDULER_WINDOW_START_MIN,
        "end": config.SCHEDULER_WINDOW_END_MIN,
        "minuut": nu.minute,
    }


# -----------------------------------------------------------------------------
# Gezondheidscheck voor monitoring en de deploy-timer (zonder login, zie
# auth.OPEN_PADEN). 200 = database werkt, 503 = niet. Enkel ok/fout per onderdeel,
# geen IP's of secrets. Een gestorven thread zet "ok" op false, maar blijft 200:
# de UI en STOP werken dan nog, en de monitor kan op het veld "ok" alarmeren.
# -----------------------------------------------------------------------------
# Webcheck 13-12 punt 12: /.well-known/security.txt (RFC 9116). Zonder login bereikbaar
# (auth.OPEN_PADEN), want een melder heeft geen account. Expires schuift mee (180 d)
# zodat het bestand nooit verloopt; Contact uit SECURITY_CONTACT of BRONCODE_URL.
def _security_txt() -> str:
    contact = config.SECURITY_CONTACT
    # Enkel één https-URL of mailto: zonder spaties/regeleinden; anders de standaard.
    if not (contact.startswith(("https://", "mailto:")) and contact.isprintable()
            and " " not in contact):
        contact = ""
    if not contact and config.BRONCODE_URL.startswith("https://github.com/"):
        contact = config.BRONCODE_URL.rstrip("/") + "/security/advisories/new"
    verloopt = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    regels = []
    if contact:
        regels.append(f"Contact: {contact}")
    regels += [f"Expires: {verloopt}", "Preferred-Languages: en, nl"]
    if config.BRONCODE_URL.startswith("https://github.com/"):
        regels.append("Policy: " + config.BRONCODE_URL.rstrip("/") + "/blob/main/SECURITY.md")
    # Stuurtekens/regeleinden uit de config mogen geen extra velden injecteren.
    return "\n".join("".join(c for c in r if c.isprintable()) for r in regels) + "\n"


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    """Browsers ask for this address on pages without an icon of their own."""
    return RedirectResponse("/static/icoon.svg", status_code=302)


@app.get("/.well-known/security.txt", response_class=PlainTextResponse)
@app.get("/security.txt", response_class=PlainTextResponse)
def security_txt():
    return PlainTextResponse(_security_txt())


@app.get("/health")
def health():
    try:
        t = gezondheid.toestand()
    except Exception as e:
        # P8: /health geeft altijd JSON, nooit de generieke 500-pagina. Een monitor
        # moet "ok": false kunnen lezen; de fout zelf gaat enkel naar de containerlog.
        _log.error("health: toestand niet bepaald: %s", e)
        t = {"versie": gezondheid.veilige_versie(), "database": "onbekend", "ok": False,
             "fout": type(e).__name__}
    return JSONResponse(t, status_code=200 if t["database"] == "ok" else 503,
                        headers={"Cache-Control": "no-store"})


# Prometheus. Buiten de login (een scraper kan niet via Authentik), maar
# achter een eigen read-only token (METRICS_TOKEN_FILE); zonder bestand = 404. Enkel
# tellers, geen hostnamen (zie metrics.py).
@app.get("/metrics")
def prometheus_metrics(request: Request):
    from fastapi.responses import PlainTextResponse
    ok = metrics.toegelaten(request.headers.get("authorization"))
    if ok is None:
        return PlainTextResponse("metrics disabled (no METRICS_TOKEN_FILE)\n", status_code=404)
    if not ok:
        return PlainTextResponse("invalid or missing token\n", status_code=401,
                                 headers={"WWW-Authenticate": "Bearer"})
    return PlainTextResponse(metrics.tekst(), headers={"Cache-Control": "no-store"},
                             media_type="text/plain; version=0.0.4")


def _terug(terug: str, query: str) -> str:
    """Redirect-doel na een toggle: terug naar de doel-detailpagina als het formulier
    daarvandaan kwam, anders naar het dashboard. WAAROM de strikte check: we laten
    alleen '/targets/<cijfers>' toe, zodat 'terug' nooit een open redirect naar een
    andere site of pagina wordt."""
    import re
    # Het pad wordt opnieuw opgebouwd uit het nummer; de tekst van het formulier gaat er nooit in.
    m = re.fullmatch(r"/targets/(\d{1,18})", terug or "")
    basis = f"/targets/{int(m[1])}" if m else "/"
    # De waarde coderen: een reden met '&', '#', '+' of '%' werd anders afgekapt.
    sleutel, _, waarde = query.partition("=")
    return basis + "?" + (sleutel + "=" + quote(waarde, safe=":,"))


def _doel_bestaat(target_id: int) -> bool:
    """O1: bestaat dit doel? WAAROM: een knop op een onbekend nummer (oude link, 0,
    -1) meldde "doeltype=wegwerp" of "archief=weg" terwijl er niets veranderde."""
    return bool(db.query("SELECT 1 FROM targets WHERE id = %s", (target_id,)))


def _vreemde_finding_id(fid: str) -> bool:
    """O1: een NUL-teken in de id gaf een 500 (PostgreSQL weigert NUL in tekst). Zo'n
    id, of een absurd lange, bestaat nooit: behandel hem als onbekende bevinding."""
    return "\x00" in (fid or "") or len(fid or "") > 200


# -----------------------------------------------------------------------------
# Een doel toevoegen
# -----------------------------------------------------------------------------
@app.post("/targets")
def add_target(
    request: Request,
    ip: str = Form(...),
    hostname: str = Form(""),
    vlan: str = Form(""),
    rol: str = Form(""),
    in_scope: str = Form("false"),
    proxmox_node: str = Form(""),
    vm_id: str = Form(""),
    vm_type: str = Form("qemu"),
    doeltype: str = Form("productie"),
):
    # Deep scan 20-12 (ZAP active scan): anything that is not an IP address gave a
    # 500 from PostgreSQL (column type inet), as did a NUL character, a "digit"
    # such as "²" (isdigit, but int() fails) or a number beyond the integer range.
    # Validate here and answer 400 with a readable message instead.
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return _fout_html(request, "ongeldig IP {v0}", 400, terug=True, v0=ip.strip()[:60])
    hostname, rol, proxmox_node = (stuurtekens.zonder_stuurtekens(v, een_regel=True).strip()[:grens]
                                   for v, grens in ((hostname, 253), (rol, 200), (proxmox_node, 100)))
    # Derde octet = VLAN-nummer als je het leeg laat (jouw conventie).
    vlan_nr = None
    if vlan.strip().isdecimal() and len(vlan.strip()) <= 4 and int(vlan) <= 4095:
        vlan_nr = int(vlan)
    elif ip.count(".") == 3:
        try:
            vlan_nr = int(ip.split(".")[2])
        except ValueError:
            vlan_nr = None

    # vm_id koppelt dit target aan een Proxmox-VM/CT (nodig voor de snapshot-poort).
    # Leeg = geen snapshot mogelijk -> dan laat de orchestrator enkel read-only toe.
    vm_id_nr = (int(vm_id) if vm_id.strip().isdecimal() and len(vm_id.strip()) <= 9
                and int(vm_id) > 0 else None)
    vm_type_val = "lxc" if vm_type.strip().lower() == "lxc" else "qemu"

    # Doeltype: alleen een expliciete 'wegwerp' (gekloonde VM) laat destructieve
    # aanvallen toe. Al het andere -> 'productie' (fail-safe: enkel read-only scans).
    doeltype_val = "wegwerp" if doeltype.strip().lower() == "wegwerp" else "productie"

    db.execute(
        """
        INSERT INTO targets (ip, hostname, vlan, rol, in_scope, proxmox_node, vm_id, vm_type,
                             doeltype)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (ip) DO UPDATE
          -- Een leeg gelaten veld behoudt wat er al stond: vroeger wiste opnieuw
          -- toevoegen met enkel het IP de hostnaam, de rol en de Proxmox-koppeling.
          -- in_scope en doeltype volgen wel altijd het formulier (veilige kant).
          SET hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), targets.hostname),
              vlan = CASE WHEN %s THEN EXCLUDED.vlan ELSE COALESCE(targets.vlan, EXCLUDED.vlan) END,
              rol = COALESCE(NULLIF(EXCLUDED.rol, ''), targets.rol), in_scope = EXCLUDED.in_scope,
              proxmox_node = COALESCE(EXCLUDED.proxmox_node, targets.proxmox_node),
              vm_type = CASE WHEN EXCLUDED.vm_id IS NULL THEN targets.vm_type ELSE EXCLUDED.vm_type END,
              vm_id = COALESCE(EXCLUDED.vm_id, targets.vm_id),
              doeltype = EXCLUDED.doeltype,
              -- Opnieuw toevoegen als productie trekt de aanval-
              -- toestemmingen in, net als de doeltype-knop (fail-safe; vroeger
              -- bleef pentest_allowed dan op TRUE staan bij een productie-doel).
              pentest_allowed = CASE WHEN EXCLUDED.doeltype = 'productie' THEN FALSE
                                     ELSE targets.pentest_allowed END,
              rollback_allowed = CASE WHEN EXCLUDED.doeltype = 'productie' THEN FALSE
                                      ELSE targets.rollback_allowed END,
              -- Bewust opnieuw toevoegen = ook uit het archief halen.
              gearchiveerd = FALSE, gearchiveerd_op = NULL, gearchiveerd_door = NULL
        """,
        (ip.strip(), hostname.strip(), vlan_nr, rol.strip(), in_scope == "true",
         proxmox_node.strip() or None, vm_id_nr, vm_type_val, doeltype_val, bool(vlan.strip())),
    )
    return RedirectResponse("/", status_code=303)


# -----------------------------------------------------------------------------
# Het doeltype van een doel zetten. 'wegwerp' zetten laat destructieve aanvallen
# toe en is dus je eigen, expliciete go (de UI vraagt eerst een bevestiging).
# 'productie' zetten is altijd veilig (zet het doel terug op scan-only).
# -----------------------------------------------------------------------------
@app.post("/targets/{target_id}/doeltype")
def set_doeltype(target_id: int, doeltype: str = Form(...), terug: str = Form("")):
    dt = "wegwerp" if doeltype.strip().lower() == "wegwerp" else "productie"
    if not _doel_bestaat(target_id):
        return RedirectResponse(_terug(terug, "doeltype=fout:onbekend doel"), status_code=303)
    # Terug naar productie? Dan ook de aanval-toestemmingen fail-safe intrekken.
    if dt == "productie":
        db.execute(
            "UPDATE targets SET doeltype = 'productie', pentest_allowed = FALSE, "
            "rollback_allowed = FALSE WHERE id = %s",
            (target_id,),
        )
    else:
        db.execute("UPDATE targets SET doeltype = 'wegwerp' WHERE id = %s", (target_id,))
    return RedirectResponse(_terug(terug, f"doeltype={dt}"), status_code=303)


# -----------------------------------------------------------------------------
# Doel archiveren / terugzetten ("uit de lijst halen", testronde 30/11: Plex-media2).
# Archiveren zet het doel ook meteen BUITEN SCOPE en trekt de aanval-toestemmingen
# in (fail-safe: een gearchiveerd doel kan nooit aangevallen worden). Terugzetten
# maakt het enkel weer zichtbaar; scope en toestemmingen blijven uit tot de beheerder ze
# zelf weer aanzet. Niets wordt verwijderd: runs, bevindingen en logboek blijven.
# -----------------------------------------------------------------------------
@app.post("/targets/{target_id}/archiveer")
def archiveer_doel(request: Request, target_id: int, terug: str = Form("")):
    if not _doel_bestaat(target_id):
        return RedirectResponse(_terug(terug, "archief=fout:onbekend doel"), status_code=303)
    db.execute(
        """UPDATE targets SET gearchiveerd = TRUE, gearchiveerd_op = now(),
                  gearchiveerd_door = %s, in_scope = FALSE,
                  pentest_allowed = FALSE, rollback_allowed = FALSE
           WHERE id = %s""",
        (auth.actor(request), target_id),
    )
    return RedirectResponse(_terug(terug, "archief=weg"), status_code=303)


@app.post("/targets/{target_id}/herstel")
def herstel_doel(request: Request, target_id: int, terug: str = Form("")):
    if not _doel_bestaat(target_id):
        return RedirectResponse(_terug(terug, "archief=fout:onbekend doel"), status_code=303)
    db.execute(
        """UPDATE targets SET gearchiveerd = FALSE, gearchiveerd_op = NULL,
                  gearchiveerd_door = NULL WHERE id = %s""",
        (target_id,),
    )
    return RedirectResponse(_terug(terug, "archief=terug"), status_code=303)


# -----------------------------------------------------------------------------
# Aanval-toestemming lokaal zetten (het lokale equivalent van wat CF later stuurt).
# pentest_allowed aanzetten laat destructieve aanvallen toe — jouw expliciete go
# (de UI vraagt bevestiging). Kan ALLEEN op een wegwerp-doel; op productie is het
# zinloos (de doeltype-poort weigert daar sowieso). rollback_allowed bepaalt of de
# orchestrator na een aanval terugrolt (stopt+herstart de VM/CT).
# -----------------------------------------------------------------------------
@app.post("/targets/{target_id}/pentest_allowed")
def set_pentest_allowed(target_id: int, aan: str = Form(...), terug: str = Form("")):
    val = aan.strip().lower() in ("1", "true", "ja", "aan")
    if not _doel_bestaat(target_id):
        return RedirectResponse(_terug(terug, "pentest=fout:onbekend doel"), status_code=303)
    # Alleen op een wegwerp-doel aan te zetten; fail-safe.
    if val:
        # O1: op een productie-doel veranderde er niets, maar de melding zei toch
        # "pentest=aan". Bij een aanvalstoestemming moet de melding kloppen.
        if not db.execute(
            "UPDATE targets SET pentest_allowed = TRUE WHERE id = %s AND doeltype = 'wegwerp' "
            "RETURNING id", (target_id,),
        ):
            return RedirectResponse(_terug(terug, "pentest=fout:enkel op een wegwerp-doel"),
                                    status_code=303)
    else:
        db.execute("UPDATE targets SET pentest_allowed = FALSE WHERE id = %s", (target_id,))
    return RedirectResponse(_terug(terug, f"pentest={'aan' if val else 'uit'}"), status_code=303)


# In of uit scope zetten van één doel, zonder de andere velden te raken. Dit is enkel de
# keuze per doel: de harde scope-poort (subnetten, nooit-aanraken) en de actieve opdracht
# beslissen daarna nog altijd zelf. Een adres op de nooit-aanraken-lijst en een
# gearchiveerd doel kunnen hier niet in scope.
@app.post("/targets/{target_id}/in_scope")
def set_in_scope(target_id: int, aan: str = Form(...), terug: str = Form("")):
    val = aan.strip().lower() in ("1", "true", "ja", "aan")
    rij = db.query("SELECT host(ip) AS ip, gearchiveerd FROM targets WHERE id = %s", (target_id,))
    fout = ("onbekend doel" if not rij else
            "het doel is gearchiveerd" if val and rij[0]["gearchiveerd"] else
            "het adres staat op de nooit-aanraken-lijst" if val and scope.in_nooit_aanraken(rij[0]["ip"]) else "")
    if fout:
        return RedirectResponse(_terug(terug, f"scope=fout:{fout}"), status_code=303)
    db.execute("UPDATE targets SET in_scope = %s WHERE id = %s", (val, target_id))
    return RedirectResponse(_terug(terug, f"scope={'aan' if val else 'uit'}"), status_code=303)


# U2: een mislukte rollback als nagekeken markeren. WAAROM een aparte knop: zolang
# rollback_fout gezet is, weigert de runner elke destructieve run op het doel. Enkel
# een mens kan zien of het doel terug in orde is (met de hand teruggerold, opnieuw
# gekloond). De oude foutreden gaat mee in het actielogboek.
@app.post("/targets/{target_id}/rollback_nagekeken")
def rollback_nagekeken(request: Request, target_id: int, terug: str = Form("")):
    rij = db.execute(
        """UPDATE targets t SET rollback_fout = NULL, rollback_fout_snap = NULL, rollback_fout_at = NULL
           FROM (SELECT id, rollback_fout AS oud FROM targets WHERE id = %s FOR UPDATE) v
           WHERE t.id = v.id AND v.oud IS NOT NULL RETURNING v.oud, host(t.ip) AS ip""",
        (target_id,))
    if not rij:
        return RedirectResponse(_terug(terug, "rollbacknagekeken=fout:geen mislukte rollback op dit doel"),
                                status_code=303)
    actielog.log_actie("doel.rollback_nagekeken", actor=auth.actor(request), doel=rij["ip"],
                       target_id=target_id, resultaat=str(rij["oud"])[:300])
    return RedirectResponse(_terug(terug, "rollbacknagekeken=ok"), status_code=303)


@app.post("/targets/{target_id}/rollback_allowed")
def set_rollback_allowed(target_id: int, aan: str = Form(...), terug: str = Form("")):
    val = aan.strip().lower() in ("1", "true", "ja", "aan")
    if not _doel_bestaat(target_id):
        return RedirectResponse(_terug(terug, "rollback=fout:onbekend doel"), status_code=303)
    db.execute("UPDATE targets SET rollback_allowed = %s WHERE id = %s", (val, target_id))
    return RedirectResponse(_terug(terug, f"rollback={'aan' if val else 'uit'}"), status_code=303)


# -----------------------------------------------------------------------------
# ClusterForge-inventaris syncen: doelen + doeltype uit de CF-cluster-topologie
# halen (kloon -> wegwerp, node -> productie, fail-safe). Zet NOOIT in_scope op
# TRUE — dat blijft jouw handmatige keuze. Doet niets als de sync uit staat
# (CLUSTERFORGE_INVENTORY_URL leeg). Zie integratie-ontwerp.md.
# -----------------------------------------------------------------------------
@app.post("/clusterforge/sync")
def clusterforge_sync():
    if not clusterforge.inventory_enabled():
        return RedirectResponse("/?cf_sync=uit", status_code=303)
    res = clusterforge.sync_targets_vanuit_cf()
    if not res.get("ok"):
        return RedirectResponse(_terug("", f"cf_sync=fout:{res.get('fout', 'onbekend')}"), status_code=303)
    samenvatting = (f"{res['opgehaald']} opgehaald, {res['nieuw']} nieuw, "
                    f"{res['bijgewerkt']} bijgewerkt ({res['wegwerp']} wegwerp / {res['productie']} productie)")
    return RedirectResponse(_terug("", f"cf_sync={samenvatting}"), status_code=303)


# -----------------------------------------------------------------------------
# Een aanval starten. De hele pijplijn (scope-poort -> snapshot-poort -> aanval ->
# findings parsen -> ClusterForge -> rollback -> hertest-vergelijking) zit nu in
# runner.execute_run, zodat de web-UI, de autonome scheduler en de hertest-lus
# exact dezelfde, veilige weg volgen. Deze handler is enkel nog de web-schil.
# -----------------------------------------------------------------------------
@app.post("/run")
def start_run(target_id: int = Form(...), exploit_id: str = Form(...), terug: str = Form("")):
    # Op de achtergrond: de browser gaat naar de runpagina zodra de run bestaat.
    taak = achtergrond.start(f"run:{target_id}:{exploit_id}",
                             lambda: runner.run_by_ids(target_id, exploit_id), tot_run=True)
    if taak is None:
        return RedirectResponse(_terug(terug, "run=bezig"), status_code=303)
    if taak.run_id:
        return RedirectResponse(f"/runs/{taak.run_id}", status_code=303)
    if not taak.klaar:
        return RedirectResponse(_terug(terug, "run=gestart"), status_code=303)
    res = taak.uitkomst
    if res.get("run_id"):
        return RedirectResponse(f"/runs/{res['run_id']}", status_code=303)
    # Geblokkeerd of fout: terug naar het dashboard met een reden in de URL.
    reden = res.get("fout") or res.get("reden") or "mislukt"
    return RedirectResponse(_terug(terug, f"fout={reden}"), status_code=303)


# -----------------------------------------------------------------------------
# Patch->hertest: de betrokken aanvallen opnieuw draaien op een doel en de status
# terugschrijven (verdwenen bevinding = opgelost). Draait via dezelfde poorten.
# -----------------------------------------------------------------------------
@app.post("/hertest")
def start_hertest(target_id: int = Form(...)):
    # O2: de uitkomst tonen. Vroeger altijd "Hertest klaar", ook bij een onbekend
    # doel of als elke check overgeslagen werd (kill-switch, buiten het venster).
    taak = achtergrond.start(f"hertest:{target_id}", lambda: hertest.hertest_target(target_id))
    if taak is None or not taak.klaar:
        return RedirectResponse(f"/?hertest={'gestart' if taak else 'bezig'}", status_code=303)
    res = taak.uitkomst
    if res.get("status") == "fout":
        return RedirectResponse("/?" + urlencode({"hertest": f"fout:{res.get('fout', 'onbekend')}"}),
                                status_code=303)
    runs = res.get("hertest_runs") or []
    gedraaid = sum(1 for r in runs if r.get("status") != "overgeslagen")
    # T2: per overgeslagen check de reden, als vaste code (geen vrije tekst in de URL).
    tellers: dict[str, int] = {}
    for r in runs:
        if r.get("status") == "overgeslagen":
            c = r.get("reden_code") if r.get("reden_code") in _HERTEST_REDENEN else "anders"
            tellers[c] = tellers.get(c, 0) + 1
    samenvatting = f"klaar:{gedraaid}|{len(runs) - gedraaid}|{len(res.get('opgeloste_findings') or [])}"
    if tellers:
        samenvatting += "|" + ",".join(f"{c}={n}" for c, n in sorted(tellers.items()))
    return RedirectResponse("/?" + urlencode({"hertest": samenvatting}), status_code=303)


# -----------------------------------------------------------------------------
# Rapport per opdracht (HTML of PDF, NL of EN).
# WAT:   GET /opdrachten/{id}/rapport?taal=nl|en&formaat=html|pdf. HTML toont in
#        de browser (met taal- en PDF-knop); PDF komt als download.
# WAAROM GET: een rapport maken is puur lezen, het verandert niets en start geen
#        aanval, dus het mag een gewone link zijn (te bookmarken, te delen).
# -----------------------------------------------------------------------------
def _rapport_opdrachten() -> list[dict]:
    """Opdrachten voor de rapportknoppen op het dashboard. Nooit-fataal: een fout
    hier mag het dashboard niet breken, dan tonen we gewoon geen knoppen."""
    try:
        return rapport.lijst_opdrachten()
    except Exception as e:
        _log.warning("opdrachten voor rapport niet leesbaar: %s", e)
        return []


@app.get("/opdrachten/{opdracht_id}/rapport")
def opdracht_rapport(request: Request, opdracht_id: int, taal: str = "", formaat: str = "html",
                     direct: int = 0):
    # Webcheck 20-12 point 5: without ?taal= the report follows the visitor's UI
    # language (it was always Dutch, also for someone using the app in English).
    taal = taal if taal in ("nl", "en") else (i18n.taal_van(request) if i18n.taal_van(request) in ("nl", "en")
                                              else "nl")
    formaat = formaat if formaat in ("html", "pdf") else "html"
    # Een PDF wordt in de achtergrond gemaakt; je krijgt een wachtpagina.
    # direct=1 houdt het oude gedrag (PDF in dezelfde request) voor scripts.
    if formaat == "pdf" and not direct:
        try:
            rapport.laad_opdracht(opdracht_id)          # onbekende opdracht: meteen 404
            job = rapportjob.start(opdracht_id, taal, door=auth.actor(request))
        except rapport.RapportFout as e:
            return _fout_html(request, "Rapport niet beschikbaar: {reden}", 404, reden=str(e))
        except rapportjob.RapportJobFout as e:
            return _fout_html(request, "{reden}", 429, reden=str(e))
        return RedirectResponse(f"/rapporten/{job['id']}", status_code=303)
    try:
        inhoud, naam = rapport.genereer(opdracht_id, taal, formaat)
    except rapport.RapportFout as e:
        # Onbekende opdracht of geen PDF-motor: duidelijke melding i.p.v. een 500.
        code = 404 if "bestaat niet" in str(e) or "enkel opdracht 0" in str(e) else 503
        return _fout_html(request, "Rapport niet beschikbaar: {reden}", code, reden=str(e))
    # Ook het bekijken (HTML) en de directe PDF (direct=1) komen in het
    # actielogboek, net als de PDF uit de wachtrij. WAAROM: het rapport bevat alle
    # bevindingen van een klant; een GET logt de middleware niet. Niet-streng: een
    # logfout houdt het rapport niet tegen (zelfde keuze als bij de andere downloads).
    try:
        actielog.log_actie("rapport.download" if formaat == "pdf" else "rapport.bekeken",
                           actor=auth.actor(request), doel=f"opdracht {opdracht_id}",
                           resultaat=f"{formaat.upper()} {taal}", details={"opdracht_id": opdracht_id})
    except Exception as e:
        _log.warning("rapport niet gelogd: %s", e)
    if formaat == "pdf":
        return Response(inhoud, media_type="application/pdf",
                        headers=webbeveiliging.bijlage(naam))
    return HTMLResponse(inhoud)


@app.get("/rapporten/{job_id}", response_class=HTMLResponse)
def rapport_job(request: Request, job_id: str):
    """Wachtpagina van een rapport-PDF (ververst zichzelf)."""
    job = rapportjob.status(job_id)
    if not job:
        return _fout_html(request, "Onbekend of verlopen rapport. Start het opnieuw vanaf de opdracht.", 404)
    import time as _time
    return TEMPLATES.TemplateResponse(request, "rapportjob.html", {
        "job": job, "bewaar_uur": rapportjob.BEWAAR_UUR,
        "voor_jou": rapportjob.voor(job_id),
        "bezig_sec": int(_time.time() - job["gestart"]) if job.get("gestart") else 0,
    })


@app.get("/rapporten/{job_id}/download")
def rapport_job_download(request: Request, job_id: str):
    """De klare PDF. Het downloaden komt in het actielogboek (niet-streng),
    net als de export: wie nam wanneer welk klantrapport mee."""
    p = rapportjob.pad(job_id)
    job = rapportjob.status(job_id)
    if not p or not job:
        return _fout_html(request, "Rapport niet (meer) beschikbaar.", 404)
    try:
        actielog.log_actie("rapport.download", actor=auth.actor(request),
                           doel=f"opdracht {job['opdracht_id']}", resultaat=f"PDF {job['taal']}",
                           details={"opdracht_id": job["opdracht_id"]})
    except Exception as e:  # nooit de download tegenhouden op een logfout
        _log.warning("rapport-download niet gelogd: %s", e)
    return Response(p.read_bytes(), media_type="application/pdf",
                    headers=webbeveiliging.bijlage(job["naam"]))


# -----------------------------------------------------------------------------
# Export van de bevindingen van een opdracht: CSV of JSON, met dezelfde
# redactie als het rapport. Het downloaden komt in het actielogboek (niet-streng).
# -----------------------------------------------------------------------------
@app.get("/opdrachten/{opdracht_id}/bevindingen.{formaat}")
def opdracht_export(request: Request, opdracht_id: int, formaat: str, taal: str = ""):
    if formaat not in ("csv", "json"):
        return _fout_html(request, "Formaat moet csv of json zijn.", 404)
    # Zonder keuze in de link: de taal van het scherm, zoals het rapport.
    taal = taal if taal in ("nl", "en") else ("nl" if i18n.taal_van(request) == "nl" else "en")
    try:
        opdracht, rijen = export.items(opdracht_id, taal)
    except rapport.RapportFout as e:
        return _fout_html(request, "Export niet beschikbaar: {reden}", 404, reden=str(e))
    try:
        actielog.log_actie("export.bevindingen", actor=auth.actor(request),
                           doel=f"opdracht {opdracht_id}", resultaat=f"{len(rijen)} bevindingen, {formaat}",
                           details={"opdracht_id": opdracht_id})
    except Exception as e:  # nooit de download tegenhouden op een logfout
        _log.warning("export niet gelogd: %s", e)
    veilig = "".join(c if c.isalnum() or c in "-_" else "-" for c in opdracht["naam"]).strip("-")
    naam = f"bevindingen-{veilig or opdracht_id}.{formaat}"
    if formaat == "csv":
        return Response(export.naar_csv(rijen), media_type="text/csv; charset=utf-8",
                        headers=webbeveiliging.bijlage(naam))
    return Response(export.naar_json(opdracht, rijen), media_type="application/json",
                    headers=webbeveiliging.bijlage(naam))


# -----------------------------------------------------------------------------
# Handmatige bevinding-triage: een mens zet de status van een open bevinding
# (bv. 'Vals positief', 'Geaccepteerd risico', 'In behandeling') of heropent een
# afgesloten bevinding. De keuze wordt gelogd in finding_events (audit-trail).
# WAAROM: tot nu toe kon een bevinding alleen automatisch sluiten (hertest ->
# 'Opgelost'); een vals-positief of bewust aanvaard risico was niet weg te zetten.
# PUUR ADMINISTRATIEF: deze route raakt geen enkele aanval- of veiligheidspoort aan
# (scope/doeltype/toestemming/snapshot blijven volledig in runner.py). De lijst van
# toegestane statussen is een whitelist in findings.zet_status (fail-safe); 'Opgelost'
# kan hier bewust NIET, dat blijft gereserveerd voor een door-hertest-bevestigde fix.
# -----------------------------------------------------------------------------
@app.post("/findings/{finding_id}/status")
def set_finding_status(request: Request, finding_id: str, status: str = Form(...),
                       notitie: str = Form(""), terug: str = Form(""),
                       risico_tot: str = Form("")):
    # 'door' = de ingelogde gebruiker ('ui:alice'), zodat het audit-log toont WIE
    # een bevinding afhandelde. Zonder login blijft het 'ui' zoals voorheen.
    # risico_tot: enkel gebruikt bij 'Geaccepteerd risico'.
    if _vreemde_finding_id(finding_id):
        return RedirectResponse(_terug(terug, "triage=fout:onbekende bevinding"), status_code=303)
    res = findings_mod.zet_status(finding_id, status, notitie, door=auth.actor(request),
                                  risico_tot=risico_tot)
    if not res.get("ok"):
        return RedirectResponse(_terug(terug, f"triage=fout:{res.get('fout', 'onbekend')}"),
                                status_code=303)
    vlag = res["nieuw_status"] + ("|afsluitend" if res.get("afsluitend") else "")
    return RedirectResponse(_terug(terug, f"triage={vlag}"), status_code=303)


# -----------------------------------------------------------------------------
# Bulk-triage op de doelpagina. Zelfde regels en audit als hierboven,
# per bevinding een eigen finding_events-regel (zie findings.zet_status_bulk). Enkel
# bevindingen van DIT doel; puur administratief, raakt geen aanvalpoort.
# -----------------------------------------------------------------------------
@app.post("/targets/{target_id}/bevindingen-bulk")
def set_findings_bulk(request: Request, target_id: int, ids: list[str] = Form([]),
                      status: str = Form(...), notitie: str = Form(""),
                      risico_tot: str = Form("")):
    ids = [i for i in ids if not _vreemde_finding_id(i)] or (["?"] if ids else [])
    res = findings_mod.zet_status_bulk(ids, status, notitie, door=auth.actor(request),
                                       risico_tot=risico_tot, target_id=target_id)
    terug = f"/targets/{target_id}"
    if not res.get("ok"):
        return RedirectResponse(_terug(terug, f"triage=fout:{res.get('fout', 'onbekend')}"),
                                status_code=303)
    return RedirectResponse(_terug(
        terug, f"bulk={len(res['gewijzigd'])}|{len(res['overgeslagen'])}|{res['nieuw_status']}"),
        status_code=303)


# -----------------------------------------------------------------------------
# Bevindingen opvolgen: eigenaar + deadline zetten (of wissen met een leeg veld).
# PUUR ADMINISTRATIEF, net als de triage hierboven: raakt geen aanvalpoort aan.
# Elke echte wijziging komt in finding_events (soort 'opvolging').
# -----------------------------------------------------------------------------
@app.post("/findings/{finding_id}/opvolging")
def set_finding_opvolging(request: Request, finding_id: str, eigenaar: str = Form(""),
                          deadline: str = Form(""), terug: str = Form("")):
    # door = ingelogde Authentik-gebruiker ('ui:<naam>'), zodat finding_events toont WIE.
    if _vreemde_finding_id(finding_id):
        return RedirectResponse(_terug(terug, "opvolging=fout:onbekende bevinding"), status_code=303)
    res = findings_mod.zet_opvolging(finding_id, eigenaar, deadline, door=auth.actor(request))
    if not res.get("ok"):
        return RedirectResponse(_terug(terug, f"opvolging=fout:{res.get('fout', 'onbekend')}"),
                                status_code=303)
    return RedirectResponse(_terug(terug, f"opvolging={'ok' if res['gewijzigd'] else 'zelfde'}"),
                            status_code=303)


# -----------------------------------------------------------------------------
# Gerichte hertest: ENKEL de check van deze ene bevinding opnieuw draaien.
# Loopt via hertest.hertest_finding -> runner.execute_run, dus langs scope-,
# doeltype- (productie = enkel read-only), toestemming- en snapshot-poort; plus
# venster + kill-switch voor niet-read-only checks. Zoals /run: de pagina komt
# meteen terug met de uitkomst van een snelle check of een weigering; een langere
# check loopt op de achtergrond verder (backend/achtergrond.py).
# -----------------------------------------------------------------------------
# -----------------------------------------------------------------------------
# Ontdubbelen (backend/ontdubbel.py). PUUR ADMINISTRATIEF: niets wordt verwijderd,
# de dubbel krijgt status 'Dubbel' + verwijzing naar de hoofdbevinding, met audit-
# regel in finding_events op allebei (en via de middleware in het actielogboek).
# -----------------------------------------------------------------------------
def _dubbel_groepen(target_id: int) -> list[dict]:
    """Nooit-fataal: zonder kolom dubbel_van (schema niet herladen) geen paneel."""
    try:
        return ontdubbel.groepen(target_id)
    except Exception as e:
        _log.warning("dubbel-groepen voor doel %s niet leesbaar: %s", target_id, e)
        return []


@app.post("/findings/{finding_id}/dubbel")
def markeer_dubbel(request: Request, finding_id: str, hoofd_id: str = Form(...),
                   notitie: str = Form(""), terug: str = Form("")):
    if _vreemde_finding_id(finding_id) or _vreemde_finding_id(hoofd_id):
        return RedirectResponse(_terug(terug, "dubbel=fout:onbekende bevinding"), status_code=303)
    res = ontdubbel.markeer(finding_id, hoofd_id.strip(), door=auth.actor(request), notitie=notitie)
    melding = "ok" if res.get("ok") else f"fout:{res.get('fout', 'onbekend')}"
    return RedirectResponse(_terug(terug, f"dubbel={melding}"), status_code=303)


# -----------------------------------------------------------------------------
# CF-patchstatus ophalen voor één doel (GET naar CF, resultaat bewaard).
# WAAROM een knop i.p.v. bij elke paginalading: de doelpagina mag niet hangen op CF,
# en zo zie je in de historiek wanneer wat geclaimd werd. Raakt geen aanvalpoort en
# zet geen bevinding op opgelost (dat doet enkel een hertest).
# -----------------------------------------------------------------------------
@app.post("/targets/{target_id}/cf-patchstatus")
def cf_patchstatus_ophalen(request: Request, target_id: int):
    try:
        res = cfpatch.haal_op(target_id, door=auth.actor(request))
    except Exception as e:
        _log.warning("CF-patchstatus ophalen mislukt voor doel %s: %s", target_id, e)
        res = {"ok": False, "status": "interne fout, zie de log"}
    if not res["ok"]:
        return RedirectResponse(f"/targets/{target_id}?" + urlencode({"cfpatch": f"fout:{res['status']}"[:300]}),
                                status_code=303)
    return RedirectResponse(f"/targets/{target_id}?cfpatch={res['aantal_gefixt']}", status_code=303)


@app.post("/targets/{target_id}/ontdubbel")
def ontdubbel_doel(request: Request, target_id: int):
    """Voegt enkel de IDENTIEKE dubbels van dit doel samen (oudste = hoofd)."""
    if not _doel_bestaat(target_id):
        return RedirectResponse("/?dubbel=fout:onbekend%20doel", status_code=303)
    n = ontdubbel.ontdubbel_identiek(target_id, door=auth.actor(request))
    return RedirectResponse(f"/targets/{target_id}?dubbel=ok:{n}", status_code=303)


@app.post("/findings/{finding_id}/hertest")
def hertest_een_finding(request: Request, finding_id: str, terug: str = Form("")):
    # door = ingelogde gebruiker; komt in finding_events én (via de middleware) in het actielogboek.
    if _vreemde_finding_id(finding_id):
        return RedirectResponse(_terug(terug, "hertest_f=fout:onbekende bevinding"), status_code=303)
    door = auth.actor(request)
    taak = achtergrond.start(f"bevinding:{finding_id}", lambda: hertest.hertest_finding(finding_id, door=door))
    if taak is None or not taak.klaar:
        return RedirectResponse(_terug(terug, f"hertest_f={'gestart' if taak else 'loopt al'}|{finding_id}"),
                                status_code=303)
    res = taak.uitkomst
    if not res.get("ok"):
        return RedirectResponse(_terug(terug, f"hertest_f=fout:{res.get('fout', 'onbekend')}"),
                                status_code=303)
    return RedirectResponse(_terug(terug, f"hertest_f={res['resultaat']}|{res.get('finding_id', finding_id)}"),
                            status_code=303)


# -----------------------------------------------------------------------------
# PT-04 (security review 21-12): één lopende aanval afbreken. De engine kijkt elke
# seconde of de run moet stoppen en stopt dan het commando IN de attacker-container;
# de runner legt de run vast als 'afgebroken' en doet de rollback zoals altijd.
# Beheerrecht: de middleware laat een POST enkel door voor beheerders.
# -----------------------------------------------------------------------------
@app.post("/runs/{run_id}/afbreken")
def run_afbreken(request: Request, run_id: int):
    # Enkel een run die nu loopt. WAAROM: de engine onthoudt het nummer; een verzoek voor
    # een nummer dat nog niet bestaat, zou later die run stoppen zodra hij start.
    rij = db.query("SELECT status FROM attack_runs WHERE id = %s", (run_id,)) if run_id < 2**31 else []
    if not rij:
        raise HTTPException(status_code=404, detail="Onbekende run")
    loopt = rij[0]["status"] == "bezig"
    if loopt:
        engine.breek_af(run_id)
    actielog.log_actie("run.afbreken", run_id=run_id, actor=auth.actor(request)[:100],
                       resultaat="gevraagd" if loopt else "geweigerd: run loopt niet")
    return RedirectResponse(f"/runs/{run_id}", status_code=303)


# -----------------------------------------------------------------------------
# De lokale AI (Ollama) de bevindingen van een run (opnieuw) laten beoordelen.
# Handig als Ollama tijdens de run even plat lag of je het oordeel wil verversen.
# -----------------------------------------------------------------------------
@app.post("/ai/beoordeel")
def ai_beoordeel(run_id: int = Form(...)):
    ai.beoordeel_run(run_id)
    return RedirectResponse(f"/runs/{run_id}", status_code=303)


# -----------------------------------------------------------------------------
# Alle nog-niet-beoordeelde (open) bevindingen alsnog door de AI laten beoordelen,
# ongeacht hun bron. Handig voor bevindingen die het pentesting-project rechtstreeks
# pushte, of als Ollama eerder plat lag.
# -----------------------------------------------------------------------------
@app.post("/ai/beoordeel-open")
def ai_beoordeel_open():
    # Asynchroon: start de sweep in de achtergrond en keer meteen terug. De
    # beoordeling kan minuten duren op het lokale model; de UI/curl mag daar niet
    # op blijven hangen. Voortgang is zichtbaar in de 'Open bevindingen'-lijst.
    res = ai.beoordeel_onbeoordeeld_async()
    vlag = "gestart" if res.get("gestart") else "bezig"
    return RedirectResponse(f"/?beoordeel={vlag}", status_code=303)


# -----------------------------------------------------------------------------
# Gepauzeerde/afgeremde automatische AI-sweep weer vrijgeven.
# WAAROM: na AI_SWEEP_MAX_FOUTEN mislukte sweeps op rij legt ai.py de automatische
# sweep stil (Ollama niet blijven hameren). De beheerder lost de oorzaak op (GPU, model-tag)
# en geeft hem hier weer vrij. Raakt geen aanval- of veiligheidspoort.
# -----------------------------------------------------------------------------
@app.post("/ai/sweep-hervat")
def ai_sweep_hervat():
    ai.hervat_sweep()
    return RedirectResponse("/?ai=hervat", status_code=303)


# -----------------------------------------------------------------------------
# De autonome cyclus NU handmatig starten (buiten het venster, op jouw knop).
# WAAROM buiten het venster toegestaan: dit is een bewuste, door de beheerder gestarte
# actie (geen autonome run), handig om de hele lus te testen zonder te wachten.
# -----------------------------------------------------------------------------
@app.post("/scheduler/run-now")
def scheduler_run_now():
    # Kill-switch heeft voorrang: ligt die aan, dan draaien we ook handmatig niets.
    if scheduler.killswitch_actief():
        return RedirectResponse("/?cyclus=killswitch", status_code=303)
    # Zonder in-scope wegwerp-doel in VLAN 250 staat de knop in de UI uit;
    # de route weigert dan ook, zodat een rechtstreekse POST (script, oude pagina)
    # niet toch een brede cyclus start. Gearchiveerde doelen tellen niet mee.
    doelen = db.query("SELECT ip, doeltype, in_scope FROM targets WHERE gearchiveerd IS NOT TRUE")
    if not _heeft_vlan250_doel(doelen):
        return RedirectResponse("/?cyclus=geen-vlan250", status_code=303)
    taak = achtergrond.start("cyclus", lambda: scheduler.run_cycle("handmatig"))
    if taak is not None and not taak.klaar:
        return RedirectResponse("/?cyclus=gestart", status_code=303)
    res = taak.uitkomst if taak else {"reden": scheduler.CYCLUS_BEZIG}
    # U5: een tweede klik terwijl er al een cyclus loopt, start niets.
    if (res or {}).get("reden") == scheduler.CYCLUS_BEZIG:
        return RedirectResponse("/?cyclus=bezig", status_code=303)
    return RedirectResponse("/?cyclus=klaar", status_code=303)


# -----------------------------------------------------------------------------
# Kill-switch: de autonome scheduler per direct stilleggen of weer vrijgeven.
# WAAROM een knop náást het bestand: het ./config-volume is read-only in de
# container, dus de UI zet de DB-vlag (scheduler_control). Het losse bestand-
# sentinel (SCHEDULER_KILLSWITCH_FILE) blijft het hands-on noodpad op de box en
# kan NIET via deze knop uit — dat bestand haal je zelf weg ('rm <pad>').
# -----------------------------------------------------------------------------
@app.post("/scheduler/killswitch")
def scheduler_killswitch(request: Request, aan: str = Form(...)):
    zet_aan = aan.strip().lower() in ("1", "true", "aan", "ja", "yes", "on")
    # Rollen: stilleggen mag iedereen die ingelogd is, VRIJGEVEN enkel een beheerder
    # (de middleware laat deze route bewust door voor alleen-lezen-gebruikers).
    if not zet_aan and not auth.mag_beheren_request(request):
        return RedirectResponse("/?fout=alleen een beheerder mag de kill-switch vrijgeven",
                                status_code=303)
    # door = ingelogde gebruiker: wie de STOP-knop indrukte of vrijgaf moet herleidbaar zijn.
    scheduler.set_killswitch(zet_aan, door=auth.actor(request))
    return RedirectResponse(f"/?killswitch={'aan' if zet_aan else 'uit'}", status_code=303)


@app.post("/scheduler/stop")
def scheduler_stop(request: Request):
    """Noodrem: zet de kill-switch AAN, nooit uit. WAAROM een eigen route: deze mag
    in elke login-stand zonder login (zie auth.STOP_PAD); stilleggen is altijd
    veilig. Vrijgeven blijft via /scheduler/killswitch (login + beheerrecht)."""
    scheduler.set_killswitch(True, door=auth.actor(request))
    return RedirectResponse("/?killswitch=aan", status_code=303)


# -----------------------------------------------------------------------------
# Verlaten orchestrator-snapshots nu handmatig opruimen (robuustheid-vangnet).
# -----------------------------------------------------------------------------
@app.post("/cleanup/snapshots")
def cleanup_snapshots():
    res = cleanup.ruim_verlaten_snapshots()
    return RedirectResponse(f"/?opgeruimd={res.get('verwijderd', 0)}", status_code=303)


# -----------------------------------------------------------------------------
# Proxmox-verbinding testen (read-only). Verandert NIETS op Proxmox: haalt enkel
# de versie en de VM-lijst van de node op, zodat je ziet of de token werkt en
# welke vm_id's beschikbaar zijn.
# -----------------------------------------------------------------------------
def _proxmox_token_leesbaar() -> bool:
    """Staat er een bruikbaar token? Alleen ja of nee, nooit de inhoud."""
    try:
        return bool(proxmox._token_secret())
    except proxmox.ProxmoxError:
        return False


@app.get("/proxmox/test")
def proxmox_test(request: Request, node: str = ""):
    # PT-01: deze GET gebruikt het bewaarde Proxmox-token en toont de VM-lijst van
    # de node. Dat is beheerinformatie: enkel voor beheerders, nooit voor een
    # alleen-lezen-account of een bezoeker zonder sessie.
    if not auth.mag_beheren_request(request):
        return JSONResponse({"ok": False, "fout": "alleen beheerders"}, status_code=403)
    node = node or config.PROXMOX_NODE
    try:
        versie = proxmox.test_connection()
        vms = []
        if node:
            # Een node uit de URL gaat nooit zelf in een API-pad: eerst de vorm (H10),
            # dan enkel een naam die Proxmox zelf als node van dit cluster noemt.
            proxmox._controleer_pad(node)
            bekend = next((n for n in proxmox.list_nodes() if n == node), "")
            if not bekend:
                return {"ok": False, "fout": "onbekende Proxmox-node"}
            vms = proxmox.list_vms(bekend)
        return {
            "ok": True,
            "proxmox_versie": versie,
            "node": node,
            "vms": [
                {"vmid": v.get("vmid"), "naam": v.get("name"),
                 "type": v.get("vm_type"), "status": v.get("status")}
                for v in vms
            ],
        }
    except proxmox.ProxmoxError as e:
        # In de browser een leesbare melding; scripts en curl krijgen JSON zoals altijd.
        if "text/html" in request.headers.get("accept", ""):
            if not config.PROXMOX_HOST or not _proxmox_token_leesbaar():
                return _fout_html(request, "Proxmox is nog niet ingesteld. Vul PROXMOX_HOST en het "
                                  "API-token in je instellingen in en probeer opnieuw.", 200, terug=True)
            return _fout_html(request, "Geen verbinding met Proxmox: {reden}", 200, terug=True, reden=e)
        return {"ok": False, "fout": str(e)}


# -----------------------------------------------------------------------------
# Eén doel bekijken: poort-status, fasen, ALLE bevindingen (met AI-score), runs,
# snapshot/rollback-historiek en CF-contact voor dit doel.
# WAAROM: het dashboard toont alles over alle doelen door elkaar; voor één doel
# moest je dat zelf bij elkaar zoeken. Puur lezen: deze pagina wijzigt niets
# (de bestaande toggle-formulieren posten naar de bestaande, beveiligde routes).
# -----------------------------------------------------------------------------
@app.get("/targets/{target_id}", response_class=HTMLResponse)
def view_target(request: Request, target_id: int):
    rows = db.query("SELECT * FROM targets WHERE id = %s", (target_id,))
    if not rows:
        return RedirectResponse("/", status_code=303)
    t = rows[0]
    # Alle bevindingen (ook gesloten), open eerst en dan op ernst — zo zie je ook
    # wat via hertest opgelost is of als vals positief gemarkeerd werd.
    bevindingen = db.query(
        """SELECT * FROM findings WHERE target_id = %s
           ORDER BY
             CASE WHEN status = ANY(%s) THEN 1 ELSE 0 END,
             CASE severity WHEN 'KRITIEK' THEN 0 WHEN 'HOOG' THEN 1
                           WHEN 'MIDDEL' THEN 2 WHEN 'LAAG' THEN 3 ELSE 4 END,
             updated_at DESC""",
        (target_id, list(findings_mod.GESLOTEN_STATUSSEN)),
    )
    # Termijn per open bevinding (gesloten krijgen er geen).
    sla.verrijk(bevindingen, datetime.now(_TZ).date(), findings_mod.GESLOTEN_STATUSSEN)
    runs = db.query(
        """SELECT r.id, r.status, r.ai_oordeel, r.score, r.is_hertest, r.started_at,
                  r.finished_at, r.command, r.snapshot_id, r.cf_run_id, r.afbreek_reden,
                  s.proxmox_snapname, s.rolled_back, s.opgeruimd_at,
                  e.naam AS exploit_naam, e.destructiveness
           FROM attack_runs r
           JOIN exploit_catalog e ON e.id = r.exploit_id
           LEFT JOIN snapshots s ON s.id = r.snapshot_id
           WHERE r.target_id = %s
           ORDER BY r.created_at DESC LIMIT 30""",
        (target_id,),
    )
    # CVE's van de gevonden versie + herstelvoorstel met prioriteit per
    # bevinding (lokale cache, geen internet; nooit-fataal).
    cve_per = cve.voor_bevindingen(bevindingen)
    # Tweetaligheid (16-12): het voorstel in de taal van de bezoeker (was altijd NL).
    # herstel kent nl/en; elke andere UI-taal krijgt Engels.
    hv_taal = "nl" if i18n.taal_van(request) == "nl" else "en"
    herstel_per = {f["id"]: {**herstel.voorstel(f, cve_per.get(f["id"]), hv_taal),
                             "cve": cve_per.get(f["id"])}
                   for f in bevindingen}
    fasen = {r["fase"]: r for r in db.query(
        "SELECT * FROM v_fase_dekking WHERE target_id = %s", (target_id,))}
    score = db.query("SELECT * FROM v_hardening_score WHERE target_id = %s", (target_id,))
    # Laatst opgehaalde CF-patchstatus, gekoppeld per bevinding.
    cf_patch = cfpatch.laatste(target_id)
    cf_per, cf_los = cfpatch.koppel(bevindingen, cf_patch)
    # CF-contact voor dit doel (nooit-fataal als de tabel nog ontbreekt).
    try:
        cf_log = db.query(
            "SELECT * FROM cf_sync_log WHERE target_id = %s ORDER BY created_at DESC LIMIT 10",
            (target_id,))
    except Exception:
        cf_log = []
    exploits = db.query("SELECT * FROM exploit_catalog WHERE enabled = TRUE ORDER BY categorie, naam")
    # Dekking zoals op het dashboard: noemer = wat op dit doel mag (productie: enkel
    # read-only), teller = exploits met minstens één geslaagde run. Score pas tonen
    # vanaf min(3, noemer), anders oogt een amper getest doel '100 = veilig'.
    mag = [e["id"] for e in exploits
           if (t.get("doeltype") or "productie") == "wegwerp" or e.get("destructiveness") == "read-only"]
    getest = db.query(
        """SELECT count(DISTINCT exploit_id) AS n FROM attack_runs
           WHERE target_id = %s AND status = 'geslaagd' AND exploit_id = ANY(%s)""",
        (target_id, mag))[0]["n"] if mag else 0
    dekking = {"getest": getest, "noemer": len(mag),
               "genoeg": bool(mag) and getest >= min(3, len(mag))}
    live = _live(target_id)
    return TEMPLATES.TemplateResponse(
        request, "target.html",
        {
            "request": request,
            "t": t,
            "poort": _poort_status(t),
            "venster_tekst": scheduler.venster_tekst(),
            "bevindingen": bevindingen,
            "herstel_per": herstel_per,
            "runs": runs,
            "fasen": fasen,
            "fase_namen": ["A-recon", "B-bevestigen", "C-uitbuiten"],
            "score": score[0] if score else None,
            "dekking": dekking,
            "snapshots": _snapshot_historiek(target_id, limiet=30),
            "cf_log": cf_log,
            "cf_patch": cf_patch,
            "cf_per": cf_per,
            "cf_los": cf_los,
            "heeft_cf_run": any(r.get("cf_run_id") for r in runs),
            # CVE-/EPSS-verrijking per gevonden versie (nooit-fataal: ontbreken de
            # tabellen nog, dan toont de pagina gewoon een lege sectie).
            "software": _software_cves(target_id),
            "cve_status": cve.status(),
            "exploits": exploits,
            # Handmatige triage: welke statussen mag een mens zetten, en de audit-
            # historiek per bevinding (wie/wat/wanneer/waarom) voor dit doel.
            "triage_statussen": findings_mod.TOEGESTANE_TRIAGE_STATUSSEN,
            "triage_afsluitend": findings_mod.AFSLUITENDE_STATUSSEN,
            "triage_hist": findings_mod.triage_historiek(target_id),
            # Ontdubbelen: groepen identieke / mogelijke dubbels voor dit doel.
            "dubbel_groepen": _dubbel_groepen(target_id),
            # Opvolgen: gesloten-lijst (grijze rijen), opvolgstatus-vertaling, reden-
            # verplichte statussen en 'vandaag' (Brussel) voor verlopen deadlines.
            "gesloten_statussen": findings_mod.GESLOTEN_STATUSSEN,
            "opvolgstatus": findings_mod.opvolgstatus,
            "reden_verplicht": findings_mod.REDEN_VERPLICHT,
            "vandaag": datetime.now(_TZ).date(),
            # Zolang er op dit doel een run loopt, ververst app.js het statusblok.
            "live": live,
            "live_actief": live["actief"],
            # Zelfde flash-melding als het dashboard (na een toggle/geblokkeerde run).
            "melding": _dashboard_melding(request),
        },
    )


def _software_cves(target_id: int, top: int = 10) -> list[dict]:
    """Verrijkte softwareversies (top-N CVE's per versie) voor de detailpagina en de
    API; bij een DB-fout (bv. schema nog niet bijgewerkt) een lege lijst i.p.v. een
    kapotte pagina."""
    try:
        return cve.voor_target(target_id, top=max(1, min(top, 500)))
    except Exception as e:
        _log.warning("CVE-overzicht voor doel %s niet geladen: %s", target_id, e)
        return []


# -----------------------------------------------------------------------------
# CVE-/EPSS-verrijking: JSON voor het rapport/andere tools + een 'nu verrijken'-knop.
# WAAROM de knop alleen de thread wekt: de ronde zelf respecteert de NVD-rate-limit
# en mag nooit in een web-request hangen. Raakt geen aanval- of veiligheidspoort.
# -----------------------------------------------------------------------------
@app.get("/api/targets/{target_id}/cves")
def api_target_cves(target_id: int, top: int = 50):
    return {"target_id": target_id, "software": _software_cves(target_id, top),
            "verrijking": cve.status()}


@app.post("/cve/verrijk")
def cve_verrijk(terug: str = Form("")):
    return RedirectResponse(_terug(terug, "cve=gestart" if cve.wek() else "cve=uit"),
                            status_code=303)


# -----------------------------------------------------------------------------
# "Wie ben ik": account, Authentik-groepen, rol en login-stand.
# -----------------------------------------------------------------------------
# Elke OIDC-sessie ongeldig maken (bv. na het weghalen van iemand uit een
# Authentik-groep: diens cookie bleef anders tot AUTH_SESSION_MAX_UUR geldig). Enkel
# een beheerder: de middleware weigert deze POST voor alleen-lezen (niet in
# auth._ALLEEN_LEZEN_TOEGELATEN). Ook je eigen sessie vervalt: daarna opnieuw inloggen.
@app.post("/auth/sessies-intrekken")
def sessies_intrekken(request: Request):
    if not config.AUTH_ENABLED or auth.vergrendeld():
        return RedirectResponse("/ik?ingetrokken=nvt", status_code=303)
    lokaal = (auth.huidige_gebruiker(request) or {}).get("via") == "lokaal"
    auth.trek_sessies_in(auth.actor(request))
    request.session.clear()
    # V6: een lokaal account logt opnieuw lokaal in, niet via Authentik.
    return RedirectResponse(("/auth/aanmelden" if lokaal else "/auth/login") + "?next=/ik", status_code=303)


@app.get("/ik", response_class=HTMLResponse)
def wie_ben_ik(request: Request):
    info = auth.wie_ben_ik(request)
    # Tijden in de ingestelde tijdzone (zelfde filter als de rest van de UI).
    for veld in ("login_ts", "verloopt_ts"):
        if info[veld]:
            info[veld] = datetime.fromtimestamp(float(info[veld]), tz=timezone.utc)
    return TEMPLATES.TemplateResponse(request, "ik.html", {"request": request, "ik": info,
                                                  "max_uur": config.AUTH_SESSION_MAX_UUR})


# -----------------------------------------------------------------------------
# Alle runs, gepagineerd en filterbaar
# -----------------------------------------------------------------------------
# WAAROM: het dashboard toont enkel de laatste 25 runs en de doelpagina de laatste
# 30. Oudere runs waren enkel bereikbaar als je het run-nummer al kende. Deze pagina
# bladert door alles, per RUNS_PER_PAGINA, met filter op status en doel. Enkel lezen.
RUNS_PER_PAGINA = 50
RUN_STATUSSEN = ("gepland", "bezig", "geslaagd", "mislukt", "geblokkeerd", "afgebroken")


@app.get("/runs", response_class=HTMLResponse)
def runs_lijst(request: Request, pagina: str = "1", status: str = "", doel: str = ""):
    # Filters enkel uit een vaste lijst / als getal: nooit vrije tekst in de SQL.
    # WAAROM str i.p.v. int: het filterformulier stuurt 'doel=' (leeg) voor "alle";
    # een int-parameter gaf dan een 422 i.p.v. gewoon alle runs.
    status = status if status in RUN_STATUSSEN else ""
    doel = int(doel) if doel.isdigit() else None
    pagina = max(1, min(int(pagina) if pagina.isdigit() else 1, 100000))
    voorwaarden, params = [], []
    if status:
        voorwaarden.append("r.status = %s")
        params.append(status)
    if doel is not None:
        voorwaarden.append("r.target_id = %s")
        params.append(doel)
    waar = ("WHERE " + " AND ".join(voorwaarden)) if voorwaarden else ""
    totaal = db.query(f"SELECT count(*) AS n FROM attack_runs r {waar}", tuple(params))[0]["n"]
    paginas = max(1, -(-totaal // RUNS_PER_PAGINA))
    pagina = min(pagina, paginas)
    # ORDER BY created_at, id: id als tiebreak zodat de volgorde stabiel is over
    # pagina's heen (twee runs in dezelfde microseconde springen anders heen en weer).
    # De index idx_runs_tijd (schema.sql) maakt dit goedkoop, ook bij duizenden runs.
    runs = db.query(
        f"""SELECT r.id, r.status, r.ai_oordeel, r.score, r.is_hertest, r.started_at,
                   r.finished_at, r.snapshot_id, r.afbreek_reden, r.target_id,
                   s.proxmox_snapname, s.rolled_back, s.opgeruimd_at,
                   t.ip, t.hostname, e.naam AS exploit_naam
            FROM attack_runs r
            JOIN targets t ON t.id = r.target_id
            JOIN exploit_catalog e ON e.id = r.exploit_id
            LEFT JOIN snapshots s ON s.id = r.snapshot_id
            {waar}
            ORDER BY r.created_at DESC, r.id DESC
            LIMIT %s OFFSET %s""",
        tuple(params) + (RUNS_PER_PAGINA, (pagina - 1) * RUNS_PER_PAGINA),
    )
    doelen = db.query("SELECT id, ip, hostname FROM targets ORDER BY ip")
    return TEMPLATES.TemplateResponse(request, "runs.html", {
        "request": request, "runs": runs, "pagina": pagina, "paginas": paginas,
        "totaal": totaal, "status": status, "doel": doel, "doelen": doelen,
        "statussen": RUN_STATUSSEN,
    })


# Hoeveel ruwe output de runpagina hooguit toont (het einde van het
# bestand, daar staan de resultaten). WAAROM: een sqlmap- of nikto-log kan tientallen
# MB worden; die in één HTML-pagina gieten legt de browser en de worker plat.
RUWE_OUTPUT_MAX = 2_000_000


def _lees_ruwe_output(pad: str | None, taal: str | None = None) -> str:
    """Ruwe output van een run voor de runpagina, veilig gelezen.
    WAT:   enkel een .log/.xml die rechtstreeks in RESULTS_DIR staat (na het oplossen
           van symlinks); anders een melding i.p.v. de inhoud. Groter dan
           RUWE_OUTPUT_MAX: enkel het laatste stuk, met een melding bovenaan.
    WAAROM: het pad komt uit de DB. Een verkeerd of gemanipuleerd pad mag van deze
           pagina geen bestandslezer maken (bv. een toestemmingsdocument onder
           RESULTS_DIR/opdrachten/ of /etc/...). De engine schrijft altijd
           RESULTS_DIR/<naam>.log|.xml, dus echte runs merken hier niets van."""
    if not pad:
        return ""
    basis = os.path.realpath(config.RESULTS_DIR)
    echt = os.path.realpath(pad)
    if os.path.dirname(echt) != basis or os.path.splitext(echt)[1] not in (".log", ".xml"):
        return i18n.sjabloon("(ruwe output niet getoond: het pad ligt niet in de resultatenmap)", taal)
    try:
        grootte = os.path.getsize(echt)
        with open(echt, "rb") as f:
            if grootte > RUWE_OUTPUT_MAX:
                f.seek(grootte - RUWE_OUTPUT_MAX)
            inhoud = f.read(RUWE_OUTPUT_MAX).decode("utf-8", errors="replace")
    except OSError:
        return i18n.sjabloon("(logbestand niet (meer) gevonden; ruwe output ouder dan {v0} dagen "
                             "wordt opgeruimd, de bevindingen staan in de DB)", taal,
                             v0=config.RESULTS_BEWAAR_DAGEN)
    if grootte > RUWE_OUTPUT_MAX:
        return i18n.sjabloon("(ingekort: enkel de laatste {v0} MB van {v1} MB)\n", taal,
                             v0=RUWE_OUTPUT_MAX // 1_000_000, v1=f"{grootte / 1_000_000:.1f}") + inhoud
    return inhoud


# -----------------------------------------------------------------------------
# Eén run bekijken (ruwe output)
# -----------------------------------------------------------------------------
def _toon_geredigeerd(tekst, taal: str | None = None):
    """Ruwe output of commando van een run, klaar om te TONEN zonder gevonden geheimen.
    WAT:   dezelfde redactie als het bewijs in de DB (findings._redigeer_secrets:
           'user:pass - Valid credentials', SNMP-community, password=..., tokens, onze
           eigen secrets). In XML staan regeleindes als '&#xa;'; die worden eerst echte
           regeleindes, anders mist de regel-gebaseerde redactie ze (snmp-brute).
    WAAROM: hydra/nmap-brute schrijven gevonden wachtwoorden letterlijk in hun output.
           De runpagina is na login voor elke gebruiker zichtbaar, wordt geprint en
           gedeeld. Het bestand op schijf blijft de onbewerkte bron (bewaartermijn
           RESULTS_BEWAAR_DAGEN); enkel de weergave verandert.
    Faalt de redactie, dan tonen we niets i.p.v. de ruwe tekst."""
    if not tekst:
        return tekst
    try:
        return findings_mod._redigeer_secrets(str(tekst).replace("&#xa;", "\n").replace("&#10;", "\n"))
    except Exception as e:
        _log.warning("runpagina: redactie mislukt (%s) -> output verborgen", type(e).__name__)
        return i18n.sjabloon("(output verborgen: redactie mislukt)", taal)


@app.get("/runs/{run_id}", response_class=HTMLResponse)
def view_run(request: Request, run_id: int):
    rows = db.query(
        """SELECT r.*, t.ip, t.hostname, e.naam AS exploit_naam
           FROM attack_runs r
           JOIN targets t ON t.id = r.target_id
           JOIN exploit_catalog e ON e.id = r.exploit_id
           WHERE r.id = %s""",
        (run_id,),
    )
    if not rows:
        return RedirectResponse("/", status_code=303)
    run = dict(rows[0])
    # Geredigeerd TONEN (het bestand zelf blijft ongewijzigd).
    ui_taal = i18n.taal_van(request)
    output = _toon_geredigeerd(_lees_ruwe_output(run.get("raw_output_path"), ui_taal), ui_taal)
    run["command"] = _toon_geredigeerd(run.get("command"), ui_taal)
    # De bevindingen die in deze run voor het laatst gezien zijn (tracker-context).
    run_findings = db.query(
        "SELECT * FROM findings WHERE last_seen_run = %s ORDER BY severity, title",
        (run_id,),
    )
    # Verschil t.o.v. vóór deze run (nieuw/weg/erger) + of er een ntfy-melding ging.
    # Niet-fataal: bestaat run_diffs nog niet (schema niet herladen), dan geen blok.
    try:
        diff_rij = db.query("SELECT * FROM run_diffs WHERE run_id = %s", (run_id,))
    except Exception:
        diff_rij = []
    # Vorige geslaagde run van dezelfde aanval op hetzelfde doel: link "vergelijk".
    vorige = db.query("""SELECT id FROM attack_runs WHERE target_id = %s AND exploit_id = %s
                         AND status = 'geslaagd' AND created_at < %s
                         ORDER BY created_at DESC LIMIT 1""",
                      (run["target_id"], run["exploit_id"], run["created_at"]))
    return TEMPLATES.TemplateResponse(
        request, "run.html",
        {"request": request, "run": run, "output": output, "run_findings": run_findings,
         "run_diff": diff_rij[0] if diff_rij else None,
         "vorige_run": vorige[0]["id"] if vorige else None},
    )


# -----------------------------------------------------------------------------
# Vergelijking: twee runs van hetzelfde doel, of een doel op twee
# data. Enkel lezen. Een foute invoer geeft een melding, nooit een 500.
# -----------------------------------------------------------------------------
def _datum(waarde: str, standaard):
    from datetime import date as _date
    try:
        return _date.fromisoformat((waarde or "").strip())
    except ValueError:
        return standaard


@app.get("/vergelijk", response_class=HTMLResponse)
def vergelijk_runs_pagina(request: Request, a: str = "", b: str = ""):
    # P2: a en b als tekst, zelf gecontroleerd. WAAROM: met `int` gaf een ontbrekend
    # of fout nummer (a=abc) een kale JSON-fout (422) i.p.v. een leesbare pagina.
    def _nr(t: str) -> int | None:
        t = t.strip()
        return int(t) if t.isascii() and t.isdigit() and len(t) <= 18 else None
    try:
        if _nr(a) is None or _nr(b) is None:
            raise ValueError("kies twee runs (twee nummers)")
        res = vergelijk.vergelijk_runs(_nr(a), _nr(b))
    except ValueError as e:
        return _fout_html(request, "Vergelijken lukt niet: {reden}", 400, reden=str(e), terug=True)
    doel = db.query("SELECT * FROM targets WHERE id = %s", (res["a"]["target_id"],))[0]
    return _vergelijk_render(request, doel, res, "runs")


@app.get("/targets/{target_id}/vergelijk", response_class=HTMLResponse)
def vergelijk_doel_pagina(request: Request, target_id: int, van: str = "", tot: str = ""):
    rows = db.query("SELECT * FROM targets WHERE id = %s", (target_id,))
    if not rows:
        return RedirectResponse("/", status_code=303)
    vandaag = datetime.now(tijdzone.ZONE).date()
    d_van = _datum(van, vandaag - timedelta(days=30))
    d_tot = _datum(tot, vandaag)
    res = vergelijk.vergelijk_doel(target_id, d_van, d_tot)
    return _vergelijk_render(request, rows[0], res, "data")


def _vergelijk_render(request, doel, res, modus):
    vandaag = datetime.now(tijdzone.ZONE).date()
    return TEMPLATES.TemplateResponse(request, "vergelijk.html", {
        "request": request, "doel": doel, "res": res, "modus": modus,
        "standaard_van": (res.get("van") or vandaag - timedelta(days=30)).isoformat(),
        "standaard_tot": (res.get("tot") or vandaag).isoformat(),
    })


# -----------------------------------------------------------------------------
# Wekelijkse hardening-samenvatting. GET = bekijken (laatste of
# ?week=YYYY-MM-DD); POST = nu (her)berekenen zonder melding (enkel lezen + één rij).
# -----------------------------------------------------------------------------
@app.get("/samenvatting", response_class=HTMLResponse)
def samenvatting_pagina(request: Request, week: str = ""):
    weken = db.query("SELECT week_start, gemeld, melding_info FROM weekoverzichten ORDER BY week_start DESC LIMIT 26")
    gekozen = None
    if weken:
        ws = _datum(week, weken[0]["week_start"])
        rij = db.query("SELECT * FROM weekoverzichten WHERE week_start = %s", (ws,))
        gekozen = rij[0] if rij else None
    return TEMPLATES.TemplateResponse(request, "samenvatting.html", {
        "request": request, "weken": weken, "gekozen": gekozen,
        "dag": ["maandag", "dinsdag", "woensdag", "donderdag", "vrijdag", "zaterdag", "zondag"][config.WEEKOVERZICHT_DAG],
        "uur": config.WEEKOVERZICHT_UUR, "aan": config.WEEKOVERZICHT_ENABLED,
    })


# -----------------------------------------------------------------------------
# Instellingenblok "Meldingen (ntfy)" (handleiding ntfy 8/12/2026, regel 6)
# -----------------------------------------------------------------------------
# WAT:   toont URL, topic, token (enkel OF er een is en waar het vandaan komt),
#        minimale prioriteit en klik-URL, plus een knop "Testmelding sturen".
# WAAROM alleen tonen: config/ is read-only gemount en secrets staan in 600-
#        bestanden, nooit in de DB; wijzigen gebeurt in config.env / config/ntfy_token.
# De POST valt onder de gewone rolregel (enkel beheer) en het actielogboek.
@app.get("/instellingen/meldingen", response_class=HTMLResponse)
def meldingen_pagina(request: Request, test: str = "", info: str = ""):
    return TEMPLATES.TemplateResponse(request, "meldingen.html", {
        "request": request, "s": ntfy.status(), "test": test, "info": info[:200],
        # Centraal meldsysteem: open problemen (vaste probleem-ID) + recent opgelost.
        "problemen": meldproblemen.overzicht()})


@app.post("/instellingen/meldingen/test")
def meldingen_test():
    res = ntfy.testmelding()
    # Het resultaat via de URL terug (geen token of URL erin: testmelding() geeft
    # enkel 'verstuurd' / 'staat uit' / 'HTTP 403' / het fouttype terug).
    return RedirectResponse("/instellingen/meldingen?" + urlencode(
        {"test": "ok" if res["ok"] else "fout", "info": res["info"]}), status_code=303)


@app.post("/samenvatting/nu")
def samenvatting_nu():
    weekoverzicht.maak(melden=False)
    return RedirectResponse("/samenvatting", status_code=303)


# -----------------------------------------------------------------------------
# Onveranderlijk actielogboek bekijken. PUUR LEZEN: deze pagina's wijzigen niets
# (de tabel laat dat ook niet toe). Filters: doel, run, actie-prefix, actor.
# Bladeren met ?voor=<id> (ouder dan dat id).
# -----------------------------------------------------------------------------
def _logboek_dag(tekst: str, *, einde: bool = False):
    """'JJJJ-MM-DD' (Brusselse dag) -> begin van die dag, of van de dag
    erna als einde=True, als tijdstip met tijdzone. Ongeldig of leeg -> None.
    WAAROM de dag erna: 'tot 30-11' moet heel 30-11 meetellen (ts < 1-12 00:00).
    WAAROM: de tabel toont tijden in de ingestelde tijdzone; een filter in UTC zou rond
    middernacht een uur verschuiven (en bij zomer-/wintertijd telt de dag 23/25 uur)."""
    t = (tekst or "").strip()
    if len(t) != 10 or not t.isascii():
        return None
    try:
        dag = date.fromisoformat(t)
        if einde:
            dag += timedelta(days=1)
    except (ValueError, OverflowError):
        return None
    return datetime(dag.year, dag.month, dag.day, tzinfo=_TZ)


@app.get("/logboek", response_class=HTMLResponse)
def view_logboek(request: Request, target_id: str = "", run_id: str = "", actie: str = "",
                 actor: str = "", voor: str = "", limiet: int = 200, opdracht: str = "",
                 van: str = "", tot: str = "", gewist: str = ""):
    # opdracht: filter op één klantopdracht (link vanaf /opdrachten).
    # O9: enkel gewone cijfers ('٣' is ook isdigit) en binnen een PostgreSQL-bigint.
    def _getal(t: str) -> int | None:
        return int(t) if t.isascii() and t.isdigit() and len(t) <= 18 else None
    oid = _getal(opdracht)
    # Dezelfde grenzen als actielog.recent(). WAAROM hier ook: de link
    # "Oudere regels" verschijnt als er 'limiet' regels terugkomen; vroeg je er 5000,
    # dan kwamen er hooguit 1000 terug en verdween de link (oudere regels onbereikbaar).
    limiet = max(1, min(limiet, 1000))
    tid, rid, voor_id = _getal(target_id), _getal(run_id), _getal(voor)
    # O9: een NUL in de filtertekst gaf een DB-fout, en die toonde als "keten niet
    # in orde". Filtertekst: één regel, geen stuurtekens, max. 100 tekens.
    actie = stuurtekens.zonder_stuurtekens(actie, een_regel=True).strip()[:100]
    actor = stuurtekens.zonder_stuurtekens(actor, een_regel=True).strip()[:100]
    # T6: ongeldige datum = geen filter (en het veld wordt leeggemaakt, zodat je ziet
    # dat hij niet meetelde).
    van_ts, tot_ts = _logboek_dag(van), _logboek_dag(tot, einde=True)
    van = van.strip() if van_ts else ""
    tot = tot.strip() if tot_ts else ""
    try:
        regels = actielog.recent(limiet, voor_id=voor_id, target_id=tid, run_id=rid,
                                 actie=actie, actor=actor, opdracht_id=oid,
                                 van_ts=van_ts, tot_ts=tot_ts)
    except Exception as e:  # tabel ontbreekt nog (schema.sql niet herladen)
        _log.warning("logboek niet leesbaar: %s", e)
        regels, regels_fout = [], f"logboek niet leesbaar ({type(e).__name__})"
    else:
        regels_fout = None
    # O9: de keten apart controleren. Een fout in de filter mag nooit tonen alsof de
    # hash-keten gebroken is, en omgekeerd.
    try:
        # S3: volledig hooguit om de 10 min, daartussen enkel de nieuwe rijen.
        keten = actielog.keten_voor_pagina()
    except Exception as e:
        keten = {"ok": False, "reden": f"logboek niet leesbaar: {type(e).__name__}",
                 "aantal": 0, "laatste_id": 0, "laatste_hash": "", "breuk_id": None}
    regels = actielog.met_persoonsgegevens(regels)
    return TEMPLATES.TemplateResponse(request, "logboek.html", {
        "request": request, "regels": regels, "keten": keten, "regels_fout": regels_fout,
        "gewist": _getal(gewist), "zegel_melding": actielog.zegel_melding(keten),
        "f": {"target_id": target_id, "run_id": run_id, "actie": actie, "actor": actor,
              "opdracht": opdracht, "van": van, "tot": tot},
        "limiet": limiet,
        "ouder": regels[-1]["id"] if len(regels) >= limiet else None,
    })


@app.post("/logboek/persoonsgegevens/wissen")
def logboek_persoonsgegevens_wissen(request: Request, persoon_zoek: str = Form("")):
    """Wist contactgegevens die bij logregels bewaard zijn (naam, e-mail of telefoon,
    exacte waarde). De logregels zelf en de keten blijven ongewijzigd. De POST valt onder
    de gewone rolregel (enkel beheer)."""
    zoek = persoon_zoek.strip()
    if not zoek:
        return RedirectResponse("/logboek", status_code=303)
    n = actielog.wis_persoonsgegevens(zoek)
    # Bewust zonder de gezochte waarde: die zou anders zelf voorgoed in het logboek staan.
    actielog.log_actie("persoonsgegevens.gewist", actor=auth.actor(request), doel="actielogboek",
                       resultaat=f"{n} regel(s)")
    return RedirectResponse(f"/logboek?gewist={n}", status_code=303)


@app.get("/logboek/verifieer")
def logboek_verifieer(kop_id: str = "", kop_hash: str = ""):
    """JSON: is de hash-keten intact? Plus de kop (id + hash) om extern te bewaren.
    Met ?kop_id=&kop_hash= (een eerder bewaard anker, bv. uit een rapport
    of de opstartlog) controleert ze ook dat die rij er nog is: zo valt het weghalen
    van de laatste rijen op. Een onleesbaar anker = foutmelding, geen stille 'ok'."""
    if kop_id or kop_hash:
        anker = actielog.lees_anker(kop_id, kop_hash)
        if anker is None:
            return JSONResponse({"ok": False, "reden": "ongeldig anker: kop_id = getal, "
                                 "kop_hash = 64 hex-tekens"}, status_code=400)
        return actielog.verifieer_keten(anker=anker)
    return actielog.verifieer_keten()


@app.get("/logboek/export.jsonl")
def logboek_export(request: Request):
    """Volledige export (oudste eerst, één JSON-object per regel), incl. hashes, zodat
    je een kopie buiten de box kan bewaren en daar de keten opnieuw kan narekenen."""

    stempel = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    naam = f"actielogboek_{stempel}.jsonl"
    # Een GET logt de middleware niet. Wie een volledige kopie van het
    # logboek meenam, hoort er zelf in (zoals rapport, export en archief). Vóór het
    # streamen, zodat deze regel ook in de export zit. Een logfout houdt de export
    # niet tegen (niet-streng, zelfde keuze als bij de andere downloads).
    try:
        actielog.log_actie("logboek.export", actor=auth.actor(request), doel="actielogboek",
                           resultaat=naam, details={"bestand": naam})
    except Exception as e:
        _log.warning("logboek-export niet gelogd: %s", e)

    def regels():
        for r in actielog.alle_rijen():
            r = dict(r)
            r["ts"] = r["ts"].isoformat()
            yield jsonveilig.dumps(r) + "\n"   # Q1: altijd geldige JSON

    return StreamingResponse(regels(), media_type="application/x-ndjson", headers=webbeveiliging.bijlage(naam))
