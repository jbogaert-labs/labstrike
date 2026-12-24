# =============================================================================
# backend/webbeveiliging.py  -  Cross-site POST blokkeren + beveiligingsheaders
# =============================================================================
# WAT:   Eén pure-ASGI-middleware die
#        (1) elke wijzigende request (POST/PUT/PATCH/DELETE) weigert met 403 als de
#            browser zegt dat ze van een ANDERE site komt (Origin- of Referer-header
#            met een andere host dan het dashboard zelf);
#        (2) op elk antwoord beveiligingsheaders zet tegen clickjacking en
#            MIME-sniffing (X-Frame-Options, CSP frame-ancestors, nosniff, ...).
# WAAROM: zolang AUTH_ENABLED=false staat (de standaard, en de huidige stand op de
#        box) is er geen sessie-cookie, dus beschermt SameSite=Lax niets. Dan kan
#        ELKE webpagina die de beheerder toevallig opent een verborgen formulier naar
#        http://10.0.0.5:8090/run of /scheduler/killswitch posten (CSRF), en de
#        browser stuurt dat gewoon mee. Met login aan is dit een tweede slot.
#        Clickjacking: zonder X-Frame-Options kan een andere site het dashboard in
#        een onzichtbaar iframe laden en je op "Aanval starten" laten klikken.
# REGELS:
#   - Geen Origin en geen Referer (curl, scripts, de deploy-timer) = doorlaten. Dat
#     is geen browser-aanval: een browser stuurt bij een cross-site POST altijd een
#     Origin mee. Zo breekt er niets aan bestaande automatisatie.
#   - Origin "null" (sandbox-iframe, file://) = weigeren.
#   - Toegelaten: dezelfde host:poort als de Host-header, de host uit
#     AUTH_REDIRECT_URL (reverse proxy) en wat in WEB_TOEGELATEN_ORIGINS staat.
#   - Elke weigering komt in het actielogboek (niet-fataal).
#   - Raakt geen scope-, snapshot- of aanvalspoort: dit is puur een extra slot.
#   (3) Deep scan 20-12, DNS rebinding: a request for an unknown host NAME gets 421.
#       WHY: an attacker's site can make its own domain resolve to the dashboard's
#       LAN address. The browser then treats the dashboard as that site: it may read
#       pages and post forms (the Origin matches the Host, so check (1) passes).
#       With login off or in the locked (view-only) state that exposes everything.
#       An attacker can only do this with a name in public DNS, so IP addresses,
#       localhost, single-label names and private suffixes always pass; other names
#       must be configured (see host_toegelaten).
#   (4) Deep scan 20-12: dynamic responses get "Cache-Control: no-store", so pages
#       with findings, logs or tokens are not kept in the browser or proxy cache.
# =============================================================================
from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import quote, urlsplit

from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse

from .config import config
from .logging_setup import log

_log = log("webbeveiliging")

_WIJZIGEND = {"POST", "PUT", "PATCH", "DELETE"}

# Beveiligingsheaders op elk antwoord.
# WAAROM deze CSP: de templates laden NIETS van buiten. Scripts komen enkel uit
# /static/app.js (geen inline scripts of on*-attributen meer), dus
# script-src 'self' ZONDER 'unsafe-inline': een geïnjecteerd <script> of onclick
# wordt door de browser geweigerd. Inline <style> en style-attributen blijven
# toegestaan (enkel opmaak). Verder frame-ancestors 'none' (niet in een iframe) en
# object-src 'none'.
# form-action (security scan 20-12, ZAP 10055): default-src does not cover it, so
# without it an injected <form> could post data to any site. We allow our own
# origin, plus the origin of the OIDC issuer when login via Authentik is set up:
# logout is a POST that redirects to Authentik's end-session endpoint, and browsers
# apply form-action to that redirect too (see _form_action).
_CSP_BASIS = (b"default-src 'self'; script-src 'self'; "
              b"style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
              b"object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
_HEADERS = [
    (b"x-frame-options", b"DENY"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
]

# HSTS ("praat met deze host enkel nog HTTPS"), ENKEL als het dashboard
# achter HTTPS staat (AUTH_COOKIE_SECURE=true). WAAROM die voorwaarde: op plain http
# :8090 negeert de browser de header, maar wie later via http binnenkomt na een
# HTTPS-bezoek zou anders buitengesloten raken. Een jaar geldig, zonder
# includeSubDomains of preload: andere homelab-diensten op hetzelfde domein mogen
# hier niet ongemerkt aan vastgeklikt worden.
_HSTS = (b"strict-transport-security", b"max-age=31536000")


def _form_action() -> bytes:
    """form-action source list: 'self', plus scheme://host[:port] of the OIDC issuer.
    WHY only the origin: the end-session endpoint lives on the same Authentik host
    as the issuer, but under another path. A malformed or non-http(s) issuer adds
    nothing (fail-closed): the browser then blocks the redirect to Authentik after
    logout, but the local session is already cleared and no other site is allowed."""
    bronnen = "'self'"
    issuer = (config.AUTH_OIDC_ISSUER or "").strip()
    if issuer:
        try:
            u = urlsplit(issuer)
            if u.scheme in ("http", "https") and u.hostname and not any(
                    t in u.netloc for t in (" ", ";", ",", "'", '"', "@")):
                bronnen += f" {u.scheme}://{u.netloc.lower()}"
        except ValueError:
            pass
    return ("; form-action " + bronnen).encode("ascii", "ignore")


def _headers_nu() -> list[tuple[bytes, bytes]]:
    """De vaste headers met de CSP, plus HSTS als de config zegt dat we achter HTTPS
    staan. Per antwoord bepaald, zodat een configwijziging (of test) meteen telt."""
    headers = _HEADERS + [(b"content-security-policy", _CSP_BASIS + _form_action())]
    return headers + [_HSTS] if config.AUTH_COOKIE_SECURE else headers


def _netloc(url: str | None) -> str | None:
    """'http://10.0.0.5:8090/pad' -> '10.0.0.5:8090' (kleine letters).
    Leeg/ongeldig -> None. WAAROM netloc: zo vergelijken we host+poort, los van pad."""
    if not url:
        return None
    try:
        n = urlsplit(url).netloc.lower()
    except ValueError:
        return None
    return n or None


def _zonder_standaardpoort(netloc: str) -> str:
    """'x:80' en 'x:443' tellen als 'x'. WAAROM: een browser laat de standaardpoort
    weg in Origin, een proxy zet hem soms wel in Host."""
    for p in (":80", ":443"):
        if netloc.endswith(p):
            return netloc[: -len(p)]
    return netloc


def toegelaten_hosts(host_header: str | None) -> set[str]:
    """De host:poort-combinaties waarvan een wijzigende request mag komen."""
    hosts = set()
    if host_header:
        hosts.add(_zonder_standaardpoort(host_header.strip().lower()))
    r = _netloc(config.AUTH_REDIRECT_URL)
    if r:
        hosts.add(_zonder_standaardpoort(r))
    for o in config.WEB_TOEGELATEN_ORIGINS:
        n = _netloc(o) if "://" in o else o.strip().lower()
        if n:
            hosts.add(_zonder_standaardpoort(n))
    return hosts


def beoordeel(methode: str, host: str | None, origin: str | None,
              referer: str | None) -> str | None:
    """None = doorlaten; anders de reden van weigering. Losse functie zodat de
    regels zonder webserver te testen zijn."""
    if methode.upper() not in _WIJZIGEND:
        return None
    if origin is not None:
        if origin.strip().lower() == "null":
            return "Origin 'null' (sandbox of lokaal bestand)"
        bron = _netloc(origin)
    elif referer:
        bron = _netloc(referer)
    else:
        return None  # geen browser-context: curl/scripts/timer
    if not bron:
        return "onleesbare Origin/Referer"
    if _zonder_standaardpoort(bron) not in toegelaten_hosts(host):
        return f"andere site ({bron})"
    return None


# Suffixes nobody can register in public DNS, so no attacker can point them at the
# dashboard (RFC 6761/6762/8375 and widespread home-network conventions).
_PRIVE_SUFFIXEN = (".localhost", ".local", ".lan", ".home.arpa", ".internal", ".home",
                   ".intranet", ".corp", ".localdomain", ".test", ".invalid")
_NO_STORE = (b"cache-control", b"no-store")


def _hostnaam(host: str | None) -> str:
    """'Pentest.Example.org:8090' -> 'pentest.example.org'; '[::1]:8090' -> '::1'.
    Trailing dot (absolute DNS name) dropped."""
    h = (host or "").strip().lower()
    if h.startswith("["):
        return h[1:h.find("]")] if "]" in h else h
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def _ingestelde_hosts() -> set[str]:
    """Host names from the configuration: WEB_TOEGELATEN_HOSTS plus the hosts of
    AUTH_REDIRECT_URL, ORCHESTRATOR_UI_URL and WEB_TOEGELATEN_ORIGINS."""
    namen = set(config.WEB_TOEGELATEN_HOSTS)
    urls = [config.AUTH_REDIRECT_URL, getattr(config, "ORCHESTRATOR_UI_URL", "")]
    urls += list(config.WEB_TOEGELATEN_ORIGINS)
    for u in urls:
        n = _netloc(u) if u and "://" in u else (u or "").strip().lower()
        if n:
            namen.add(_hostnaam(n.rsplit("@", 1)[-1]))
    return {n for n in namen if n}


def host_toegelaten(host: str | None) -> bool:
    """May the dashboard answer to this Host header? See point (3) above."""
    ingesteld = _ingestelde_hosts()
    if "*" in ingesteld:
        return True
    naam = _hostnaam(host)
    if not naam:
        return True    # no Host header (HTTP/1.0, scripts): not a browser on a domain
    try:
        ipaddress.ip_address(naam)
        return True
    except ValueError:
        pass
    if naam == "localhost" or "." not in naam or naam.endswith(_PRIVE_SUFFIXEN):
        return True
    if naam in ingesteld:
        return True
    return any(i.startswith("*.") and naam.endswith(i[1:]) for i in ingesteld)


def _log_geweigerd(scope, reden: str) -> None:
    """Weigering in het actielogboek, hooguit één rij per adres per minuut (deze laag
    komt vóór de login). Nooit-fataal: een kapotte log mag de weigering zelf niet
    tegenhouden."""
    try:
        from . import actielog, auth
        adres = auth.client_adres(scope)
        loggen, onderdrukt = actielog._anoniem_toelaten(adres, "(cross-site)")
        if not loggen:
            return
        actielog.log_actie("http.geweigerd", actor="web", doel=scope.get("path", ""),
                           commando=f"{scope.get('method')} {scope.get('path', '')}",
                           resultaat=f"HTTP 403 cross-site: {reden}"[:300],
                           details={"client_ip": adres,
                                    **({"onderdrukt_vorige_minuut": onderdrukt} if onderdrukt else {})})
    except Exception as e:
        _log.warning("cross-site weigering niet gelogd: %s", e)


def _token_bestaat(token: str) -> bool:
    """Is dit een API-token van een actief account (niet ingetrokken)? Enkel nodig als de
    login uit staat: dan is deze laag de enige die het token kan nakijken. Bij een
    databasefout bestaat het niet (lokale_accounts.token_gebruiker is fail-closed)."""
    from . import lokale_accounts
    return lokale_accounts.token_gebruiker(token) is not None


class _TeGroot(Exception):
    """Intern: de request-body werd tijdens het lezen groter dan WEB_MAX_BODY_BYTES."""


def _taal(scope) -> str:
    """Taal van de bezoeker voor de foutpagina's van deze laag (webcheck 14-12,
    tweetaligheid): cookie 'taal' uit de ruwe headers, anders de standaardtaal.
    Een eigen kleine parser: hier is nog geen Request-object."""
    from . import i18n
    for k, v in scope.get("headers", []):
        if k.lower() == b"cookie":
            for deel in v.decode("latin-1").split(";"):
                naam, _, waarde = deel.strip().partition("=")
                if naam == i18n.COOKIE:
                    return i18n.geldig(waarde.strip()) or i18n.standaardtaal()
    return i18n.standaardtaal()


def _foutpagina(scope, sleutel: str, status: int, **velden) -> HTMLResponse:
    """Sobere foutpagina (titel, uitleg, link) in de taal van de bezoeker. Teksten in
    web/locales (fout.<sleutel>.titel / .tekst, fout.naar_dashboard); velden worden
    door i18n.t ingevuld en daarna ge-escapet."""
    from html import escape
    from . import foutpagina, i18n
    taal = _taal(scope)
    titel = i18n.t(f"fout.{sleutel}.titel", taal)
    tekst = escape(i18n.t(f"fout.{sleutel}.tekst", taal, **velden))
    terug = escape(i18n.t("fout.naar_dashboard", taal))
    return foutpagina.pagina(titel, f"<p>{tekst}</p><p><a href='/'>{terug}</a></p>", status, taal)


async def _stuur_foutpagina(receive, send, scope, sleutel: str, status: int, **velden) -> None:
    """_foutpagina() opbouwen in een thread en versturen. WAAROM: de pagina leest de
    huisstijl uit de database. Op de event-loop zette een trage database zo de hele app
    stil, STOP inbegrepen, en deze pagina's komen vóór de login."""
    resp = await run_in_threadpool(_foutpagina, scope, sleutel, status, **velden)
    await resp(scope, receive, send)


async def _te_groot(scope, receive, send, grens: int) -> None:
    _log.warning("%s %s geweigerd: body groter dan %s bytes",
                 scope.get("method"), scope.get("path"), grens)
    await _stuur_foutpagina(receive, send, scope, "te_groot", 413, mb=grens // (1024 * 1024))


def _is_invoerfout(e: BaseException) -> bool:
    """Did PostgreSQL refuse a value as data (class 22: invalid text representation,
    NUL character, numeric out of range, string too long, ...)?"""
    try:
        import psycopg
    except ImportError:   # pragma: no cover - psycopg is a hard dependency
        return False
    return isinstance(e, psycopg.DataError)


class WebBeveiligingMiddleware:
    """Zie bovenaan. Pure ASGI (geen BaseHTTPMiddleware) zodat streaming-antwoorden
    (archief.zip, logboek-export) ongemoeid blijven."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        from starlette.requests import Request
        from . import uiterlijk
        uiterlijk.huidig_thema.set(uiterlijk.thema_van(Request(scope)))
        gestart = False

        async def send_met_headers(bericht):
            nonlocal gestart
            # Enkel de start van het antwoord krijgt headers; bestaande laten we staan.
            if bericht.get("type") == "http.response.start":
                gestart = True
                headers = list(bericht.get("headers", []))
                aanwezig = {k.lower() for k, _ in headers}
                headers += [(k, v) for k, v in _headers_nu() if k not in aanwezig]
                # (4) no-store, unless the route chose its own caching. Our own static files
                # hold no data: see uiterlijk.static_cache for how long they may be kept.
                pad = scope.get("path", "")
                if b"cache-control" not in aanwezig:
                    if pad.startswith("/static/") and bericht.get("status") in (200, 206, 304):
                        beleid = uiterlijk.static_cache(pad, scope.get("query_string", b"").decode("latin-1"))
                        headers.append((b"cache-control", beleid.encode()))
                    else:
                        headers.append(_NO_STORE)
                bericht["headers"] = headers
            await send(bericht)

        # (3) DNS rebinding: unknown host name -> 421, before anything else runs.
        host = next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == b"host"), None)
        if not host_toegelaten(host):
            naam = _hostnaam(host)[:100]
            _log.warning("%s %s refused: unknown host name %r (WEB_TOEGELATEN_HOSTS)",
                         scope.get("method"), scope.get("path"), naam)
            await _stuur_foutpagina(receive, send_met_headers, scope, "onbekende_host", 421, host=naam)
            return

        if config.WEB_CSRF_CHECK:
            h = {k.decode("latin-1").lower(): v.decode("latin-1")
                 for k, v in scope.get("headers", [])}
            reden = beoordeel(scope.get("method", "GET"), h.get("host"),
                              h.get("origin"), h.get("referer"))
            # V5: een request met een API-token (Bearer orl_...) is geen CSRF-risico:
            # een andere site kan die header niet meesturen zonder het token te kennen.
            # Zo werken ook browser-extensies (Origin chrome-extension://...). Een vals
            # token weigert de AuthMiddleware daarna met 401.
            # Het token wordt gelezen zoals de AuthMiddleware het leest, en niet op de open
            # paden (daar kijkt die niet naar het token). WAAROM: lazen beide lagen de
            # header elk op hun manier, dan kon een verzoek hier als token doorgaan en
            # daarna toch met de sessiecookie uitgevoerd worden.
            # Staat de login uit, dan kijkt de AuthMiddleware helemaal niet naar het token.
            # Dan telt hier enkel een token dat echt bestaat: anders ging elke header die
            # op een token lijkt voorbij deze controle, net in de stand waarvoor ze er is.
            if reden:
                from . import auth
                tk = auth.bearer_lokaal(scope) if scope.get("path", "") not in auth.OPEN_PADEN else None
                if tk is not None and (config.AUTH_ENABLED or await run_in_threadpool(_token_bestaat, tk)):
                    reden = None
            if reden:
                _log.warning("cross-site %s %s geweigerd: %s",
                             scope.get("method"), scope.get("path"), reden)
                await run_in_threadpool(_log_geweigerd, scope, reden)
                await _stuur_foutpagina(receive, send_met_headers, scope, "crosssite", 403)
                return

        # Te grote request-body weigeren. Eerst op de Content-Length (dan
        # leest niemand iets), daarna tellend tijdens het lezen (chunked uploads zonder
        # Content-Length, of een Content-Length die liegt).
        grens = config.WEB_MAX_BODY_BYTES
        lengte = dict(scope.get("headers", [])).get(b"content-length", b"")
        if grens > 0 and lengte.isdigit() and int(lengte) > grens:
            await _te_groot(scope, receive, send_met_headers, grens)
            return
        if grens > 0:
            gelezen = 0
            echte_receive = receive

            async def receive():
                nonlocal gelezen
                bericht = await echte_receive()
                if bericht.get("type") == "http.request":
                    gelezen += len(bericht.get("body", b""))
                    if gelezen > grens:
                        raise _TeGroot()
                return bericht

        # Een onverwachte fout gaf Starlette's eigen 500 (buiten deze laag,
        # dus ZONDER de beveiligingsheaders). Nu maken we hier zelf een sobere 500 met
        # headers en zonder traceback, en loggen we de fout (met traceback) in de
        # containerlog. Was het antwoord al begonnen, dan kan dat niet meer: dan laten
        # we de fout gewoon door.
        try:
            await self.app(scope, receive, send_met_headers)
        except _TeGroot:
            if gestart:
                raise
            await _te_groot(scope, receive, send_met_headers, grens)
        except Exception as e:
            if gestart:
                raise
            # Deep scan 20-12 (ZAP active scan): input the database refuses as data
            # (text where an IP address belongs, a NUL character, a number out of
            # range) is the visitor's mistake, not a crash: 400 and a one-line
            # warning instead of a 500 with a full traceback. Routes still validate
            # their own input; this is the safety net for the ones that miss a case.
            if _is_invoerfout(e):
                _log.warning("%s %s refused: invalid input (%s)", scope.get("method"),
                             scope.get("path"), type(e).__name__)
                await _stuur_foutpagina(receive, send_met_headers, scope, "ongeldig", 400)
                return
            _log.exception("onverwachte fout op %s %s", scope.get("method"), scope.get("path"))
            await _stuur_foutpagina(receive, send_met_headers, scope, "intern", 500)


def bijlage(naam) -> dict[str, str]:
    """Content-Disposition-header voor een download.
    WAT:   'filename' = enkel ASCII (letters, cijfers, . _ -), en enkel als de naam
           meer bevat ook 'filename*' (RFC 6266/5987) met de UTF-8-naam, ge-escaped.
           Aanhalingstekens, regeleindes, / en de backslash vallen altijd weg.
    WAAROM: de namen komen uit de opdrachtnaam. Een naam als 'Łódź' of 'Klant 株式会社'
           gaf een 500: HTTP-headers zijn latin-1 en de 'veilige' naam hield elke
           Unicode-letter over (str.isalnum). Een aanhalingsteken of regeleinde mocht
           de header ook nooit kunnen splitsen."""
    origineel = re.sub(r"[^\w.\-]+", "-", str(naam or ""), flags=re.UNICODE).strip("-.")[:150]
    ascii_ = unicodedata.normalize("NFKD", origineel).encode("ascii", "ignore").decode()
    ascii_ = re.sub(r"[^A-Za-z0-9._-]+", "-", ascii_)
    # Weggevallen tekens laten geen '--' of '-.csv' achter.
    ascii_ = re.sub(r"-*\.-*", ".", re.sub(r"-{2,}", "-", ascii_)).strip("-.")[:150] or "download"
    waarde = f'attachment; filename="{ascii_}"'
    if origineel and origineel != ascii_:
        waarde += f"; filename*=UTF-8''{quote(origineel, safe='')}"
    return {"Content-Disposition": waarde}
