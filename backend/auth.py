# =============================================================================
# backend/auth.py  -  Login op het dashboard via Authentik (OpenID Connect)
# =============================================================================
# WAT:   Zet ALLE UI- en API-routes van de orchestrator achter een login bij
#        Authentik. Dat gebeurt met de standaard OIDC 'authorization code'-flow
#        met PKCE:
#          1. /auth/login     -> stuurt de browser naar Authentik (met state, nonce
#                                en een PKCE-challenge, bewaard in de sessie)
#          2. /auth/callback  -> Authentik stuurt de browser terug met een code; de
#                                orchestrator ruilt die server-side (met client-secret)
#                                in voor een ID-token, controleert dat token volledig
#                                (handtekening, issuer, audience, vervaltijd, nonce)
#                                en zet de gebruiker in een ondertekende sessie-cookie
#          3. /auth/logout    -> sessie wissen + uitloggen bij Authentik
#        Een middleware (AuthMiddleware) laat elke andere request alleen door met
#        een geldige sessie. Niet ingelogd: GET -> doorsturen naar /auth/login,
#        andere methodes (POST-acties, API) -> 401.
#
# WAAROM: de UI kan aanvallen starten, de scheduler stilleggen en bevindingen
#        afhandelen. Voor echte klantopdrachten mag dat niet open op het LAN staan.
#        Authentik is de bestaande identity-provider in de homelab. Daarnaast bestaan
#        lokale accounts met verplichte MFA (V1-V3, principe 1-12: SSO is een
#        toevoeging, lokale login blijft altijd werken).
#
# VEILIG ONTWERP:
#   - Drie standen (AUTH_ENABLED, zie config.py):
#       auto (standaard): login verplicht; onvolledige Authentik-config én geen
#             lokaal account = VERGRENDELD (kijken mag, wijzigen niet). Nooit 'dan maar open'.
#       true: login verplicht; onvolledige config én geen lokaal account = 503.
#       Met een actief lokaal account is er altijd een login (keuzepagina /auth/aanmelden).
#       false: geen login (noodklep, rode balk in de UI).
#   - STOP (POST /scheduler/stop) werkt in ELKE stand, ook zonder login: stilleggen
#     is altijd veilig en mag nooit achter een kapotte login vastzitten.
#   - Forward-auth (NPM + Authentik-outpost): de gebruikersnaam-header wordt ENKEL
#     vertrouwd van een IP uit AUTH_PROXY_IPS; van elders wordt hij genegeerd.
#   - Client-secret en sessiesleutel komen uit 600-bestanden (nooit in git/logs).
#   - De redirect-URL komt uit de config, NIET uit de Host-header (anders kan een
#     aanvaller via een vervalste Host de code naar zichzelf laten sturen).
#   - Algoritme 'none' kan nooit: we accepteren enkel het algoritme uit een vaste
#     lijst; HS256 alleen met het client-secret als sleutel (Authentik zonder
#     signing key), anders de publieke sleutel uit Authentiks JWKS.
#   - 'next' na login mag enkel een lokaal pad zijn (geen open redirect).
#   - Cookie: HttpOnly + SameSite=Lax (blokkeert cross-site POST-formulieren =
#     CSRF-bescherming voor de actieknoppen), Secure instelbaar voor HTTPS.
# =============================================================================
import base64
import html
import hashlib
import ipaddress
import math
import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.datastructures import URL

from . import foutpagina, i18n, stuurtekens
from .config import config
from .logging_setup import log

_log = log("auth")

# Paden die ZONDER login bereikbaar moeten zijn: anders kan je nooit inloggen.
# Bewust exacte paden (geen prefix-match), zodat er niets 'meeglipt'.
# /health: zonder login, zodat monitoring en de deploy-timer kunnen checken of de
# box draait. Geeft enkel ok/fout per onderdeel, geen IP's of secrets (gezondheid.py).
# /metrics beschermt zichzelf met een eigen bearer-token (metrics.py).
# /auth/lokaal (V2): de lokale login moet bereikbaar zijn zonder sessie, net als /auth/login.
# /auth/aanmelden (V3): de keuzepagina (Authentik of lokaal), ook zonder sessie.
# /.well-known/security.txt + /security.txt (webcheck 13-12 punt 12): RFC 9116,
# een melder heeft geen account; enkel contact + beleid, geen interne gegevens.
OPEN_PADEN = {"/auth/login", "/auth/callback", "/auth/logout", "/auth/lokaal", "/auth/aanmelden",
              # Huisstijl: de loginpagina toont de kleur, het logo en de achtergrond.
              "/static/thema.css", "/huisstijl.css", "/huisstijl/logo", "/huisstijl/achtergrond",
              "/favicon.ico", "/static/icoon.svg",
              "/health", "/metrics", "/.well-known/security.txt", "/security.txt"}
# Noodrem: enkel AANzetten van de kill-switch. Mag in elke stand zonder login.
STOP_PAD = "/scheduler/stop"

# Algoritmes die we voor het ID-token aanvaarden. Asymmetrisch = Authentik met een
# signing key (aanbevolen); HS256 = Authentik zonder signing key (dan tekent het
# met het client-secret). 'none' staat er bewust NIET in.
_ASYM_ALGS = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}
_SYM_ALGS = {"HS256"}

# Hoe lang een begonnen login (state/nonce/PKCE in de sessie) geldig blijft.
_FLOW_MAX_SEC = 600

router = APIRouter()


# -----------------------------------------------------------------------------
# Kleine helpers
# -----------------------------------------------------------------------------
def _lees_secret(pad: str) -> str:
    """Leest een geheim uit een (600-)bestand. Leeg/ontbrekend -> ''. Het geheim
    zelf wordt NOOIT gelogd, enkel het pad."""
    try:
        return Path(pad).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def ontbrekende_config() -> list[str]:
    """Welke verplichte login-instellingen ontbreken? Leeg = compleet.
    WAAROM een lijst: de 503-pagina en de log tonen zo exact wat er mist."""
    mist = []
    if not config.AUTH_OIDC_ISSUER:
        mist.append("AUTH_OIDC_ISSUER")
    if not config.AUTH_OIDC_CLIENT_ID:
        mist.append("AUTH_OIDC_CLIENT_ID")
    if not _lees_secret(config.AUTH_OIDC_CLIENT_SECRET_FILE):
        mist.append(f"client secret file ({config.AUTH_OIDC_CLIENT_SECRET_FILE})")
    if not config.AUTH_REDIRECT_URL:
        mist.append("AUTH_REDIRECT_URL")
    return mist


def sessie_sleutel() -> str:
    """Sleutel waarmee de sessie-cookie ondertekend wordt. Uit een 600-bestand,
    zodat sessies een herstart overleven. Ontbreekt het bestand, dan een willekeurige
    sleutel per proces (veilig, maar iedereen moet na een herstart opnieuw inloggen)."""
    sleutel = _lees_secret(config.AUTH_SESSION_SECRET_FILE)
    if len(sleutel) >= 32:
        return sleutel
    # Plugin-image (13-12): zonder config-map (Lokale AI kopieert enkel compose.yml) is er
    # geen 600-bestand. Dan één keer een willekeurige sleutel in RESULTS_DIR/sleutel/
    # bewaren (zelfde map als de automatische geheimkluis-sleutel, 700/600), zodat
    # sessies een herstart overleven. Lukt schrijven niet: terugval hieronder.
    sleutel = _auto_sessie_sleutel()
    if sleutel:
        return sleutel
    if config.AUTH_ENABLED:
        _log.warning(
            "Geen (of te korte, <32 tekens) sessiesleutel in %s: tijdelijke sleutel "
            "gebruikt. Na een herstart moet iedereen opnieuw inloggen.",
            config.AUTH_SESSION_SECRET_FILE,
        )
    return secrets.token_urlsafe(48)


def _auto_sessie_sleutel() -> str:
    """Leest of maakt RESULTS_DIR/sleutel/session_secret (600). '' bij een fout.
    WAAROM O_EXCL: twee workers die tegelijk starten maken nooit elk een andere sleutel;
    de verliezer leest gewoon het bestand van de winnaar. De sleutel wordt nooit gelogd."""
    map_ = Path(config.RESULTS_DIR) / "sleutel"
    pad = map_ / "session_secret"
    try:
        map_.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(pad, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            bestaand = _lees_secret(str(pad))
            return bestaand if len(bestaand) >= 32 else ""
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(secrets.token_urlsafe(48))
        return _lees_secret(str(pad))
    except OSError as e:
        _log.warning("Automatische sessiesleutel niet te bewaren in %s: %s", map_, type(e).__name__)
        return ""


def _veilig_next(waarde: str | None) -> str:
    """Enkel een lokaal pad ('/runs/3') is een geldige bestemming na het inloggen.
    WAAROM: '//evil.example' of 'https://...' zou een open redirect zijn."""
    if not waarde or not waarde.startswith("/") or waarde.startswith("//") or "\\" in waarde:
        return "/"
    return waarde


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def huidige_gebruiker(request: Request) -> dict | None:
    """De ingelogde gebruiker (dict met sub/naam/email/groepen) of None.
    Ook bruikbaar in templates (als Jinja-global geregistreerd in main.py)."""
    return gebruiker_uit_scope(request.scope)


def gebruiker_uit_scope(scope) -> dict | None:
    """Gebruiker van deze request: via forward-auth (door de middleware in de scope
    gezet, nooit in de cookie) of uit de OIDC-sessie. WAAROM niet in de sessie
    bewaren: dan zou een cookie die via de proxy gezet werd ook rechtstreeks op
    :8090 als login gelden, zonder dat de proxy nog meekijkt."""
    g = scope.get("orch_token_gebruiker") or scope.get("orch_proxy_gebruiker")   # V5: API-token
    if g:
        return g
    sessie = scope.get("session") if "session" in scope else None
    return (sessie or {}).get("gebruiker")


def _ip_vertrouwd(ip: str | None) -> bool:
    """Komt de request rechtstreeks van een vertrouwde reverse proxy (forward-auth)?"""
    return _ip_in(ip, config.AUTH_PROXY_IPS)


def client_adres(scope) -> str:
    """Het adres van de bezoeker. Komt de verbinding van een ingestelde proxy
    (WEB_PROXY_IPS of AUTH_PROXY_IPS), dan het adres uit X-Forwarded-For: van rechts
    naar links het eerste dat zelf geen proxy is. WAAROM van rechts: elke proxy voegt
    achteraan toe; wat links staat, kan de bezoeker zelf meegestuurd hebben.
    Van elk ander adres telt de header niet. scope["client"] blijft ongewijzigd: de
    forward-auth kijkt naar wie er echt verbindt (daarom draait uvicorn met
    --no-proxy-headers)."""
    peer = str((scope.get("client") or ("?",))[0])
    proxies = [p for p in [*config.WEB_PROXY_IPS, *config.AUTH_PROXY_IPS] if not p.endswith("/0")]
    if not _ip_in(peer, proxies):
        return peer
    keten = ",".join(v.decode("latin-1") for k, v in scope.get("headers") or []
                     if k.lower() == b"x-forwarded-for")
    adres = peer
    for deel in reversed(keten.split(",")[-20:]):
        try:
            adres = str(ipaddress.ip_address(deel.strip()))
        except ValueError:
            return adres      # leeg of onleesbaar: niet verder terug dan wat we weten
        if not _ip_in(adres, proxies):
            return adres
    return adres


def _ip_in(ip: str | None, netten) -> bool:
    if not ip or not netten:
        return False
    try:
        adres = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if adres.version == 6 and adres.ipv4_mapped:
        adres = adres.ipv4_mapped
    for net in netten:
        try:
            if adres in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue  # foute regel: overslaan, nooit crashen
    return False


def bearer_lokaal(scope) -> str | None:
    """Het orl_-token uit 'Authorization: Bearer orl_...', of None (geen of een ander
    Bearer-token, zoals dat van /metrics: dat handelt zijn eigen route af).
    Ook webbeveiliging.py leest het token hiermee: wat de cross-site controle als token
    doorlaat, moet de AuthMiddleware ook als token behandelen."""
    for k, v in scope.get("headers") or []:
        if k.lower() == b"authorization":
            waarde = v.decode("latin-1").strip()
            if waarde[:7].lower() == "bearer " and waarde[7:].strip().startswith("orl_"):
                return waarde[7:].strip()[:100]
    return None


def proxy_gebruiker(scope) -> dict | None:
    """Forward-auth: gebruiker uit de headers van een VERTROUWDE proxy, anders None.
    Authentik zet groepen als 'a|b|c'."""
    client = scope.get("client") or (None, None)
    if not _ip_vertrouwd(client[0]):
        return None
    h = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
    naam = (h.get(config.AUTH_PROXY_USER_HEADER) or "").strip()
    if not naam:
        return None
    groepen = [g.strip() for g in (h.get(config.AUTH_PROXY_GROUPS_HEADER) or "").split("|") if g.strip()]
    return {"sub": "proxy:" + naam[:100], "gebruikersnaam": naam[:100], "naam": naam[:100],
            "email": (h.get(config.AUTH_PROXY_EMAIL_HEADER) or "").strip()[:200],
            "groepen": groepen, "via": "proxy"}


# -----------------------------------------------------------------------------
# Sessieversie: "alle sessies intrekken"
# -----------------------------------------------------------------------------
# WHY 2 s and not longer: with two nodes a revoked session keeps working on the other node
# until its cache expires. One small query per 2 s is nothing; 15 s was noticeable.
_SV_CACHE_SEC = 2
_sv_lock = threading.Lock()
_sv_cache: tuple[float, int | None] = (0.0, None)


def sessie_versie(vers: bool = False) -> int:
    """Huidige sessieversie uit auth_status (2 s gecachet: de middleware vraagt dit
    bij elke request). DB onbereikbaar: laatst gekende waarde, anders 0. WAAROM niet
    fail-closed: zonder DB werkt het dashboard sowieso niet, en STOP moet blijven gaan."""
    global _sv_cache
    with _sv_lock:
        ts, waarde = _sv_cache
        if not vers and waarde is not None and time.time() - ts < _SV_CACHE_SEC:
            return waarde
    try:
        from . import db
        rij = db.query("SELECT sessie_versie FROM auth_status WHERE id = 1")
        waarde = int(rij[0]["sessie_versie"]) if rij else 0
    except Exception as e:
        _log.warning("sessieversie niet leesbaar: %s", e)
        return _sv_cache[1] or 0
    with _sv_lock:
        _sv_cache = (time.time(), waarde)
    return waarde


def trek_sessies_in(door: str) -> int:
    """Hoogt de sessieversie op: elke bestaande OIDC-sessie (ook die van 'door') is
    meteen ongeldig. Forward-auth-gebruikers (proxy) hebben geen sessie: daar beslist
    Authentik per request. Geeft de nieuwe versie terug."""
    global _sv_cache
    from . import db
    rij = db.execute("""UPDATE auth_status SET sessie_versie = sessie_versie + 1,
                               gewijzigd_op = now(), door = %s
                        WHERE id = 1 RETURNING sessie_versie""", (door[:100],))
    nieuw = int(rij["sessie_versie"])
    with _sv_lock:
        _sv_cache = (time.time(), nieuw)
    try:
        from . import actielog
        actielog.log_actie("auth.sessies_ingetrokken", actor=door,
                           resultaat=f"alle sessies ongeldig (versie {nieuw})")
    except Exception as e:
        _log.warning("intrekken niet in actielog: %s", e)
    _log.warning("alle sessies ingetrokken door %s (versie %d)", door, nieuw)
    return nieuw


# -----------------------------------------------------------------------------
# Revoke one session on logout (deep scan 20-12)
# -----------------------------------------------------------------------------
# WHY: the session is a signed cookie (Starlette SessionMiddleware). Logging out
# cleared it in the browser, but a copy of the old cookie (a shared computer, a
# proxy log, malware) stayed valid until AUTH_SESSION_MAX_UUR. Every login now gets
# a random session id ('sid'); logout records it in ingetrokken_sessies and the
# middleware refuses it from then on. A session without a valid sid (made before
# this change) counts as expired: one extra login after the update, never a hole.
_SID_CACHE_SEC = 2
_sid_lock = threading.Lock()
_sid_ingetrokken: dict[str, float] = {}   # sid -> epoch until which it stays revoked
_sid_geldig: dict[str, float] = {}        # sid -> time of the last "not revoked" answer


def nieuwe_sid() -> str:
    """Random id for a new login session (128 bits)."""
    return secrets.token_urlsafe(16)


def _sid_ok(sid) -> bool:
    return isinstance(sid, str) and 16 <= len(sid) <= 64 and sid.replace("-", "").replace("_", "").isalnum()


def sessie_ingetrokken(sid) -> bool:
    """Is this session revoked (or without a valid sid)? Revoked in this process =
    immediately; the DB answer is cached for 2 s like the session version.
    DB unreachable: only what this process knows. WHY not fail-closed: the
    dashboard does not work without the DB anyway, and the session version check
    makes the same choice."""
    if not _sid_ok(sid):
        return True
    nu = time.time()
    with _sid_lock:
        tot = _sid_ingetrokken.get(sid)
        if tot is not None:
            if tot > nu:
                return True
            _sid_ingetrokken.pop(sid, None)
        gezien = _sid_geldig.get(sid)
        if gezien is not None and nu - gezien < _SID_CACHE_SEC:
            return False
    try:
        from . import db
        rij = db.query("SELECT extract(epoch FROM tot) AS tot FROM ingetrokken_sessies "
                       "WHERE sid = %s AND tot > now()", (sid,))
    except Exception as e:
        _log.warning("revoked sessions not readable: %s", type(e).__name__)
        return False
    with _sid_lock:
        if rij:
            _sid_ingetrokken[sid] = float(rij[0]["tot"])
            return True
        if len(_sid_geldig) > 5000:
            _sid_geldig.clear()
        _sid_geldig[sid] = nu
    return False


def trek_sessie_in(sid, login_ts=None) -> None:
    """Revoke one session (logout). Kept until the cookie would have expired anyway
    (login_ts + AUTH_SESSION_MAX_UUR); expired rows are cleaned up here. Never
    fatal: the browser cookie is cleared regardless."""
    if not _sid_ok(sid):
        return
    start = _sessie_getal(login_ts)
    tot = (start if start > 0 else time.time()) + config.AUTH_SESSION_MAX_UUR * 3600
    with _sid_lock:
        _sid_ingetrokken[sid] = tot
        _sid_geldig.pop(sid, None)
    try:
        from . import db
        db.execute("DELETE FROM ingetrokken_sessies WHERE tot < now()")
        db.execute("INSERT INTO ingetrokken_sessies (sid, tot) VALUES (%s, to_timestamp(%s)) "
                   "ON CONFLICT (sid) DO UPDATE SET tot = GREATEST(ingetrokken_sessies.tot, EXCLUDED.tot)",
                   (sid, tot))
    except Exception as e:
        _log.warning("session not stored as revoked (only in this process): %s", type(e).__name__)


def lokaal_mogelijk() -> bool:
    """V3: is er minstens één actief lokaal account? Dan kan je altijd inloggen, ook
    als Authentik niet ingesteld of plat is. DB-fout = False (oude, veilige stand)."""
    from . import lokale_accounts
    return lokale_accounts.aantal_actief() > 0


def vergrendeld() -> bool:
    """Staat het dashboard in alleen-lezen omdat er GEEN enkele manier is om in te
    loggen (stand auto, OIDC onvolledig én geen lokaal account)? Voor de banner.
    WAAROM (V3, principe 1-12): lokale login is een volwaardige login; zonder
    Authentik-config maar met een lokaal account hoort het dashboard gewoon te werken."""
    return (config.AUTH_ENABLED and config.AUTH_MODUS != "aan" and bool(ontbrekende_config())
            and not lokaal_mogelijk())


def login_pad() -> str:
    """Waar een niet-ingelogde browser heen moet. Enkel Authentik ingesteld en geen
    lokaal account: meteen naar Authentik (geen extra klik, zoals vroeger). Anders
    de keuzepagina met het lokale formulier (en de Authentik-knop als die werkt)."""
    if not ontbrekende_config() and not lokaal_mogelijk():
        return "/auth/login"
    return "/auth/aanmelden"


def actor_uit_sessie(sessie: dict | None) -> str | None:
    """'ui:<gebruiker>' uit een (al door SessionMiddleware gelezen) sessie, of None.
    WAAROM los van de Request: de actielog-middleware werkt op ASGI-niveau (enkel
    de scope) en moet exact dezelfde naam gebruiken als de audit-trails, zodat
    finding_events, engagement_events en action_log dezelfde 'wie' tonen."""
    g = (sessie or {}).get("gebruiker")
    return _actor_van(g)


def _actor_van(g: dict | None) -> str | None:
    if not g:
        return None
    # V4: een lokaal account is een andere identiteit dan een SSO-gebruiker met
    # dezelfde naam. De bron staat dus in de actor: 'ui:lokaal:alice' vs 'ui:alice'.
    # WAAROM: anders vallen twee verschillende mensen in het actielogboek en bij
    # "mijn bevindingen" samen zodra Authentik iemand "alice" noemt.
    if g.get("via") == "lokaal" and g.get("token"):
        # V5: een API-token van een lokaal account: zichtbaar als API, niet als klik.
        return "api:lokaal:" + str(g.get("gebruikersnaam") or "?")[:90]
    if g.get("via") == "lokaal":
        return "ui:lokaal:" + str(g.get("gebruikersnaam") or "?")[:90]
    return "ui:" + str(g.get("gebruikersnaam") or g.get("email") or g.get("sub") or "?")[:100]


def actor_uit_scope(scope) -> str | None:
    """Zoals actor_uit_sessie, maar telt ook forward-auth mee (zie gebruiker_uit_scope)."""
    return _actor_van(gebruiker_uit_scope(scope))


def actor(request: Request) -> str:
    """Korte naam voor audit-logs ('ui:alice'). Zonder login: 'ui' (zoals vroeger)."""
    return actor_uit_scope(request.scope) or "ui"


# -----------------------------------------------------------------------------
# OIDC-discovery en JWKS (gecachet; Authentik verandert die zelden)
# -----------------------------------------------------------------------------
_cache_lock = threading.Lock()
_discovery: dict | None = None
_discovery_ts = 0.0
_jwks: dict | None = None
_jwks_ts = 0.0
_CACHE_SEC = 3600


def _http() -> httpx.Client:
    """HTTP-client naar Authentik. TLS-verificatie instelbaar (true/false/pad naar
    eigen CA), net als bij Proxmox."""
    return httpx.Client(verify=config.AUTH_OIDC_VERIFY_TLS, timeout=config.AUTH_OIDC_TIMEOUT)


def discovery() -> dict:
    """Haalt <issuer>/.well-known/openid-configuration op (1 uur in cache) en
    controleert dat de issuer die Authentik zelf opgeeft overeenkomt met de config.
    WAAROM die check: zo kan een verkeerd ingestelde URL nooit tokens van een
    ándere provider/app laten aanvaarden."""
    global _discovery, _discovery_ts
    with _cache_lock:
        if _discovery and time.time() - _discovery_ts < _CACHE_SEC:
            return _discovery
    url = config.AUTH_OIDC_ISSUER.rstrip("/") + "/.well-known/openid-configuration"
    with _http() as c:
        r = c.get(url)
        r.raise_for_status()
        d = r.json()
    if str(d.get("issuer", "")).rstrip("/") != config.AUTH_OIDC_ISSUER.rstrip("/"):
        raise ValueError(
            f"issuer in discovery ({d.get('issuer')!r}) komt niet overeen met "
            f"AUTH_OIDC_ISSUER ({config.AUTH_OIDC_ISSUER!r})"
        )
    for veld in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not d.get(veld):
            raise ValueError(f"discovery mist '{veld}'")
    with _cache_lock:
        _discovery, _discovery_ts = d, time.time()
    return d


def _jwks_sleutel(kid: str | None, forceer: bool = False):
    """Zoekt de publieke sleutel met deze 'kid' in Authentiks JWKS. Onbekende kid
    -> één keer de JWKS opnieuw ophalen (sleutelrotatie), daarna opgeven."""
    global _jwks, _jwks_ts
    with _cache_lock:
        verouderd = not _jwks or time.time() - _jwks_ts > _CACHE_SEC
    if forceer or verouderd:
        with _http() as c:
            r = c.get(discovery()["jwks_uri"])
            r.raise_for_status()
            nieuw = r.json()
        with _cache_lock:
            _jwks, _jwks_ts = nieuw, time.time()
    for k in (_jwks or {}).get("keys", []):
        if kid is None or k.get("kid") == kid:
            return jwt.PyJWK(k).key
    if not forceer:
        return _jwks_sleutel(kid, forceer=True)
    raise ValueError(f"geen sleutel met kid={kid!r} in de JWKS van Authentik")


def valideer_id_token(id_token: str, nonce: str, client_secret: str) -> dict:
    """Controleert het ID-token volledig en geeft de claims terug.
    Gecontroleerd: handtekening, algoritme (vaste lijst), issuer, audience =
    onze client-id, exp/iat (60 s speling voor klokverschil) en de nonce uit de
    sessie (tegen het opnieuw afspelen van een oud token)."""
    kop = jwt.get_unverified_header(id_token)
    alg = kop.get("alg")
    if alg in _ASYM_ALGS:
        sleutel = _jwks_sleutel(kop.get("kid"))
    elif alg in _SYM_ALGS:
        sleutel = client_secret
    else:
        raise ValueError(f"ID-token met niet-toegestaan algoritme {alg!r}")
    claims = jwt.decode(
        id_token,
        sleutel,
        algorithms=[alg],
        audience=config.AUTH_OIDC_CLIENT_ID,
        issuer=discovery()["issuer"],
        leeway=60,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
    if not nonce or not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise ValueError("nonce in ID-token klopt niet met de sessie")
    return claims


def _groepen_ok(groepen: list[str]) -> bool:
    """Optionele extra poort: AUTH_ALLOWED_GROUPS leeg = iedereen die Authentik
    toelaat; anders moet de gebruiker in minstens één van die groepen zitten.
    WAAROM dubbel: de eerste poort is de policy-binding in Authentik zelf; deze
    houdt stand als die binding ooit per ongeluk verdwijnt."""
    if not config.AUTH_ALLOWED_GROUPS:
        return True
    return bool(set(groepen) & set(config.AUTH_ALLOWED_GROUPS))


def mag_beheren(gebruiker: dict | None) -> bool:
    """Mag deze gebruiker iets wijzigen? Login uit = ja. Lokaal account = zijn rol.
    SSO/proxy: enkel leden van een groep uit AUTH_BEHEER_GROUPS (leeg = niemand, PT-18)."""
    if not config.AUTH_ENABLED:
        return True
    # V2: een lokaal account draagt zijn rol zelf (beheer/lezen), los van Authentik-groepen.
    # PT-01: een bezoeker zonder sessie is NOOIT beheerder. Vroeger gaf "geen
    # AUTH_BEHEER_GROUPS" ook hem beheerrechten, zodat de tweede slot van de routes
    # (_mag_beheren) open stond precies wanneer de eerste (de login) dat ook deed.
    if gebruiker is None:
        return False
    if gebruiker.get("via") == "lokaal":
        return gebruiker.get("rol") == "beheer"
    if not config.AUTH_BEHEER_GROUPS:
        # PT-18 (security review 21-12): zonder AUTH_BEHEER_GROUPS was ELKE gebruiker
        # die Authentik doorliet beheerder. Nu is een SSO-/proxygebruiker dan alleen-
        # lezen; beheerrecht vraagt een groep uit AUTH_BEHEER_GROUPS. Een lokaal account
        # (hierboven) houdt zijn eigen rol: de lokale login blijft altijd volledig werken.
        return False
    groepen = (gebruiker or {}).get("groepen") or []
    return bool(set(groepen) & set(config.AUTH_BEHEER_GROUPS))


def mag_beheren_request(request: Request) -> bool:
    """Zelfde als mag_beheren, voor routes en templates."""
    return mag_beheren(huidige_gebruiker(request))


def eigen_namen(g: dict | None) -> set[str]:
    """Alle namen waaronder een bevinding "van mij" kan staan (veld
    eigenaar is vrije tekst): gebruikersnaam, e-mail, het deel vóór de @, de
    volledige naam en de actor-vorm 'ui:<naam>'. Kleine letters. Leeg zonder login.
    WAAROM zo ruim: mensen typen als eigenaar 'alice', 'Alice B.' of een e-mail;
    zonder vaste koppeling met Authentik is een exacte match op één veld te streng."""
    if not g:
        return set()
    namen = set()
    # V4: een expliciet gekoppeld lokaal account (of de lokale login zelf) telt ook.
    # Nooit op naam afgeleid: enkel wat in de sessie staat na een lokale login of
    # na het koppelen met wachtwoord + MFA.
    lokaal = g.get("gebruikersnaam") if g.get("via") == "lokaal" else g.get("lokaal_account")
    if lokaal:
        namen.add("lokaal:" + str(lokaal).lower())
        namen.add("ui:lokaal:" + str(lokaal).lower())
    for v in (g.get("gebruikersnaam"), g.get("email"), g.get("naam")):
        v = str(v or "").strip().lower()
        if v:
            namen.add(v)
            if "@" in v:
                namen.add(v.split("@", 1)[0])
    a = _actor_van(g)
    if a:
        namen.add(a.lower())
    return namen


def is_van(eigenaar, namen: set[str]) -> bool:
    """Is deze eigenaar (vrije tekst) één van de namen? Hoofdletterongevoelig."""
    e = str(eigenaar or "").strip().lower()
    return bool(e) and e in namen


def _eigen_tokens(g: dict | None) -> list[dict] | None:
    """V5: API-tokens van het ingelogde lokale account (zonder hash), of None als je
    niet lokaal ingelogd bent. DB-fout: lege lijst (de pagina mag niet stuk)."""
    if not g or g.get("via") != "lokaal" or g.get("token"):
        return None
    try:
        from . import lokale_accounts
        return lokale_accounts.tokens(str(g.get("gebruikersnaam") or ""))
    except Exception:
        return []


def wie_ben_ik(request: Request) -> dict:
    """Alles wat de "wie ben ik"-pagina (/ik) toont: de gebruiker, zijn
    Authentik-groepen, welke daarvan beheerrecht geven, de rol die daaruit volgt,
    wanneer de sessie verloopt en in welke login-stand het dashboard staat.
    WAAROM: rollen komen uit groepen in Authentik. Zonder deze pagina kon je enkel
    raden waarom een knop een 403 gaf. Enkel lezen; nooit tokens of secrets."""
    g = huidige_gebruiker(request)
    groepen = list((g or {}).get("groepen") or [])
    sessie = request.scope.get("session") or {}
    login_ts = sessie.get("login_ts") if g and g.get("via") != "proxy" else None
    if not config.AUTH_ENABLED:
        stand = "uit"
    elif vergrendeld():
        stand = "vergrendeld"
    else:
        stand = "aan"
    return {
        "gebruiker": g,
        "via": (g or {}).get("via") or ("oidc" if g else None),
        "groepen": [{"naam": x, "beheer": x in config.AUTH_BEHEER_GROUPS,
                     "toegang": x in config.AUTH_ALLOWED_GROUPS} for x in groepen],
        "beheer_groepen": list(config.AUTH_BEHEER_GROUPS),
        "toegang_groepen": list(config.AUTH_ALLOWED_GROUPS),
        "mag_beheren": (mag_beheren(g) and stand != "vergrendeld"),
        "stand": stand,
        "modus": config.AUTH_MODUS,
        "proxy_actief": bool(config.AUTH_PROXY_IPS),
        "actor": actor(request),
        "namen": sorted(eigen_namen(g)),
        # V4: koppeling met een lokaal account (enkel expliciet, zie /ik/koppelen).
        "lokaal_account": (g or {}).get("lokaal_account"),
        "kan_koppelen": bool(g and not (g.get("via") in ("lokaal", "proxy")) and g.get("sub")
                             and not g.get("lokaal_account")),
        "rol_lokaal": (g or {}).get("rol") if (g or {}).get("via") == "lokaal" else None,
        "tokens": _eigen_tokens(g),
        "login_ts": login_ts,
        "verloopt_ts": (float(login_ts) + config.AUTH_SESSION_MAX_UUR * 3600) if login_ts else None,
    }


# Paden die een alleen-lezen-gebruiker toch mag POSTen. De kill-switch-route laat
# een alleen-lezen-gebruiker enkel AANzetten (stilleggen), niet vrijgeven: dat
# controleert de route zelf (main.scheduler_killswitch).
# V4: koppelen/ontkoppelen raakt enkel je eigen identiteit (geeft geen extra rechten:
# een SSO-sessie houdt de rol uit de Authentik-groepen), dus ook voor alleen-lezen.
# V5: ook je eigen API-tokens beheren (een token krijgt nooit meer dan je eigen rol).
# Over & updates (13-12): je eigen taal kiezen (enkel een cookie) en "Nu controleren"
# (leest enkel GitHub Releases) wijzigen niets aan de app, dus ook voor alleen-lezen.
TAAL_PAD = "/taal"
THEMA_PAD = "/thema"      # idem: enkel een cookie van de bezoeker zelf
# PT-01: in de vergrendelde stand blijven enkel statische bestanden (CSS/JS, geen
# gegevens) open naast OPEN_PADEN, STOP en de taalkeuze.
_STATIC_PREFIX = "/static/"
_ALLEEN_LEZEN_TOEGELATEN = {"/auth/logout", "/scheduler/killswitch", STOP_PAD,
                            "/ik/koppelen", "/ik/ontkoppelen", "/ik/tokens", "/ik/tokens/intrekken",
                            TAAL_PAD, THEMA_PAD, "/beheer/over/controleer"}


def _log_geweigerd(gebruiker: dict | None, scope) -> None:
    """Een geweigerde wijziging hoort in het actielogboek (de actielog-middleware
    zit binnen deze middleware en ziet de request dus nooit). Nooit-fataal."""
    try:
        from . import actielog
        naam = _actor_van(gebruiker) or "ui:?"   # V4: zelfde vorm als elders (bron erbij)
        actielog.log_actie("http.geweigerd", actor=naam[:100], doel=scope.get("path", ""),
                           commando=f"{scope.get('method')} {scope.get('path', '')}",
                           resultaat="HTTP 403 alleen-lezen (geen beheergroep)")
    except Exception as e:
        _log.warning("geweigerde wijziging niet gelogd: %s", e)


def _log_vergrendeld(scope) -> None:
    """Geweigerde wijziging in de vergrendelde stand -> actielogboek, begrensd zoals
    andere anonieme acties: hooguit één rij per adres per minuut. Het pad telt niet mee
    in die grens (het is vrij te kiezen). Nooit-fataal."""
    try:
        from . import actielog
        adres = client_adres(scope)
        loggen, onderdrukt = actielog._anoniem_toelaten(adres, "(vergrendeld)")
        if not loggen:
            return
        actielog.log_actie("http.geweigerd", actor="ui", doel=scope.get("path", ""),
                           commando=f"{scope.get('method')} {scope.get('path', '')}",
                           resultaat="HTTP 403 vergrendeld (login niet ingesteld)",
                           details={"client_ip": adres,
                                    **({"onderdrukt_vorige_minuut": onderdrukt} if onderdrukt else {})})
    except Exception as e:
        _log.warning("vergrendelde wijziging niet gelogd: %s", e)


# Noodrem-knop op de fout-/vergrendelpagina's: STOP werkt ook zonder login.
_STOP_FORM = ('<form method="post" action="/scheduler/stop" style="margin:16px 0">'
              '<button type="submit" style="background:#b3261e;color:#fff;border:0;'
              'padding:8px 14px;border-radius:6px;font-weight:700">■ STOP scheduler</button>'
              '</form>')


# -----------------------------------------------------------------------------
# Middleware: elke request behalve /auth/* vereist een geldige sessie
# -----------------------------------------------------------------------------
def _pagina(titel: str, body: str, status: int, taal: str = "en") -> HTMLResponse:
    return foutpagina.pagina(titel, body, status, taal)


# Tweetaligheid (16-12): de fout-, vergrendel- en loginpagina's in de taal van de
# bezoeker (cookie 'taal', anders APP_TAAL). Teksten met opmaak komen uit onze eigen
# web/locales (auth.*); ingevulde waarden worden hier ge-escapet.
def _taal_scope(scope) -> str:
    """Taal in de middleware (daar is nog geen Request-object)."""
    return i18n.taal_van(Request(scope))


def _tt(taal: str, sleutel: str, /, **waarden) -> str:
    return i18n.t(sleutel, taal, **waarden)


def _terug(taal: str, naar: str = "/") -> str:
    return f'<p><a href="{naar}">{html.escape(_tt(taal, "auth.terug"))}</a></p>'


def _sessie_getal(waarde) -> float:
    """Getal uit de sessie (login_ts, sv). Ontbreekt het: 0. Ongeldig: -1.
    Float('abc') of int(None) gaf een 500 i.p.v. "opnieuw inloggen". De
    cookie is ondertekend, maar na een sleutel- of formaatwijziging kan er toch iets
    vreemds in staan; dat moet als verlopen tellen, nooit als fout.
    WAAROM 0 en -1: login_ts 0 of -1 = heel oud = verlopen. sv ontbreekt bij sessies
    van vóór D5 en gold toen als versie 0; -1 past op geen enkele versie = verlopen."""
    if waarde is None:
        return 0.0
    if isinstance(waarde, bool) or not isinstance(waarde, (int, float, str)):
        return -1.0
    try:
        g = float(waarde)
    except (ValueError, OverflowError):
        return -1.0
    return g if math.isfinite(g) else -1.0


async def _stuur_pagina(scope, receive, send, *args) -> None:
    """_pagina() opbouwen in een thread en versturen. WAAROM: de pagina leest de
    huisstijl uit de database, en op de event-loop staat bij een trage database dan de
    hele app stil, STOP inbegrepen."""
    from starlette.concurrency import run_in_threadpool
    pagina = await run_in_threadpool(_pagina, *args)
    await pagina(scope, receive, send)


class AuthMiddleware:
    """Pure ASGI-middleware (geen BaseHTTPMiddleware: die is trager en kan
    achtergrondtaken/streaming verstoren). Moet BINNEN de SessionMiddleware
    draaien, zodat scope['session'] al gevuld is."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not config.AUTH_ENABLED:
            # Login uit (bewuste keuze in config.env) of geen HTTP (lifespan):
            # ongewijzigd doorlaten. Bij het opstarten loggen we luid dat het uit staat.
            await self.app(scope, receive, send)
            return

        pad = scope.get("path", "")
        methode = scope.get("method", "GET")
        if pad in OPEN_PADEN:
            await self.app(scope, receive, send)
            return

        # V5: API-token van een lokaal account (Authorization: Bearer orl_...). Geldt
        # enkel voor deze request, nooit in de cookie. Een ongeldig orl_-token = 401,
        # nooit stil doorvallen naar een andere login.
        tk = bearer_lokaal(scope)
        if tk is not None:
            from starlette.concurrency import run_in_threadpool
            from . import lokale_accounts
            tg = await run_in_threadpool(lokale_accounts.token_gebruiker, tk)
            if not tg:
                await JSONResponse({"fout": "ongeldig of ingetrokken token"},
                                   status_code=401)(scope, receive, send)
                return
            scope["orch_token_gebruiker"] = tg
        # Forward-auth van een vertrouwde proxy telt als login (niet in de cookie).
        pg = scope.get("orch_token_gebruiker") or proxy_gebruiker(scope)
        if pg and pg.get("via") == "proxy":
            scope["orch_proxy_gebruiker"] = pg

        sessie = scope.get("session") or {}
        gebruiker = pg or sessie.get("gebruiker")
        # Absolute sessieduur: SessionMiddleware verlengt de cookie bij elke request
        # (glijdend venster); hier dwingen we af dat een login hooguit
        # AUTH_SESSION_MAX_UUR geldig is, hoe actief je ook bent.
        verlopen = (gebruiker is not None and not pg and
                    time.time() - _sessie_getal(sessie.get("login_ts")) > config.AUTH_SESSION_MAX_UUR * 3600)
        # Ingetrokken = de sessie draagt een oudere sessieversie dan de DB.
        # Sessies van vóór deze wijziging hebben geen 'sv' en gelden als versie 0.
        if gebruiker is not None and not pg and not verlopen:
            from starlette.concurrency import run_in_threadpool
            huidig = await run_in_threadpool(sessie_versie)
            verlopen = _sessie_getal(sessie.get("sv")) != huidig
        # Deep scan 20-12: this session was signed out (or has no valid sid).
        if gebruiker is not None and not pg and not verlopen:
            verlopen = await run_in_threadpool(sessie_ingetrokken, sessie.get("sid"))
        # V2: een lokaal account dat intussen uitgeschakeld of gewist is, verliest zijn
        # sessie (binnen 2 s, zie lokale_accounts.actieve_stand). De rol komt vers uit de DB.
        # Ook een sessie van vóór een nieuw wachtwoord, een nieuw MFA-geheim of het
        # uitschakelen van het account geldt niet meer: haar 'av' is dan ouder dan de
        # sessieversie van het account. Sessies zonder 'av' (van vóór deze controle)
        # gelden als versie 0.
        if gebruiker is not None and not pg and not verlopen and gebruiker.get("via") == "lokaal":
            from starlette.concurrency import run_in_threadpool
            from . import lokale_accounts
            try:
                stand = await run_in_threadpool(lokale_accounts.actieve_stand,
                                                str(gebruiker.get("gebruikersnaam") or ""))
            except lokale_accounts.RolOnbekend:
                # De database is even weg: niets tonen, maar de sessie wel houden. Vroeger
                # was iedereen met een lokaal account na een korte storing uitgelogd.
                if pad == STOP_PAD and methode == "POST":
                    await self.app(scope, receive, send)
                    return
                taal = _taal_scope(scope)
                await _stuur_pagina(scope, receive, send, _tt(taal, "auth.storing"), _tt(taal, "auth.storing_uitleg") + _STOP_FORM
                              + _terug(taal, "/"), 503, taal)
                return
            if stand is None or _sessie_getal(sessie.get("av")) != stand[1]:
                verlopen = True
            elif stand[0] != gebruiker.get("rol"):
                gebruiker = {**gebruiker, "rol": stand[0]}
                sessie["gebruiker"] = gebruiker
        if gebruiker and not verlopen:
            # Rollen: een alleen-lezen-gebruiker mag kijken, niet wijzigen.
            methode = scope.get("method", "GET")
            if (methode not in ("GET", "HEAD", "OPTIONS") and not mag_beheren(gebruiker)
                    and pad not in _ALLEEN_LEZEN_TOEGELATEN):
                from starlette.concurrency import run_in_threadpool
                await run_in_threadpool(_log_geweigerd, gebruiker, scope)
                taal = _taal_scope(scope)
                await _stuur_pagina(scope, receive, send, _tt(taal, "auth.alleen_lezen"), _tt(taal, "auth.alleen_lezen_uitleg")
                              + _terug(taal), 403, taal)
                return
            await self.app(scope, receive, send)
            return
        if verlopen:
            sessie.clear()

        # Niet ingelogd. STOP mag altijd: stilleggen is veilig en mag nooit achter
        # een kapotte of ontbrekende login vastzitten.
        if pad == STOP_PAD and methode == "POST":
            await self.app(scope, receive, send)
            return

        from starlette.concurrency import run_in_threadpool
        mist = ontbrekende_config()
        # V3: met een actief lokaal account is er altijd een login, dus dan geen 503
        # en geen vergrendelde stand maar gewoon "eerst inloggen".
        lokaal = await run_in_threadpool(lokaal_mogelijk) if mist else False
        if mist and not lokaal and config.AUTH_MODUS == "aan":  # expliciet true: alles dicht
            # FAIL-CLOSED: login gevraagd maar niet volledig ingesteld -> niets tonen.
            taal = _taal_scope(scope)
            body = (_tt(taal, "auth.config_onvolledig") + "<ul>"
                    + "".join(f"<li><code>{m}</code></li>" for m in mist)
                    + "</ul>" + _tt(taal, "auth.dicht_tot") + _STOP_FORM)
            await _stuur_pagina(scope, receive, send, _tt(taal, "auth.niet_geconfigureerd"), body, 503, taal)
            return
        if mist and not lokaal:
            # Stand auto zonder (volledige) login: VERGRENDELD.
            # PT-01 (security review 21-12): vroeger was "vergrendeld" = alles lezen
            # zonder login (bevindingen, rapporten, actielogboek, archief, een live
            # Proxmox-call). Nu toont deze stand enkel de instelpagina: hoe je het
            # eerste account maakt, plus de STOP-knop. Statische bestanden (CSS/JS,
            # geen gegevens) en de taalkeuze (enkel een cookie) blijven open, zodat
            # die pagina in de eigen taal te lezen is.
            if methode in ("GET", "HEAD") and (pad.startswith(_STATIC_PREFIX) or pad.startswith("/huisstijl")):
                await self.app(scope, receive, send)
                return
            if pad in (TAAL_PAD, THEMA_PAD) and methode == "POST":
                await self.app(scope, receive, send)
                return
            taal = _taal_scope(scope)
            if methode in ("GET", "HEAD", "OPTIONS"):
                # Lezen geeft niets prijs: geen log-rij (PT-14), enkel de uitleg.
                await _stuur_pagina(scope, receive, send, _tt(taal, "auth.vergrendeld"), _tt(taal, "auth.vergrendeld_uitleg")
                              + _STOP_FORM, 403, taal)
                return
            await run_in_threadpool(_log_vergrendeld, scope)
            await _stuur_pagina(scope, receive, send, _tt(taal, "auth.vergrendeld"), _tt(taal, "auth.vergrendeld_uitleg") + _STOP_FORM
                          + _terug(taal), 403, taal)
            return

        naar = "/auth/aanmelden" if mist else await run_in_threadpool(login_pad)
        if methode in ("GET", "HEAD"):
            # Browser: naar de login, en daarna terug naar waar je was.
            doel = URL(scope=scope)
            terug = doel.path + (f"?{doel.query}" if doel.query else "")
            resp = RedirectResponse(naar + "?" + urlencode({"next": terug}), status_code=302)
        else:
            # POST/API zonder sessie: weigeren, niet stil doorsturen (de actie zou
            # anders na de login 'verloren' lijken of dubbel gebeuren).
            resp = JSONResponse({"fout": "niet ingelogd", "login": naar}, status_code=401)
        await resp(scope, receive, send)


# -----------------------------------------------------------------------------
# Routes: /auth/login, /auth/callback, /auth/logout
# -----------------------------------------------------------------------------
@router.get("/auth/login")
def login(request: Request, next: str = "/"):
    """Start de OIDC-flow: state (tegen CSRF op de callback), nonce (tegen replay
    van een ID-token) en PKCE (tegen het onderscheppen van de code) in de sessie,
    en dan door naar Authentik."""
    bestemming = _veilig_next(next)
    if huidige_gebruiker(request):
        return RedirectResponse(bestemming, status_code=302)
    mist = ontbrekende_config()
    if mist and lokaal_mogelijk():
        # V3: Authentik niet ingesteld, maar lokaal inloggen kan: daarheen.
        return RedirectResponse("/auth/aanmelden?" + urlencode({"next": bestemming}), status_code=302)
    if mist:
        # Geen OIDC ingesteld: uitleg i.p.v. een fout van de login-server.
        taal = i18n.taal_van(request)
        return _pagina(_tt(taal, "auth.niet_ingesteld"),
                       _tt(taal, "auth.niet_ingesteld_uitleg") + "<ul>"
                       + "".join(f"<li><code>{m}</code></li>" for m in mist)
                       + "</ul>" + _tt(taal, "auth.zie_runbook"), 503, taal)
    try:
        d = discovery()
    except Exception as e:  # Authentik onbereikbaar of fout ingesteld
        _log.error("OIDC-discovery mislukt: %s", e)
        taal = i18n.taal_van(request)
        return _pagina(_tt(taal, "auth.onbereikbaar"),
                       _tt(taal, "auth.onbereikbaar_uitleg")
                       # V3: Authentik plat mag je niet buitensluiten: lokale login als uitweg.
                       + '<p><a href="/auth/aanmelden?' + html.escape(urlencode({"next": bestemming}), quote=True)
                       + '">' + html.escape(_tt(taal, "auth.lokaal_inloggen")) + "</a> "
                       + html.escape(_tt(taal, "auth.lokaal_wat")) + "</p>", 502, taal)

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    request.session["oidc_flow"] = {
        "state": state, "nonce": nonce, "verifier": verifier,
        "next": bestemming, "ts": time.time(),
    }
    params = {
        "response_type": "code",
        "client_id": config.AUTH_OIDC_CLIENT_ID,
        "redirect_uri": config.AUTH_REDIRECT_URL,
        "scope": config.AUTH_OIDC_SCOPES,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return RedirectResponse(d["authorization_endpoint"] + "?" + urlencode(params), status_code=302)


@router.get("/auth/callback")
def callback(request: Request, code: str = "", state: str = "", error: str = ""):
    """Authentik stuurt de browser hier terug. Code server-side inruilen, het
    ID-token valideren en de gebruiker in de sessie zetten."""
    flow = request.session.pop("oidc_flow", None)  # éénmalig bruikbaar
    taal = i18n.taal_van(request)
    weer = '<p><a href="/auth/login">' + html.escape(_tt(taal, "auth.opnieuw")) + "</a></p>"
    if error:
        # O8: 'error' komt uit de URL. Zonder filter kon een regeleinde erin een
        # valse regel in de containerlog zetten ("…\nlogin: admin").
        _log.warning("login geweigerd door Authentik: %s",
                     stuurtekens.zonder_stuurtekens(error, een_regel=True)[:100])
        return _pagina(_tt(taal, "auth.geweigerd"), _tt(taal, "auth.geweigerd_uitleg") + weer, 403, taal)
    # O8: compare_digest op bytes. Met een str vol niet-ASCII-tekens ('state=é')
    # gooit het een TypeError: dat werd een 500 in plaats van "Login verlopen".
    if (not isinstance(flow, dict) or not code or not state or len(state) > 200 or len(code) > 2000
            or not secrets.compare_digest(state.encode("utf-8"),
                                          str(flow.get("state", "")).encode("utf-8"))
            or time.time() - _sessie_getal(flow.get("ts")) > _FLOW_MAX_SEC):
        _log.warning("login-callback met ongeldige/verlopen state geweigerd")
        return _pagina(_tt(taal, "auth.verlopen"), _tt(taal, "auth.verlopen_uitleg") + weer, 400, taal)

    client_secret = _lees_secret(config.AUTH_OIDC_CLIENT_SECRET_FILE)
    try:
        d = discovery()
        with _http() as c:
            r = c.post(d["token_endpoint"], data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": config.AUTH_REDIRECT_URL,
                "client_id": config.AUTH_OIDC_CLIENT_ID,
                "client_secret": client_secret,
                "code_verifier": flow["verifier"],
            })
        if r.status_code != 200:
            # Enkel de status loggen: de body kan gevoelige info bevatten.
            raise ValueError(f"token-endpoint gaf HTTP {r.status_code}")
        id_token = r.json().get("id_token")
        if not id_token:
            raise ValueError("geen id_token in het token-antwoord")
        claims = valideer_id_token(id_token, flow["nonce"], client_secret)
    except Exception as e:
        _log.warning("login mislukt: %s", e)
        return _pagina(_tt(taal, "auth.mislukt"), _tt(taal, "auth.mislukt_uitleg") + weer, 403, taal)

    groepen = claims.get("groups") or []
    if not isinstance(groepen, list):
        groepen = []
    # O8: namen uit het token komen in de log ("login: …"), in de UI en in het
    # actielogboek (actor 'ui:<naam>'). Eén regel, zonder stuurtekens.
    gebruikersnaam = stuurtekens.zonder_stuurtekens(
        str(claims.get("preferred_username") or claims.get("email") or claims["sub"]),
        een_regel=True).strip() or str(claims["sub"])[:100]
    if not _groepen_ok(groepen):
        _log.warning("login geweigerd voor %s: niet in AUTH_ALLOWED_GROUPS", gebruikersnaam)
        return _pagina(_tt(taal, "auth.geen_toegang"), _tt(taal, "auth.geen_toegang_uitleg"), 403, taal)

    # Nieuwe sessie-inhoud (oude waarden weg = geen session fixation).
    request.session.clear()
    request.session["gebruiker"] = {
        "sub": claims["sub"],
        "gebruikersnaam": str(gebruikersnaam)[:100],
        "naam": stuurtekens.zonder_stuurtekens(str(claims.get("name") or gebruikersnaam),
                                               een_regel=True)[:100],
        "email": str(claims.get("email") or "")[:200],
        # Groepen afkappen: de cookie mag niet boven ~4 KB uitkomen.
        "groepen": [str(g)[:60] for g in groepen[:20]],
    }
    # V4: enkel een EXPLICIET gekoppeld lokaal account (op sub, nooit op naam of
    # e-mail). Er wordt hier nooit een account aangemaakt of gekoppeld.
    try:
        from . import lokale_accounts
        gekoppeld = lokale_accounts.account_voor_sub(str(claims["sub"]))
    except Exception as e:   # DB weg: inloggen via Authentik mag daar niet op stuklopen
        _log.warning("koppeling niet opgezocht: %s", type(e).__name__)
        gekoppeld = None
    if gekoppeld:
        request.session["gebruiker"]["lokaal_account"] = gekoppeld
    request.session["login_ts"] = time.time()
    request.session["sid"] = nieuwe_sid()   # deep scan 20-12: revocable on logout
    # Huidige sessieversie (vers uit de DB) in de ondertekende cookie.
    request.session["sv"] = sessie_versie(vers=True)
    _log.info("login: %s", gebruikersnaam)
    return RedirectResponse(_veilig_next(flow.get("next")), status_code=303)


# -----------------------------------------------------------------------------
# Lokale login: gebruiker + wachtwoord + MFA, los van Authentik
# -----------------------------------------------------------------------------
# WAAROM: "Authentik/LDAP is een toevoeging, geen omzetting". Ligt
# Authentik of de proxy plat, dan moet een beheerder nog altijd binnen kunnen.
# Velden: 'wachtwoord' en 'mfa_token' vallen onder de geheime veldnamen van het
# actielogboek (zie actielog._GEHEIM_WOORD) en komen er dus als *** in.
_LOKAAL_FORM = """<form method="post" action="/auth/lokaal" autocomplete="on">
<input type="hidden" name="next" value="{next}">
<p><label>{l_gebruiker}<br><input name="gebruiker" autocomplete="username" required
 autocapitalize="none" maxlength="64" value="{naam}"></label></p>
<p><label>{l_wachtwoord}<br><input name="wachtwoord" type="password" autocomplete="current-password"
 required maxlength="1024"></label></p>
<p><label>{l_code}<br><input name="mfa_token" inputmode="numeric"
 autocomplete="one-time-code" pattern="[0-9 ]{{6,7}}" required maxlength="7"></label></p>
<p><button type="submit">{l_inloggen}</button></p></form>"""


def _lokaal_pagina(next_pad: str, naam: str = "", fout: str = "", status: int = 200,
                   taal: str = "en") -> HTMLResponse:
    body = (f'<p class="fout">{html.escape(fout)}</p>' if fout else "")
    if not ontbrekende_config():
        # V3: beide keuzes op één pagina. Authentik bovenaan (de gewone weg), het lokale
        # formulier eronder (altijd: ook als Authentik of de proxy plat ligt).
        body += ('<p><a href="/auth/login?' + html.escape(urlencode({"next": next_pad}), quote=True)
                 + '" class="knop">'
                 + html.escape(_tt(taal, "auth.via_authentik")) + "</a></p><p>"
                 + html.escape(_tt(taal, "auth.of_lokaal")) + "</p>")
    body += _LOKAAL_FORM.format(next=html.escape(next_pad, quote=True), naam=html.escape(naam, quote=True),
                                **{k: html.escape(_tt(taal, "auth." + k)) for k in
                                   ("l_gebruiker", "l_wachtwoord", "l_code", "l_inloggen")})
    return _pagina(_tt(taal, "auth.l_inloggen"), body, status, taal)


@router.get("/auth/aanmelden")
@router.get("/auth/lokaal")
def lokaal_form(request: Request, next: str = "/"):
    bestemming = _veilig_next(next)
    if huidige_gebruiker(request):
        return RedirectResponse(bestemming, status_code=302)
    return _lokaal_pagina(bestemming, taal=i18n.taal_van(request))


# Rem per client-adres, vóór de wachtwoordcontrole. Elke poging wordt vooraf geboekt en
# telt dus al mee terwijl ze nog rekent; een geslaagde login (of een storing) geeft haar
# plaats terug. Bewust in het geheugen (één proces; een herstart wist de teller, het
# slot per account in de DB blijft).
_MAX_ADRESSEN = 10000
_ip_pogingen: dict[str, list[float]] = {}
_ip_lock = threading.Lock()


def _adres_sleutel(ip: str) -> str:
    """Sleutel om op te tellen: IPv4 per adres, IPv6 per /64 (één toestel heeft daar
    vrije keuze uit 2^64 adressen)."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ip[:64]
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(ipaddress.ip_network((a, 64), strict=False))
    return str(a)


def _poging_boeken(ip: str) -> tuple[str, float] | None:
    """Boek één aanmeldpoging. Geeft een bewijs terug (voor _poging_terug), of None
    als dit adres aan zijn grens zit: dan wordt er niets gecontroleerd."""
    sleutel, nu = _adres_sleutel(ip), time.monotonic()
    grens = nu - config.LOKAAL_SLOT_MIN * 60
    with _ip_lock:
        pogingen = [t for t in _ip_pogingen.get(sleutel, []) if t > grens]
        if len(pogingen) >= config.LOKAAL_IP_POGINGEN:
            _ip_pogingen[sleutel] = pogingen
            return None
        if sleutel not in _ip_pogingen and len(_ip_pogingen) >= _MAX_ADRESSEN:
            # Geheugen begrenzen: eerst verlopen adressen weg, dan de langst stille.
            for k in [k for k, v in _ip_pogingen.items() if not v or v[-1] <= grens]:
                del _ip_pogingen[k]
            if len(_ip_pogingen) >= _MAX_ADRESSEN:
                oudste = sorted(_ip_pogingen, key=lambda k: _ip_pogingen[k][-1])
                for k in oudste[:_MAX_ADRESSEN // 10]:
                    del _ip_pogingen[k]
        _ip_pogingen[sleutel] = pogingen + [nu]
    return sleutel, nu


def _poging_terug(bewijs: tuple[str, float]) -> None:
    """De geboekte poging telt niet (geslaagd, of niet gecontroleerd door een storing)."""
    sleutel, ts = bewijs
    with _ip_lock:
        rij = _ip_pogingen.get(sleutel)
        if rij and ts in rij:
            rij.remove(ts)
            if not rij:
                del _ip_pogingen[sleutel]


async def _met_rem(request: Request, functie, *args):
    """Voer een controle van wachtwoord + code uit binnen de rem per adres; het adres
    gaat als laatste argument mee (voor het slot van het account). Gooit
    TeVeelPogingen zonder te rekenen als het adres aan zijn grens zit."""
    from starlette.concurrency import run_in_threadpool
    from . import lokale_accounts
    bewijs = _poging_boeken(client_adres(request.scope))
    if bewijs is None:
        raise TeVeelPogingen()
    try:
        uit = await run_in_threadpool(functie, *args, bewijs[0])
    except lokale_accounts.LoginFout:
        raise                       # enkel dit telt als mislukte poging
    except Exception:
        _poging_terug(bewijs)
        raise
    _poging_terug(bewijs)
    return uit


class TeVeelPogingen(Exception):
    """Dit client-adres zit aan LOKAAL_IP_POGINGEN."""


@router.post("/auth/lokaal")
async def lokaal_login(request: Request):
    """Wachtwoord en MFA-code samen controleren en een sessie starten. Bij een
    fout altijd dezelfde melding (geen hint over welk deel fout was)."""
    from starlette.concurrency import run_in_threadpool
    from . import lokale_accounts
    taal = i18n.taal_van(request)
    form = await request.form()
    naam = str(form.get("gebruiker") or "")[:64]
    bestemming = _veilig_next(str(form.get("next") or "/"))
    try:
        acc = await _met_rem(request, lokale_accounts.inloggen, naam,
                             str(form.get("wachtwoord") or "")[:1024],
                             str(form.get("mfa_token") or "")[:16])
    except TeVeelPogingen:
        return await run_in_threadpool(_lokaal_pagina, bestemming, naam, _tt(taal, "auth.te_veel_pogingen"), 429, taal)
    except lokale_accounts.LoginBezet:
        resp = await run_in_threadpool(_lokaal_pagina, bestemming, naam, _tt(taal, "auth.even_bezet"), 503, taal)
        resp.headers["Retry-After"] = "5"
        return resp
    except lokale_accounts.LoginFout:
        _log.warning("lokale login geweigerd: %s",
                     stuurtekens.zonder_stuurtekens(naam, een_regel=True)[:64])
        return await run_in_threadpool(_lokaal_pagina, bestemming, naam, _tt(taal, "auth.fout_login"), 401, taal)
    except Exception as e:  # DB weg e.d.: geen 500 met details
        _log.error("lokale login: %s", type(e).__name__)
        return await run_in_threadpool(_lokaal_pagina, bestemming, naam, _tt(taal, "auth.fout_db"), 503, taal)
    # Nieuwe sessie-inhoud (geen session fixation), zelfde vorm als na OIDC.
    request.session.clear()
    request.session["gebruiker"] = {
        "sub": "lokaal:" + acc["naam"], "gebruikersnaam": acc["naam"], "naam": acc["naam"],
        "email": "", "groepen": [], "via": "lokaal", "rol": acc["rol"],
    }
    request.session["login_ts"] = time.time()
    request.session["sid"] = nieuwe_sid()   # deep scan 20-12: revocable on logout
    request.session["sv"] = await run_in_threadpool(sessie_versie, True)
    # Sessieversie van het account, uit dezelfde rij als het gecontroleerde wachtwoord.
    request.session["av"] = acc["sessie_versie"]
    _log.info("lokale login: %s", acc["naam"])
    return RedirectResponse(bestemming, status_code=303)


# -----------------------------------------------------------------------------
# Koppelen met een lokaal account: enkel expliciet, met bevestiging
# -----------------------------------------------------------------------------
# WAAROM: principe 1-12: een SSO-login neemt nooit vanzelf een bestaand
# account over. Koppelen kan enkel vanuit een Authentik-sessie, met opnieuw het
# wachtwoord én een verse MFA-code van het lokale account. Ontkoppelen vraagt
# dezelfde bevestiging (of het beheerscript: 'ontkoppelen <naam>').
async def _koppel_route(request: Request, ontkoppelen: bool):
    from starlette.concurrency import run_in_threadpool
    from . import actielog, lokale_accounts
    g = huidige_gebruiker(request)
    if not g:
        return RedirectResponse("/auth/aanmelden?next=/ik", status_code=303)
    form = await request.form()
    wachtwoord = str(form.get("wachtwoord") or "")[:1024]
    code = str(form.get("mfa_token") or "")[:16]
    via = g.get("via") or "oidc"
    if ontkoppelen:
        naam = g.get("gebruikersnaam") if via == "lokaal" else g.get("lokaal_account")
    else:
        naam = str(form.get("gebruiker") or "")[:64]
    if (via == "proxy" or (not ontkoppelen and via != "oidc") or (ontkoppelen and not naam)):
        return RedirectResponse("/ik?koppeling=niet-mogelijk", status_code=303)
    try:
        if ontkoppelen:
            # Verse controle van het lokale account; daarna pas de koppeling weg.
            await _met_rem(request, lokale_accounts.inloggen, naam, wachtwoord, code)
            await run_in_threadpool(lokale_accounts.ontkoppel, naam)
        else:
            naam = await _met_rem(request, lokale_accounts.koppel, naam, wachtwoord, code,
                                  str(g.get("sub") or ""))
    except (lokale_accounts.LoginFout, TeVeelPogingen):
        return RedirectResponse("/ik?koppeling=fout", status_code=303)
    except lokale_accounts.KoppelFout as e:
        _log.warning("koppelen geweigerd: %s", stuurtekens.zonder_stuurtekens(str(e), een_regel=True)[:120])
        return RedirectResponse("/ik?koppeling=bezet", status_code=303)
    except Exception as e:  # DB weg e.d.
        _log.error("koppelen: %s", type(e).__name__)
        return RedirectResponse("/ik?koppeling=storing", status_code=303)
    actie = "account.ontkoppeld" if ontkoppelen else "account.gekoppeld"
    try:
        await run_in_threadpool(lambda: actielog.log_actie(
            actie, actor=_actor_van(g) or "ui:?", resultaat=str(naam)[:64]))
    except Exception as e:
        _log.warning("%s niet in actielog: %s", actie, e)
    nieuw = dict(g)
    if ontkoppelen:
        nieuw.pop("lokaal_account", None)
    else:
        nieuw["lokaal_account"] = naam
    if via != "proxy":
        request.session["gebruiker"] = nieuw
    _log.info("%s: %s <-> %s", actie, g.get("gebruikersnaam"), naam)
    return RedirectResponse("/ik?koppeling=" + ("weg" if ontkoppelen else "ok"), status_code=303)


@router.post("/ik/koppelen")
async def ik_koppelen(request: Request):
    return await _koppel_route(request, ontkoppelen=False)


@router.post("/ik/ontkoppelen")
async def ik_ontkoppelen(request: Request):
    return await _koppel_route(request, ontkoppelen=True)


# -----------------------------------------------------------------------------
# API-tokens beheren in "Wie ben ik"
# -----------------------------------------------------------------------------
# Enkel vanuit een lokale browser-login (niet met een token zelf: een gelekt token
# mag geen nieuwe tokens maken). Aanmaken vraagt opnieuw wachtwoord + MFA-code:
# een token blijft geldig na het uitloggen, dus een vergeten open sessie alleen
# mag er geen kunnen maken. Het token wordt één keer getoond.
@router.post("/ik/tokens")
async def ik_token_maken(request: Request):
    from starlette.concurrency import run_in_threadpool
    from . import actielog, lokale_accounts
    g = huidige_gebruiker(request)
    if not g or g.get("via") != "lokaal" or g.get("token"):
        return RedirectResponse("/ik?token=niet-mogelijk", status_code=303)
    form = await request.form()
    naam = str(g.get("gebruikersnaam") or "")
    try:
        await _met_rem(request, lokale_accounts.inloggen, naam,
                       str(form.get("wachtwoord") or "")[:1024], str(form.get("mfa_token") or "")[:16])
        info = await run_in_threadpool(lokale_accounts.token_maken, naam, str(form.get("label") or "")[:60])
    except (lokale_accounts.LoginFout, TeVeelPogingen):
        return RedirectResponse("/ik?token=fout", status_code=303)
    except lokale_accounts.AccountFout:
        return RedirectResponse("/ik?token=te-veel", status_code=303)
    except Exception as e:
        _log.error("token maken: %s", type(e).__name__)
        return RedirectResponse("/ik?token=storing", status_code=303)
    try:
        await run_in_threadpool(lambda: actielog.log_actie(
            "account.token_gemaakt", actor=_actor_van(g) or "ui:?", resultaat=f"{naam} token #{info['id']}"))
    except Exception as e:
        _log.warning("token_gemaakt niet in actielog: %s", e)
    taal = i18n.taal_van(request)
    body = (_tt(taal, "auth.token_nieuw") + "<p><code style=\"user-select:all;font-size:15px\">"
            + html.escape(info["token"]) + "</code></p>" + _tt(taal, "auth.token_gebruik")
            + _terug(taal, "/ik"))
    resp = await run_in_threadpool(_pagina, "API-token", body, 200, taal)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.post("/ik/tokens/intrekken")
async def ik_token_intrekken(request: Request):
    from starlette.concurrency import run_in_threadpool
    from . import actielog, lokale_accounts
    g = huidige_gebruiker(request)
    if not g or g.get("via") != "lokaal" or g.get("token"):
        return RedirectResponse("/ik?token=niet-mogelijk", status_code=303)
    form = await request.form()
    naam = str(g.get("gebruikersnaam") or "")
    try:
        tid = int(str(form.get("id") or "0")[:12])
        ok = await run_in_threadpool(lokale_accounts.token_intrekken, naam, tid)
    except Exception as e:
        _log.warning("token intrekken: %s", type(e).__name__)
        return RedirectResponse("/ik?token=storing", status_code=303)
    if ok:
        try:
            await run_in_threadpool(lambda: actielog.log_actie(
                "account.token_ingetrokken", actor=_actor_van(g) or "ui:?", resultaat=f"{naam} token #{tid}"))
        except Exception as e:
            _log.warning("token_ingetrokken niet in actielog: %s", e)
    return RedirectResponse("/ik?token=" + ("ingetrokken" if ok else "onbekend"), status_code=303)


# Enkel POST: een GET-link zou elke andere site je laten uitloggen.
@router.post("/auth/logout")
def logout(request: Request):
    """Sessie wissen en (als Authentik dat aanbiedt) ook bij Authentik uitloggen,
    anders zit je bij de volgende klik meteen weer binnen via de Authentik-sessie."""
    g = huidige_gebruiker(request)
    # Deep scan 20-12: revoke the session on the server as well, so a copy of this
    # cookie no longer works after signing out (see trek_sessie_in).
    trek_sessie_in(request.session.get("sid"), request.session.get("login_ts"))
    request.session.clear()
    if g:
        _log.info("logout: %s", g.get("gebruikersnaam"))
    # V6: wie lokaal inlogde, heeft geen Authentik-sessie: niet langs Authentik's
    # end-session (dat zou bij Authentik plat ook vastlopen of een vreemde pagina
    # tonen), maar terug naar de keuzepagina.
    if g and g.get("via") == "lokaal":
        return RedirectResponse("/auth/aanmelden", status_code=303)
    doel = "/auth/login" if not ontbrekende_config() else "/auth/aanmelden"
    try:
        einde = (discovery().get("end_session_endpoint")
                 if config.AUTH_ENABLED and not ontbrekende_config() else None)
        if einde:
            doel = einde
    except Exception:
        pass  # Authentik onbereikbaar: lokaal uitgelogd is genoeg
    return RedirectResponse(doel, status_code=303)


def log_status_bij_opstart() -> None:
    """Eén duidelijke logregel bij het opstarten over de login-toestand."""
    if not config.AUTH_ENABLED:
        _log.warning("SIGN-IN IS OFF (AUTH_ENABLED=false): anyone on the network can open the "
                     "dashboard and the API without signing in.")
        return
    for net in config.WEB_PROXY_IPS:
        try:
            if ipaddress.ip_network(net, strict=False).prefixlen == 0:
                raise ValueError
        except ValueError:
            _log.error("WEB_PROXY_IPS: invalid or too wide value %r ignored", net)
    if config.AUTH_PROXY_IPS:
        _log.info("forward auth active: header %s trusted from %s",
                  config.AUTH_PROXY_USER_HEADER, ", ".join(config.AUTH_PROXY_IPS))
        # Docker-netwerk (172.16.0.0/12) als 'proxy' vertrouwen is gevaarlijk: met de
        # userland-proxy van Docker lijkt ELKE LAN-client van daar te komen.
        docker = ipaddress.ip_network("172.16.0.0/12")
        for net in config.AUTH_PROXY_IPS:
            try:
                if ipaddress.ip_network(net, strict=False).overlaps(docker):
                    _log.error("AUTH_PROXY_IPS contains %s (Docker network): any client may then be "
                               "able to pose as a user. Use the LAN address of the reverse proxy.", net)
            except ValueError:
                _log.error("AUTH_PROXY_IPS: invalid value %r ignored", net)
    if not config.AUTH_BEHEER_GROUPS and (config.AUTH_PROXY_IPS or config.AUTH_OIDC_ISSUER):
        _log.warning("AUTH_BEHEER_GROUPS is empty: users who sign in through Authentik or forward auth "
                     "are read-only. Set an admin group to manage through SSO; local admin accounts "
                     "work as always.")
    mist = ontbrekende_config()
    if mist and config.AUTH_MODUS == "auto":
        # Vergrendeld is de app enkel zonder lokaal account; met een account is SSO gewoon
        # een keuze die je niet gemaakt hebt.
        try:
            account = lokaal_mogelijk()
        except Exception:
            account = False
        if account:
            _log.info("sign-in with local accounts; Authentik (OIDC) is not configured")
        else:
            _log.warning("LOCKED: no local account yet and Authentik (OIDC) not configured (%s). The "
                         "dashboard is view-only and STOP works%s. Create an account: "
                         "python -m backend.lokale_accounts create <name>", ", ".join(mist),
                         "; the forward auth proxy can sign in" if config.AUTH_PROXY_IPS else "")
    elif mist:
        _log.error("AUTH_ENABLED=true but the configuration is incomplete (%s): the dashboard "
                   "stays closed (503) until it is filled in.", ", ".join(mist))
    else:
        _log.info("sign-in through Authentik active (issuer %s, client %s)",
                  config.AUTH_OIDC_ISSUER, config.AUTH_OIDC_CLIENT_ID)
