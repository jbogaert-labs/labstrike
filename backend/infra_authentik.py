# =============================================================================
# backend/infra_authentik.py  -  Module Authentik/SSO
# =============================================================================
# WAT:   Controleert Jonas' eigen Authentik:
#          zonder token: TLS (naam in het certificaat), het OIDC-discovery-document
#            per opgegeven applicatie (issuer over http, implicit flow aangeboden);
#          met een READ-ONLY API-token dat Jonas zelf invult (enkel GET op /api/v3):
#            - versie (CPE, "outdated" volgens Authentik zelf);
#            - OAuth2-providers: redirect-URI's over http of met een te ruime regex,
#              lange token-geldigheid, publieke clients;
#            - MFA: heeft de authenticatieflow een authenticator-validate-stage, en
#              mag een gebruiker zonder tweede factor die overslaan (not_configured_action);
#            - wachtwoordbeleid (minimumlengte, HIBP-check), tokens zonder vervaldatum,
#              sessieduur van de login-stage, het standaard 'akadmin'-account;
#          zwaar: staat een inschrijvingsflow (enrollment) open voor iedereen.
# WAAROM: Jonas' voorstel 3 (13-12). Authentik is de voordeur van al zijn apps: een
#        te ruime redirect-URI of overslaanbare MFA geeft toegang tot alles erachter.
# VEILIG: nooit inloggen, nooit een flow uitvoeren (enkel GET van de flowpagina),
#        nooit schrijven. Het token staat in een 600-bestand en gaat enkel als header mee.
# =============================================================================
from __future__ import annotations

import re

from . import infrakern as k
from .config import config

MAX_APPS = 20
_HOSTNAAM = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,49}")
_EENHEID = {"weeks": 604800, "days": 86400, "hours": 3600, "minutes": 60, "seconds": 1}

CATALOGUS = {
    "versie-verouderd": dict(t="Authentik is niet up-to-date", e="middel", c="versie",
        a="Update naar de laatste release (docker compose pull && up -d, of de Helm-chart)."),
    "issuer-http": dict(t="OIDC-issuer gebruikt http", e="middel", c="oidc",
        a="Zet Authentik achter HTTPS en controleer de externe URL (X-Forwarded-Proto bij een proxy)."),
    "implicit-flow": dict(t="OIDC implicit flow wordt aangeboden", e="laag", c="oidc",
        a="Gebruik de authorization code flow met PKCE; zet clients die implicit gebruiken om."),
    "redirect-http": dict(t="Redirect-URI over http", e="middel", c="oidc",
        a="Gebruik enkel https-redirect-URI's (localhost uitgezonderd voor ontwikkeling)."),
    "redirect-ruim": dict(t="Te ruime redirect-URI (regex/wildcard)", e="hoog", c="oidc",
        a="Gebruik 'strict' redirect-URI's; een ruime regex laat een aanvaller de code naar zijn eigen site sturen."),
    "token-lang-geldig": dict(t="Lange geldigheid van access- of refresh-tokens", e="laag", c="oidc",
        a="Access tokens: enkele minuten tot een uur; refresh tokens: hooguit enkele weken."),
    "publieke-client": dict(t="Publieke OAuth2-client", e="info", c="oidc",
        a="Prima voor SPA/mobiel met PKCE; anders 'confidential' met een client secret."),
    "geen-mfa-stage": dict(t="Authenticatieflow zonder MFA-stage", e="hoog", c="mfa",
        a="Voeg een Authenticator Validation-stage toe aan de authenticatieflow (na het wachtwoord)."),
    "mfa-overslaanbaar": dict(t="MFA kan overgeslagen worden door wie geen tweede factor heeft", e="middel", c="mfa",
        a="Zet 'Not configured action' op 'Force the user to configure an authenticator' (of deny)."),
    "wachtwoordbeleid-zwak": dict(t="Zwak wachtwoordbeleid", e="laag", c="beleid",
        a="Minimum 12 tekens en de Have I Been Pwned-check aan in de password policy."),
    "geen-wachtwoordbeleid": dict(t="Geen wachtwoordbeleid", e="laag", c="beleid",
        a="Maak een password policy en bind die aan de prompt-stage van wachtwoordwijzigingen en inschrijving."),
    "token-verloopt-niet": dict(t="API-token zonder vervaldatum", e="laag", c="beleid",
        a="Zet 'Expiring' aan en roteer tokens."),
    "sessie-lang": dict(t="Lange sessieduur na login", e="laag", c="beleid",
        a="Session duration van de user-login-stage op bv. hours=12; 'stay signed in' apart instellen."),
    "akadmin-actief": dict(t="Het standaardaccount 'akadmin' is actief", e="laag", c="beleid",
        a="Maak een eigen beheeraccount met MFA en zet akadmin daarna uit."),
    "inschrijving-open": dict(t="Inschrijvingsflow open voor iedereen", e="middel", c="beleid",
        a="Bind een policy (bv. uitnodiging of e-maildomein) aan de enrollment-flow, of verwijder ze."),
    **k.TLS_CATALOGUS,
}


# --- invoer ------------------------------------------------------------------
def valideer(ruw: dict) -> tuple[dict, list[str]]:
    hosts = k.ip_lijst(ruw.get("host", ""), config.AUTHENTIK_ALLOWLIST, maximum=1)
    if len(hosts) != 1:
        raise k.InfraError("geef één IP op (de Authentik-server of zijn proxy)")
    poorten = k.poortlijst(ruw.get("poort", "")) or [9443]
    if len(poorten) != 1:
        raise k.InfraError("geef één poort op")
    naam = (ruw.get("hostnaam") or "").strip().lower()
    if naam and not _HOSTNAAM.fullmatch(naam):
        raise k.InfraError("hostnaam: geen geldige DNS-naam")
    apps = [a for a in re.split(r"[\s,]+", (ruw.get("apps") or "").strip().lower()) if a]
    if len(apps) > MAX_APPS or any(not _SLUG.fullmatch(a) for a in apps):
        raise k.InfraError(f"applicaties: max {MAX_APPS} slugs (kleine letters, cijfers, - en _)")
    return {"host": hosts[0], "poort": poorten[0], "hostnaam": naam, "apps": apps}, hosts


def seconden(waarde) -> int | None:
    """Authentik-duur 'hours=1;minutes=30' -> seconden (None als onleesbaar)."""
    totaal = 0
    for deel in str(waarde or "").split(";"):
        sleutel, _, n = deel.strip().partition("=")
        if sleutel not in _EENHEID:
            return None
        try:
            totaal += int(float(n) * _EENHEID[sleutel])
        except ValueError:
            return None
    return totaal


# --- HTTP --------------------------------------------------------------------
def _get(r: k.Run, pad: str, token: bool = False):
    d = r.doel
    headers = {"Host": d["hostnaam"]} if d["hostnaam"] else {}
    if token:
        headers["Authorization"] = f"Bearer {r.geheim}"
    return r.net.http(d["host"], d["poort"], pad, headers=headers)


class Api:
    def __init__(self, r: k.Run):
        self.r, self.geweigerd, self.afgekapt = r, [], []

    def get(self, pad: str):
        a = _get(self.r, "/api/v3" + pad, token=True)
        if a is None:
            raise ConnectionError(pad)
        if a.status == 401:
            raise PermissionError("token geweigerd")
        if a.status != 200:
            self.geweigerd.append(pad.split("?")[0])
            return None
        return a.json()

    def lijst(self, pad: str) -> list[dict]:
        data = self.get(pad + ("&" if "?" in pad else "?") + "page_size=100")
        if not isinstance(data, dict):
            return []
        if (data.get("pagination") or {}).get("next"):
            self.afgekapt.append(pad.split("?")[0])
        return [x for x in data.get("results") or [] if isinstance(x, dict)]


# --- checks zonder token -----------------------------------------------------
def check_discovery(r: k.Run) -> None:
    d = r.doel
    for app in d["apps"]:
        a = _get(r, f"/application/o/{app}/.well-known/openid-configuration")
        doc = a.json() if a is not None and a.status == 200 else None
        if not isinstance(doc, dict):
            r.notities.append(f"Geen OIDC-discovery voor applicatie '{app}' (bestaat de slug?)")
            continue
        issuer = str(doc.get("issuer") or "")
        if issuer.startswith("http://"):
            r.vind("issuer-http", d["host"], app, issuer[:120])
        types = {str(t) for t in doc.get("response_types_supported") or []}
        if any("token" in t.split() for t in types) or "implicit" in (doc.get("grant_types_supported") or []):
            r.vind("implicit-flow", d["host"], app, ", ".join(sorted(types))[:160])


# --- checks met token --------------------------------------------------------
def check_versie(r: k.Run, api: Api) -> None:
    v = api.get("/admin/version/")
    if not isinstance(v, dict) or not re.fullmatch(r"\d{4}\.\d+(\.\d+)?", str(v.get("version_current", ""))):
        return
    huidig = v["version_current"]
    r.software_toevoegen("authentik", huidig, f"cpe:2.3:a:goauthentik:authentik:{huidig}:*:*:*:*:*:*:*", "API")
    if v.get("outdated"):
        r.vind("versie-verouderd", r.doel["host"], "versie", f"{huidig} (laatste: {str(v.get('version_latest'))[:20]})")


def _redirects(p: dict) -> list[tuple[str, str]]:
    """(modus, url) - nieuw formaat is een lijst objecten, oud een tekst met regels."""
    ru = p.get("redirect_uris")
    if isinstance(ru, list):
        return [(str(x.get("matching_mode") or "strict"), str(x.get("url") or "")) for x in ru if isinstance(x, dict)]
    return [("regex" if any(c in u for c in "*^$()|") else "strict", u.strip())
            for u in str(ru or "").splitlines() if u.strip()]


def check_providers(r: k.Run, api: Api) -> None:
    h = r.doel["host"]
    for p in api.lijst("/providers/oauth2/"):
        naam = str(p.get("name") or "?")[:60]
        for modus, url in _redirects(p):
            if modus == "regex" and (".*" in url or ".+" in url or url in ("*", "")):
                r.vind("redirect-ruim", h, naam, url[:160])
            elif url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)(:|/|$)", url):
                r.vind("redirect-http", h, naam, url[:160])
        acc, ref = seconden(p.get("access_token_validity")), seconden(p.get("refresh_token_validity"))
        if (acc and acc > 3600) or (ref and ref > 30 * 86400):
            r.vind("token-lang-geldig", h, naam,
                   f"access {p.get('access_token_validity')}, refresh {p.get('refresh_token_validity')}"[:160])
        if p.get("client_type") == "public":
            r.vind("publieke-client", h, naam)


def check_mfa(r: k.Run, api: Api) -> None:
    h = r.doel["host"]
    for f in api.lijst("/flows/instances/?designation=authentication"):
        pk, slug = f.get("pk"), str(f.get("slug") or "?")[:60]
        if not re.fullmatch(r"[0-9a-f-]{1,40}", str(pk or "")):
            continue
        stages = [b.get("stage_obj") or {} for b in api.lijst(f"/flows/bindings/?target={pk}")]
        if not any("authenticator-validate" in str(s.get("component") or "") for s in stages):
            r.vind("geen-mfa-stage", h, slug)
    for s in api.lijst("/stages/authenticator/validate/"):
        if s.get("not_configured_action") == "skip":
            r.vind("mfa-overslaanbaar", h, str(s.get("name") or "?")[:60])


def check_beleid(r: k.Run, api: Api) -> None:
    h = r.doel["host"]
    beleid = api.lijst("/policies/password/")
    if not beleid and "/policies/password/" not in api.geweigerd:
        r.vind("geen-wachtwoordbeleid", h, "wachtwoord")
    for b in beleid:
        if int(b.get("length_min") or 0) < 12 or not b.get("check_have_i_been_pwned"):
            r.vind("wachtwoordbeleid-zwak", h, str(b.get("name") or "?")[:60],
                   f"min. {b.get('length_min')} tekens, HIBP {'aan' if b.get('check_have_i_been_pwned') else 'uit'}")
    for t in api.lijst("/core/tokens/?intent=api"):
        if t.get("expiring") is False:
            r.vind("token-verloopt-niet", h, str(t.get("identifier") or "?")[:60])
    for s in api.lijst("/stages/user_login/"):
        duur = seconden(s.get("session_duration"))
        if duur and duur > 86400:
            r.vind("sessie-lang", h, str(s.get("name") or "?")[:60], str(s.get("session_duration"))[:60])
    for u in api.lijst("/core/users/?username=akadmin"):
        if u.get("username") == "akadmin" and u.get("is_active"):
            r.vind("akadmin-actief", h, "akadmin")


def check_inschrijving(r: k.Run, api: Api) -> None:
    for f in api.lijst("/flows/instances/?designation=enrollment"):
        slug = str(f.get("slug") or "")
        if not _SLUG.fullmatch(slug):
            continue
        a = _get(r, f"/api/v3/flows/executor/{slug}/")       # GET zonder token: mag een anoniem iemand starten?
        data = a.json() if a is not None and a.status == 200 else None
        if isinstance(data, dict) and data.get("component") not in (None, "ak-stage-access-denied"):
            r.vind("inschrijving-open", r.doel["host"], slug, f"eerste stage: {str(data.get('component'))[:60]}")


def checks(r: k.Run) -> None:
    d = r.doel
    if not r.net.tcp_open(d["host"], d["poort"]):
        r.notities.append(f"{d['host']}:{d['poort']} is niet bereikbaar.")
        return
    k.beoordeel_tls(r, d["host"], r.net.tls(d["host"], d["poort"], sni=d["hostnaam"] or None), str(d["poort"]),
                    d["hostnaam"])
    check_discovery(r)
    if not r.geheim:
        r.notities.append("Geen API-token: enkel TLS en discovery. Vul een token in van een gebruiker met leesrechten.")
        return
    api = Api(r)
    try:
        check_versie(r, api)
        check_providers(r, api)
        check_mfa(r, api)
        check_beleid(r, api)
        if r.zwaar:
            check_inschrijving(r, api)
    except PermissionError:
        r.notities.append("De API weigerde het token (401): controleer het token en de vervaldatum.")
    except ConnectionError as e:
        r.notities.append(f"API-verbinding verbroken bij {str(e)[:60]}.")
    if api.geweigerd:
        r.notities.append(f"Geen rechten voor: {', '.join(sorted(set(api.geweigerd))[:10])}")
    if api.afgekapt:
        r.notities.append(f"Enkel de eerste 100 bekeken van: {', '.join(sorted(set(api.afgekapt)))}")


MODULE = k.registreer(k.Module(
    slug="authentik",
    naam="Authentik/SSO",
    beschrijving="Redirect-URI's, MFA-beleid, sessieduur en het OIDC-discovery-document.",
    allowlist=lambda: config.AUTHENTIK_ALLOWLIST,
    velden=[
        k.Veld("host", "IP van Authentik (of de proxy ervoor)", "tekst", True, "", "10.0.20.30"),
        k.Veld("poort", "Poort (leeg = 9443)", "tekst", False),
        k.Veld("hostnaam", "Hostnaam (optioneel, voor Host-header en certificaat)", "tekst", False, "", "auth.example.com"),
        k.Veld("apps", "Applicatie-slugs voor de OIDC-discovery (optioneel)", "tekst", False, "", "grafana, proxmox"),
        k.Veld("token", "API-token (optioneel, leesrechten)", "geheim", False,
               "Maak een token (intent API) voor een serviceaccount met enkel view-rechten; nooit akadmin."),
    ],
    catalogus=CATALOGUS,
    valideer=valideer,
    checks=checks,
    licht_uitleg="TLS + OIDC-discovery; met token: versie, providers/redirect-URI's, MFA-stages, beleid, tokens, sessieduur (enkel GET).",
    zwaar_uitleg="+ of een inschrijvingsflow voor een anonieme bezoeker opent (GET van de flow, zonder iets in te vullen).",
))
