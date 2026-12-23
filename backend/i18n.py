# =============================================================================
# backend/i18n.py  -  Meertaligheid: vertaalbestanden, taal per gebruiker
# =============================================================================
# WAT:   - Vertalingen staan in web/locales/<taal>.json (platte sleutels, bv.
#          "over.titel"). Een nieuwe taal = enkel een nieuw bestand toevoegen.
#        - t(sleutel, taal, **waarden): de tekst in die taal, met {naam}-invulling.
#          Ontbreekt de sleutel, dan de standaardtaal, dan Engels, dan de sleutel zelf
#          (zichtbaar, zodat een vergeten vertaling opvalt maar niets breekt).
#        - taal_van(request): de taal van deze bezoeker. Volgorde: cookie 'taal'
#          (keuze van de gebruiker, via de taalkiezer) -> APP_TAAL (standaardtaal van
#          de installatie) -> 'en'.
# WAAROM: de app gaat publiek; Engels is de standaard, Nederlands
#        blijft. Geen hardcoded teksten meer in nieuwe code: alles via deze module.
#        Bestaande schermen gaan stap voor stap over (zie docs/vertalen.md).
# VEILIG: de vertaalbestanden zijn statische JSON in de image; een taalcode van de
#        bezoeker wordt enkel gebruikt als er een bestand voor bestaat (geen pad-
#        injectie). Waarden die ingevuld worden, escapet Jinja zoals altijd.
# =============================================================================
from __future__ import annotations

import json
import logging
import re
from functools import lru_cache
from pathlib import Path

from jinja2 import pass_context
from markupsafe import Markup, escape

from .config import config

_log = logging.getLogger("orchestrator.i18n")

LOCALES = Path(__file__).resolve().parent.parent / "web" / "locales"
# Taalcode: 2-3 kleine letters, optioneel een regio (bv. pt-br). Alles anders negeren.
_CODE = re.compile(r"^[a-z]{2,3}(-[a-z]{2})?$")
COOKIE = "taal"
TERUGVAL = "en"


@lru_cache(maxsize=1)
def _alles() -> dict[str, dict[str, str]]:
    """Alle vertaalbestanden, één keer ingelezen (ze veranderen enkel met een nieuwe
    image). Een kapot bestand wordt overgeslagen met een logregel: liever een taal
    minder dan een app die niet start."""
    uit: dict[str, dict[str, str]] = {}
    for pad in sorted(LOCALES.glob("*.json")):
        code = pad.stem.lower()
        if not _CODE.match(code):
            continue
        try:
            data = json.loads(pad.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            _log.error("vertaalbestand %s onleesbaar: %s", pad.name, type(e).__name__)
            continue
        if isinstance(data, dict):
            uit[code] = {str(k): str(v) for k, v in data.items()}
    return uit


def talen() -> list[dict[str, str]]:
    """Beschikbare talen voor de taalkiezer: [{code, naam}], naam in de taal zelf
    (sleutel 'taal.naam' in het bestand)."""
    return [{"code": c, "naam": d.get("taal.naam", c)} for c, d in sorted(_alles().items())]


def geldig(code: str | None) -> str | None:
    """De taalcode als er een vertaalbestand voor is, anders None."""
    c = (code or "").strip().lower()
    # Return our own copy of the code, never the text from the cookie or the form.
    return next((eigen for eigen in _alles() if eigen == c), None) if _CODE.match(c) else None


def standaardtaal() -> str:
    """Standaardtaal van deze installatie (APP_TAAL), of Engels als die niet bestaat."""
    return geldig(config.APP_TAAL) or TERUGVAL


def taal_van(request) -> str:
    """Taal van deze bezoeker: eigen keuze (cookie), anders de standaardtaal."""
    try:
        keuze = request.cookies.get(COOKIE)
    except AttributeError:
        keuze = None
    return geldig(keuze) or standaardtaal()


def t(sleutel: str, taal: str | None = None, /, **waarden) -> str:
    """Vertaalde tekst (sleutel en taal positioneel: zo mag een vertaling zelf een
    veld {taal} of {sleutel} hebben). Ontbrekende {naam} in 'waarden' laat de tekst ongemoeid
    i.p.v. een fout te geven (een vertaler mag een veld weglaten)."""
    alles = _alles()
    for code in (geldig(taal), standaardtaal(), TERUGVAL):
        if code and sleutel in alles.get(code, {}):
            tekst = alles[code][sleutel]
            break
    else:
        return sleutel
    if not waarden:
        return tekst
    try:
        return tekst.format(**waarden)
    except (KeyError, IndexError, ValueError):
        return tekst


def ontbrekend(taal: str) -> list[str]:
    """Sleutels die in Engels (de bron) staan maar niet in 'taal'. Voor de test die
    bewaakt dat elke taal volledig is, en voor wie een nieuwe taal toevoegt."""
    alles = _alles()
    return sorted(set(alles.get(TERUGVAL, {})) - set(alles.get(taal, {})))


# --- Templates ---------------------------------------------------------------------
# WAAROM '_t' en niet 't': veel templates hebben al een variabele 't' (een doel), die
# zou de functie overschaduwen. pass_context: de request zit in de template-context,
# zo hoeft geen enkele route de taal door te geven.
@pass_context
def _t_template(ctx, sleutel: str, /, **waarden) -> str:
    return t(sleutel, taal_van(ctx.get("request")), **waarden)


@pass_context
def _th_template(ctx, sleutel: str, /, **waarden) -> Markup:
    """Zoals _t, maar voor vertalingen MET opmaak (<b>, <code>) uit onze eigen
    vertaalbestanden. Ingevulde waarden worden eerst ge-escapet; zo hoeft geen
    template |safe te gebruiken (test_xss_scaninhoud verbiedt dat)."""
    veilig = {k: escape(v) for k, v in waarden.items()}
    return Markup(t(sleutel, taal_van(ctx.get("request")), **veilig))


def waarde(tekst, taal: str | None = None):
    """Vertaling van een WAARDE uit de database of de backend (ernst, status, AI-oordeel,
    poortketen-label...). Sleutel = 'w.' + de Nederlandse waarde; geen vertaling = de
    waarde zelf. WAAROM zo: de DB-waarden blijven Nederlands (enums, tests, API), enkel
    de weergave volgt de taal. Een nieuwe taal vertaalt ze in haar eigen bestand."""
    if tekst is None or tekst == "":
        return tekst
    sleutel = "w." + str(tekst)
    alles = _alles()
    for code in (geldig(taal), standaardtaal(), TERUGVAL):
        if code and sleutel in alles.get(code, {}):
            return alles[code][sleutel]
    # Geen vaste vertaling: misschien een zin met ingevulde velden (foutreden).
    if isinstance(tekst, str) and " " in tekst:
        return reden(tekst, taal)
    return tekst


# --- Vrije foutredenen (webcheck 14-12) -----------------------------------------
# De backend bouwt redenen als f-string ("{ip} valt buiten ..."). In web/locales staat
# per zin het SJABLOON als sleutel: w.<NL-zin met {v0}, {v1}, ...>. reden() herkent een
# ingevulde zin aan dat sjabloon, vertaalt de vaste delen en zet de velden terug (een
# veld dat zelf een bekende zin is, wordt ook vertaald: geneste redenen).
_VELD = re.compile(r"\{(v\d+|[a-z_]+)\}")


@lru_cache(maxsize=16)
def _sjablonen(code: str) -> tuple:
    """(regex, veldnamen, doeltekst) per sjabloon met velden, specifiekste eerst."""
    alles = _alles()
    bron, doel = alles.get("nl", {}), alles.get(code, {})
    uit = []
    for sleutel, nl_zin in bron.items():
        if not sleutel.startswith("w.") or sleutel not in doel:
            continue
        zin = sleutel[2:]
        delen = _VELD.split(zin)
        if len(delen) < 3:
            continue   # geen velden: exact-match volstaat
        vast, namen = delen[0::2], delen[1::2]
        patroon = "".join(re.escape(v) + ("(.+?)" if i < len(namen) else "")
                          for i, v in enumerate(vast))
        uit.append((re.compile("^" + patroon + "$", re.S), tuple(namen), doel[sleutel],
                    sum(len(v) for v in vast)))
    uit.sort(key=lambda x: -x[3])
    return tuple(uit)


def reden(tekst, taal: str | None = None, _diepte: int = 0):
    """Vertaal een vrije (ingevulde) Nederlandse zin naar 'taal' via de sjablonen.
    Onbekend = de tekst zelf (nooit een fout). Nederlands = altijd ongewijzigd."""
    if not isinstance(tekst, str) or not tekst or _diepte > 3:
        return tekst
    code = geldig(taal) or standaardtaal()
    if code == "nl":
        return tekst
    exact = _alles().get(code, {}).get("w." + tekst)
    if exact is not None:
        return exact
    if len(tekst) > 2000:
        return tekst
    for regex, namen, doel, _ in _sjablonen(code):
        m = regex.match(tekst)
        if not m:
            continue
        velden = {n: reden(v, code, _diepte + 1) for n, v in zip(namen, m.groups())}
        uit = _VELD.sub(lambda x: str(velden.get(x.group(1), x.group(0))), doel)
        if uit != tekst:
            return uit
        # Een algemeen sjabloon ("{v0}; {v1}") paste, maar vertaalde niets: verder
        # zoeken, en anders hieronder per zin proberen.
    # Geen sjabloon voor de hele tekst: misschien meerdere zinnen achter elkaar
    # (bv. de watchdog-reden: "Afgebroken door ... min). Laatste stap: ... ").
    # Elke zin apart vertalen; een onbekende zin blijft zoals hij is.
    if _diepte == 0:
        zinnen = _ZINNEN.split(tekst)
        if len(zinnen) > 1:
            return " ".join(reden(z, code, _diepte + 1) for z in zinnen)
    return tekst


# Zinsgrens: een punt (ook na ')') gevolgd door spatie en een hoofdletter.
_ZINNEN = re.compile(r"(?<=[.!?])\s+(?=[A-ZÀ-Ý])")


def sjabloon(tekst: str, taal: str | None = None, /, **waarden) -> str:
    """Vertaalt een vaste Nederlandse zin MET {velden} (sleutel 'w.' + de NL-zin, net als
    waarde()) en vult daarna de velden in. WAAROM (webcheck 14-12, tweetaligheid): de
    backend bouwde meldingen als f-string in het Nederlands; zo blijft de NL-tekst de
    sleutel en kan elke taal hem vertalen zonder dat de code per taal verandert.
    Een ontbrekend of fout veld in een vertaling geeft de onvertaalde zin, nooit een fout."""
    vertaald = waarde(tekst, taal)
    try:
        return vertaald.format(**waarden)
    except (KeyError, IndexError, ValueError):
        try:
            return tekst.format(**waarden)
        except (KeyError, IndexError, ValueError):
            return tekst


def js_teksten(taal: str | None = None) -> dict[str, str]:
    """De 'js.*'-teksten voor app.js (zonder voorvoegsel). De pagina zet ze als JSON in
    een data-blok; CSP blijft script-src 'self' (er wordt niets inline uitgevoerd)."""
    alles = _alles()
    bron = dict(alles.get(TERUGVAL, {}))
    bron.update(alles.get(geldig(taal) or standaardtaal(), {}))
    return {k[3:]: v for k, v in bron.items() if k.startswith("js.")}


@pass_context
def _w_template(ctx, tekst):
    return waarde(tekst, taal_van(ctx.get("request")))


@pass_context
def _js_template(ctx) -> dict[str, str]:
    return js_teksten(taal_van(ctx.get("request")))


@pass_context
def _taal_template(ctx) -> str:
    return taal_van(ctx.get("request"))


@pass_context
def _terug_template(ctx) -> str:
    """Waar de taal- en de themakiezer naar terugkeren: dezelfde pagina, met filters en
    gekozen runs. Een pagina die het antwoord op een POST is, heeft geen eigen adres."""
    request = ctx.get("request")
    if request.method not in ("GET", "HEAD"):
        return "/"
    return request.url.path + (f"?{request.url.query}" if request.url.query else "")


def _broncode_url() -> str:
    """Broncode-link (AGPL-3.0 §13); enkel http(s), anders geen link."""
    u = str(getattr(config, "BRONCODE_URL", "") or "").strip()
    return u if u.startswith(("https://", "http://")) and len(u) <= 300 else ""


def _bron_ip() -> str:
    """Logreview 13-12: IP('s) van de box voor het whitelist-advies (enkel tonen)."""
    from .config import config
    return config.ORCHESTRATOR_BRON_IP


def registreer(env) -> None:
    """Zet de i18n-functies en de instelbare links (Over & updates) als Jinja-globals
    in een template-omgeving. Eén functie, zodat elke Jinja2Templates in de app
    (main.py, opdrachten_web.py) dezelfde balk kan tonen."""
    from . import over   # laat: over importeert db; i18n blijft zo licht importeerbaar
    from . import uiterlijk   # thema en huisstijl in elke <head>
    from . import tijdzone
    from .stabiliteit import experimenteel   # label 'Experimental' (14-12)
    env.globals.update({"experimenteel": experimenteel,"_t": _t_template, "_th": _th_template, "ui_taal": _taal_template,
                        "ui_terug": _terug_template,
                        "ui_talen": talen, "koffie_url": over.koffie_url,
                        "sponsor_url": over.sponsor_url,
                        "docs_url": over.docs_url, "tijdzone_naam": tijdzone.naam, "js_teksten": _js_template,
                        "broncode_url": _broncode_url, "bron_ip": _bron_ip,
                        "thema_kop": uiterlijk.thema_kop, "ui_logo": uiterlijk.logo_url,
                        "ui_thema": pass_context(lambda ctx: uiterlijk.thema_van(ctx.get("request")))})
    env.filters["_w"] = _w_template
