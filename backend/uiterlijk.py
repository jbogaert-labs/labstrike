# =============================================================================
# backend/uiterlijk.py  -  Huisstijl van de app: accentkleur, achtergrond, logo, thema
# =============================================================================
# WAT:   (1) de huisstijl die een beheerder instelt en die voor iedereen geldt: een
#            accentkleur, een achtergrondfoto (met een schakelaar) en een logo;
#        (2) het thema dat elke gebruiker zelf kiest: donker, licht of volgens het
#            systeem (cookie, zoals de taal);
#        (3) het kleine stylesheet dat de kleuren van web/static/thema.css overschrijft.
# WAAROM in de database: zo is de huisstijl op elke node van een cluster gelijk en zit ze
#        in de back-up. De stijl van het KLANTRAPPORT staat hier los van, die hoort bij een
#        opdracht (backend/huisstijl.py).
# STANDAARD: zonder keuze is alles precies zoals voorheen: donker, blauw, geen foto.
# VEILIG:
#   - Kleur enkel als #rrggbb; er komt nooit vrije tekst in het stylesheet.
#   - Uploads enkel PNG, JPEG of WebP, gecontroleerd op de eerste bytes (niet op naam of
#     opgegeven type). Geen SVG: daar kan script in zitten.
#   - De grootte telt vóór er iets bewaard wordt.
#   - Een database die even weg is, geeft de standaardstijl en nooit een foutpagina.
# =============================================================================
from __future__ import annotations

import hashlib
import re
import threading
import time
from contextvars import ContextVar
from pathlib import Path

from markupsafe import Markup

from . import db
from .logging_setup import log

_log = log("uiterlijk")

COOKIE = "thema"
THEMAS = ("donker", "licht", "systeem")
STANDAARD_THEMA = "donker"
STANDAARD_ACCENT = "#1f6feb"        # gelijk aan --accent in web/static/thema.css
MAX_BYTES = {"logo": 1024 * 1024, "achtergrond": 5 * 1024 * 1024}
_KLEUR_RE = re.compile(r"#[0-9a-fA-F]{6}")
_STATIC = Path(__file__).resolve().parent.parent / "web" / "static"

MIN_CONTRAST = 4.5
# Het lastigste vlak per modus waar een link op kan staan (thema.css): in donker het
# lichtste, in licht het donkerste. Haalt een kleur het daar, dan haalt ze het overal.
LASTIGSTE_VLAK = {"donker": "#4a3a12", "licht": "#f9d2d2"}
PAGINA = {"donker": "#0f1115", "licht": "#f3f5f8"}

_CACHE_SEC = 2                      # een andere node ziet een wijziging binnen deze tijd
_cache: tuple[float, dict] | None = None
_cache_slot = threading.Lock()


class UiterlijkFout(ValueError):
    """Een instelling is geweigerd. De tekst is een i18n-sleutel."""


# --- kleur (puur) ---------------------------------------------------------------
def _rgb(kleur: str) -> tuple[int, int, int]:
    return int(kleur[1:3], 16), int(kleur[3:5], 16), int(kleur[5:7], 16)


def luminantie(kleur: str) -> float:
    """Relatieve luminantie volgens WCAG 2, van 0 (zwart) tot 1 (wit)."""
    r, g, b = (v / 255 for v in _rgb(kleur))
    r, g, b = (v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in (r, g, b))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    hoog, laag = sorted((luminantie(a), luminantie(b)), reverse=True)
    return (hoog + 0.05) / (laag + 0.05)


def meng(a: str, b: str, deel: float) -> str:
    """'deel' van a, de rest van b."""
    return "#" + "".join(f"{round(x * deel + y * (1 - deel)):02x}" for x, y in zip(_rgb(a), _rgb(b)))


def knoptekst(accent: str) -> str:
    """Bijna zwart op een lichte knop, wit op een donkere (grens 0,179: daar is het
    contrast met zwart en met wit even groot)."""
    return "#0b0d11" if luminantie(accent) > 0.179 else "#ffffff"


def leesbaar(accent: str, modus: str) -> str:
    """De accentkleur voor links en randen: zo weinig mogelijk lichter (donker thema) of
    donkerder (licht thema) tot het contrast overal minstens 4,5:1 is."""
    naar = "#ffffff" if modus == "donker" else "#000000"
    for stap in range(101):
        kleur = meng(naar, accent, stap / 100)
        if contrast(kleur, LASTIGSTE_VLAK[modus]) >= MIN_CONTRAST:
            return kleur
    return naar


def geldige_kleur(waarde: str | None) -> str | None:
    w = (waarde or "").strip()
    return w.lower() if _KLEUR_RE.fullmatch(w) else None


def beeldtype(inhoud: bytes) -> str | None:
    """MIME-type volgens de eerste bytes, of None als het geen PNG, JPEG of WebP is."""
    if inhoud.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if inhoud.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if inhoud[:4] == b"RIFF" and inhoud[8:12] == b"WEBP":
        return "image/webp"
    return None


# --- opslag -----------------------------------------------------------------------
def _leeg() -> dict:
    return {"accent": None, "logo": None, "achtergrond": None, "achtergrond_aan": True}


def instellingen() -> dict:
    """{accent, logo, achtergrond, achtergrond_aan}; logo en achtergrond zijn de hash van
    het beeld (of None). Kort in het geheugen: elke pagina vraagt dit op."""
    global _cache
    nu = time.monotonic()
    c = _cache
    if c and nu - c[0] < _CACHE_SEC:
        return c[1]
    try:
        rij = db.query("SELECT accent, logo_hash AS logo, achtergrond_hash AS achtergrond, achtergrond_aan "
                       "FROM app_uiterlijk WHERE id = 1")
        uit = dict(rij[0]) if rij else _leeg()
        uit["accent"] = geldige_kleur(uit["accent"])
    except Exception as e:
        _log.debug("huisstijl niet geladen: %s", type(e).__name__)
        uit = c[1] if c else _leeg()
    with _cache_slot:
        _cache = (nu, uit)
    return uit


def wis_cache() -> None:
    global _cache
    with _cache_slot:
        _cache = None


# Vaste kolomnamen en opdrachten per beeld: een naam uit een verzoek dient enkel om hier op
# te zoeken en komt zelf nooit in de SQL.
_KOLOMMEN = {"logo": ("logo", "logo_type", "logo_hash"),
             "achtergrond": ("achtergrond", "achtergrond_type", "achtergrond_hash")}
_LEES = {"logo": "SELECT logo AS inhoud FROM app_uiterlijk WHERE id = 1",
         "achtergrond": "SELECT achtergrond AS inhoud FROM app_uiterlijk WHERE id = 1"}


def _zet(door: str, kolommen: tuple[str, ...], waarden: tuple) -> None:
    db.execute(f"INSERT INTO app_uiterlijk (id, gewijzigd_door, {', '.join(kolommen)}) "
               f"VALUES (1, %s, {', '.join(['%s'] * len(kolommen))}) "
               f"ON CONFLICT (id) DO UPDATE SET gewijzigd_op = now(), gewijzigd_door = EXCLUDED.gewijzigd_door, "
               + ", ".join(f"{k} = EXCLUDED.{k}" for k in kolommen),
               (door, *waarden))
    wis_cache()


def zet_accent(waarde: str, door: str) -> None:
    kleur = geldige_kleur(waarde)
    if not kleur:
        raise UiterlijkFout("stijl.fout.kleur")
    _zet(door, ("accent",), (kleur,))


def zet_beeld(deel: str, inhoud: bytes, door: str) -> None:
    if deel not in MAX_BYTES:
        raise UiterlijkFout("stijl.fout.onbekend")
    if not inhoud:
        raise UiterlijkFout("stijl.fout.leeg")
    if len(inhoud) > MAX_BYTES[deel]:
        raise UiterlijkFout(f"stijl.fout.groot_{deel}")
    mime = beeldtype(inhoud)
    if not mime:
        raise UiterlijkFout("stijl.fout.type")
    kolommen, waarden = _KOLOMMEN[deel], (inhoud, mime, hashlib.sha256(inhoud).hexdigest()[:16])
    if deel == "achtergrond":                 # wie een foto kiest, wil ze zien
        kolommen, waarden = (*kolommen, "achtergrond_aan"), (*waarden, True)
    _zet(door, kolommen, waarden)


def zet_achtergrond_aan(aan: bool, door: str) -> None:
    _zet(door, ("achtergrond_aan",), (bool(aan),))


def herstel(deel: str, door: str) -> None:
    """Zet één onderdeel terug op de standaard."""
    if deel == "accent":
        _zet(door, ("accent",), (None,))
    elif deel in MAX_BYTES:
        _zet(door, _KOLOMMEN[deel], (None, None, None))
    else:
        raise UiterlijkFout("stijl.fout.onbekend")


def beeld(deel: str) -> tuple[bytes, str] | None:
    opdracht = _LEES.get(deel)
    if not opdracht:
        return None
    rij = db.query(opdracht)
    if not rij or not rij[0]["inhoud"]:
        return None
    inhoud = bytes(rij[0]["inhoud"])
    # Ook bij het tonen: enkel wat echt een van de drie types is.
    mime = beeldtype(inhoud)
    return (inhoud, mime) if mime else None


# --- weergave ---------------------------------------------------------------------
def toont_achtergrond(i: dict | None = None) -> bool:
    i = i or instellingen()
    return bool(i["achtergrond"] and i["achtergrond_aan"])


def accent_css(accent: str) -> str:
    """De variabelen voor een eigen accentkleur, in beide modi."""
    op = knoptekst(accent)
    vast = f"--accent: {accent}; --accent-op: {op};"

    def modus(m: str) -> str:
        k = leesbaar(accent, m)
        return (f"--link: {k}; --accent-rand: {k}; "
                f"--selectie: {meng(accent, PAGINA[m], 0.22)};")
    return (f":root {{ {vast} {modus('donker')} }}\n"
            f":root[data-thema=\"licht\"] {{ {vast} {modus('licht')} }}\n"
            f"@media (prefers-color-scheme: light) {{ :root[data-thema=\"systeem\"] {{ {vast} {modus('licht')} }} }}\n"
            "::selection { background: var(--selectie); color: var(--tekst); }\n")


_ACHTERGROND_CSS = """body::before {{ content: ""; position: fixed; inset: 0; z-index: -1;
  background: var(--pagina) url("/huisstijl/achtergrond?v={hash}") center / cover no-repeat; }}
html {{ background: var(--pagina); }}
body {{ background: transparent !important; }}
main {{ background: color-mix(in srgb, var(--pagina) 90%, transparent);
  -webkit-backdrop-filter: blur(12px); backdrop-filter: blur(12px); min-height: 100vh; box-sizing: border-box; }}
body > header {{ background: color-mix(in srgb, var(--kaart) 82%, transparent) !important; }}
.bovenbalk {{ background: color-mix(in srgb, var(--kaart) 82%, transparent); border-radius: 8px; padding: 6px 10px; }}
"""


def css() -> str:
    """Het stylesheet /huisstijl.css: leeg zolang er niets ingesteld is."""
    i = instellingen()
    uit = accent_css(i["accent"]) if i["accent"] else ""
    if toont_achtergrond(i):
        uit += _ACHTERGROND_CSS.format(hash=i["achtergrond"])
    return uit


def _versie(tekst: str) -> str:
    return hashlib.sha256(tekst.encode()).hexdigest()[:12]


# Adres -> versie (hash van de inhoud) van onze eigen bestanden, één keer bij het opstarten.
_VERSIES = {f"/static/{naam}": hashlib.sha256((_STATIC / naam).read_bytes()).hexdigest()[:12]
            for naam in ("thema.css", "app.js", "icoon.svg") if (_STATIC / naam).exists()}


def _adres(pad: str) -> str:
    return f"{pad}?v={_VERSIES.get(pad, '0')}"


def static_cache(pad: str, zoekdeel: str) -> str:
    """Cache-Control voor een bestand onder /static. Met de versie van NU in het adres mag
    de browser het altijd houden: een nieuwe versie heeft een ander adres. In elk ander
    geval vraagt hij telkens of het nog klopt (meestal een 304). WAAROM vergelijken met de
    eigen versie: tijdens een update op twee nodes kan de oude node een adres van de nieuwe
    krijgen, en dan zou de browser een jaar lang het oude bestand houden."""
    versie = _VERSIES.get(pad)
    if versie and zoekdeel == f"v={versie}":
        return "public, max-age=31536000, immutable"
    return "no-cache"


def stijl_kop() -> Markup:
    """De stylesheets voor in <head>, vóór de stijl van de pagina zelf. De versie in de
    link zorgt dat een browser na een wijziging nooit een oude kleur toont."""
    uit = f'<link rel="stylesheet" href="{_adres("/static/thema.css")}">'
    eigen = css()
    if eigen:
        uit += f'\n  <link rel="stylesheet" href="/huisstijl.css?v={_versie(eigen)}">'
    return Markup(uit)


def thema_kop() -> Markup:
    """Alles wat elke pagina met een sjabloon in <head> nodig heeft: de stylesheets, het
    icoon en app.js. WAAROM hier en niet per sjabloon: op een pagina zonder app.js doet
    data-bevestig niets, en dan stopt of wist een knop zonder iets te vragen."""
    return stijl_kop() + Markup(f'\n  <link rel="icon" type="image/svg+xml" href="{_adres("/static/icoon.svg")}">'
                                f'\n  <script src="{_adres("/static/app.js")}" defer></script>')


def logo_url() -> str:
    h = instellingen()["logo"]
    return f"/huisstijl/logo?v={h}" if h else ""


# Het thema van het lopende verzoek, voor pagina's zonder sjabloon (login, vergrendeld, fout).
# Gezet door de buitenste middleware (webbeveiliging.py).
huidig_thema: ContextVar[str] = ContextVar("thema", default=STANDAARD_THEMA)


def losse_pagina() -> tuple[str, str, str]:
    """(thema, extra voor in <head>, logo) voor een pagina zonder sjabloon. Zonder eigen
    keuze is de head leeg: die pagina's moeten ook werken als er iets stuk is."""
    thema = huidig_thema.get()
    kop = str(stijl_kop()) if thema != STANDAARD_THEMA or css() else ""
    return thema, kop, logo_url()


def thema_van(request) -> str:
    """Het thema van deze bezoeker; zonder (geldige) keuze donker, zoals voorheen."""
    try:
        keuze = request.cookies.get(COOKIE)
    except AttributeError:
        keuze = None
    return keuze if keuze in THEMAS else STANDAARD_THEMA
