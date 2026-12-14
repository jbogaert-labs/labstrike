# =============================================================================
# backend/ntfy.py  -  Pushmeldingen versturen via ntfy
# =============================================================================
# WAT:   Stuurt één bericht naar de centrale ntfy-server (ClusterForge, cluster
#        bv. http://10.0.0.20, topic 'pentest') via de JSON-publicatie-
#        API: POST <NTFY_URL> met {topic, title, message, priority, tags, click}.
# WAAROM apart bestand: het versturen staat los van het berekenen van het verschil
#        tussen runs (rundiff.py). Zo kan het kanaal later wisselen zonder de diff-
#        logica te raken.
# WAAROM JSON i.p.v. headers: ntfy's 'Title'-header moet latin-1 zijn; titels met
#        accenten of pijltjes breken dan. De JSON-API kent dat probleem niet.
#
# REGELS (handleiding ntfy, 8/12/2026):
#   - standalone blijven werken: geen token = uit, time-out hooguit 5 s, een fout is
#     altijd een NtfyError die de aanroeper wegvangt (een run faalt nooit op een melding);
#   - geen ruis: meldingen onder de minimale prioriteit gaan niet weg, en dezelfde
#     melding (of hetzelfde probleem, via 'sleutel') hooguit één keer per NTFY_DEDUP_MIN;
#   - een Click-link naar de juiste pagina van deze UI (link()).
#
# CENTRAAL MELDSYSTEEM (Jonas, 8/12/2026): elke melding hoort bij een probleem met een
#   vaste probleem-ID (ntfy sequence_id, parameter probleem_id); "Opgelost" met dezelfde
#   ID sluit hem. Het bijhouden van problemen, bundelen van herhalingen en "Opgelost"
#   gebeurt in meldproblemen.py. Pentest meldt enkel eigen functionele zaken (nieuwe/
#   ergere bevindingen, scan mislukt); infra (dienst down, schijf, back-ups ...) meldt
#   ClusterForge naar het kanaal van de betrokken app.
#
# SECRETS: het schrijftoken komt uit de omgeving (NTFY_TOKEN, gezet door ClusterForge)
#        of uit een 600-bestand (NTFY_TOKEN_FILE). Nooit in git, logs of de UI; de
#        instellingenpagina toont enkel OF er een token is en waar het vandaan komt.
# =============================================================================
from __future__ import annotations

import hashlib
import re
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import stuurtekens
from .config import config
from .logging_setup import log

_log = log("ntfy")

# ntfy-prioriteiten: 1=min, 2=low, 3=default, 4=high, 5=urgent.
# CENTRALE PRIORITEITENTABEL (centraal meldingsysteem, Jonas 8/12/2026, voor ALLE apps):
#   5 = dienst plat / dataverlies (ook 's nachts geluid)
#   4 = degraded / iets mislukt (bv. back-up of scan mislukt)
#   3 = waarschuwing
#   2 = info
#   1 = gelukt / ruis (bv. "back-up gelukt", "Opgelost")
# WAAROM vaste namen: elke app gebruikt dezelfde betekenis, zodat een 4 van pentest
# even dringend is als een 4 van media. Pentest gebruikt 5 nooit: "dienst plat" ziet
# en meldt ClusterForge (rolverdeling, niets overlappend).
PRIO_DIENST_PLAT = 5
PRIO_DEGRADED = 4
PRIO_WAARSCHUWING = 3
PRIO_INFO = 2
PRIO_RUIS = 1
# Oude namen (vóór de centrale tabel), nog gebruikt door opdrachtwacht/tests.
PRIORITEIT_LAAG = PRIO_INFO
PRIORITEIT_STANDAARD = PRIO_WAARSCHUWING
PRIORITEIT_HOOG = PRIO_DEGRADED
PRIORITEIT_URGENT = PRIO_DIENST_PLAT
PRIORITEIT_NAMEN = {1: "min", 2: "low", 3: "default", 4: "high", 5: "urgent"}

# Probleem-ID = ntfy 'sequence_id' (server >= 2.16): een nieuw bericht met dezelfde ID
# VERVANGT de vorige melding op de gsm (bv. "Opgelost" vervangt het probleem).
# ntfy laat enkel letters, cijfers, '-' en '_' toe, hooguit 64 tekens.
# Een oudere server negeert het veld gewoon (dan komt "Opgelost" als los bericht).
_SEQUENCE_ID = re.compile(r"^[-_A-Za-z0-9]{1,64}$")

# Handleiding: time-out max 5 s, zodat een trage ntfy nooit een cyclus ophoudt.
MAX_TIMEOUT = 5


class NtfyError(RuntimeError):
    """Versturen naar ntfy mislukte. Altijd niet-fataal voor de aanroeper: een run
    of cyclus mag nooit stuklopen op een melding die niet aankomt."""


class NtfyOvergeslagen(NtfyError):
    """Bewust niet verstuurd (onder de minimale prioriteit, of al gemeld binnen het
    ontdubbel-venster). Subklasse van NtfyError zodat bestaande aanroepers die enkel
    NtfyError vangen niets hoeven te veranderen; rundiff onderscheidt ze voor de log."""


# -----------------------------------------------------------------------------
# 1. Instellingen (enkel uit de omgeving / het 600-bestand)
# -----------------------------------------------------------------------------
# WAAROM niet wijzigbaar in de UI: config/ is read-only in de container gemount
# (docker-compose.yml) en secrets horen in 600-bestanden op de box, nooit in de DB.
# De pagina /instellingen/meldingen TOONT de instellingen en heeft de testknop;
# wijzigen gebeurt in config.env en config/ntfy_token.
def url() -> str:
    return str(config.NTFY_URL or "").strip()


def topic() -> str:
    return str(config.NTFY_TOPIC or "").strip()


def min_prioriteit() -> int:
    """Minimale prioriteit (1-5) om echt te versturen. Buiten 1-5 = 3 (default)."""
    p = config.NTFY_MIN_PRIORITEIT
    return p if 1 <= p <= 5 else PRIORITEIT_STANDAARD


def ui_url() -> str:
    """Basis-URL van deze UI voor de klik-link: ORCHESTRATOR_UI_URL, anders de
    oorsprong van AUTH_REDIRECT_URL (de login landt daar, dus dat adres is vanaf
    de gsm bereikbaar). Geen geldige http(s)-URL = geen klik-link."""
    basis = config.ORCHESTRATOR_UI_URL
    if not basis and config.AUTH_REDIRECT_URL:
        d = urlsplit(config.AUTH_REDIRECT_URL)
        if d.scheme in ("http", "https") and d.netloc:
            basis = f"{d.scheme}://{d.netloc}"
    return basis.rstrip("/") if basis.lower().startswith(("http://", "https://")) else ""


def link(pad: str) -> str:
    """Klik-link naar een pagina van deze UI ('' als er geen basis-URL bekend is)."""
    basis = ui_url()
    return f"{basis}/{pad.lstrip('/')}" if basis else ""


def _token() -> str:
    """Het schrijftoken: eerst de omgeving (ClusterForge zet NTFY_TOKEN), anders het
    600-bestand. Leeg = geen token = meldingen uit."""
    if config.NTFY_TOKEN:
        return config.NTFY_TOKEN
    try:
        return Path(config.NTFY_TOKEN_FILE).read_text().strip()
    except OSError:
        return ""


def token_bron() -> str:
    """'omgeving', 'bestand' of '' (geen token). Voor de UI: nooit het token zelf."""
    if config.NTFY_TOKEN:
        return "omgeving"
    return "bestand" if _token() else ""


def enabled() -> bool:
    """Meldingen staan aan als er een URL, een topic én een token is.
    WAAROM het token als schakelaar: URL en topic hebben nu een standaardwaarde, en
    de server staat op deny-all; zonder token zou elke poging een 403 geven."""
    return bool(url() and topic() and _token())


def status() -> dict:
    """Overzicht voor de instellingenpagina. Bevat GEEN token."""
    return {"aan": enabled(), "url": url(), "topic": topic(), "token_bron": token_bron(),
            "min_prioriteit": min_prioriteit(),
            "min_prioriteit_naam": PRIORITEIT_NAMEN[min_prioriteit()],
            "ui_url": ui_url(), "dedup_min": config.NTFY_DEDUP_MIN, "timeout": _timeout(),
            "min_severity": config.NTFY_MIN_SEVERITY}


def _timeout() -> float:
    return float(max(1, min(int(config.NTFY_TIMEOUT or MAX_TIMEOUT), MAX_TIMEOUT)))


# -----------------------------------------------------------------------------
# 2. Ontdubbelen (zelfde probleem hooguit 1x per NTFY_DEDUP_MIN)
# -----------------------------------------------------------------------------
# WAAROM in het geheugen: eenvoudig en zonder schemawijziging. Na een herstart kan
# één melding dubbel komen; dat is aanvaardbaar (rundiff meldt toch enkel verschillen).
_recent: dict[str, float] = {}
_recent_slot = threading.Lock()


def recent_gemeld(sleutel: str) -> bool:
    venster = max(0, config.NTFY_DEDUP_MIN) * 60
    with _recent_slot:
        t = _recent.get(sleutel)
        return t is not None and (time.monotonic() - t) < venster


def onthoud(sleutels) -> None:
    nu = time.monotonic()
    venster = max(0, config.NTFY_DEDUP_MIN) * 60
    with _recent_slot:
        for s in sleutels:
            _recent[s] = nu
        # Oude sleutels opruimen zodat het woordenboek niet blijft groeien.
        for s in [s for s, t in _recent.items() if nu - t >= venster]:
            del _recent[s]


def vergeet_alles() -> None:
    """Voor tests: ontdubbel-geheugen leegmaken."""
    with _recent_slot:
        _recent.clear()


# -----------------------------------------------------------------------------
# 3. Versturen
# -----------------------------------------------------------------------------
# Q3: ntfy telt de grens in BYTES (standaard 4096); daarboven wordt een bericht een
# bijlage of geweigerd. We houden marge voor de rest van de JSON.
MAX_BERICHT_BYTES = 3800


def _knip_bytes(tekst: str, grens: int) -> str:
    """Q3: hooguit 'grens' bytes UTF-8, zonder een teken middendoor te knippen.
    WAAROM: [:3800] telde tekens; 3800 emoji of Chinese tekens zijn 11-15 KB, en
    dan kwam de melding als bijlage (of niet) aan. Afgekapt = ' …' achteraan."""
    ruw = tekst.encode("utf-8")
    if len(ruw) <= grens:
        return tekst
    return ruw[:grens - 4].decode("utf-8", "ignore") + " …"


def verstuur(titel: str, tekst: str, *, prioriteit: int = PRIORITEIT_STANDAARD,
             tags: list[str] | None = None, click: str = "", sleutel: str | None = None,
             ontdubbel: bool = True, negeer_minimum: bool = False,
             probleem_id: str = "") -> dict:
    """Publiceert één bericht. Geeft {ok, status} terug of gooit NtfyError
    (NtfyOvergeslagen als het bewust niet verstuurd werd).
      click         : klik-link (meestal via link()); enkel http(s) wordt meegestuurd.
      sleutel       : ontdubbel-sleutel; standaard = inhoud van de melding.
      ontdubbel     : False voor de testknop (die moet altijd aankomen).
      negeer_minimum: True voor de testknop en voor "Opgelost" (los van de minimale prioriteit).
      probleem_id   : vaste probleem-ID (ntfy sequence_id); zelfde ID = zelfde melding
                      op de gsm, die wordt bijgewerkt i.p.v. een nieuwe erbij."""
    if not enabled():
        raise NtfyError("ntfy staat uit (geen token, URL of topic)")
    prioriteit = max(1, min(int(prioriteit), 5))
    if not negeer_minimum and prioriteit < min_prioriteit():
        raise NtfyOvergeslagen(f"onder minimale prioriteit ({PRIORITEIT_NAMEN[prioriteit]})")
    # O4: geen stuurtekens, ANSI-kleurcodes of bidi-overrides in een melding (zelfde
    # filter als het rapport, N8). De titel wordt één regel. Bevindingstitels komen
    # van het doel: een ESC[2J of een bidi-override mag je meldingen-app niet in de war brengen.
    payload = {
        "topic": topic(),
        "title": _knip_bytes(stuurtekens.zonder_stuurtekens(str(titel), een_regel=True), 200),
        "message": _knip_bytes(stuurtekens.zonder_stuurtekens(str(tekst)), MAX_BERICHT_BYTES),
        "priority": prioriteit,
        "tags": tags or [],
    }
    if click and click.lower().startswith(("http://", "https://")):
        payload["click"] = click
    if probleem_id:
        # Ongeldige ID = programmeerfout; liever een duidelijke NtfyError dan een
        # melding die de server weigert of die stil geen probleem meer sluit.
        if not _SEQUENCE_ID.match(probleem_id):
            raise NtfyError("ongeldige probleem-ID (enkel [-_A-Za-z0-9], max 64)")
        payload["sequence_id"] = probleem_id
    if sleutel is None:
        sleutel = "inhoud:" + hashlib.sha256(
            f"{payload['topic']}\0{payload['title']}\0{payload['message']}".encode()).hexdigest()
    if ontdubbel and recent_gemeld(sleutel):
        raise NtfyOvergeslagen(f"al gemeld in de laatste {config.NTFY_DEDUP_MIN} min")
    try:
        r = httpx.post(
            url().rstrip("/"),
            json=payload,
            headers={"Authorization": f"Bearer {_token()}"},
            timeout=_timeout(),
            verify=config.NTFY_VERIFY_TLS,
        )
    except (httpx.HTTPError, httpx.InvalidURL, UnicodeError, ValueError) as e:
        # Bewust enkel het type fout, niet de URL of het token.
        # Q3: ook een onleesbare NTFY_URL (InvalidURL) of een token met tekens die
        # niet in een HTTP-header passen (UnicodeEncodeError) worden een NtfyError,
        # zodat elke aanroeper ze als "melding niet verstuurd" behandelt.
        raise NtfyError(f"ntfy onbereikbaar ({type(e).__name__})") from e
    if r.status_code >= 300:
        # 401/403 = token ontbreekt of mag niet op dit topic (deny-all-server).
        raise NtfyError(f"ntfy antwoordde HTTP {r.status_code}")
    onthoud([sleutel])
    return {"ok": True, "status": r.status_code}


def testmelding() -> dict:
    """Stuurt een testmelding (knop 'Testmelding sturen'). Geeft {ok, info} terug en
    gooit nooit: de pagina toont het resultaat. Negeert ontdubbelen en de minimale
    prioriteit, zodat je altijd ziet of URL + token + topic werken."""
    if not enabled():
        return {"ok": False, "info": "ntfy staat uit: geen token ingesteld"}
    try:
        # Lazy import: i18n hangt niet van ntfy af, maar zo blijft ntfy los laadbaar.
        from . import i18n
        verstuur(i18n.sjabloon("Pentest: testmelding", None),
                 i18n.sjabloon("Testmelding van de pentest-orchestrator. Komt dit aan, dan werken URL, token en topic.", None),
                 prioriteit=PRIORITEIT_STANDAARD, tags=["white_check_mark"],
                 click=link("/instellingen/meldingen"), ontdubbel=False, negeer_minimum=True)
        return {"ok": True, "info": "testmelding verstuurd"}
    except NtfyError as e:
        return {"ok": False, "info": str(e)}
