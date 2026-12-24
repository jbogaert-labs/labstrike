# =============================================================================
# backend/over.py  -  Plugin "Over & updates": versie, releases, zelfupdate
# =============================================================================
# WAT:   De logica achter Beheer > Over & updates (routes: backend/over_web.py):
#          - versie_info(): versie (semver), commit en builddatum van deze image.
#          - beheer_modus(): wie werkt deze installatie bij, 'clusterforge' of 'zelf'.
#          - release_check(): de nieuwste release op GitHub Releases (URL instelbaar)
#            met de release-notes, en of die nieuwer is dan wat hier draait.
#          - vraag_update_aan() / update_status(): de eenklik-zelfupdate. De app zelf
#            werkt NIETS bij: ze legt een verzoek (JSON) in UPDATE_DIR; de host-updater
#            deploy/self-update.sh (systemd-path-unit) maakt eerst een back-up (DB +
#            config), werkt bij, controleert /health en zet bij een fout alles terug.
#            De voortgang schrijft hij in UPDATE_DIR/status.json, die we hier lezen.
#          - instellingen koffie_url / docs_url: instelbaar door een beheerder (tabel
#            app_instellingen), met de omgeving (KOFFIE_URL / DOCS_URL) als standaard.
# WAAROM: installaties zonder ClusterForge moeten zichzelf veilig
#        kunnen bijwerken; installaties met ClusterForge blijven via ClusterForge
#        bijwerken (geen knop, enkel "Beheerd door ClusterForge").
# VEILIG: - De release-check gebeurt ENKEL als iemand op "Nu controleren" drukt (geen
#          achtergrondverkeer, geen telemetrie): een GET naar de ingestelde URL, er
#          gaat niets over deze installatie mee behalve wat elke HTTP-client stuurt.
#        - Release-notes worden als platte tekst getoond (Jinja escapet), nooit als HTML.
#        - Een updateverzoek bevat enkel een gevalideerde versietag; de host-updater
#          valideert die opnieuw en neemt alleen een tag die echt in de git-origin staat.
#        - Geen secrets: er is geen token nodig voor publieke releases.
# =============================================================================
from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import db
from .config import config

_log = logging.getLogger("orchestrator.over")

ROOT = Path(__file__).resolve().parent.parent
VERSIEBESTAND = ROOT / "VERSION"

# Semver met optionele 'v' en pre-release (geen build-metadata: die heeft geen volgorde).
_SEMVER = re.compile(r"^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?:-([0-9A-Za-z.-]{1,40}))?$")
# Hoe lang een release-check geldig blijft (s): opnieuw drukken binnen dit venster
# vraagt GitHub niets opnieuw (rate-limit 60/uur zonder token).
CACHE_S = 15 * 60
# De knop "Nu controleren" slaat dat venster over, maar vraagt GitHub hooguit één keer per
# MIN_NU_S opnieuw. WAAROM: elke ingelogde gebruiker mag die knop gebruiken, ook
# alleen-lezen. Zonder rem maakt een reeks klikken (of een script) de 60 aanvragen per
# uur op, en geeft de controle daarna voor iedereen een fout.
MIN_NU_S = 120
# Hoeveel tekens release-notes we tonen (een lange changelog breekt anders de pagina).
MAX_NOTES = 8000
# Een verzoek dat na zoveel seconden nog niet opgepikt is: host-updater draait niet.
VERZOEK_VERLOPEN_S = 120
# Een status "bezig" zonder nieuwe stap in deze tijd: de host-updater is weggevallen
# (stroom, volle schijf). Zonder grens bleef de pagina eeuwig "bezig" en was elke nieuwe
# update geweigerd. Ruim boven de langste stap (bouwen + wachten op een run).
BEZIG_VERLOPEN_S = 90 * 60
INSTELLINGEN = ("koffie_url", "sponsor_url", "docs_url")
# Hoeveel releases (tussen de huidige en de nieuwste) we met hun changelog tonen.
MAX_TUSSEN = 15
# Hoeveel bytes van het live updatelog (UPDATE_DIR/update.log) we teruggeven.
MAX_LOG_BYTES = 64 * 1024

_cache: dict = {}
_cache_slot = threading.Lock()


# --- Versie -------------------------------------------------------------------
def basisversie() -> str:
    """Versie uit het bestand VERSION (semver), of '0.0.0' als het ontbreekt."""
    try:
        v = VERSIEBESTAND.read_text(encoding="utf-8").strip()
    except OSError:
        return "0.0.0"
    return v if _SEMVER.match(v) else "0.0.0"


def huidige_versie() -> str:
    """Draaiende versie: de build-arg (gezet bij een release-update) of VERSION."""
    v = config.ORCH_APP_VERSIE.strip()
    return v.lstrip("v") if _SEMVER.match(v) else basisversie()


def versie_label() -> str:
    """Versie voor de gebruikersbalk: semver plus de korte commit als die bekend is.
    WAAROM hier en niet in main.py: de subpagina's (/webpentest, /infra, /dbpentest,
    /opdrachten) hebben een eigen Jinja-omgeving en toonden ruwe ORCH_VERSIE, dus
    "onbekend" zonder build-arg (webcheck 13-12 punt 4). Eén functie voor alle balken."""
    c = (config.ORCH_VERSIE or "").strip()
    return huidige_versie() + (f" · {c[:12]}" if c and c != "onbekend" else "")


# Door Dockerfile.orchestrator bij elke build geschreven (terugval voor BUILD_DATUM).
BUILDDATUM_BESTAND = Path(__file__).resolve().parent.parent / "BUILD_DATUM"


def _builddatum() -> str:
    """Build-arg BUILD_DATUM, anders het bestand dat de image-build schreef, anders ''.
    WAAROM (webcheck 13-12 punt 3): enkel auto-deploy/self-update gaven de build-arg
    mee; een handmatige rebuild toonde "onbekend"."""
    if config.ORCH_BUILD_DATUM:
        return config.ORCH_BUILD_DATUM
    try:
        return BUILDDATUM_BESTAND.read_text(encoding="utf-8").strip()[:64]
    except OSError:
        return ""


def versie_info() -> dict:
    """Versie, commit en builddatum van deze image (voor de pagina en /api/over)."""
    from .gezondheid import veilig_woord
    # Builddatum: enkel de tekens van een ISO-tijd (geen vrije tekst uit de omgeving).
    datum = "".join(c for c in _builddatum() if c in "0123456789-:TZ+.")[:32]
    return {"versie": huidige_versie(), "commit": veilig_woord(config.ORCH_VERSIE),
            "builddatum": datum}


def semver(tekst: str) -> tuple | None:
    """Sorteerbare tuple voor een semver-tag, None als het geen semver is.
    Pre-release sorteert vóór de gewone versie (1.2.0-rc.1 < 1.2.0)."""
    m = _SEMVER.match((tekst or "").strip())
    if not m:
        return None
    pre = m.group(4)
    # Pre-release-delen: getallen numeriek, de rest als tekst (vereenvoudigde semver-regel).
    pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, pre_key)


def is_tag(tekst: str) -> bool:
    return semver(tekst) is not None


# --- Wie werkt bij? -------------------------------------------------------------
def beheer_modus() -> str:
    """'clusterforge' of 'zelf'. Enkel UPDATE_BEHEER=clusterforge geeft 'clusterforge';
    'auto' (standaard) en al de rest = 'zelf'.
    WAAROM niet meer raden uit CLUSTERFORGE_*-URL's (webcheck 13-12 punt 3): een box
    die met Docker Compose draait en enkel inventaris/findings met CF uitwisselt,
    toonde "Beheerd door ClusterForge". Er is geen betrouwbaar signaal (ook
    CLUSTERFORGE_TEMPLATE staat in het voorbeeldbestand), dus expliciet = veilig."""
    return "clusterforge" if config.UPDATE_BEHEER == "clusterforge" else "zelf"


def cf_ui_url() -> str:
    """Adres van de ClusterForge-webinterface (enkel schema + host), of ''."""
    if config.CLUSTERFORGE_UI_URL:
        return veilige_url(config.CLUSTERFORGE_UI_URL, http_ok=True) or ""
    for bron in (config.CLUSTERFORGE_INVENTORY_URL, config.CLUSTERFORGE_FINDINGS_URL,
                 config.CLUSTERFORGE_URL):
        if bron:
            d = urlsplit(bron)
            if d.scheme in ("http", "https") and d.hostname:
                # Geen pad, query of gebruikersnaam/wachtwoord meenemen.
                poort = f":{d.port}" if d.port else ""
                return f"{d.scheme}://{d.hostname}{poort}"
    return ""


# --- Instelbare links -------------------------------------------------------------
def veilige_url(url: str, http_ok: bool = False) -> str | None:
    """De URL als hij veilig te tonen is als link, anders None. Enkel https (of http
    als http_ok), met een host, zonder gebruikersnaam/wachtwoord, spaties of quotes,
    max. 300 tekens. WAAROM: een beheerder vult dit in; javascript:- of data:-links
    of een link met een geheim erin mogen nooit op de pagina komen."""
    url = (url or "").strip()
    if not url or len(url) > 300 or any(c in url for c in " \t\r\n\"'<>`\\"):
        return None
    try:
        d = urlsplit(url)
        d.port  # noqa: B018 - valideert de poort (ValueError bij onzin)
    except ValueError:
        return None
    schemas = ("https", "http") if http_ok else ("https",)
    if d.scheme not in schemas or not d.hostname or d.username or d.password:
        return None
    return url


def _env_standaard(sleutel: str) -> str:
    return {"koffie_url": config.KOFFIE_URL, "sponsor_url": config.SPONSOR_URL,
            "docs_url": config.DOCS_URL}[sleutel]


def instelling(sleutel: str) -> str:
    """Waarde van een instelbare link: eerst wat een beheerder in de UI zette, anders
    de omgeving. Altijd gevalideerd; ongeldig of DB onbereikbaar = de omgeving (of '')."""
    if sleutel not in INSTELLINGEN:
        raise KeyError(sleutel)
    try:
        rijen = db.query("SELECT waarde FROM app_instellingen WHERE sleutel = %s", (sleutel,))
    except Exception as e:  # DB weg of tabel nog niet geladen: niet fataal
        _log.debug("app_instellingen niet leesbaar: %s", type(e).__name__)
        rijen = []
    if rijen and rijen[0].get("waarde") is not None:
        waarde = rijen[0]["waarde"]
        # Leeg in de UI = bewust uit (bv. geen koffielink), ook als de omgeving er een heeft.
        return "" if waarde == "" else (veilige_url(waarde) or "")
    return veilige_url(_env_standaard(sleutel)) or ""


def koffie_url() -> str:
    """De 'Buy me a coffee'-link, of '' (= geen link tonen). Ook als Jinja-global."""
    return instelling("koffie_url")


def sponsor_url() -> str:
    """De 'Sponsor on GitHub'-link, of '' (= geen knop)."""
    return instelling("sponsor_url")


def docs_url() -> str:
    return instelling("docs_url")


# Ouder dan dit = waarschuwen op de pagina: de nachtelijke back-up sloeg dan een keer over.
BACKUP_OUD = timedelta(hours=50)


def laatste_backup() -> dict:
    """{op, oud} van de laatste geslaagde deploy/db-backup.sh; {} = nog geen gezien."""
    try:
        r = db.query("SELECT gewijzigd_op AS op FROM app_instellingen WHERE sleutel = 'laatste_backup'")
    except Exception as e:
        _log.debug("app_instellingen niet leesbaar: %s", type(e).__name__)
        return {}
    if not r:
        return {}
    return {"op": r[0]["op"], "oud": datetime.now(timezone.utc) - r[0]["op"] > BACKUP_OUD}


class InstellingFout(ValueError):
    pass


def zet_instelling(sleutel: str, waarde: str, door: str) -> str:
    """Bewaart een link (leeg = uit). Ongeldig = InstellingFout, niets bewaard."""
    if sleutel not in INSTELLINGEN:
        raise InstellingFout("onbekende instelling")
    waarde = (waarde or "").strip()
    if waarde and not veilige_url(waarde):
        raise InstellingFout("ongeldige_url")
    db.execute(
        "INSERT INTO app_instellingen (sleutel, waarde, gewijzigd_door) VALUES (%s, %s, %s) "
        "ON CONFLICT (sleutel) DO UPDATE SET waarde = EXCLUDED.waarde, "
        "gewijzigd_door = EXCLUDED.gewijzigd_door, gewijzigd_op = now()",
        (sleutel, waarde, (door or "onbekend")[:120]))
    return waarde


# --- Release-check -------------------------------------------------------------
def _notes(r: dict) -> str:
    notes = str(r.get("body") or "")
    return notes[:MAX_NOTES].rstrip() + "\n…" if len(notes) > MAX_NOTES else notes


def _tussen_releases(data, prereleases: bool, van: str, tot: str) -> list[dict]:
    """Alle releases nieuwer dan 'van' en hooguit 'tot', nieuwste eerst, met hun
    changelog. WAAROM: wie een paar versies achterloopt, moet ALLE wijzigingen zien
    die de update meebrengt, niet enkel de notes van de laatste release."""
    lijst = data if isinstance(data, list) else []
    k_van, k_tot = semver(van), semver(tot)
    if k_van is None or k_tot is None:
        return []
    uit = []
    for r in lijst:
        if not isinstance(r, dict) or r.get("draft"):
            continue
        key = semver(str(r.get("tag_name") or ""))
        if key is None or (key[3] == 0 and not prereleases) or (r.get("prerelease") and not prereleases):
            continue
        if k_van < key <= k_tot:
            uit.append((key, {"tag": str(r.get("tag_name")), "notes": _notes(r),
                              "url": veilige_url(str(r.get("html_url") or "")) or "",
                              "gepubliceerd": str(r.get("published_at") or "")[:10]}))
    uit.sort(key=lambda x: x[0], reverse=True)
    return [r for _, r in uit[:MAX_TUSSEN]]


def _kies_release(data, prereleases: bool) -> dict | None:
    """Uit een GitHub-antwoord (lijst of één release) de hoogste semver-release,
    zonder drafts en (tenzij gevraagd) zonder pre-releases."""
    lijst = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    beste, beste_key = None, None
    for r in lijst:
        if not isinstance(r, dict) or r.get("draft"):
            continue
        if r.get("prerelease") and not prereleases:
            continue
        key = semver(str(r.get("tag_name") or ""))
        if key is None or (key[3] == 0 and not prereleases):
            continue
        if beste_key is None or key > beste_key:
            beste, beste_key = r, key
    return beste


def release_check(forceer: bool = False) -> dict:
    """{ok, laatste, nieuwer, notes, url, gepubliceerd, gecontroleerd} of {ok: False,
    fout}. Gecachet (CACHE_S), tenzij forceer. Fouten worden nooit doorgegooid."""
    nu = time.time()
    with _cache_slot:
        if not forceer and _cache.get("tijd", 0) > nu - CACHE_S and "data" in _cache:
            return _cache["data"]
    uit = _haal_release()
    uit["gecontroleerd"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _cache_slot:
        _cache.update({"tijd": nu, "data": uit})
    return uit


def controleer_nu() -> dict:
    """De knop "Nu controleren": zoals release_check(forceer=True), maar binnen MIN_NU_S na
    de vorige controle komt dat resultaat terug. De pagina toont wanneer het opgehaald is."""
    with _cache_slot:
        vers = "data" in _cache and _cache.get("tijd", 0) > time.time() - MIN_NU_S
    return release_check(forceer=not vers)


def laatste_check() -> dict | None:
    """Het laatste resultaat (zonder GitHub te vragen), of None."""
    with _cache_slot:
        return _cache.get("data")


def vergeet_cache() -> None:
    with _cache_slot:
        _cache.clear()


def _haal_release() -> dict:
    url = veilige_url(config.UPDATE_RELEASES_URL)
    if not url:
        return {"ok": False, "fout": "geen_url"}
    try:
        r = httpx.get(url, timeout=max(2, config.UPDATE_TIMEOUT), follow_redirects=True,
                      headers={"Accept": "application/vnd.github+json",
                               "User-Agent": "pentest-orchestrator-updatecheck"})
    except httpx.HTTPError as e:
        _log.warning("release-check: geen verbinding (%s)", type(e).__name__)
        return {"ok": False, "fout": "verbinding"}
    if r.status_code != 200:
        _log.warning("release-check: HTTP %s", r.status_code)
        return {"ok": False, "fout": "http", "status": r.status_code}
    try:
        data = r.json()
    except ValueError:
        return {"ok": False, "fout": "antwoord"}
    rel = _kies_release(data, config.UPDATE_PRERELEASES)
    if not rel:
        return {"ok": True, "laatste": "", "nieuwer": False, "notes": "", "url": "",
                "gepubliceerd": "", "tussen": []}
    tag = str(rel.get("tag_name"))
    nieuwer = semver(tag) > semver(huidige_versie())
    return {
        "ok": True,
        "laatste": tag,
        "nieuwer": nieuwer,
        "notes": _notes(rel),
        # Changelog van elke release die de update meebrengt (leeg als up-to-date).
        "tussen": _tussen_releases(data, config.UPDATE_PRERELEASES, huidige_versie(), tag)
                  if nieuwer else [],
        # Enkel een https-link naar de release tonen; iets anders laten we weg.
        "url": veilige_url(str(rel.get("html_url") or "")) or "",
        "gepubliceerd": str(rel.get("published_at") or "")[:10],
    }


# --- Zelfupdate (verzoek naar de host-updater) -------------------------------------
class UpdateFout(RuntimeError):
    pass


def _update_dir() -> Path:
    return Path(config.UPDATE_DIR)


def _bezig_verlopen(tijd: str, bestand: Path) -> bool:
    """Is de laatste stap van de updater te lang geleden? Zonder leesbare tijd telt de
    wijzigingstijd van het statusbestand."""
    try:
        t = datetime.fromisoformat(tijd.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - t).total_seconds() > BEZIG_VERLOPEN_S
    except ValueError:
        try:
            return time.time() - bestand.stat().st_mtime > BEZIG_VERLOPEN_S
        except OSError:
            return True


def annuleer_verzoek(door: str) -> bool:
    """Haalt een nog niet opgepakt updateverzoek weg. False als er geen (meer) staat,
    bv. omdat de updater het net oppakte: dan loopt de update gewoon door."""
    try:
        (_update_dir() / "verzoek.json").unlink()
    except FileNotFoundError:
        return False
    _log.info("zelfupdate: wachtend verzoek geannuleerd door %s", door or "onbekend")
    return True


def update_status() -> dict:
    """Voortgang van de host-updater (status.json) plus een eventueel wachtend
    verzoek. Velden van status.json: fase (bezig|klaar|mislukt|teruggezet|
    rollback_mislukt|geweigerd; hier ook vastgelopen), stap, van, naar, tijd, backup. Onleesbaar = {}."""
    d = _update_dir()
    uit: dict = {}
    try:
        st = json.loads((d / "status.json").read_text(encoding="utf-8"))
        if isinstance(st, dict):
            # Enkel bekende velden, als korte tekst: dit bestand komt van de host.
            for k in ("fase", "stap", "van", "naar", "tijd", "backup"):
                if k in st:
                    uit[k] = str(st[k])[:200]
    except (OSError, ValueError):
        pass
    if uit.get("fase") == "bezig" and _bezig_verlopen(uit.get("tijd", ""), d / "status.json"):
        uit["fase"] = "vastgelopen"
    try:
        verzoek = json.loads((d / "verzoek.json").read_text(encoding="utf-8"))
        leeftijd = time.time() - (d / "verzoek.json").stat().st_mtime
        uit["wachtend"] = str(verzoek.get("tag", ""))[:40]
        uit["wacht_te_lang"] = leeftijd > VERZOEK_VERLOPEN_S
    except (OSError, ValueError, AttributeError):
        pass
    return uit


# Tekens die we uit het updatelog doorlaten: afdrukbaar ASCII + tab. Het bestand komt
# van de host (deploy/self-update.sh); stuurtekens (ANSI-kleuren van docker build)
# en al de rest vallen weg, zodat er nooit iets vreemds op de pagina komt.
_LOG_TEKENS = re.compile(r"[^\t\x20-\x7e]")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _redigeer(tekst: str) -> str:
    try:
        from .actielog import redigeer
        return redigeer(tekst) or ""
    except Exception:   # redactie onbeschikbaar: liever niets dan een geheim
        return "*** (redactie mislukt)"


def update_log(vanaf: int = 0) -> dict:
    """Live uitvoer van de host-updater (UPDATE_DIR/update.log, door self-update.sh
    bij elke update opnieuw begonnen). {regels, positie, ingekort}: 'positie' is de
    bytegrootte die de pagina bij de volgende vraag als 'vanaf' meegeeft, zodat enkel
    nieuwe regels over de lijn gaan. Kromp het bestand (nieuwe update), dan opnieuw
    vanaf het begin. Hooguit MAX_LOG_BYTES per antwoord. Onleesbaar = leeg."""
    pad = _update_dir() / "update.log"
    try:
        grootte = pad.stat().st_size
        vanaf = max(0, int(vanaf))
        if vanaf > grootte:
            vanaf = 0
        start = max(vanaf, grootte - MAX_LOG_BYTES)
        with pad.open("rb") as f:
            f.seek(start)
            ruw = f.read(grootte - start)
    except (OSError, ValueError):
        return {"regels": [], "positie": 0, "ingekort": False}
    # Enkel volledige regels: een halve laatste regel komt bij de volgende vraag mee.
    eind = ruw.rfind(b"\n") + 1
    ruw, grootte = ruw[:eind], start + eind
    tekst = ruw.decode("utf-8", "replace")
    if start > vanaf:
        # Midden in een regel begonnen: die halve regel weglaten.
        tekst = tekst.split("\n", 1)[1] if "\n" in tekst else ""
    # Zelfde redactie als het actielogboek (tokens, user:pass@, wachtwoord=...).
    # WAAROM (20-12): elke ingelogde gebruiker mag dit log lezen, en de host-updater
    # schrijft er de uitvoer van git/docker in; een geheim mag er nooit doorheen.
    regels = [_redigeer(_LOG_TEKENS.sub("", _ANSI.sub("", r)))[:500] for r in tekst.split("\n")]
    if regels and regels[-1] == "":
        regels.pop()
    return {"regels": regels, "positie": grootte, "ingekort": start > vanaf}


def bezig(status: dict | None = None) -> bool:
    s = update_status() if status is None else status
    return bool(s.get("wachtend")) or s.get("fase") == "bezig"


def kan_zelf_updaten() -> tuple[bool, str]:
    """(ja/nee, reden-sleutel). Reden is een i18n-sleutel voor de pagina."""
    if beheer_modus() == "clusterforge":
        return False, "over.reden.clusterforge"
    d = _update_dir()
    if not d.is_dir() or not os.access(d, os.W_OK):
        return False, "over.reden.geen_map"
    return True, ""


def vraag_update_aan(tag: str, door: str) -> dict:
    """Legt een updateverzoek klaar voor de host-updater. Weigert met UpdateFout
    (reden = i18n-sleutel) bij ClusterForge, ongeldige tag, geen nieuwere versie, of
    als er al een update loopt. Atomisch geschreven (tmp + rename): de path-unit op
    de host mag nooit een half bestand lezen."""
    ok, reden = kan_zelf_updaten()
    if not ok:
        raise UpdateFout(reden)
    tag = (tag or "").strip()
    if not is_tag(tag):
        raise UpdateFout("over.reden.tag")
    if semver(tag) <= semver(huidige_versie()):
        raise UpdateFout("over.reden.niet_nieuwer")
    if bezig():
        raise UpdateFout("over.reden.bezig")
    d = _update_dir()
    verzoek = {"tag": tag, "door": (door or "onbekend")[:120],
               "tijd": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "van": huidige_versie()}
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".verzoek-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(verzoek, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, d / "verzoek.json")
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _log.info("zelfupdate aangevraagd: %s -> %s door %s", verzoek["van"], tag, verzoek["door"])
    return verzoek


# --- ClusterForge-stappen --------------------------------------------------------
_REF = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")


def cf_stappen() -> dict:
    """Waarden voor de exacte ClusterForge-stappen op de pagina: templatenaam, de tag
    van de nieuwste release (uit de laatste check, '' als er nog geen is) en de branch.
    Enkel veilige tekens (ze komen in een <code>-blok); anders leeg."""
    check = laatste_check() or {}
    tag = str(check.get("laatste") or "")

    def schoon(w: str) -> str:
        return w if _REF.match(w or "") else ""

    return {"template": schoon(config.CLUSTERFORGE_TEMPLATE) or "pentesting",
            "tag": tag if is_tag(tag) else "",
            "branch": schoon(config.UPDATE_BRANCH) or "main"}
