# =============================================================================
# backend/actielog.py  -  Onveranderlijk actielogboek (append-only + hash-keten)
# =============================================================================
# WAT:   Eén plek om elke actie vast te leggen in de tabel action_log: wie/wat
#        (actor), welke actie, op welk doel, met welk commando en welk resultaat.
#        Plus: secrets redigeren, de hash-keten controleren, en een ASGI-middleware
#        die elke wijzigende HTTP-request (POST/PUT/PATCH/DELETE) automatisch logt.
# WAAROM: voor klantopdrachten moet je kunnen aantonen wat er wanneer op welk doel
#        gebeurde. De DB weigert UPDATE/DELETE/TRUNCATE op action_log (zie
#        db/schema.sql) en zet zelf id, tijd en hashes; deze module levert de
#        inhoud en kan achteraf narekenen dat de keten nog intact is.
#
# REGELS:
#   - Alles gaat door redigeer() VÓÓR het insert. Wat in action_log staat, kan er
#     nooit meer uit — een gelekt wachtwoord zou er dus voorgoed in staan.
#   - log_actie(..., streng=True) gooit ActielogFout als het loggen mislukt. Dat
#     gebruiken we vóór elke handeling met gevolgen (aanval-commando, rollback,
#     snapshot): geen logregel = de handeling gaat NIET door (fail-closed).
#   - Overal elders is loggen niet-fataal: een kapotte log mag de UI niet slopen.
#
# ZEGEL (HMAC): de hash-keten zelf heeft geen geheim; wie met beheerrechten in de database
#   kan schrijven, kan een regel wijzigen en de hele keten opnieuw berekenen. Daarom krijgt
#   elke nieuwe regel een HMAC over haar hash (tabel action_log_zegel), met een sleutel die
#   van de geheimkluis is afgeleid en dus nooit in de database staat. Oude regels zonder
#   zegel blijven geldig.
# PERSOONSGEGEVENS: contactgegevens uit formulieren staan niet in de vaste regel, maar in
#   action_log_persoon. De regel houdt een verwijzing en een controlegetal over. Zo zijn ze
#   te wissen zonder de keten te breken (wis_persoonsgegevens).
# =============================================================================
from __future__ import annotations

import contextvars
import hashlib
import hmac
import json
import os
import re
import secrets
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl

from . import db
from .config import config
from .logging_setup import log

_log = log("actielog")

GENESIS = "0" * 64          # prev_hash van de allereerste rij (moet matchen met schema.sql)
_SEP = chr(31)              # scheidingsteken in de kanonieke vorm (unit separator)
_NULL = "\\N"               # hoe NULL in de kanonieke vorm staat (zelfde als in SQL)

# Maximale lengtes per veld. WAAROM: één enorme output of payload mag de tabel
# niet opblazen; het volledige ruwe bestand staat sowieso in results/.
_MAX = {"actor": 200, "actie": 100, "doel": 500, "commando": 4000,
        "resultaat": 2000, "details": 8000}

# Fail-closed aan/uit. WAAROM configureerbaar: standaard AAN (geen aanval zonder
# logregel). Enkel als noodklep bij een migratieprobleem uit te zetten via
# ACTIELOG_STRENG=false in config.env; dan wordt een logfout enkel een waarschuwing.
STRENG = os.environ.get("ACTIELOG_STRENG", "true").strip().lower() not in ("0", "false", "nee", "uit", "no")


class ActielogFout(RuntimeError):
    """Een logregel kon niet geschreven worden terwijl de aanroeper dat eiste."""


# -----------------------------------------------------------------------------
# WIE: de actor van de huidige context.
# WAAROM een contextvar: de middleware weet wie de request deed (Authentik-header
# of 'ui'); de runner/engine/proxmox die dieper in dezelfde request draaien, loggen
# zo automatisch met dezelfde actor, zonder dat elke functie een extra parameter
# nodig heeft. Achtergrond-threads (scheduler, AI-sweep) starten met de default.
# -----------------------------------------------------------------------------
_actor: contextvars.ContextVar[str] = contextvars.ContextVar("actielog_actor", default="systeem")


def huidige_actor() -> str:
    return _actor.get()


@contextmanager
def als_actor(naam: str):
    """Zet tijdelijk de actor, bv. 'scheduler' voor een autonome cyclus."""
    token = _actor.set(naam)
    try:
        yield
    finally:
        _actor.reset(token)


# -----------------------------------------------------------------------------
# REDACTIE van secrets.
# -----------------------------------------------------------------------------
# Sleutelwoorden die een geheime waarde aankondigen (password=..., --token X, ...).
# Ook de Nederlandse woorden (wachtwoord, wachtzin, geheim). WAAROM: dit
# project is Nederlandstalig; een formulierveld of opdrachtregel 'wachtwoord=...'
# kwam tot nu toe leesbaar in het logboek.
_GEHEIM_WOORD = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|cookie|session|credential|private[_-]?key|"
    r"wachtwoord|wachtzin|geheim)",
    re.I,
)
# ...maar NIET als de sleutel naar een bestand/lijst wijst (bv. nmap passdb=/pad,
# hydra-wordlists): dat is een pad, geen geheim, en is nuttig in het logboek.
# Ook de Nederlandse vormen (wachtwoord_bestand, geheim_pad, ...).
# Ook config-namen die naar een adres of schakelaar wijzen
# (AUTH_PROXY_IPS, AUTH_OIDC_ISSUER, AUTH_ENABLED, AUTH_MODUS, ..._URL). Sinds de
# containerlog door dezelfde redactie gaat, verborg 'auth' anders de opstartmelding
# "AUTH_PROXY_IPS: ongeldige waarde". Een wachtwoord in een URL vangt het URL-patroon.
_GEEN_GEHEIM_STAART = re.compile(r"(db|file|list|path|dir|len|length|_id|type|style|"
                                 r"bestand|pad|lijst|map|lengte|"
                                 r"_ips|_ip|_url|_uri|_issuer|_enabled|_modus|_mode)$", re.I)

_PATRONEN: list[tuple[re.Pattern, str]] = [
    # URL met wachtwoord: scheme://user:geheim@host -> scheme://user:***@host
    (re.compile(r"(\b[a-z][a-z0-9+.\-]{0,30}://[^/\s:@]+):([^@\s/]+)@", re.I), r"\1:***@"),
    # Proxmox-token in een header: PVEAPIToken=user@pve!id=GEHEIM
    (re.compile(r"(PVEAPIToken=[^=\s]+=)\S+", re.I), r"\1***"),
    # Authorization: Bearer/Basic/Token xyz
    (re.compile(r"\b(Bearer|Basic|Token)(\s+)[A-Za-z0-9._~+/=\-]{6,}", re.I), r"\1\2***"),
    # Bekende token-prefixen (ClusterForge cfi_/cfa_, GitHub, GitLab, Slack).
    (re.compile(r"\b(cfi_|cfa_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abp]-)[A-Za-z0-9_\-]{6,}"), r"\1***"),
    # Brute-force-output 'user:pass - Valid credentials' / 'Account found: user:pass'.
    (re.compile(r"([A-Za-z0-9_.\-\\$]{1,64}):([^\s'\"]{1,128})(\s*-\s*Valid)"), r"\1:***\3"),
    (re.compile(r"(Account\s+found|Valid\s+credentials)\s*:?\s*([A-Za-z0-9_.\-\\$]{1,64}):([^\s'\"]{1,128})", re.I),
     r"\1: \2:***"),
]

# key=waarde / key: waarde  (ook binnen --script-args="a=b,c=d" en headers).
# Q2: de sleutel is hooguit 81 tekens ({0,80}). WAAROM: met `*` probeerde de regex
# op ELKE positie van een lang woord zonder '=' of ':' het hele woord en ging dan
# terug: kwadratisch. 50.000 keer 'a' in details kostte 30 s CPU per logregel, en de
# redactie loopt vóór het afkappen. Sleutels zijn kort; een langere 'sleutel' wordt
# op zijn laatste 81 tekens nog steeds herkend (bv. ..._password=...).
_KV = re.compile(r"""([A-Za-z][\w.\-]{0,80})(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)""")
# --lange-optie waarde  (bv. --password X, --cookie "a=b"). Korte opties (-p) laten
# we bewust met rust: bij nmap is -p de poortlijst, geen wachtwoord.
# Deep scan 20-12 (CodeQL py/polynomial-redos): the option name is capped at 81
# characters ({0,80}), like the key in _KV. WHY: with an unbounded `*`, input such
# as "--A--A--A..." (no whitespace) made the regex scan to the end from every "--"
# and backtrack: quadratic. 15,000 repeats in the path of a rejected cross-site POST
# cost 10 s CPU per request, without login. Real option names are short.
_LANGE_OPTIE = re.compile(r"""(--[A-Za-z][\w\-]{0,80})(\s+)("[^"]*"|'[^']*'|[^\s"'-][^\s]*)""")


def _is_geheime_sleutel(sleutel: str) -> bool:
    s = sleutel.lstrip("-")
    return bool(_GEHEIM_WOORD.search(s)) and not _GEEN_GEHEIM_STAART.search(s)


def _vervang_kv(m: re.Match) -> str:
    sleutel, sep, waarde = m.group(1), m.group(2), m.group(3)
    if not _is_geheime_sleutel(sleutel):
        # De waarde zelf kan een nieuwe key=waarde bevatten. Bij
        # 'Status: password=Geheim' slokte de match op 'Status' het hele
        # 'password=Geheim' op als waarde, en bleef het wachtwoord staan. Daarom de
        # waarde zelf opnieuw nakijken (ze is korter, dus dit eindigt altijd).
        return f"{sleutel}{sep}{_KV.sub(_vervang_kv, waarde)}"
    # Een URL-schema ('auth: https://...') is geen key:value-geheim; dat dekt het
    # URL-patroon al. Laat '//...' na een ':' dus staan.
    if sep.strip() == ":" and waarde.startswith("//"):
        return m.group(0)
    return f"{sleutel}{sep}***"


def _vervang_optie(m: re.Match) -> str:
    if not _is_geheime_sleutel(m.group(1)):
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}***"


_bekende_geheimen: list[str] | None = None
# Config-namen van de 600-bestanden met een geheim (naast Proxmox en ClusterForge-import).
_GEHEIM_BESTANDEN = ("CLUSTERFORGE_INVENTORY_TOKEN_FILE", "METRICS_TOKEN_FILE", "NTFY_TOKEN_FILE",
                     "AUTH_OIDC_CLIENT_SECRET_FILE", "AUTH_SESSION_SECRET_FILE", "NVD_API_KEY_FILE")


_NOG_NIET = object()
_laatste_stempel = _NOG_NIET


def _geheim_paden() -> list[str]:
    return [p for p in (config.PROXMOX_TOKEN_SECRET_FILE, config.CLUSTERFORGE_TOKEN_FILE,
                        *(getattr(config, n, "") for n in _GEHEIM_BESTANDEN)) if p]


def _geheim_stempel() -> tuple:
    """(pad, mtime_ns, grootte) per geheim-bestand; None als het er niet is.
    Een handvol stat-calls: goedkoop genoeg om bij elke redactie te doen."""
    uit = []
    for pad in _geheim_paden():
        try:
            st = os.stat(pad)
            uit.append((pad, st.st_mtime_ns, st.st_size))
        except OSError:
            uit.append((pad, None, None))
    return tuple(uit)


def _laad_bekende_geheimen() -> list[str]:
    """Letterlijke waarden van onze eigen secrets (DB-wachtwoord, token-bestanden,
    env-vars met PASSWORD/SECRET/TOKEN in de naam). WAAROM: patronen vangen niet
    alles; als ons eigen token ergens letterlijk in een commando of foutmelding
    opduikt (bv. in een httpx-fout), vervangen we het hoe dan ook door ***.
    Eén keer gelezen en gecachet; ontbrekende bestanden zijn geen probleem.
    U3: de cache vervalt zodra een geheim-bestand verandert (mtime of grootte).
    WAAROM: proxmox.py leest het token bij elke call opnieuw, dus na een rotatie
    zonder herstart werd het NIEUWE token al gebruikt, maar nog niet geredigeerd:
    een foutmelding met dat token kwam leesbaar in de containerlog en het logboek."""
    global _bekende_geheimen, _laatste_stempel
    stempel = _geheim_stempel()
    if _laatste_stempel is _NOG_NIET:
        _laatste_stempel = stempel          # eerste keer: enkel onthouden
    elif stempel != _laatste_stempel:
        _laatste_stempel = stempel
        _bekende_geheimen = None            # een bestand veranderde: opnieuw lezen
    if _bekende_geheimen is not None:
        return _bekende_geheimen
    waarden: set[str] = set()
    for naam, val in os.environ.items():
        if re.search(r"(PASSWORD|SECRET|TOKEN)", naam, re.I) and not naam.upper().endswith("_FILE"):
            waarden.add(val.strip())
    waarden.add((config.DB_PASSWORD or "").strip())
    # ALLE eigen geheim-bestanden, niet enkel Proxmox en ClusterForge. Het
    # metrics-token, ntfy-token, OIDC-client-secret, sessiesleutel en NVD-sleutel
    # ontbraken: een foutmelding met zo'n waarde bleef leesbaar in log en logboek.
    for pad in _geheim_paden():
        try:
            if pad:
                waarden.add(Path(pad).read_text().strip())
        except OSError:
            pass
    # Korte waarden niet: 'true', '1234' ... zou overal onterecht *** geven.
    _bekende_geheimen = sorted((w for w in waarden if len(w) >= 8), key=len, reverse=True)
    return _bekende_geheimen


def redigeer(tekst):
    """Haalt secrets uit een tekst. None blijft None. Nooit-fataal."""
    if tekst is None:
        return None
    tekst = str(tekst)
    try:
        for geheim in _laad_bekende_geheimen():
            if geheim in tekst:
                tekst = tekst.replace(geheim, "***")
        for patroon, vervanging in _PATRONEN:
            tekst = patroon.sub(vervanging, tekst)
        tekst = _KV.sub(_vervang_kv, tekst)
        tekst = _LANGE_OPTIE.sub(_vervang_optie, tekst)
    except Exception as e:  # redactie mag nooit crashen; dan liever alles verbergen
        _log.warning("redactie mislukt (%s) -> veld volledig verborgen", e)
        return "*** (redactie mislukt)"
    return tekst


def _knip(tekst, veld: str):
    if tekst is None:
        return None
    n = _MAX[veld]
    return tekst if len(tekst) <= n else tekst[:n] + " …(afgekapt)"


def _details_tekst(details) -> str | None:
    """details -> JSON-tekst (gesorteerde sleutels) en daarna geredigeerd. Tekst en
    geen JSONB: de hash moet exact te reproduceren zijn (JSONB herordent sleutels)."""
    if details is None:
        return None
    if isinstance(details, str):
        return details
    try:
        return json.dumps(details, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        # Q2: sleutels van gemengde types ({1: .., "a": ..}) kunnen niet gesorteerd
        # worden, een object dat naar zichzelf wijst geeft "circular reference".
        # Dan eerst schoonmaken (sleutels als tekst, sets als lijst); lukt ook dat
        # niet, dan enkel het type. WAAROM: de fout ontstond vóór het try-blok van
        # log_actie en brak zo de handeling zelf, ook bij een niet-strenge regel.
        try:
            from . import jsonveilig
            return json.dumps(jsonveilig.schoon(details), sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError, RecursionError):
            return json.dumps({"details_niet_leesbaar": type(details).__name__})


def _zonder_nul(tekst):
    """Q2: PostgreSQL weigert een NUL-teken in tekst. Dan mislukte de INSERT, en bij
    een strenge regel werd de handeling geweigerd: een NUL in bv. een bestandsnaam
    blokkeerde zo een gelogde actie. We schrijven het teken zichtbaar als '\\0'."""
    return tekst.replace("\x00", "\\0") if isinstance(tekst, str) else tekst


# -----------------------------------------------------------------------------
# SCHRIJVEN
# -----------------------------------------------------------------------------
def log_actie(actie: str, *, doel=None, target_id: int | None = None, run_id: int | None = None,
              commando: str | None = None, resultaat: str | None = None, details=None,
              actor: str | None = None, streng: bool = False) -> int | None:
    """Schrijft één regel in action_log en geeft het id terug.

    streng=True: lukt het loggen niet, dan ActielogFout (de aanroeper moet de
    handeling dan NIET uitvoeren). Bij ACTIELOG_STRENG=false wordt dat afgezwakt
    tot een waarschuwing. streng=False: fout = waarschuwing in de containerlog."""
    try:
        # Q2: de rij opbouwen hoort ook in het try-blok: een fout hier (rare details)
        # volgt zo dezelfde regel als een DB-fout (streng = weigeren, anders loggen).
        rij = tuple(_zonder_nul(v) for v in (
            _knip(redigeer(actor or huidige_actor()), "actor"),
            _knip(actie, "actie"),
            _knip(redigeer(None if doel is None else str(doel)), "doel"),
            target_id,
            run_id,
            _knip(redigeer(commando), "commando"),
            _knip(redigeer(resultaat), "resultaat"),
            _knip(redigeer(_details_tekst(details)), "details"),
        ))
        r = db.execute(
            """INSERT INTO action_log (actor, actie, doel, target_id, run_id, commando,
                                       resultaat, details)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id, hash""",
            rij,
            # Regel en zegel in één transactie: een crash ertussen liet een regel zonder zegel.
            daarna=_verzegel,
        )
        if r and r.get("hash"):
            _onthoud_start(r["id"], r["hash"])
        return r["id"] if r else None
    except Exception as e:
        if streng and STRENG:
            _log.error("ACTIELOG: '%s' kon niet gelogd worden -> handeling geweigerd: %s", actie, e)
            raise ActielogFout(f"actielogboek onbereikbaar, '{actie}' geweigerd: {e}") from e
        _log.warning("actielog '%s' schrijven mislukt (niet-fataal): %s", actie, e)
        return None


# -----------------------------------------------------------------------------
# CONTROLEREN: de hash-keten narekenen (los van de DB-functie, in Python).
# WAAROM onafhankelijk narekenen: als iemand de DB-functie zou vervangen, moet de
# controle dat nog steeds kunnen zien.
# -----------------------------------------------------------------------------
def _v(x) -> str:
    return _NULL if x is None else str(x)


def kanoniek(r: dict) -> str:
    """Zelfde vorm als action_log_kanoniek() in schema.sql."""
    ts = r["ts"]
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    ts_tekst = ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")
    return _SEP.join([
        r["prev_hash"], str(r["id"]), ts_tekst, r["actor"], r["actie"],
        _v(r.get("doel")), _v(r.get("target_id")), _v(r.get("run_id")),
        _v(r.get("commando")), _v(r.get("resultaat")), _v(r.get("details")),
    ])


def reken_hash(r: dict) -> str:
    return hashlib.sha256(kanoniek(r).encode("utf-8")).hexdigest()


# -----------------------------------------------------------------------------
# ZEGEL: HMAC per regel, met een sleutel buiten de database.
# -----------------------------------------------------------------------------
# Regels jonger dan dit tellen nog niet als "zonder zegel": het zegel volgt vlak na de regel.
_ZEGEL_WACHT = timedelta(seconds=30)
_zegel_gewaarschuwd = False


def _zegelsleutels() -> list[tuple[str, bytes]]:
    """[(sleutel-id, sleutel)], de huidige eerst. Het id (8 hex) verraadt de sleutel niet en
    zegt bij het nakijken met welke sleutel een regel verzegeld is."""
    from . import geheimkluis
    return [(hashlib.sha256(b"id:" + k).hexdigest()[:8], k)
            for k in geheimkluis.afgeleide_sleutels("actielogboek")]


def _zegel(sleutel: bytes, id_: int, hash_: str) -> str:
    return hmac.new(sleutel, f"{id_}:{hash_}".encode("ascii"), hashlib.sha256).hexdigest()


def _zegel_start_pad() -> str:
    return os.path.join(config.RESULTS_DIR, "logboek_zegel_start.json")


def _verzegel(conn, r: dict | None) -> None:
    """Zegel bij één regel, in de transactie van die regel. Niet-fataal (eigen savepoint):
    zonder (goede) sleutel of tabel blijft de regel gewoon in de keten staan, en toont het
    logboek dat ze geen zegel heeft."""
    global _zegel_gewaarschuwd
    if not r or not r.get("hash"):
        return
    try:
        sid, sleutel = _zegelsleutels()[0]
        with conn.transaction():
            conn.execute("INSERT INTO action_log_zegel (action_id, sleutel_id, hmac) VALUES (%s, %s, %s)",
                         (r["id"], sid, _zegel(sleutel, r["id"], r["hash"])))
        _zegel_gewaarschuwd = False
    except Exception as e:
        if not _zegel_gewaarschuwd:
            _log.warning("actielog: regel #%s zonder zegel (%s)", r["id"], type(e).__name__)
            _zegel_gewaarschuwd = True


def _onthoud_start(id_: int, hash_: str) -> None:
    """Eerste verzegelde regel ook buiten de database onthouden: anders valt het niet op als
    iemand alle zegels wist en de keten herschrijft. Niet-fataal."""
    pad = _zegel_start_pad()
    if _zegel_gewaarschuwd or os.path.exists(pad):
        return
    try:
        os.makedirs(config.RESULTS_DIR, exist_ok=True)
        with open(pad, "x", encoding="ascii") as fh:
            json.dump({"id": id_, "hash": hash_}, fh)
    except FileExistsError:
        pass
    except OSError as e:
        _log.warning("actielog: zegelstart niet bewaard (%s)", type(e).__name__)


def _zegel_start() -> dict | None:
    try:
        with open(_zegel_start_pad(), encoding="ascii") as fh:
            d = json.load(fh)
        return {"id": int(d["id"]), "hash": str(d["hash"])}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def controleer_zegels(vanaf: int = 0, batch: int = 5000) -> dict:
    """Kijkt de zegels na van de regels met id > vanaf:
      fout_id     eerste regel waarvan het zegel niet klopt (hash herschreven), of None;
      verzegeld   aantal goede zegels;
      zonder      aantal regels zonder zegel NA de eerste verzegelde regel, en eerste_zonder.
                  Geschreven door een oudere versie, of rechtstreeks in de database;
      onbekend    zegels van een sleutel die deze installatie niet (meer) heeft;
      start_weg   de eerste verzegelde regel staat er niet meer zoals toen (een oudere
                  back-up teruggezet, of het logboek herschreven)."""
    uit = {"beschikbaar": True, "verzegeld": 0, "zonder": 0, "eerste_zonder": None,
           "onbekend": 0, "fout_id": None, "start_weg": False}
    try:
        sleutels = dict(_zegelsleutels())
        start = _zegel_start()
        if start is None:
            r = db.query("SELECT min(action_id) AS id FROM action_log_zegel")
            begin = r[0]["id"] if r else None
        else:
            begin = start["id"]
            r = db.query("""SELECT l.hash FROM action_log l JOIN action_log_zegel z ON z.action_id = l.id
                            WHERE l.id = %s""", (begin,))
            uit["start_weg"] = not r or r[0]["hash"] != start["hash"]
        jong = datetime.now(timezone.utc) - _ZEGEL_WACHT
        while True:
            rijen = db.query("""SELECT l.id, l.ts, l.hash, z.sleutel_id, z.hmac FROM action_log l
                                LEFT JOIN action_log_zegel z ON z.action_id = l.id
                                WHERE l.id > %s ORDER BY l.id LIMIT %s""", (vanaf, batch))
            if not rijen:
                return uit
            for r in rijen:
                vanaf = r["id"]
                if r["hmac"] is None:
                    if begin is not None and r["id"] > begin and r["ts"] < jong:
                        uit["zonder"] += 1
                        uit["eerste_zonder"] = uit["eerste_zonder"] or r["id"]
                elif r["sleutel_id"] not in sleutels:
                    uit["onbekend"] += 1
                elif hmac.compare_digest(_zegel(sleutels[r["sleutel_id"]], r["id"], r["hash"]), r["hmac"]):
                    uit["verzegeld"] += 1
                else:
                    uit["fout_id"] = r["id"]
                    return uit
    except Exception as e:       # tabel of sleutel ontbreekt: de keten zelf is wel nagekeken
        return {**uit, "beschikbaar": False, "reden": type(e).__name__}


def zegel_melding(keten: dict) -> list[tuple[str, dict]]:
    """(vertaalsleutel, waarden) van de waarschuwingen over zegels voor de logboekpagina."""
    z = keten.get("zegels")
    if not z:
        return []
    if not z["beschikbaar"]:
        return [("log.zegel_niet", {})]
    uit = []
    if z["start_weg"]:
        uit.append(("log.zegel_start", {"pad": os.path.basename(_zegel_start_pad())}))
    if z["zonder"]:
        uit.append(("log.zegel_zonder", {"n": z["zonder"], "id": z["eerste_zonder"]}))
    if z["onbekend"]:
        uit.append(("log.zegel_onbekend", {"n": z["onbekend"]}))
    return uit


def verifieer_keten(batch: int = 5000, anker: tuple[int, str] | None = None,
                    vanaf: tuple[int, str, int] | None = None) -> dict:
    """Zie _verifieer_keten. Vindt EENDER welke controle een breuk (ook
    /logboek/verifieer, het rapport of het archief), dan vergeet de logboekpagina
    meteen haar onthouden stand. WAAROM: anders toonde de pagina tot 10 minuten
    lang nog "keten in orde" terwijl /logboek/verifieer al een breuk meldde."""
    r = _verifieer_keten(batch, anker, vanaf)
    if r.get("ok"):
        z = controleer_zegels(vanaf[0] if vanaf else 0)
        r["zegels"] = z
        if z["fout_id"]:
            r.update(ok=False, breuk_id=z["fout_id"],
                     reden="zegel van de rij klopt niet met haar hash (keten herschreven)")
    if not r.get("ok"):
        _keten_cache.clear()
    return r


def _verifieer_keten(batch: int = 5000, anker: tuple[int, str] | None = None,
                     vanaf: tuple[int, str, int] | None = None) -> dict:
    """Loopt de hele keten af (op id-volgorde) en controleert per rij:
      - prev_hash == hash van de vorige rij (of GENESIS voor de eerste),
      - hash == SHA-256 van de kanonieke vorm (inhoud ongewijzigd).
    Gaten in de id's zijn normaal (teruggedraaide transacties) en geen fout.
    Met 'anker' = (kop_id, kop_hash) die eerder buiten de box bewaard werd
    (opstartlog, rapport, export) moet die rij nog in de keten staan, met die hash.
    WAAROM: rijen aan het EINDE weghalen laat de rest van de keten intact; zonder
    extern anker valt dat niet op. Met anker wel.
    Met 'vanaf' = (id, hash, aantal) van een eerder volledig gecontroleerd
    stuk start de controle na die rij (enkel nieuwe rijen). Enkel voor keten_voor_pagina().
    Geeft {ok, aantal, laatste_id, laatste_hash, breuk_id, reden} terug."""
    vorige = GENESIS
    aantal = 0
    laatste_id = 0
    if vanaf is not None:
        laatste_id, vorige, aantal = vanaf
    anker_gezien = anker is None
    try:
        while True:
            rijen = db.query(
                "SELECT * FROM action_log WHERE id > %s ORDER BY id LIMIT %s",
                (laatste_id, batch),
            )
            if not rijen:
                break
            for r in rijen:
                if r["prev_hash"] != vorige:
                    return {"ok": False, "aantal": aantal, "laatste_id": laatste_id,
                            "laatste_hash": vorige, "breuk_id": r["id"],
                            "reden": "prev_hash wijst niet naar de vorige rij "
                                     "(rij verwijderd, ingevoegd of keten herschreven)"}
                berekend = reken_hash(r)
                if berekend != r["hash"]:
                    return {"ok": False, "aantal": aantal, "laatste_id": laatste_id,
                            "laatste_hash": vorige, "breuk_id": r["id"],
                            "reden": "inhoud van de rij komt niet overeen met zijn hash (gewijzigd)"}
                if anker is not None and r["id"] == anker[0]:
                    if r["hash"] != anker[1]:
                        return {"ok": False, "aantal": aantal, "laatste_id": laatste_id,
                                "laatste_hash": vorige, "breuk_id": r["id"],
                                "reden": "rij van het anker heeft een andere hash "
                                         "(keten herschreven sinds het anker)"}
                    anker_gezien = True
                vorige = r["hash"]
                laatste_id = r["id"]
                aantal += 1
    except Exception as e:
        return {"ok": False, "aantal": aantal, "laatste_id": laatste_id, "laatste_hash": vorige,
                "breuk_id": None, "reden": f"controle kon niet draaien: {e}"}
    if not anker_gezien:
        return {"ok": False, "aantal": aantal, "laatste_id": laatste_id, "laatste_hash": vorige,
                "breuk_id": anker[0],
                "reden": f"anker-rij #{anker[0]} ontbreekt: rijen aan het einde verwijderd "
                         "of keten herschreven"}
    return {"ok": True, "aantal": aantal, "laatste_id": laatste_id, "laatste_hash": vorige,
            "breuk_id": None, "reden": ""}


# De logboekpagina controleerde bij elke lading de hele keten. Bij
# 100.000 regels is dat ~0,75 s per paginalading, bij een miljoen ~7 s. Daarom
# onthouden we het laatste volledig gecontroleerde punt en controleren we bij een
# paginalading enkel de nieuwe rijen, plus of de onthouden koprij nog bestaat met
# dezelfde hash. Elke KETEN_VOLLEDIG_S seconden (en na elke breuk) weer de hele keten.
# WAAROM dit veilig genoeg is: UPDATE/DELETE/TRUNCATE weigert de DB zelf al; de
# volledige controle blijft op /logboek/verifieer, bij opstart, in rapport en archief.
KETEN_VOLLEDIG_S = 600
_keten_cache: dict = {}


def keten_voor_pagina(nu: float | None = None) -> dict:
    """Ketencontrole voor de logboekpagina: volledig hooguit om de KETEN_VOLLEDIG_S
    seconden, daartussen enkel de nieuwe rijen. Zelfde teruggave als verifieer_keten,
    plus 'volledig_om' (epoch van de laatste volledige controle)."""
    import time
    nu = time.time() if nu is None else nu
    c = dict(_keten_cache)
    if c and 0 <= nu - c["volledig_om"] < KETEN_VOLLEDIG_S:
        kop = db.query("SELECT hash FROM action_log WHERE id = %s", (c["laatste_id"],)) if c["laatste_id"] else []
        kop_ok = (not c["laatste_id"]) or (kop and kop[0]["hash"] == c["laatste_hash"])
        if kop_ok:
            r = verifieer_keten(vanaf=(c["laatste_id"], c["laatste_hash"], c["aantal"]))
            if r["ok"]:
                # Tellingen van de zegels optellen bij die van het al gecontroleerde stuk.
                oud, z = c.get("zegels"), r.get("zegels")
                if oud and z and oud["beschikbaar"] and z["beschikbaar"]:
                    r["zegels"] = {**z, **{k: oud[k] + z[k] for k in ("verzegeld", "zonder", "onbekend")},
                                   "eerste_zonder": oud["eerste_zonder"] or z["eerste_zonder"]}
                _keten_cache.update(laatste_id=r["laatste_id"], laatste_hash=r["laatste_hash"],
                                    aantal=r["aantal"], zegels=r.get("zegels"))
                return {**r, "volledig_om": c["volledig_om"]}
    # Geen (geldige) cache, te oud, kop weg/gewijzigd of breuk: alles opnieuw.
    r = verifieer_keten()
    _keten_cache.clear()
    if r["ok"]:
        _keten_cache.update(volledig_om=nu, laatste_id=r["laatste_id"],
                            laatste_hash=r["laatste_hash"], aantal=r["aantal"], zegels=r.get("zegels"))
    return {**r, "volledig_om": nu}


# -----------------------------------------------------------------------------
# PERSOONSGEGEVENS: buiten de vaste regel, zodat ze gewist kunnen worden.
# -----------------------------------------------------------------------------
_PERSOONSVELDEN = frozenset({"contact_naam", "contact_email", "contact_telefoon"})
_EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}")
APART = "(apart bewaard)"


def _splits_persoonsgegevens(velden: dict | None) -> tuple[dict | None, dict]:
    """(velden voor de vaste regel, persoonsgegevens): de contactvelden van een opdracht en
    elk ander veld dat precies één e-mailadres bevat."""
    if not velden:
        return velden, {}
    apart = {k: v for k, v in velden.items() if isinstance(v, str) and v.strip() and v != "***"
             and (k in _PERSOONSVELDEN or _EMAIL.fullmatch(v.strip()))}
    return ({k: (APART if k in apart else v) for k, v in velden.items()}, apart) if apart else (velden, {})


def _bewaar_persoonsgegevens(gegevens: dict) -> dict:
    """Bewaart ze in action_log_persoon en geeft de verwijzing voor de vaste regel terug. Het
    controlegetal bewijst later dat de bewaarde gegevens niet gewijzigd zijn; het willekeurige
    zout staat enkel bij de gegevens zelf, dus na het wissen is er niets meer uit af te leiden."""
    ref, zout = secrets.token_hex(8), secrets.token_hex(16)
    tekst = redigeer(json.dumps(gegevens, sort_keys=True, ensure_ascii=False))
    try:
        db.execute("INSERT INTO action_log_persoon (ref, zout, gegevens) VALUES (%s, %s, %s)",
                   (ref, zout, _zonder_nul(tekst)))
    except Exception as e:
        _log.warning("persoonsgegevens bij een logregel niet bewaard: %s", type(e).__name__)
        return {"persoon_ref": None}
    return {"persoon_ref": ref,
            "persoon_controle": hashlib.sha256(f"{zout}:{tekst}".encode("utf-8")).hexdigest()}


def met_persoonsgegevens(regels: list[dict]) -> list[dict]:
    """Voegt per regel 'persoon' toe voor de logboekpagina: de gegevens, of {} als ze gewist
    zijn, of None als de regel er geen had. Nooit-fataal."""
    refs = {}
    for r in regels:
        m = re.search(r'"persoon_ref": "([0-9a-f]{16})"', r.get("details") or "")
        if m:
            refs[r["id"]] = m.group(1)
    if not refs:
        return regels
    try:
        gevonden = {p["ref"]: json.loads(p["gegevens"]) for p in db.query(
            "SELECT ref, gegevens FROM action_log_persoon WHERE ref = ANY(%s)", (list(refs.values()),))}
    except Exception as e:
        _log.warning("persoonsgegevens niet leesbaar: %s", type(e).__name__)
        return regels
    return [{**r, "persoon": gevonden.get(refs[r["id"]], {})} if r["id"] in refs else r for r in regels]


def wis_persoonsgegevens(zoek: str) -> int:
    """Wist elk bewaard stel gegevens waarin een waarde gelijk is aan 'zoek' (hoofdletters
    tellen niet). Geeft het aantal terug. De vaste logregels blijven zoals ze zijn."""
    doel = zoek.strip().casefold()
    if not doel:
        return 0
    refs = [p["ref"] for p in db.query("SELECT ref, gegevens FROM action_log_persoon")
            if any(str(v).strip().casefold() == doel for v in json.loads(p["gegevens"]).values())]
    if refs:
        db.execute("DELETE FROM action_log_persoon WHERE ref = ANY(%s)", (refs,))
    return len(refs)


def lees_anker(kop_id, kop_hash) -> tuple[int, str] | None:
    """(kop_id, kop_hash) uit vrije invoer, of None als het geen geldig anker is."""
    kop_id, kop_hash = str(kop_id or "").strip(), str(kop_hash or "").strip().lower()
    if kop_id.isdigit() and re.fullmatch(r"[0-9a-f]{64}", kop_hash):
        return int(kop_id), kop_hash
    return None


def _like_voorvoegsel(tekst: str) -> str:
    """'abc' -> 'abc%' met \\, % en _ ge-escaped, voor LIKE … ESCAPE '\\'."""
    return (tekst.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")) + "%"


def recent(limiet: int = 200, *, voor_id: int | None = None, target_id: int | None = None,
           run_id: int | None = None, actie: str = "", actor: str = "",
           opdracht_id: int | None = None, van_ts=None, tot_ts=None) -> list[dict]:
    """Laatste regels (nieuwste eerst) met optionele filters, voor de UI.
    opdracht_id: regels over een run of doel van die opdracht. WAAROM via runs/doelen
    i.p.v. een eigen kolom: action_log is append-only met hash-keten; een extra kolom
    zou de kanonieke vorm (en dus elke bestaande hash) veranderen."""
    waar, params = [], []
    if opdracht_id:
        waar.append("(run_id IN (SELECT id FROM attack_runs WHERE engagement_id = %s)"
                    " OR target_id IN (SELECT id FROM targets WHERE engagement_id = %s))")
        params += [opdracht_id, opdracht_id]
    if voor_id:
        waar.append("id < %s"); params.append(voor_id)
    if target_id:
        waar.append("target_id = %s"); params.append(target_id)
    if run_id:
        waar.append("run_id = %s"); params.append(run_id)
    # O9: de filtertekst letterlijk zoeken (voorvoegsel). Vroeger viel enkel '%' weg;
    # '_' bleef een jokerteken ('ui:j_nas' vond ook 'ui:alice') en een '\' achteraan
    # maakte van de afsluitende '%' een gewoon teken (dan vond de filter niets).
    if actie:
        waar.append("actie LIKE %s ESCAPE '\\'"); params.append(_like_voorvoegsel(actie))
    if actor:
        waar.append("actor LIKE %s ESCAPE '\\'"); params.append(_like_voorvoegsel(actor))
    # Datumfilter als tijdstippen met tijdzone (van inclusief, tot exclusief).
    # De pagina rekent de Brusselse dag om; hier enkel vergelijken (index op ts).
    if van_ts is not None:
        waar.append("ts >= %s"); params.append(van_ts)
    if tot_ts is not None:
        waar.append("ts < %s"); params.append(tot_ts)
    sql = "SELECT * FROM action_log"
    if waar:
        sql += " WHERE " + " AND ".join(waar)
    sql += " ORDER BY id DESC LIMIT %s"
    params.append(max(1, min(int(limiet), 1000)))
    return db.query(sql, tuple(params))


def alle_rijen(batch: int = 5000):
    """Generator over alle rijen (oudste eerst), voor de export. Haalt in blokken
    op zodat een groot logboek niet in één keer in het geheugen hoeft."""
    laatste = 0
    while True:
        rijen = db.query("SELECT * FROM action_log WHERE id > %s ORDER BY id LIMIT %s",
                         (laatste, batch))
        if not rijen:
            return
        for r in rijen:
            yield r
        laatste = rijen[-1]["id"]


# -----------------------------------------------------------------------------
# HTTP-MIDDLEWARE: elke wijzigende request automatisch loggen.
# WAAROM een middleware i.p.v. een regel in elke route: zo valt ook elke route
# die later bijkomt (opdrachten, rapporten, ...) vanzelf onder het logboek, en
# kan niemand er één vergeten. Pure ASGI (geen BaseHTTPMiddleware), zodat we de
# body veilig kunnen lezen én ongewijzigd doorgeven aan de route.
# -----------------------------------------------------------------------------
_TARGET_PAD = re.compile(r"^/targets/(\d+)(/|$)")
_RUN_PAD = re.compile(r"^/runs/(\d+)(/|$)")
_MAX_BODY_LOG = 64 * 1024   # grotere formulieren loggen we niet veld-per-veld


def _actor_uit_scope(scope, headers: dict) -> str:
    """Wie deed deze request? Volgorde:
      1. de Authentik-login (OIDC-sessie uit auth.py): de BETROUWBARE bron. De
         SessionMiddleware draait buiten deze middleware, dus scope['session'] is
         hier al gevuld; zonder geldige login kwam de request niet eens zo ver
         (AuthMiddleware weigert eerder) als AUTH_ENABLED=true.
      2. enkel als ACTIELOG_PROXY_HEADERS=true: X-authentik-username e.d. van een
         Authentik-proxy-outpost ervoor. Standaard UIT, WAAROM: zonder proxy ervoor
         kan elke client die header zelf meesturen en zo een andere naam in het
         'onveranderlijke' logboek zetten.
      3. anders 'ui' (geen login aan = we weten niet wie).
    Import van auth hier (niet bovenaan): houdt actielog los van FastAPI-zaken."""
    try:
        from . import auth
        # actor_uit_scope: OIDC-sessie of forward-auth van een vertrouwde proxy.
        naam = auth.actor_uit_scope(scope)
        if naam:
            return naam
    except Exception:  # auth-module of sessie niet beschikbaar: val terug
        pass
    if config.ACTIELOG_PROXY_HEADERS:
        for h in ("x-authentik-username", "remote-user", "x-forwarded-user"):
            v = headers.get(h)
            if v:
                return f"ui:{v[:100]}"
    return "ui"


# PT-03 (security review 21-12): redactie op veldnaam alleen ving het NPM-veld
# "login" (inhoud "e-mail:wachtwoord") niet, en dat kwam leesbaar in dit append-only
# logboek. Velden die een module zelf als geheim markeert (infrakern.Veld met
# soort "geheim") worden nu altijd verborgen, wat hun naam ook is. Lui opgebouwd
# (kringimport: de infra-modules importeren dit logboek indirect).
_GEHEIME_VELDEN: frozenset[str] | None = None


def _geheime_veldnamen() -> frozenset[str]:
    global _GEHEIME_VELDEN
    if _GEHEIME_VELDEN is None:
        try:
            from . import infrakern
            namen = {v.sleutel for m in infrakern.registreer_alle().values()
                     for v in m.velden if v.soort == "geheim"}
        except Exception as e:  # nooit-fataal, maar dan ook niet cachen
            _log.warning("geheime veldnamen niet geladen: %s", e)
            return frozenset({"login"})
        # "login" blijft er altijd in: dat is de naam die PT-03 liet lekken.
        _GEHEIME_VELDEN = frozenset(namen | {"login"})
    return _GEHEIME_VELDEN


def _veld_geheim(naam: str) -> bool:
    """Moet de waarde van dit formulierveld verborgen worden?"""
    return naam == "persoon_zoek" or naam in _geheime_veldnamen() or _is_geheime_sleutel(naam)


def _formvelden(body: bytes, content_type: str) -> dict | None:
    """Formulier-/JSON-velden voor in het logboek (geredigeerd door log_actie).
    Multipart (bestanden) loggen we niet veld-per-veld: enkel dát er een upload was."""
    if not body or len(body) > _MAX_BODY_LOG:
        return None
    try:
        if content_type.startswith("application/x-www-form-urlencoded"):
            velden: dict = {}
            for k, v in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True):
                # Geheime veldnamen (wachtwoord, token) nooit loggen, ook niet half.
                velden[k] = "***" if _veld_geheim(k) else v[:500]
            return velden
        if content_type.startswith("application/json"):
            data = json.loads(body)
            if isinstance(data, dict):
                return {k: ("***" if _veld_geheim(str(k)) else data[k]) for k in data}
            return {"json": "(geen object)"}
    except Exception:
        return {"body": "(niet leesbaar)"}
    return None


# PT-14 (security review 21-12): wie zonder sessie een open POST-pad aanroept (STOP,
# taalkeuze, uitloggen, de loginpagina) kon onbeperkt rijen met zelfgekozen velden in
# dit append-only logboek zetten. Nu: zonder sessie geen formulierwaarden, actor
# "anoniem" + client-IP, en hooguit één rij per (IP, pad) per minuut; de rest wordt
# geteld en in de volgende rij vermeld.
_ANONIEM_VENSTER_SEC = 60.0
_anoniem: dict[tuple[str, str], list] = {}      # (ip, pad) -> [start, onderdrukt]
# En over alle adressen samen hooguit zoveel rijen per venster.
_ANONIEM_MAX_RIJEN = 120
_anoniem_totaal = [0.0, 0]                      # [start, aantal gelogde rijen]


def _anoniem_toelaten(ip: str, pad: str) -> tuple[bool, int]:
    """(loggen?, aantal onderdrukte rijen sinds de vorige gelogde)."""
    import time
    nu = time.monotonic()
    if len(_anoniem) > 5000:   # geheugen begrenzen: oude vensters weg
        for k in [k for k, v in _anoniem.items() if nu - v[0] > _ANONIEM_VENSTER_SEC]:
            _anoniem.pop(k, None)
    rij = _anoniem.get((ip, pad))
    if rij and nu - rij[0] < _ANONIEM_VENSTER_SEC:
        rij[1] += 1
        return False, 0
    if nu - _anoniem_totaal[0] >= _ANONIEM_VENSTER_SEC:
        _anoniem_totaal[:] = [nu, 0]
    if _anoniem_totaal[1] >= _ANONIEM_MAX_RIJEN:
        if rij:
            rij[1] += 1
        return False, 0
    _anoniem_totaal[1] += 1
    onderdrukt = rij[1] if rij else 0
    _anoniem[(ip, pad)] = [nu, 0]
    return True, onderdrukt


def _is_anoniem(actor: str) -> bool:
    """Geen sessie of token: login staat aan en niemand is ingelogd."""
    return actor == "ui" and bool(config.AUTH_ENABLED)


class ActieLogMiddleware:
    """Logt elke POST/PUT/PATCH/DELETE als 'http.<METHODE>' met pad, velden, actor,
    client-IP, HTTP-status en redirect-doel (daar staat vaak de reden in, bv.
    ?fout=GEBLOKKEERD...). Zet ook de actor-contextvar voor de diepere logregels."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        content_type = headers.get("content-type", "")
        is_multipart = content_type.startswith("multipart/")

        # Body bufferen (behalve multipart: uploads kunnen groot zijn en loggen we
        # toch niet veld-per-veld) en daarna ongewijzigd opnieuw aanbieden.
        body = b""
        ontvang = receive
        if not is_multipart:
            meer = True
            while meer:
                bericht = await receive()
                if bericht["type"] != "http.request":
                    break
                body += bericht.get("body", b"")
                meer = bericht.get("more_body", False)
            al_gegeven = False

            async def ontvang():  # noqa: F811 - bewust: vervangt receive voor de route
                nonlocal al_gegeven
                if not al_gegeven:
                    al_gegeven = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

        status = {"code": None, "location": None}

        async def verstuur(bericht):
            if bericht["type"] == "http.response.start":
                status["code"] = bericht.get("status")
                for k, v in bericht.get("headers") or []:
                    if k.decode("latin-1").lower() == "location":
                        status["location"] = v.decode("latin-1")[:500]
            await send(bericht)

        pad = scope.get("path", "")
        actor = _actor_uit_scope(scope, headers)
        token = _actor.set(actor)
        fout = None
        try:
            await self.app(scope, ontvang, verstuur)
        except Exception as e:
            fout = e
            raise
        finally:
            _actor.reset(token)
            velden = _formvelden(body, content_type) if not is_multipart else {"upload": "multipart"}
            target_id = None
            m = _TARGET_PAD.match(pad)
            if m:
                target_id = int(m.group(1))
            elif velden and str(velden.get("target_id", "")).isdigit():
                target_id = int(velden["target_id"])
            m = _RUN_PAD.match(pad)
            run_id = int(m.group(1)) if m else (
                int(velden["run_id"]) if velden and str(velden.get("run_id", "")).isdigit() else None)
            from . import auth
            client_ip = auth.client_adres(scope)
            anoniem = _is_anoniem(actor)
            onderdrukt, loggen = 0, True
            if anoniem:
                loggen, onderdrukt = _anoniem_toelaten(client_ip, pad)
                velden = None          # nooit zelfgekozen velden van een anonieme client
                actor = "anoniem"
            resultaat = (f"HTTP {status['code']}" if status["code"] else "geen antwoord")
            if status["location"]:
                resultaat += f" -> {status['location']}"
            if fout is not None:
                resultaat = f"FOUT: {type(fout).__name__}: {fout}"
            velden, persoon = _splits_persoonsgegevens(velden)
            # In een thread: de DB-call is blokkerend en mag de event-loop niet stilleggen.
            if loggen:
                from starlette.concurrency import run_in_threadpool
                try:
                    verwijzing = (await run_in_threadpool(_bewaar_persoonsgegevens, persoon)) if persoon else {}
                    await run_in_threadpool(
                        log_actie, f"http.{scope.get('method')}",
                        doel=pad, target_id=target_id, run_id=run_id,
                        commando=f"{scope.get('method')} {pad}",
                        resultaat=resultaat,
                        details={"velden": velden, "client_ip": client_ip,
                                 "user_agent": headers.get("user-agent", "")[:200], **verwijzing,
                                 **({"onderdrukt_vorige_minuut": onderdrukt} if onderdrukt else {})},
                        actor=actor,
                    )
                except Exception as e:  # nooit de response laten falen op het loggen
                    _log.warning("actielog middleware: %s", e)
