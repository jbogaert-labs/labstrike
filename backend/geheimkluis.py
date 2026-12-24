# =============================================================================
# backend/geheimkluis.py  -  Versleutelde opslag van auditgeheimen (tokens, wachtwoorden)
# =============================================================================
# WAT:   Schrijft en leest de geheimen van de read-only auditaccounts (Proxmox-
#        PVEAuditor-token, Authentik-leestoken, NPM-login, database-auditaccount)
#        VERSLEUTELD met AES-256-GCM. Eén bestand per doel (600, map 700), formaat
#        'v1:' + base64(nonce || ciphertext+tag). De context ("infra/doel-7") gaat als
#        associated data mee: een bestand naar een ander doel kopiëren = ontsleutelen
#        faalt (geen verwisseling van accounts).
# WAAROM: "versleuteld bewaren, nooit loggen, alleen laatste
#        4 tekens tonen". Een 600-bestand in klare tekst lekte bij een back-up of een
#        kopie van de results-map. Nu is de results-map alleen niets waard zonder de
#        sleutel, die apart staat.
# SLEUTEL: GEHEIM_SLEUTEL_FILE (standaard config/geheim_sleutel, 600, read-only mount,
#        NIET in de results-map). Ontbreekt die, dan maakt de app er één aan in
#        SLEUTEL_DIR/geheim_sleutel (700/600). Zonder SLEUTEL_DIR is dat RESULTS_DIR/sleutel,
#        en dan waarschuwt ze één keer: een back-up van results/ bevat dan ook de sleutel.
#        bereid_voor() neemt bij de start bestaande sleutels uit de oude map over; de oude
#        kopie blijft staan tot de beheerder ze wist. Oude bestanden in klare
#        tekst worden bij het lezen herkend en meteen versleuteld herschreven.
# NOOIT: de waarde of de sleutel loggen; foutmeldingen noemen enkel het soort fout.
# =============================================================================
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets as _secrets
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import config
from .logging_setup import log

_log = log("geheimkluis")
_PREFIX = "v1:"
_lock = threading.Lock()
_sleutel_cache: tuple[tuple, list[bytes]] | None = None
_gewaarschuwd = False


class GeheimFout(RuntimeError):
    """Sleutel onbruikbaar of bestand niet te ontsleutelen (geen inhoud in de tekst)."""


def _oude_map() -> str:
    """Waar versies zonder SLEUTEL_DIR hun automatische sleutels bewaarden."""
    return os.path.join(config.RESULTS_DIR, "sleutel")


def _sleutelmap() -> str:
    return config.SLEUTEL_DIR or _oude_map()


def _auto_pad() -> str:
    return os.path.join(_sleutelmap(), "geheim_sleutel")


def bereid_voor() -> None:
    """Bij de start, enkel met SLEUTEL_DIR: neem bestaande sleutels over uit de oude map en
    zorg dat er een sessiesleutel staat. Bestaande installaties houden zo hun sleutels:
    niemand hoeft opnieuw in te loggen en alle geheimen blijven leesbaar. De oude kopie
    wissen we bewust niet zelf (terug naar een vorige versie moet kunnen); de log zegt
    dat het mag. Nooit-fataal: lukt het niet, dan geldt het oude gedrag."""
    if not config.SLEUTEL_DIR or os.path.realpath(config.SLEUTEL_DIR) == os.path.realpath(_oude_map()):
        return
    try:
        os.makedirs(config.SLEUTEL_DIR, mode=0o700, exist_ok=True)
        os.chmod(config.SLEUTEL_DIR, 0o700)
    except OSError as e:
        _log.warning("key folder %s cannot be used (%s)", config.SLEUTEL_DIR, type(e).__name__)
        config.SLEUTEL_DIR = ""
        return
    achter = []
    for naam in ("geheim_sleutel", "session_secret"):
        oud, nieuw = os.path.join(_oude_map(), naam), os.path.join(config.SLEUTEL_DIR, naam)
        try:
            with open(oud, "rb") as fh:
                inhoud = fh.read()
        except OSError:
            inhoud = b""
        try:
            if inhoud and not os.path.exists(nieuw):
                _schrijf_nieuw(nieuw, inhoud)
                _log.info("%s copied to %s", naam, config.SLEUTEL_DIR)
            with open(nieuw, "rb") as fh:
                if inhoud and fh.read() == inhoud:
                    achter.append(oud)
        except FileNotFoundError:
            pass
        except OSError as e:
            _log.warning("%s not copied to %s: %s", naam, config.SLEUTEL_DIR, type(e).__name__)
            config.SLEUTEL_DIR = ""     # alles of niets: dan blijft de oude map in gebruik
            return
    if achter:
        _log.warning("the keys are now in %s; after a check you can delete the old copies: %s",
                     config.SLEUTEL_DIR, ", ".join(achter))
    # Sessiesleutel: een ingesteld, bruikbaar bestand gaat voor.
    if len(_lees_tekst(config.AUTH_SESSION_SECRET_FILE)) < 32:
        pad = os.path.join(config.SLEUTEL_DIR, "session_secret")
        try:
            if not os.path.exists(pad):
                _schrijf_nieuw(pad, _secrets.token_urlsafe(48).encode("ascii"))
            config.AUTH_SESSION_SECRET_FILE = pad
        except OSError as e:
            _log.warning("session key not saved in %s: %s", config.SLEUTEL_DIR, type(e).__name__)


def _lees_tekst(pad: str) -> str:
    try:
        with open(pad, encoding="utf-8") as fh:
            return fh.read().strip()
    except (OSError, UnicodeDecodeError):
        return ""


def _schrijf_nieuw(pad: str, inhoud: bytes) -> None:
    """600 vanaf de eerste byte, volledig of niet (tijdelijk bestand + link). Bestaat het
    pad intussen (ander proces), dan blijft dat staan."""
    tmp = f"{pad}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(inhoud)
        os.link(tmp, pad)
    except FileExistsError:
        pass
    finally:
        os.unlink(tmp)


def _lees_sleutelbestand(pad: str) -> bytes | None:
    """32-byte sleutel uit een bestand (hex of base64). Geen bestand = None; een
    bestand met iets anders = GeheimFout (fail-closed, nooit stil een nieuwe sleutel)."""
    try:
        with open(pad, "rb") as fh:
            txt = fh.read().strip().decode("ascii")
    except OSError:
        return None
    except UnicodeDecodeError:
        txt = ""
    s = None
    try:
        s = bytes.fromhex(txt)
    except ValueError:
        try:
            s = base64.b64decode(txt, validate=True)
        except ValueError:
            s = None
    if s is not None and len(s) == 32:
        return s
    raise GeheimFout(f"sleutelbestand {os.path.basename(pad)} is geen 32-byte sleutel (hex of base64)")


def _maak_auto() -> bytes:
    auto = _auto_pad()
    os.makedirs(os.path.dirname(auto), mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(auto), 0o700)
    try:
        fd = os.open(auto, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(_secrets.token_hex(32))
    except FileExistsError:   # een ander proces was net sneller
        pass
    return _lees_sleutelbestand(auto)


def sleutels() -> list[bytes]:
    """[hoofdsleutel] of [hoofdsleutel, oude automatische sleutel]. De hoofdsleutel
    versleutelt; de tweede dient enkel om geheimen te lezen die nog met de
    automatische sleutel versleuteld zijn nadat de beheerder config/geheim_sleutel zette
    (die worden bij het lezen meteen met de hoofdsleutel herschreven)."""
    global _sleutel_cache, _gewaarschuwd
    oud_pad = os.path.join(_oude_map(), "geheim_sleutel")
    sleutel_id = (config.GEHEIM_SLEUTEL_FILE, _auto_pad(), oud_pad)
    if _sleutel_cache and _sleutel_cache[0] == sleutel_id:
        return _sleutel_cache[1]
    with _lock:
        hoofd = _lees_sleutelbestand(config.GEHEIM_SLEUTEL_FILE) if config.GEHEIM_SLEUTEL_FILE else None
        auto = _lees_sleutelbestand(_auto_pad())
        if hoofd is None:
            hoofd = auto or _maak_auto()
            auto = None
            if not _gewaarschuwd and _sleutelmap() == _oude_map():
                _log.warning("the secret key is in the results folder (created automatically); set "
                             "SLEUTEL_DIR to another folder or move the key to config/geheim_sleutel "
                             "(600), so that a backup of results/ alone decrypts nothing")
                _gewaarschuwd = True
        # Ook de sleutel uit de oude map kan nog nodig zijn om te lezen (SLEUTEL_DIR later gezet).
        oud = _lees_sleutelbestand(oud_pad) if oud_pad != _auto_pad() else None
        lijst = [hoofd]
        for extra in (auto, oud):
            if extra and extra not in lijst:
                lijst.append(extra)
        _sleutel_cache = (sleutel_id, lijst)
        return lijst


def afgeleide_sleutels(doel: str) -> list[bytes]:
    """Aparte 32-byte sleutels voor een ander doel (bv. het zegel van het actielogboek),
    afgeleid van de kluissleutels. Zo is er geen tweede sleutelbestand te bewaren, en
    verraadt een afgeleide sleutel nooit de kluissleutel. De eerste is de huidige."""
    return [hmac.new(k, b"afgeleid:" + doel.encode("utf-8"), hashlib.sha256).digest() for k in sleutels()]


def versleutel(waarde: str, context: str) -> str:
    nonce = _secrets.token_bytes(12)
    ct = AESGCM(sleutels()[0]).encrypt(nonce, waarde.encode("utf-8"), context.encode("utf-8"))
    return _PREFIX + base64.b64encode(nonce + ct).decode("ascii")


def ontsleutel(tekst: str, context: str) -> tuple[str, bool]:
    """Geeft (waarde, met_hoofdsleutel) terug. met_hoofdsleutel=False: gelezen met de
    oude automatische sleutel (de aanroeper herschrijft dan)."""
    if not tekst.startswith(_PREFIX):
        raise GeheimFout("geen versleuteld formaat")
    try:
        ruw = base64.b64decode(tekst[len(_PREFIX):], validate=True)
    except ValueError:
        raise GeheimFout("ontsleutelen mislukt (beschadigd bestand)")
    for i, k in enumerate(sleutels()):
        try:
            return AESGCM(k).decrypt(ruw[:12], ruw[12:], context.encode("utf-8")).decode("utf-8"), i == 0
        except Exception:   # InvalidTag: andere sleutel of ander doel; nooit inhoud melden
            continue
    raise GeheimFout("ontsleutelen mislukt (andere sleutel of ander doel?)")


def schrijf(map_: str, naam: str, waarde: str, context: str) -> None:
    """Versleuteld wegschrijven: map 700, bestand 600 vanaf de eerste byte."""
    os.makedirs(map_, mode=0o700, exist_ok=True)
    os.chmod(map_, 0o700)
    pad = os.path.join(map_, naam)
    data = versleutel(waarde, context)
    tmp = pad + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(data)
    os.chmod(tmp, 0o600)
    os.replace(tmp, pad)


def lees(map_: str, naam: str, context: str) -> str | None:
    """Leest en ontsleutelt. Een oud bestand in klare tekst wordt herkend en meteen
    versleuteld herschreven (migratie). Onleesbaar/niet te ontsleutelen = None + één
    waarschuwing zonder inhoud (de run draait dan zonder geheim, zoals zonder token)."""
    pad = os.path.join(map_, naam)
    try:
        with open(pad, encoding="utf-8") as fh:
            inhoud = fh.read()
    except OSError:
        return None
    if not inhoud:
        return None
    if not inhoud.startswith(_PREFIX):
        try:
            schrijf(map_, naam, inhoud, context)
            _log.info("geheim %s versleuteld herschreven (was klare tekst)", context)
        except Exception as e:
            _log.warning("geheim %s niet versleuteld herschreven: %s", context, type(e).__name__)
        return inhoud
    try:
        waarde, hoofd = ontsleutel(inhoud, context)
    except GeheimFout as e:
        _log.warning("geheim %s onbruikbaar: %s", context, e)
        return None
    if not hoofd:
        try:
            schrijf(map_, naam, waarde, context)
            _log.info("geheim %s herschreven met de hoofdsleutel", context)
        except Exception as e:
            _log.warning("geheim %s niet herschreven: %s", context, type(e).__name__)
    return waarde


def hint(waarde: str | None) -> str:
    """Enkel de laatste 4 tekens; bij <8 tekens niets (anders verklapt de hint te veel)."""
    if not waarde:
        return ""
    return "••••" + waarde[-4:] if len(waarde) >= 8 else "•••• (kort)"


def verberg_hints(doelen) -> None:
    """Voor wie niet mag beheren: de hint zegt enkel nog DAT er een geheim bewaard is.
    WAAROM: de laatste tekens helpen de beheerder het bewaarde geheim te herkennen; een
    alleen-lezen gebruiker heeft ze niet nodig en hoort geen deel van een wachtwoord te
    zien. None in de lijst (geen doel in bewerking) mag."""
    for d in doelen:
        if d and d.get("hint"):
            d["hint"] = "••••"
