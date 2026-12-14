# =============================================================================
# backend/geheimkluis.py  -  Versleutelde opslag van auditgeheimen (tokens, wachtwoorden)
# =============================================================================
# WAT:   Schrijft en leest de geheimen van de read-only auditaccounts (Proxmox-
#        PVEAuditor-token, Authentik-leestoken, NPM-login, database-auditaccount)
#        VERSLEUTELD met AES-256-GCM. Eén bestand per doel (600, map 700), formaat
#        'v1:' + base64(nonce || ciphertext+tag). De context ("infra/doel-7") gaat als
#        associated data mee: een bestand naar een ander doel kopiëren = ontsleutelen
#        faalt (geen verwisseling van accounts).
# WAAROM: Jonas (logreview 13-12): "versleuteld bewaren, nooit loggen, alleen laatste
#        4 tekens tonen". Een 600-bestand in klare tekst lekte bij een back-up of een
#        kopie van de results-map. Nu is de results-map alleen niets waard zonder de
#        sleutel, die apart staat.
# SLEUTEL: GEHEIM_SLEUTEL_FILE (standaard config/geheim_sleutel, 600, read-only mount,
#        NIET in de results-map). Ontbreekt die, dan maakt de app er één aan in
#        RESULTS_DIR/sleutel/geheim_sleutel (700/600, andere map dan de geheimen) en
#        waarschuwt één keer om hem naar config/ te verplaatsen. Oude bestanden in klare
#        tekst worden bij het lezen herkend en meteen versleuteld herschreven.
# NOOIT: de waarde of de sleutel loggen; foutmeldingen noemen enkel het soort fout.
# =============================================================================
from __future__ import annotations

import base64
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


def _auto_pad() -> str:
    return os.path.join(config.RESULTS_DIR, "sleutel", "geheim_sleutel")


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
    automatische sleutel versleuteld zijn nadat Jonas config/geheim_sleutel zette
    (die worden bij het lezen meteen met de hoofdsleutel herschreven)."""
    global _sleutel_cache, _gewaarschuwd
    sleutel_id = (config.GEHEIM_SLEUTEL_FILE, _auto_pad())
    if _sleutel_cache and _sleutel_cache[0] == sleutel_id:
        return _sleutel_cache[1]
    with _lock:
        hoofd = _lees_sleutelbestand(config.GEHEIM_SLEUTEL_FILE) if config.GEHEIM_SLEUTEL_FILE else None
        auto = _lees_sleutelbestand(_auto_pad())
        if hoofd is None:
            hoofd = auto or _maak_auto()
            auto = None
            if not _gewaarschuwd:
                _log.warning("geheimsleutel staat in de results-map (automatisch aangemaakt); verplaats "
                             "hem naar config/geheim_sleutel (600) zodat een back-up van results/ "
                             "alleen niets ontsleutelt")
                _gewaarschuwd = True
        lijst = [hoofd] + ([auto] if auto and auto != hoofd else [])
        _sleutel_cache = (sleutel_id, lijst)
        return lijst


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
