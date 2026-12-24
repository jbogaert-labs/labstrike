# =============================================================================
# backend/lokale_accounts.py  -  Lokale accounts (gebruiker + wachtwoord + MFA)
# =============================================================================
# WAT:   Eigen accounts van de orchestrator, los van Authentik:
#          - wachtwoord enkel als scrypt-hash (zout per account, vaste kosten);
#          - verplichte MFA met TOTP (RFC 6238, 6 cijfers, 30 s): elk account krijgt
#            bij het aanmaken een geheim, dat je één keer in je authenticator-app zet;
#          - rol 'beheer' (alles) of 'lezen' (kijken, niets wijzigen);
#          - uitschakelen zonder te wissen (het actielogboek blijft kloppen).
#        Beheer gebeurt met een script in de container, niet via de webpagina:
#          python -m backend.lokale_accounts create <naam> [--role read]
#          python -m backend.lokale_accounts password <naam>
#          python -m backend.lokale_accounts mfa-reset <naam>
#          python -m backend.lokale_accounts unlock <naam>
#          python -m backend.lokale_accounts uitschakelen|inschakelen <naam>
#          python -m backend.lokale_accounts lijst
#
# WAAROM, voor alle projecten: "Authentik/LDAP is een toevoeging,
#        geen omzetting." Lokale aanmelding met MFA moet altijd blijven werken:
#        als Authentik of nginx plat ligt, voor API-clients en extensies. Tot nu toe
#        kon je enkel via Authentik binnen; lag dat plat, dan kon niemand iets doen.
#
# VEILIG ONTWERP:
#   - Geen standaardaccount en geen standaardwachtwoord: zonder script geen account.
#   - Wachtwoord minstens 12 tekens; het script vraagt het zonder echo (getpass) of
#     leest het van stdin, nooit als argument (dat komt in de shell-historiek en ps).
#   - scrypt (stdlib, geheugenhard) met een eigen zout per account; vergelijken in
#     constante tijd. Het opgeslagen formaat bevat de parameters, zodat we ze later
#     kunnen verhogen zonder bestaande hashes te breken.
#   - TOTP: venster van ±1 stap (klokverschil) en een code wordt maar één keer
#     aanvaard (laatste_totp_stap), zodat een afgeluisterde code niet herbruikbaar is.
#   - Het TOTP-geheim staat versleuteld in de DB (geheimkluis.py), gebonden aan de
#     accountnaam. Een kopie van de DB alleen geeft dus geen geldige codes.
#   - Na LOKAAL_SLOT_POGINGEN fouten gaat het account op slot, zie "Slot" hieronder.
#   - Een nieuw wachtwoord, een nieuw MFA-geheim of uitschakelen beëindigt de lopende
#     sessies van het account, zie "Sessieversie" hieronder.
#   - Namen: kleine letters, [a-z0-9._-], 2-64 tekens. Dezelfde naam als een
#     Authentik-gebruiker betekent NIETS: koppelen gebeurt enkel expliciet (V4).
# =============================================================================
import argparse
import base64
import getpass
import hashlib
import hmac
import re
import secrets
import struct
import sys
import threading
import time
from contextlib import contextmanager
from urllib.parse import quote

import psycopg

from . import db, geheimkluis, i18n
# Op moduleniveau, net als auth.py: zo lezen beide hetzelfde config-object.
from .config import config
from .logging_setup import log

_log = log("lokale_accounts")

MIN_WACHTWOORD = 12
ROLLEN = ("beheer", "lezen")
_NAAM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")

# scrypt-kosten. WAAROM n=2**15: ~32 MB en ~0,1 s per poging op de box; traag
# genoeg tegen raden na een DB-lek, snel genoeg voor een login.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024

TOTP_STAP = 30
TOTP_CIJFERS = 6
TOTP_UITGEVER = "LabStrike"


class AccountFout(ValueError):
    """Ongeldige invoer of toestand; de tekst is veilig om te tonen."""


# -----------------------------------------------------------------------------
# Wachtwoorden
# -----------------------------------------------------------------------------
def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


class LoginBezet(Exception):
    """Alle rekenplaatsen voor wachtwoordcontrole zijn bezet: later opnieuw proberen.
    Bewust geen LoginFout: dit zegt niets over de gegevens en telt niet als poging."""


# Eén scrypt-berekening kost ~32 MB en ~0,1 s CPU. Hooguit LOKAAL_MAX_HASHES tegelijk,
# en hooguit _MAX_WACHTENDEN threads die daarop wachten: de rest krijgt meteen "bezet".
# WAAROM ook een grens op het wachten: elke wachtende houdt een thread van de
# webserver vast; zonder grens zou ook de rest van het dashboard (en STOP) wachten.
_HASH_WACHT_SEC = 5.0
_MAX_WACHTENDEN = 8
_hash_cond = threading.Condition()
_hash_bezig = 0
_hash_wachtend = 0


@contextmanager
def _hash_plaats():
    global _hash_bezig, _hash_wachtend
    with _hash_cond:
        if _hash_bezig >= config.LOKAAL_MAX_HASHES:
            if _hash_wachtend >= _MAX_WACHTENDEN:
                raise LoginBezet()
            _hash_wachtend += 1
            try:
                if not _hash_cond.wait_for(lambda: _hash_bezig < config.LOKAAL_MAX_HASHES,
                                           timeout=_HASH_WACHT_SEC):
                    raise LoginBezet()
            finally:
                _hash_wachtend -= 1
        _hash_bezig += 1
    try:
        yield
    finally:
        with _hash_cond:
            _hash_bezig -= 1
            _hash_cond.notify()


def hash_wachtwoord(wachtwoord: str) -> str:
    """'scrypt$n$r$p$zout$hash' (base64). Gooit AccountFout bij een te kort wachtwoord."""
    if not isinstance(wachtwoord, str) or len(wachtwoord) < MIN_WACHTWOORD:
        raise AccountFout(f"wachtwoord moet minstens {MIN_WACHTWOORD} tekens hebben")
    zout = secrets.token_bytes(16)
    with _hash_plaats():
        h = hashlib.scrypt(wachtwoord.encode("utf-8"), salt=zout, n=_SCRYPT_N, r=_SCRYPT_R,
                           p=_SCRYPT_P, maxmem=_SCRYPT_MAXMEM, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(zout)}${_b64(h)}"


def controleer_wachtwoord(wachtwoord: str, opgeslagen: str | None) -> bool:
    """Klopt het wachtwoord met de hash? Elk vreemd formaat (leeg, beschadigd, onbekend
    algoritme) telt als 'fout'. Enige uitzondering: LoginBezet (geen rekenplaats vrij)."""
    try:
        alg, n, r, p, zout, h = str(opgeslagen or "").split("$")
        if alg != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        # Grenzen: een gemanipuleerde rij mag de server niet laten vastlopen.
        if not (2 ** 10 <= n <= 2 ** 20 and 1 <= r <= 16 and 1 <= p <= 4):
            return False
        verwacht = base64.b64decode(h, validate=True)
        zout_b = base64.b64decode(zout, validate=True)
        with _hash_plaats():
            echt = hashlib.scrypt(str(wachtwoord).encode("utf-8"), salt=zout_b,
                                  n=n, r=r, p=p, maxmem=_SCRYPT_MAXMEM * 4, dklen=len(verwacht))
        return hmac.compare_digest(echt, verwacht)
    except LoginBezet:
        raise
    except Exception:
        return False


# -----------------------------------------------------------------------------
# TOTP (RFC 6238 bovenop HOTP, RFC 4226)
# -----------------------------------------------------------------------------
def nieuw_totp_geheim() -> str:
    """160 bits, base32 zonder '=' (zo verwachten authenticator-apps het)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(geheim: str, teller: int) -> str:
    sleutel = base64.b32decode(geheim + "=" * (-len(geheim) % 8), casefold=True)
    mac = hmac.new(sleutel, struct.pack(">Q", teller), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    getal = struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF
    return str(getal % 10 ** TOTP_CIJFERS).zfill(TOTP_CIJFERS)


def totp_code(geheim: str, tijd: float | None = None) -> str:
    """De code van dit moment (gebruikt door tests en de koppelpagina)."""
    return _hotp(geheim, int((time.time() if tijd is None else tijd) // TOTP_STAP))


def totp_stap_van(geheim: str, code: str, tijd: float | None = None, venster: int = 1) -> int | None:
    """Welke tijdstap hoort bij deze code (±venster)? None = ongeldig.
    De stap gaat mee naar de DB, zodat dezelfde code niet twee keer werkt."""
    code = re.sub(r"\s", "", str(code or ""))
    if not geheim or not re.fullmatch(r"\d{%d}" % TOTP_CIJFERS, code):
        return None
    nu = int((time.time() if tijd is None else tijd) // TOTP_STAP)
    gevonden = None
    for d in range(-venster, venster + 1):
        try:
            if hmac.compare_digest(_hotp(geheim, nu + d), code):
                gevonden = nu + d
        except Exception:
            return None
    return gevonden


def otpauth_uri(naam: str, geheim: str) -> str:
    """De link/QR-inhoud voor een authenticator-app."""
    label = quote(f"{TOTP_UITGEVER}:{naam}")
    return (f"otpauth://totp/{label}?secret={geheim}&issuer={quote(TOTP_UITGEVER)}"
            f"&algorithm=SHA1&digits={TOTP_CIJFERS}&period={TOTP_STAP}")


# -----------------------------------------------------------------------------
# Accounts in de database
# -----------------------------------------------------------------------------
def normaliseer_naam(naam: str) -> str:
    n = str(naam or "").strip().lower()
    if not _NAAM_RE.fullmatch(n):
        raise AccountFout("naam: 2-64 tekens, kleine letters, cijfers, '.', '_' of '-'")
    return n


def zoek(naam: str) -> dict | None:
    try:
        n = normaliseer_naam(naam)
    except AccountFout:
        return None
    rijen = db.query("SELECT * FROM lokale_gebruikers WHERE naam = %s", (n,))
    return rijen[0] if rijen else None


def _versleutel_totp(naam: str, geheim: str) -> str:
    """TOTP-geheim zoals het in de DB komt. Zonder bruikbare sleutel een AccountFout:
    nooit een nieuw geheim in klare tekst bewaren."""
    try:
        return geheimkluis.versleutel(geheim, f"totp/{naam}")
    except (geheimkluis.GeheimFout, OSError) as e:
        _log.error("MFA-geheim niet te versleutelen: %s", type(e).__name__)
        raise AccountFout("de sleutel van de geheimkluis is niet bruikbaar (GEHEIM_SLEUTEL_FILE)")


def _herschrijf_totp(rij: dict, geheim: str) -> bool:
    """Eén rij (opnieuw) versleutelen met de hoofdsleutel. Enkel als de waarde intussen
    niet wijzigde. Niet-fataal: lukt het niet, dan blijft de oude waarde werken."""
    try:
        nieuw = geheimkluis.versleutel(geheim, f"totp/{rij['naam']}")
        return bool(db.execute("""UPDATE lokale_gebruikers SET totp_geheim = %s
                                  WHERE id = %s AND totp_geheim = %s RETURNING id""",
                               (nieuw, rij["id"], rij["totp_geheim"])))
    except Exception as e:
        _log.warning("MFA-geheim van een account niet versleuteld: %s", type(e).__name__)
        return False


def _lees_totp(rij: dict) -> tuple[str, bool]:
    """(geheim, moet_herschreven): een waarde van vóór de versleuteling, of een met de
    oude automatische sleutel, werkt nog en wordt daarna herschreven. GeheimFout als
    de sleutel niet past."""
    waarde = str(rij["totp_geheim"] or "")
    if not waarde.startswith("v1:"):
        return waarde, True
    geheim, hoofd = geheimkluis.ontsleutel(waarde, f"totp/{rij['naam']}")
    return geheim, not hoofd


def versleutel_bestaande() -> int:
    """Bij het opstarten: MFA-geheimen die nog in klare tekst (of met de oude sleutel)
    in de DB staan versleutelen. Geeft het aantal herschreven rijen. Idempotent."""
    n = 0
    for rij in db.query("SELECT id, naam, totp_geheim FROM lokale_gebruikers"):
        try:
            geheim, herschrijf = _lees_totp(rij)
        except (geheimkluis.GeheimFout, OSError):
            _log.error("MFA-geheim van account %s past niet bij de sleutel van de geheimkluis: zet de "
                       "oude sleutel terug of maak een nieuw geheim met 'mfa-opnieuw'", rij["naam"])
            continue
        if herschrijf and _herschrijf_totp(rij, geheim):
            n += 1
    if n:
        _log.info("%d MFA secret(s) now stored encrypted", n)
    return n


def aanmaken(naam: str, wachtwoord: str, rol: str = "beheer") -> dict:
    """Maakt het account; geeft {'naam', 'rol', 'totp_geheim', 'otpauth'} terug.
    Bestaat de naam al, dan een fout (nooit overschrijven)."""
    n = normaliseer_naam(naam)
    if rol not in ROLLEN:
        raise AccountFout(f"rol moet één van {', '.join(ROLLEN)} zijn")
    h = hash_wachtwoord(wachtwoord)
    geheim = nieuw_totp_geheim()
    rij = db.execute(
        """INSERT INTO lokale_gebruikers (naam, wachtwoord_hash, totp_geheim, rol)
           VALUES (%s, %s, %s, %s) ON CONFLICT (naam) DO NOTHING RETURNING id""",
        (n, h, _versleutel_totp(n, geheim), rol))
    if not rij:
        raise AccountFout(f"account '{n}' bestaat al")
    _vergeet_aantal()
    return {"naam": n, "rol": rol, "totp_geheim": geheim, "otpauth": otpauth_uri(n, geheim)}


def _moet_bestaan(naam: str) -> str:
    n = normaliseer_naam(naam)
    if not zoek(n):
        raise AccountFout(f"account '{n}' bestaat niet")
    return n


# --- Sessieversie ---------------------------------------------------------------
# Elke lokale login draagt het nummer van zijn account in de (ondertekende) cookie; de
# middleware in auth.py weigert een sessie met een ander nummer. Het nummer gaat omhoog
# bij een nieuw wachtwoord, een nieuw MFA-geheim en bij uitschakelen.
# WAAROM: wie het wachtwoord of de MFA vervangt omdat een toestel of een cookie in
# verkeerde handen kan zijn, wil dat wat al aangemeld is meteen stopt. En een account
# dat uit en later weer aan gaat, mag zijn oude sessies niet terugkrijgen.
# API-tokens staan hier los van: die trek je in met 'token-revoke'.
# Lezen gebeurt met to_jsonb(...)->>'sessie_versie': bestaat de kolom nog niet
# (db/schema.sql niet herladen na een update), dan is het nummer 0 in plaats van een
# fout bij elke request.
def _einde_sessies(naam: str):
    """Voor db.execute(..., daarna=...): hoogt in dezelfde transactie als de wijziging de
    sessieversie van het account op, zodat zijn lopende sessies eindigen (elders na
    hooguit _ACTIEF_SEC).
    WAAROM een savepoint: ook met een oud schema moet een nieuw wachtwoord lukken, want
    lokale accounts zijn de noodtoegang."""
    def daarna(conn, _rij) -> None:
        try:
            with conn.transaction():
                conn.execute("UPDATE lokale_gebruikers SET sessie_versie = sessie_versie + 1 "
                             "WHERE naam = %s", (naam,))
        except psycopg.errors.UndefinedColumn:
            _log.warning("column sessie_versie is missing (reload db/schema.sql): the running "
                         "sessions of %s were not ended", naam)
    return daarna


def zet_wachtwoord(naam: str, wachtwoord: str) -> None:
    """Nieuw wachtwoord; heft ook een tijdelijk slot op (de beheerder heeft het gezet).
    Lopende sessies van het account eindigen."""
    n = _moet_bestaan(naam)
    db.execute("""UPDATE lokale_gebruikers SET wachtwoord_hash = %s, mislukt = 0, slot_tot = NULL,
                  gewijzigd_op = now() WHERE naam = %s""", (hash_wachtwoord(wachtwoord), n),
               daarna=_einde_sessies(n))


def ontgrendel(naam: str) -> None:
    """Slot en teller wissen, zonder het wachtwoord te wijzigen (beheerscript)."""
    n = _moet_bestaan(naam)
    db.execute("UPDATE lokale_gebruikers SET mislukt = 0, slot_tot = NULL WHERE naam = %s", (n,))


def nieuwe_mfa(naam: str) -> dict:
    """Nieuw TOTP-geheim (telefoon kwijt). Het oude werkt meteen niet meer, en lopende
    sessies van het account eindigen."""
    n = _moet_bestaan(naam)
    geheim = nieuw_totp_geheim()
    db.execute("""UPDATE lokale_gebruikers SET totp_geheim = %s, laatste_totp_stap = NULL,
                  gewijzigd_op = now() WHERE naam = %s""", (_versleutel_totp(n, geheim), n),
               daarna=_einde_sessies(n))
    return {"naam": n, "totp_geheim": geheim, "otpauth": otpauth_uri(n, geheim)}


def zet_uitgeschakeld(naam: str, uit: bool) -> None:
    """Uitschakelen beëindigt de lopende sessies voorgoed: ze komen niet terug als het
    account later weer aan gaat."""
    n = _moet_bestaan(naam)
    db.execute("UPDATE lokale_gebruikers SET uitgeschakeld = %s, gewijzigd_op = now() WHERE naam = %s",
               (bool(uit), n), daarna=_einde_sessies(n) if uit else None)
    _vergeet_aantal()


def lijst() -> list[dict]:
    """Zonder hash of geheim: enkel wat een beheerder mag zien."""
    return db.query("""SELECT naam, rol, uitgeschakeld, slot_tot, laatste_login, aangemaakt_op,
                              (oidc_sub IS NOT NULL) AS gekoppeld,
                              (slot_tot IS NOT NULL AND slot_tot > now()) AS op_slot
                       FROM lokale_gebruikers ORDER BY naam""")


# -----------------------------------------------------------------------------
# Inloggen
# -----------------------------------------------------------------------------
class LoginFout(Exception):
    """Login geweigerd. Altijd dezelfde tekst naar buiten: we verklappen niet of
    de naam bestaat, of het wachtwoord dan wel de code fout was."""


_dummy_hash: str | None = None


def _gelijke_tijd(wachtwoord: str) -> None:
    """Even duur rekenen als een echte controle, voor een onbekende of uitgeschakelde
    naam. WAAROM: anders verraadt de responstijd welke namen bestaan."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_wachtwoord(secrets.token_urlsafe(16))
    controleer_wachtwoord(wachtwoord, _dummy_hash)


# --- Slot ---------------------------------------------------------------------
# Na LOKAAL_SLOT_POGINGEN fouten op rij gaat het account LOKAAL_SLOT_MIN minuten op
# slot. Tijdens het slot:
#   - krijgt elk client-adres nog _SLOT_PER_ADRES controles, en alle adressen samen
#     _SLOT_FACTOR x LOKAAL_SLOT_POGINGEN; daarna wordt er niets meer gecontroleerd,
#     ook juiste gegevens niet;
#   - heft een juist wachtwoord MET juiste code (binnen die controles) het slot op.
# WAAROM nog enkele controles: wie de naam van een account kent, mag de eigenaar niet
# buiten kunnen houden met een paar foute pogingen. WAAROM een vast aantal: raden moet
# tijdens een slot echt stoppen. De beheerder heft het slot altijd op met
# 'ontgrendelen' of 'wachtwoord' (beheerscript).
_SLOT_PER_ADRES = 2
_SLOT_FACTOR = 4
_slot_adressen: dict[tuple, int] = {}      # (account, slot_tot, adres) -> controles
_slot_lock = threading.Lock()


def _slot_controle(rij: dict, adres: str) -> bool:
    """Mag deze poging op een account op slot nog gecontroleerd worden? Boekt ze
    vooraf, zodat gelijktijdige pogingen samen niet over de grens gaan."""
    sleutel = (rij["id"], rij["slot_tot"], adres)
    with _slot_lock:
        if _slot_adressen.get(sleutel, 0) >= _SLOT_PER_ADRES:
            return False
        if len(_slot_adressen) > 5000:   # enkel tellers van dit slot bewaren
            for k in [k for k in _slot_adressen if k[:2] != sleutel[:2]]:
                del _slot_adressen[k]
        _slot_adressen[sleutel] = _slot_adressen.get(sleutel, 0) + 1
    # 'mislukt' staat op 0 bij het begin van een slot en telt hier de controles.
    ok = db.execute("""UPDATE lokale_gebruikers SET mislukt = mislukt + 1
                       WHERE id = %s AND slot_tot > now() AND mislukt < %s RETURNING id""",
                    (rij["id"], _SLOT_FACTOR * config.LOKAAL_SLOT_POGINGEN))
    return bool(ok)


def _slot_controle_terug(rij: dict, adres: str) -> None:
    """De geboekte controle ging niet door (geen rekenplaats, sleutel onbruikbaar)."""
    sleutel = (rij["id"], rij["slot_tot"], adres)
    with _slot_lock:
        if _slot_adressen.get(sleutel, 0) > 0:
            _slot_adressen[sleutel] -= 1
    db.execute("""UPDATE lokale_gebruikers SET mislukt = greatest(mislukt - 1, 0)
                  WHERE id = %s AND slot_tot > now()""", (rij["id"],))


def _mislukt(account_id: int) -> None:
    """Teller +1; bij de grens: slot voor LOKAAL_SLOT_MIN minuten en teller terug op 0.
    Eén UPDATE, dus twee gelijktijdige pogingen tellen allebei. Een verlopen slot
    begint opnieuw te tellen; een lopend slot wordt nooit verlengd."""
    rij = db.execute(
        """UPDATE lokale_gebruikers g SET
             slot_tot = CASE WHEN o.actief THEN g.slot_tot
                             WHEN o.tel + 1 >= %s THEN now() + make_interval(mins => %s) END,
             mislukt  = CASE WHEN o.actief THEN g.mislukt
                             WHEN o.tel + 1 >= %s THEN 0 ELSE o.tel + 1 END
           FROM (SELECT id, coalesce(slot_tot > now(), FALSE) AS actief,
                        CASE WHEN slot_tot <= now() THEN 0 ELSE mislukt END AS tel
                 FROM lokale_gebruikers WHERE id = %s FOR UPDATE) o
           WHERE g.id = o.id
           RETURNING g.naam, (NOT o.actief AND g.slot_tot IS NOT NULL) AS nieuw_slot""",
        (config.LOKAAL_SLOT_POGINGEN, config.LOKAAL_SLOT_MIN, config.LOKAAL_SLOT_POGINGEN, account_id))
    if rij and rij.get("nieuw_slot"):
        _log.warning("account %s op slot (%d min) na %d mislukte aanmeldingen", rij["naam"],
                     config.LOKAAL_SLOT_MIN, config.LOKAAL_SLOT_POGINGEN)
        try:
            from . import actielog
            actielog.log_actie("account.op_slot", actor="systeem", resultaat=rij["naam"])
        except Exception as e:
            _log.warning("slot niet in actielog: %s", type(e).__name__)


def inloggen(naam: str, wachtwoord: str, code: str, adres: str = "") -> dict:
    """Controleer naam + wachtwoord + MFA-code. Geeft {'naam', 'rol', 'sessie_versie'}
    terug of gooit LoginFout. Wachtwoord en code worden altijd SAMEN gevraagd: zo kan
    niemand eerst wachtwoorden raden en pas daarna aan de code beginnen.

    - op slot: nog een beperkt aantal controles, zie "Slot" hierboven;
    - fout wachtwoord of foute code: teller +1, bij de grens op slot;
    - elke code werkt maar één keer: de stap wordt atomair vastgelegd, dus een
      afgeluisterde of dubbel verstuurde code geeft geen tweede sessie;
    - de sessieversie komt uit dezelfde rij als het wachtwoord en het geheim die hier
      gecontroleerd worden: wijzigen die intussen, dan geldt de nieuwe sessie niet.
    adres = het client-adres, enkel om tijdens een slot per adres te tellen."""
    wachtwoord = str(wachtwoord or "")
    try:
        n = normaliseer_naam(naam)
    except AccountFout:
        _gelijke_tijd(wachtwoord)
        raise LoginFout()
    rijen = db.query("""SELECT id, naam, rol, wachtwoord_hash, totp_geheim, uitgeschakeld, slot_tot,
                               (slot_tot IS NOT NULL AND slot_tot > now()) AS op_slot,
                               coalesce((to_jsonb(lokale_gebruikers)->>'sessie_versie')::int, 0)
                                   AS sessie_versie
                        FROM lokale_gebruikers WHERE naam = %s""", (n,))
    if not rijen or rijen[0]["uitgeschakeld"]:
        _gelijke_tijd(wachtwoord)
        raise LoginFout()
    rij = rijen[0]
    op_slot = rij["op_slot"]
    if op_slot and not _slot_controle(rij, adres):
        _gelijke_tijd(wachtwoord)
        raise LoginFout()
    try:
        ww_ok = controleer_wachtwoord(wachtwoord, rij["wachtwoord_hash"])
        geheim, herschrijf = _lees_totp(rij) if ww_ok else ("", False)
    except (LoginBezet, geheimkluis.GeheimFout, OSError):
        if op_slot:
            _slot_controle_terug(rij, adres)
        raise
    stap = totp_stap_van(geheim, code) if ww_ok else None
    if stap is None:
        if not op_slot:      # op slot is de poging al geboekt
            _mislukt(rij["id"])
        raise LoginFout()
    ok = db.execute(
        """UPDATE lokale_gebruikers SET laatste_totp_stap = %s, mislukt = 0, slot_tot = NULL,
                  laatste_login = now()
           WHERE id = %s AND NOT uitgeschakeld
             AND (laatste_totp_stap IS NULL OR laatste_totp_stap < %s)
           RETURNING naam, rol""", (stap, rij["id"], stap))
    if not ok:
        if not op_slot:
            _mislukt(rij["id"])   # hergebruikte code telt als mislukte poging
        raise LoginFout()
    if herschrijf:
        _herschrijf_totp(rij, geheim)
    return {"naam": ok["naam"], "rol": ok["rol"], "sessie_versie": rij["sessie_versie"]}


# Korte cache voor de middleware: is een lokaal account nog actief, met welke rol en
# met welke sessieversie?
# WAAROM: uitschakelen of een nieuw wachtwoord moet een lopende sessie snel beëindigen,
# maar niet elke request een DB-query kosten. 2 s, zoals de sessieversie in auth.py.
_ACTIEF_SEC = 2
_actief_cache: dict[str, tuple[float, tuple[str, int] | None]] = {}


class RolOnbekend(Exception):
    """De database antwoordt niet, dus of het account nog actief is, is niet te zeggen."""


def actieve_stand(naam: str) -> tuple[str, int] | None:
    """(rol, sessieversie) van een actief lokaal account, of None (bestaat niet of
    uitgeschakeld). Bij een DB-fout: RolOnbekend. De aanroeper weigert dan het verzoek
    (fail-closed) maar houdt de sessie: een korte storing is geen reden om iedereen uit te
    loggen."""
    nu = time.monotonic()
    hit = _actief_cache.get(naam)
    if hit and nu - hit[0] < _ACTIEF_SEC:
        return hit[1]
    try:
        rijen = db.query("""SELECT rol, coalesce((to_jsonb(lokale_gebruikers)->>'sessie_versie')::int, 0)
                                        AS sessie_versie
                            FROM lokale_gebruikers WHERE naam = %s AND NOT uitgeschakeld""", (naam,))
        stand = (rijen[0]["rol"], rijen[0]["sessie_versie"]) if rijen else None
    except Exception as e:
        raise RolOnbekend(type(e).__name__) from e
    if len(_actief_cache) > 1000:
        _actief_cache.clear()
    _actief_cache[naam] = (nu, stand)
    return stand


# V3: bestaat er minstens één actief lokaal account? Dan is er altijd een manier om in
# te loggen, ook zonder Authentik, en hoeft het dashboard niet vergrendeld of dicht.
# WAAROM gecachet: de middleware vraagt dit bij elke niet-ingelogde request.
# Bij een DB-fout: 0 (dan kan lokaal inloggen toch niet; de oude, veilige stand geldt).
_aantal_cache: tuple[float, int] | None = None


def _vergeet_aantal() -> None:
    """Na aanmaken/uitschakelen in dit proces meteen opnieuw tellen (CLI: na <= 2 s)."""
    global _aantal_cache
    _aantal_cache = None


def aantal_actief() -> int:
    global _aantal_cache
    nu = time.monotonic()
    if _aantal_cache and nu - _aantal_cache[0] < _ACTIEF_SEC:
        return _aantal_cache[1]
    try:
        n = int(db.query("SELECT count(*) AS n FROM lokale_gebruikers WHERE NOT uitgeschakeld")[0]["n"])
    except Exception:
        n = 0   # ook gecachet: anders kost elke request zonder DB een verbindingspoging
    _aantal_cache = (nu, n)
    return n


# -----------------------------------------------------------------------------
# Koppelen met Authentik (V4): enkel expliciet, nooit op naam of e-mail
# -----------------------------------------------------------------------------
# WAAROM (principe 1-12): een SSO-login mag nooit vanzelf een bestaand account
# overnemen. Wie heet "alice" in Authentik is niet automatisch het lokale account
# "alice": anders kan wie in Authentik die naam krijgt, binnen als iemand anders.
# Koppelen vraagt dus een SSO-sessie ÉN opnieuw wachtwoord + MFA van het lokale account.
class KoppelFout(Exception):
    """Koppelen kan niet; de tekst mag de gebruiker zien."""


def account_voor_sub(sub: str) -> str | None:
    """Naam van het actieve lokale account dat expliciet aan deze Authentik-'sub'
    gekoppeld is, of None. Enkel op sub (stabiel en uniek), nooit op naam of e-mail."""
    if not sub:
        return None
    rijen = db.query("SELECT naam FROM lokale_gebruikers WHERE oidc_sub = %s AND NOT uitgeschakeld",
                     (str(sub)[:255],))
    return rijen[0]["naam"] if rijen else None


def koppel(naam: str, wachtwoord: str, code: str, sub: str, adres: str = "") -> str:
    """Koppel de Authentik-identiteit 'sub' aan lokaal account 'naam', na een verse
    controle van wachtwoord + code (telt als loginpoging: slot en eenmalige code
    gelden). Geeft de accountnaam terug. LoginFout bij foute gegevens."""
    if not sub:
        raise KoppelFout("je Authentik-sessie heeft geen vaste identiteit (sub)")
    acc = inloggen(naam, wachtwoord, code, adres)
    sub = str(sub)[:255]
    al = db.query("SELECT naam FROM lokale_gebruikers WHERE oidc_sub = %s", (sub,))
    if al:
        raise KoppelFout(f"deze Authentik-identiteit is al gekoppeld aan '{al[0]['naam']}'")
    rij = db.execute("""UPDATE lokale_gebruikers SET oidc_sub = %s, gewijzigd_op = now()
                      WHERE naam = %s AND oidc_sub IS NULL RETURNING naam""", (sub, acc["naam"]))
    if not rij:
        raise KoppelFout(f"account '{acc['naam']}' is al aan een andere Authentik-identiteit gekoppeld")
    return acc["naam"]


def ontkoppel(naam: str) -> None:
    """Koppeling weghalen (beheerscript, of na een verse controle in Mijn account)."""
    n = _moet_bestaan(naam)
    db.execute("UPDATE lokale_gebruikers SET oidc_sub = NULL, gewijzigd_op = now() WHERE naam = %s", (n,))


# -----------------------------------------------------------------------------
# API-tokens
# -----------------------------------------------------------------------------
# WAAROM: extensies en API-clients kunnen geen browser-login met MFA doen. Een
# token hoort bij één lokaal account, krijgt diens rol en stopt als het account
# uitgeschakeld wordt. Enkel de sha256 wordt bewaard: het token heeft 256 bits
# toeval, dus een trage hash (scrypt) voegt niets toe en zou elke API-call vertragen.
TOKEN_PREFIX = "orl_"
MAX_TOKENS = 20
_TOKEN_RE = re.compile(r"^orl_[A-Za-z0-9_-]{40,60}$")
_token_cache: dict[str, tuple[float, dict | None]] = {}
_GEBRUIKT_SEC = 60     # 'laatst gebruikt' hooguit eens per minuut bijwerken


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def token_maken(naam: str, label: str = "") -> dict:
    """Nieuw token voor een actief account. Geeft {id, label, token} terug: het token
    staat daarna nergens meer, dus enkel nu tonen."""
    n = _moet_bestaan(naam)
    label = str(label or "").strip()[:60]
    rij = zoek(n)
    if rij["uitgeschakeld"]:
        raise AccountFout(f"account '{n}' is uitgeschakeld")
    actief = db.query("""SELECT count(*) AS n FROM lokale_api_tokens
                         WHERE gebruiker_id = %s AND ingetrokken_op IS NULL""", (rij["id"],))[0]["n"]
    if actief >= MAX_TOKENS:
        raise AccountFout(f"al {MAX_TOKENS} actieve tokens; trek er eerst een in")
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    nieuw = db.execute("""INSERT INTO lokale_api_tokens (gebruiker_id, label, token_hash, prefix)
                          VALUES (%s, %s, %s, %s) RETURNING id""",
                       (rij["id"], label, _token_hash(token), token[:10]))
    return {"id": nieuw["id"], "label": label, "token": token}


def tokens(naam: str) -> list[dict]:
    """Tokens van een account, zonder hash (nooit het token zelf)."""
    n = _moet_bestaan(naam)
    return db.query("""SELECT t.id, t.label, t.prefix, t.aangemaakt_op, t.laatst_gebruikt, t.ingetrokken_op
                       FROM lokale_api_tokens t JOIN lokale_gebruikers g ON g.id = t.gebruiker_id
                       WHERE g.naam = %s ORDER BY t.id""", (n,))


def token_intrekken(naam: str, token_id: int) -> bool:
    """Token van DIT account intrekken (een ander account zijn token kan niet).
    Werkt meteen in dit proces; elders na hooguit 2 s (cache)."""
    n = _moet_bestaan(naam)
    rij = db.execute("""UPDATE lokale_api_tokens t SET ingetrokken_op = now()
                        FROM lokale_gebruikers g
                        WHERE g.id = t.gebruiker_id AND g.naam = %s AND t.id = %s
                          AND t.ingetrokken_op IS NULL RETURNING t.id""", (n, int(token_id)))
    _token_cache.clear()
    return bool(rij)


def token_gebruiker(token: str) -> dict | None:
    """Gebruiker achter een geldig token (zelfde vorm als na een lokale login, plus
    'token'), of None: onbekend, ingetrokken, account uitgeschakeld, of DB-fout
    (fail-closed). Gecachet per hash, 2 s, zoals actieve_stand."""
    if not isinstance(token, str) or not _TOKEN_RE.match(token):
        return None
    h = _token_hash(token)
    nu = time.monotonic()
    hit = _token_cache.get(h)
    if hit and nu - hit[0] < _ACTIEF_SEC:
        return hit[1]
    try:
        rijen = db.query("""SELECT t.id, t.label, t.laatst_gebruikt, g.naam, g.rol
                            FROM lokale_api_tokens t JOIN lokale_gebruikers g ON g.id = t.gebruiker_id
                            WHERE t.token_hash = %s AND t.ingetrokken_op IS NULL AND NOT g.uitgeschakeld""",
                         (h,))
        g = None
        if rijen:
            r = rijen[0]
            g = {"sub": "lokaal:" + r["naam"], "gebruikersnaam": r["naam"], "naam": r["naam"],
                 "email": "", "groepen": [], "via": "lokaal", "rol": r["rol"],
                 "token": f"#{r['id']} {r['label']}".strip()}
            db.execute("""UPDATE lokale_api_tokens SET laatst_gebruikt = now() WHERE id = %s
                          AND (laatst_gebruikt IS NULL
                               OR laatst_gebruikt < now() - make_interval(secs => %s))""",
                       (r["id"], _GEBRUIKT_SEC))
    except Exception:
        return None
    if len(_token_cache) > 1000:
        _token_cache.clear()
    _token_cache[h] = (nu, g)
    return g


# -----------------------------------------------------------------------------
# Beheerscript
# -----------------------------------------------------------------------------
def _m(zin: str, **velden) -> str:
    """CLI-tekst in de standaardtaal van de installatie (APP_TAAL); de NL-zin is de
    sleutel in web/locales (tweetaligheid 16-12)."""
    return i18n.sjabloon(zin, None, **velden)


def _lees_wachtwoord() -> str:
    """Zonder echo als er een terminal is, anders één regel van stdin (voor scripts)."""
    if sys.stdin.isatty():
        w1 = getpass.getpass(_m("Wachtwoord (min. {n} tekens): ", n=MIN_WACHTWOORD))
        w2 = getpass.getpass(_m("Nog eens: "))
        if w1 != w2:
            raise AccountFout("de wachtwoorden verschillen")
        return w1
    return sys.stdin.readline().rstrip("\r\n")


# Opdracht op de regel -> naam in de code.
_CLI_ACTIES = {"create": "aanmaken", "password": "wachtwoord", "mfa-reset": "mfa-opnieuw",
               "unlock": "ontgrendelen", "disable": "uitschakelen", "enable": "inschakelen",
               "unlink": "ontkoppelen", "list": "lijst", "token-create": "token-maken",
               "tokens": "tokens", "token-revoke": "token-intrekken"}
_CLI_ROLLEN = {"admin": "beheer", "read": "lezen"}


def _toon_qr(uri: str) -> None:
    """QR-code in de terminal, zodat je het geheim niet hoeft over te typen. Enkel op een
    scherm: in een bestand of een pijp hoort het geheim niet nog eens als plaatje. Kan de
    terminal de blokjes niet tonen, dan blijven het geheim en de link over."""
    if not sys.stdout.isatty():
        return
    try:
        import io

        import segno
        beeld = io.StringIO()
        segno.make(uri, error="l", micro=False).terminal(out=beeld, compact=True)
        beeld.getvalue().encode(sys.stdout.encoding or "ascii")
    except Exception:
        return
    print("\n" + _m("Of scan de QR-code:"))
    print(beeld.getvalue())


def _toon_mfa(info: dict) -> None:
    print("\n" + _m("Zet dit EENMALIG in je authenticator-app (het wordt niet opnieuw getoond):"))
    print("  " + _m("geheim") + " : " + info["totp_geheim"])
    print("  link   : " + info["otpauth"])
    _toon_qr(info["otpauth"])


def hoofd(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m backend.lokale_accounts",
                                description=_m("Lokale accounts (wachtwoord + MFA) beheren."))
    sub = p.add_subparsers(dest="actie", required=True)
    # Engelse namen; de Nederlandse van vroeger blijven werken (scripts, oude handleidingen).
    def opdracht(actie: str) -> argparse.ArgumentParser:
        engels = next(e for e, n in _CLI_ACTIES.items() if n == actie)
        return sub.add_parser(engels, aliases=[actie] if actie != engels else [])

    a = opdracht("aanmaken")
    a.add_argument("naam", metavar="name")
    a.add_argument("--role", "--rol", dest="rol", type=lambda r: _CLI_ROLLEN.get(r, r),
                   choices=ROLLEN, default="beheer", metavar="{admin,read}")
    for actie in ("wachtwoord", "mfa-opnieuw", "ontgrendelen", "uitschakelen", "inschakelen", "ontkoppelen"):
        opdracht(actie).add_argument("naam", metavar="name")
    opdracht("lijst")
    # V5: API-tokens. Het token zelf wordt enkel bij het aanmaken getoond.
    tm = opdracht("token-maken")
    tm.add_argument("naam", metavar="name")
    tm.add_argument("--label", default="")
    opdracht("tokens").add_argument("naam", metavar="name")
    ti = opdracht("token-intrekken")
    ti.add_argument("naam", metavar="name")
    ti.add_argument("id", type=int)
    args = p.parse_args(argv)
    args.actie = _CLI_ACTIES.get(args.actie, args.actie)
    # Actielogboek: elke wijziging aan een account is een beheeractie. Het
    # wachtwoord of het geheim komt er nooit in, enkel de naam en wat er gebeurde.
    from . import actielog
    try:
        if args.actie == "aanmaken":
            info = aanmaken(args.naam, _lees_wachtwoord(), args.rol)
            actielog.log_actie("account.aangemaakt", actor="cli", resultaat=f"{info['naam']} ({info['rol']})")
            print(_m("Account '{naam}' aangemaakt (rol {rol}).", naam=info["naam"], rol=i18n.waarde(info["rol"])))
            _toon_mfa(info)
        elif args.actie == "wachtwoord":
            zet_wachtwoord(args.naam, _lees_wachtwoord())
            actielog.log_actie("account.wachtwoord", actor="cli", resultaat=normaliseer_naam(args.naam))
            print(_m("Wachtwoord gewijzigd."))
        elif args.actie == "mfa-opnieuw":
            info = nieuwe_mfa(args.naam)
            actielog.log_actie("account.mfa_opnieuw", actor="cli", resultaat=info["naam"])
            _toon_mfa(info)
        elif args.actie == "ontgrendelen":
            ontgrendel(args.naam)
            actielog.log_actie("account.ontgrendeld", actor="cli", resultaat=normaliseer_naam(args.naam))
            print(_m("Account ontgrendeld."))
        elif args.actie in ("uitschakelen", "inschakelen"):
            zet_uitgeschakeld(args.naam, args.actie == "uitschakelen")
            actielog.log_actie(f"account.{args.actie}", actor="cli", resultaat=normaliseer_naam(args.naam))
            print(_m("Account uitgeschakeld.") if args.actie == "uitschakelen" else _m("Account ingeschakeld."))
        elif args.actie == "ontkoppelen":
            ontkoppel(args.naam)
            actielog.log_actie("account.ontkoppeld", actor="cli", resultaat=normaliseer_naam(args.naam))
            print(_m("Koppeling met Authentik weggehaald."))
        elif args.actie == "token-maken":
            info = token_maken(args.naam, args.label)
            actielog.log_actie("account.token_gemaakt", actor="cli",
                               resultaat=f"{normaliseer_naam(args.naam)} token #{info['id']}")
            print(_m("Token #{id} gemaakt. Bewaar het nu, het wordt niet opnieuw getoond:", id=info["id"]))
            print("  " + info["token"])
            print(_m("Gebruik: Authorization: Bearer <token>"))
        elif args.actie == "tokens":
            for r in tokens(args.naam):
                staat = _m("ingetrokken") if r["ingetrokken_op"] else _m("actief")
                print(f"#{r['id']:<5} {r['prefix']}…  {staat:<11} {r['label'] or '-':<20} "
                      + _m("laatst gebruikt: {wanneer}", wanneer=r["laatst_gebruikt"] or "-"))
        elif args.actie == "token-intrekken":
            if not token_intrekken(args.naam, args.id):
                raise AccountFout(f"geen actief token #{args.id} bij '{normaliseer_naam(args.naam)}'")
            actielog.log_actie("account.token_ingetrokken", actor="cli",
                               resultaat=f"{normaliseer_naam(args.naam)} token #{args.id}")
            print(_m("Token ingetrokken."))
        else:
            for r in lijst():
                staat = _m("UIT") if r["uitgeschakeld"] else _m("SLOT") if r["op_slot"] else _m("aan")
                gekoppeld = _m("gekoppeld") if r["gekoppeld"] else "-"
                print(f"{r['naam']:<24} {i18n.waarde(r['rol']):<7} {staat:<4} {gekoppeld:<10} "
                      + _m("laatste login: {wanneer}", wanneer=r["laatste_login"] or "-"))
    except AccountFout as e:
        print(_m("FOUT: {reden}", reden=i18n.reden(str(e))), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(hoofd())
