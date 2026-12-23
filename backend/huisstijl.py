# =============================================================================
# backend/huisstijl.py  -  Rapport in klantstijl: logo, kleur, label, opsteller
# =============================================================================
# WAT:   Per opdracht een kleine huisstijl voor het klantrapport (HTML en PDF):
#        accentkleur, vertrouwelijkheidslabel (bv. "Vertrouwelijk – TLP:AMBER"),
#        naam van de opsteller en een logo (PNG of JPEG, max 512 KB).
# WAAROM: het rapport gaat naar klanten en
#        moet er als hun document uitzien. Puur cosmetisch: verandert niets aan
#        scope, toestemming of poorten, en mag dus ook bij een ACTIEVE opdracht.
# VEILIG:
#   - Kleur enkel als #rrggbb (geen vrije CSS in de <style>).
#   - Logo enkel PNG/JPEG, gecontroleerd op de magische bytes (niet op de naam).
#     Geen SVG: dat kan scripts bevatten.
#   - Bestandsnaam op schijf = hash, zoals het toestemmingsdocument: geen padtrucs.
#   - Het logo gaat als data:-URI in het rapport: WeasyPrint haalt niets van buiten.
# =============================================================================
from __future__ import annotations

import base64
import hashlib
import os
import time
import re
from contextlib import contextmanager

from . import db, engagements, stuurtekens
from .logging_setup import log

_log = log("huisstijl")

MAX_LOGO_BYTES = 512 * 1024
STANDAARD_KLEUR = "#111827"   # zelfde inkt als het rapport zonder huisstijl
_KLEUR_RE = re.compile(r"#[0-9a-fA-F]{6}")
_MAGIC = {b"\x89PNG\r\n\x1a\n": ("image/png", ".png"), b"\xff\xd8\xff": ("image/jpeg", ".jpg")}


def kleur_of_standaard(waarde: str | None) -> str:
    """Geldige #rrggbb terug (kleine letters), anders de standaardkleur."""
    w = (waarde or "").strip()
    return w.lower() if _KLEUR_RE.fullmatch(w) else STANDAARD_KLEUR


def logo_type(inhoud: bytes) -> tuple[str, str] | None:
    """(mime, extensie) volgens de magische bytes, of None als het geen PNG/JPEG is."""
    for magic, info in _MAGIC.items():
        if inhoud.startswith(magic):
            return info
    return None


def bewaar(eid: int, *, kleur: str = "", label: str = "", opsteller: str = "",
           logo: bytes | None = None, logo_weg: bool = False, door: str = "ui") -> None:
    """Slaat de huisstijl op. Werpt ValueError met een leesbare reden bij foute invoer."""
    if not engagements.get(eid):
        raise ValueError("onbekende opdracht")
    k = (kleur or "").strip()
    if k and not _KLEUR_RE.fullmatch(k):
        raise ValueError("kleur moet de vorm #rrggbb hebben")
    pad, info = None, None
    # T10: een gekozen maar leeg bestand (b"") is iets anders dan geen logo (None).
    # WAAROM: een leeg logo werd stil genegeerd en de UI meldde "Huisstijl bewaard",
    # terwijl je dacht dat je logo erin zat.
    if logo is not None and not logo:
        raise ValueError("logo is leeg (0 bytes)")
    if logo:
        if len(logo) > MAX_LOGO_BYTES:
            raise ValueError("logo is groter dan 512 KB")
        info = logo_type(logo)
        if not info:
            raise ValueError("logo moet een PNG of JPEG zijn")

    sets = ["rapport_kleur=%s", "rapport_label=%s", "rapport_opsteller=%s"]
    # Label komt ook in een CSS-string (@page-voet): tekens die daar iets kunnen
    # betekenen (aanhalingsteken, backslash, accolades, < > en regeleinden) halen we eruit.
    # P1: eerst stuurtekens, ANSI en bidi-overrides weg (één regel), zoals in het
    # rapport en ntfy. WAAROM: een NUL in de opsteller gaf een ruwe DB-fout, en een
    # bidi-override kon de naam in het klantrapport omkeren.
    label = re.sub(r'["\\{}<>\x00-\x1f]', "",
                   stuurtekens.zonder_stuurtekens(label or "", een_regel=True))
    opsteller = stuurtekens.zonder_stuurtekens(opsteller or "", een_regel=True)
    params: list = [k.lower() or None, label.strip()[:120] or None,
                    opsteller.strip()[:120] or None]
    if logo:
        sets.append("rapport_logo=%s")
        params.append(None)   # pad komt hieronder, na het schrijven
    elif logo_weg:
        sets.append("rapport_logo=NULL")

    # Q9: schrijven, DB bijwerken en oude logo's opruimen onder één slot per opdracht.
    # WAAROM: een vervangen of verwijderd logo bleef voor altijd op de schijf staan
    # (klantlogo's van afgesloten opdrachten, ook na "logo weg"). Het slot voorkomt
    # dat een gelijktijdige upload het bestand van de andere opruimt vóór die zijn
    # pad in de DB zet.
    with _slot(eid):
        if logo:
            pad = _schrijf_logo(eid, logo, info)
            params[-1] = pad
        rij = db.execute(f"UPDATE engagements SET {', '.join(sets)}, updated_at=now() WHERE id = %s "
                         "RETURNING rapport_logo", (*params, eid))
        if rij is not None:
            ruim_oude_logos(eid, rij["rapport_logo"])
    engagements._event(eid, "huisstijl-gewijzigd",
                       f"kleur={k or '-'} label={(label or '-')[:40]} "
                       f"logo={'nieuw' if pad else ('weg' if logo_weg else 'ongewijzigd')}", door)


SLOT_WACHT_S = 5.0


@contextmanager
def _slot(eid: int):
    """Q9: één huisstijl-wijziging tegelijk per opdracht (ook over workers heen), via
    een PostgreSQL advisory lock op een eigen verbinding. Sluiten van de verbinding
    geeft het slot altijd vrij, ook na een fout. Hoogstens SLOT_WACHT_S wachten: hangt een
    andere wijziging, dan houdt niet elke volgende poging een verbinding bezet."""
    with db.connect() as conn:
        einde = time.monotonic() + SLOT_WACHT_S
        while not conn.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS ok",
                               (f"huisstijl|{int(eid)}",)).fetchone()["ok"]:
            if time.monotonic() >= einde:
                raise ValueError("er loopt al een wijziging van deze huisstijl; probeer het zo opnieuw")
            time.sleep(0.1)
        try:
            yield
        finally:
            conn.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (f"huisstijl|{int(eid)}",))


def _schrijf_logo(eid: int, logo: bytes, info: tuple[str, str]) -> str:
    sha = hashlib.sha256(logo).hexdigest()
    map_ = engagements._opslagmap(eid)
    # P1: map 700 en bestand 600, net als het toestemmingsdocument (F6). WAAROM:
    # voorheen kreeg het logo de standaardrechten (meestal 644) tot de volgende
    # herstart (beveilig_opslag). O_CREAT met mode = geen venster waarin het
    # bestand leesbaar is; chmod daarna dekt een bestaand bestand (zelfde hash).
    os.makedirs(map_, mode=0o700, exist_ok=True)
    os.chmod(map_, 0o700)
    pad = os.path.join(map_, f"logo-{sha[:16]}{info[1]}")
    fd = os.open(pad, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(logo)
    os.chmod(pad, 0o600)
    return pad


_LOGO_NAAM = re.compile(r"logo-[0-9a-f]{16}\.(png|jpg)")


def ruim_oude_logos(eid: int, houden: str | None) -> int:
    """Q9: verwijdert de logo-bestanden van opdracht eid behalve `houden` (het pad in
    de DB). Enkel gewone bestanden met onze eigen naamvorm (logo-<hash>.png/.jpg):
    het toestemmingsdocument en al de rest blijven staan; symlinks worden niet
    gevolgd. Nooit-fataal. Geeft het aantal verwijderde bestanden terug."""
    map_ = engagements._opslagmap(eid)
    try:
        namen = os.listdir(map_)
    except OSError:
        return 0
    houden_naam = os.path.basename(houden) if houden and os.path.dirname(houden) == map_ else None
    weg = 0
    for naam in namen:
        if naam == houden_naam or not _LOGO_NAAM.fullmatch(naam):
            continue
        p = os.path.join(map_, naam)
        try:
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            os.unlink(p)
            weg += 1
        except OSError as e:
            _log.warning("oud logo %s niet verwijderd: %s", naam, e)
    if weg:
        _log.info("opdracht %s: %s oud(e) logo('s) opgeruimd", eid, weg)
    return weg


def ruim_alle_oude_logos() -> int:
    """Q9: bij het opstarten de achtergebleven logo's van vóór deze opruiming weghalen.
    Enkel voor opdrachten die nog in de DB staan (een onbekende map blijft staan)."""
    totaal = 0
    for r in db.query("SELECT id, rapport_logo FROM engagements"):
        totaal += ruim_oude_logos(r["id"], r["rapport_logo"])
    return totaal


def css_tekst(waarde) -> str:
    """P1: tekst veilig binnen een CSS-string ("…") in de <style> van het rapport.
    WAAROM: de paginavoet zet label en opdrachtnaam in `content: "…"`. Een `\\`
    achteraan ontsnapte het afsluitende aanhalingsteken en een regeleinde maakte er
    een 'bad-string' van: de hele voet viel weg. We halen `"`, `\\` en
    regeleinden eruit (Jinja zet `<` al om)."""
    return re.sub(r'["\\\n\r\f]', "", "" if waarde is None else str(waarde))


def logo_data_uri(pad: str | None) -> str | None:
    """Logo als data:-URI voor het rapport, of None. Nooit-fataal: een verdwenen of
    vervangen bestand geeft gewoon geen logo (en een waarschuwing in het log)."""
    if not pad:
        return None
    try:
        with open(pad, "rb") as fh:
            inhoud = fh.read(MAX_LOGO_BYTES + 1)
    except OSError as e:
        _log.warning("logo niet leesbaar (%s): %s", pad, e)
        return None
    info = logo_type(inhoud)
    if not info or len(inhoud) > MAX_LOGO_BYTES:
        _log.warning("logo %s is geen geldige PNG/JPEG meer; weggelaten", pad)
        return None
    return f"data:{info[0]};base64,{base64.b64encode(inhoud).decode()}"
