# =============================================================================
# backend/tijdzone.py  -  Eén tijdzone voor de hele app
# =============================================================================
# WAT:   ZONE is een tzinfo die zich gedraagt als de ingestelde tijdzone. Volgorde:
#          1. TIMEZONE uit de instellingen;
#          2. Europe/Brussels voor een installatie die van vóór deze instelling is
#             (vastgelegd in app_instellingen door db/schema.sql);
#          3. TZ van de container;
#          4. UTC.
# WAAROM: dagvensters, termijnen en getoonde tijden stonden vast op Brussel. Een
#         bestaande installatie mag door een update niet verschuiven: een dagvenster
#         van 19:00-07:00 blijft dezelfde uren betekenen.
# WAAROM een tzinfo-object en geen functie: de rest van de code geeft het gewoon door
#         aan astimezone() en datetime(), en de keuze wordt pas bij gebruik gelezen (bij
#         het importeren is de database er nog niet).
# =============================================================================
from __future__ import annotations

import os
import time
from datetime import datetime, timezone, tzinfo
from zoneinfo import ZoneInfo

from .config import config
from .logging_setup import log

_log = log("tijdzone")
_vast: dict = {}        # {"zone": ZoneInfo} zodra de keuze zeker is
_OPNIEUW_S = 30         # na een databasefout: zo lang niet opnieuw proberen
_fout = {"tot": 0.0}


def _zone(naam: str, bron: str) -> ZoneInfo | None:
    """ZoneInfo voor een naam, of None (met een logregel) als die niet bestaat."""
    naam = (naam or "").strip().lstrip(":")
    if not naam:
        return None
    try:
        return ZoneInfo(naam)
    except (KeyError, OSError, ValueError):      # onbekend, een map, of een pad
        pass
    _log.error("%s: onbekende tijdzone %r genegeerd (verwacht bv. Europe/Paris)", bron, naam)
    return None


def _bewaard() -> str:
    from . import db
    r = db.query("SELECT waarde FROM app_instellingen WHERE sleutel = 'tijdzone'")
    return r[0]["waarde"] if r else ""


def huidige() -> ZoneInfo:
    """De geldende tijdzone. Lukt het lezen van de database niet, dan geldt voorlopig
    Brussel (de oude vaste waarde) en proberen we het bij het volgende gebruik opnieuw."""
    if "zone" in _vast:
        return _vast["zone"]
    z = _zone(config.TIMEZONE, "TIMEZONE")
    if z is None:
        # Zonder deze pauze wacht elke getoonde tijd opnieuw op een database die plat ligt.
        if time.monotonic() < _fout["tot"]:
            return ZoneInfo("Europe/Brussels")
        try:
            z = _zone(_bewaard(), "app_instellingen")
        except Exception as e:
            _fout["tot"] = time.monotonic() + _OPNIEUW_S
            _log.warning("tijdzone niet uit de database gelezen: %s", e)
            return ZoneInfo("Europe/Brussels")
    if z is None:
        # TZ van de container (Linux-standaard), enkel als TIMEZONE leeg is.
        z = _zone(os.environ.get("TZ", ""), "TZ") or ZoneInfo("UTC")
    _vast["zone"] = z
    return z


def naam() -> str:
    """Naam voor op het scherm, bv. 'Europe/Brussels'."""
    return huidige().key


class _Ingesteld(tzinfo):
    """Geeft alles door aan de geldende tijdzone."""

    def utcoffset(self, dt):
        return huidige().utcoffset(dt)

    def dst(self, dt):
        return huidige().dst(dt)

    def tzname(self, dt):
        return huidige().tzname(dt)

    def fromutc(self, dt):
        # Via UTC en terug, zodat ook 'fold' (het dubbele uur) klopt.
        return datetime.astimezone(dt.replace(tzinfo=timezone.utc), huidige()).replace(tzinfo=self)

    def __repr__(self):
        return f"ZONE({naam()})"


ZONE = _Ingesteld()
