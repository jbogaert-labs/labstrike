# =============================================================================
# backend/sla.py  -  Termijn per bevinding volgens ernst (backlog D1)
# =============================================================================
# WAT:   Elke OPEN bevinding krijgt een termijn: de handmatige deadline als die er
#        is, anders "eerst gezien + SLA_DAGEN[ernst]" (standaard KRITIEK 7, HOOG 30,
#        MIDDEL 90, LAAG 180 dagen; INFO geen). Per bevinding: wanneer de termijn
#        vervalt, hoeveel dagen er nog zijn (negatief = over termijn) en een staat
#        ok / bijna (≤ 7 dagen) / over.
# WAAROM: zoals DefectDojo: zonder termijn blijft een kritieke bevinding even lang
#        "open" als een cosmetische. De termijn wordt BEREKEND, niet opgeslagen: er
#        verandert niets aan de data, een handmatige deadline gaat altijd voor, en
#        een ander SLA-beleid geldt meteen voor alles.
# =============================================================================
from __future__ import annotations

import re
from datetime import date, datetime, timedelta

from . import tijdzone
from .config import config

_TZ = tijdzone.ZONE      # ingestelde tijdzone (TIMEZONE)
BIJNA_DAGEN = 7
# R1: bovengrens per ernst (10 jaar). WAAROM: SLA_DAGEN=HOOG=99999999 liet
# "eerst gezien + dagen" overlopen (OverflowError) en het dashboard crashen.
MAX_SLA_DAGEN = 3650
_CIJFERS = re.compile(r"[0-9]{1,9}")


def sla_dagen() -> dict[str, int]:
    """'KRITIEK=7,HOOG=30' -> {'KRITIEK': 7, 'HOOG': 30}. Foute stukken worden
    overgeslagen (nooit crashen op een typfout in config.env)."""
    uit: dict[str, int] = {}
    for stuk in (config.SLA_DAGEN or "").split(","):
        naam, _, dagen = stuk.partition("=")
        naam, dagen = naam.strip().upper(), dagen.strip()
        # R1: enkel ASCII-cijfers. WAAROM: str.isdigit() is ook waar voor '²' of
        # '٣', en int('²') gooit dan een ValueError: één vreemd teken in config.env
        # liet elke pagina met termijnen vallen.
        if naam and _CIJFERS.fullmatch(dagen) and int(dagen) > 0:
            uit[naam] = min(int(dagen), MAX_SLA_DAGEN)
    return uit


def _als_datum(waarde) -> date | None:
    if isinstance(waarde, datetime):
        return (waarde.astimezone(_TZ) if waarde.tzinfo else waarde).date()
    if isinstance(waarde, date):
        return waarde
    # R1: een datum als tekst ('2026-12-01' of een ISO-tijd), bv. uit een JSON-
    # export of een rij die als tekst gelezen werd. Onleesbaar = geen datum.
    if isinstance(waarde, str):
        try:
            return date.fromisoformat(waarde.strip()[:10])
        except ValueError:
            return None
    return None


def termijn(f: dict, vandaag: date, beleid: dict[str, int] | None = None) -> dict | None:
    """Termijn van één OPEN bevinding, of None (geen deadline en geen SLA voor
    deze ernst). De aanroeper geeft enkel open bevindingen mee."""
    beleid = sla_dagen() if beleid is None else beleid
    # R1: een onleesbare deadline (tekst die geen datum is) valt terug op de SLA
    # in plaats van te crashen op "None - vandaag".
    vervalt = _als_datum(f.get("deadline")) if f.get("deadline") else None
    bron = "deadline"
    if vervalt is None:
        dagen = beleid.get(str(f.get("severity") or "").upper())
        begin = _als_datum(f.get("created_at"))
        if not dagen or not begin:
            return None
        try:
            vervalt, bron = begin + timedelta(days=dagen), "sla"
        except OverflowError:   # R1: eerst gezien vlak bij het jaar 9999
            return None
    rest = (vervalt - vandaag).days
    staat = "over" if rest < 0 else ("bijna" if rest <= BIJNA_DAGEN else "ok")
    return {"vervalt": vervalt, "bron": bron, "rest": rest, "staat": staat}


def verrijk(bevindingen: list[dict], vandaag: date, gesloten=()) -> list[dict]:
    """Zet f['termijn'] op elke open bevinding (gesloten: None). Geeft de lijst
    'over termijn' terug, langst over eerst."""
    beleid = sla_dagen()
    over = []
    for f in bevindingen:
        t = None if f.get("status") in gesloten else termijn(f, vandaag, beleid)
        f["termijn"] = t
        if t and t["staat"] == "over":
            over.append(f)
    over.sort(key=lambda f: f["termijn"]["rest"])
    return over
