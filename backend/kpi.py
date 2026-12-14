# =============================================================================
# backend/kpi.py  -  Kerncijfers voor de KPI-kop van het dashboard (backlog D3)
# =============================================================================
# WAT:   Eén rij getallen bovenaan het dashboard: open kritiek / hoog, over termijn
#        (D1), nieuw de laatste 7 dagen, gemiddelde hardening-score (enkel doelen
#        met voldoende dekking) en de laatste scheduler-cyclus.
# WAAROM: de tabs maakten het dashboard korter, maar de vraag "hoe staan we ervoor?"
#        vroeg nog een klik per tab. Puur berekend uit wat het dashboard al ophaalt:
#        geen extra query, niets wijzigt.
# =============================================================================
from __future__ import annotations

from datetime import datetime, timedelta, timezone


def _int(waarde) -> int:
    """R2: een geheel getal >= 0, anders 0 (None, tekst, NaN)."""
    try:
        return max(0, int(waarde))
    except (TypeError, ValueError, OverflowError):
        return 0


def _score(waarde) -> float | None:
    """R2: een eindige score tussen 0 en 100, anders None (telt dan niet mee)."""
    if isinstance(waarde, bool):
        return None
    try:
        f = float(waarde)
    except (TypeError, ValueError):
        return None
    return f if 0 <= f <= 100 else None   # NaN valt hier ook af


def _utc(t) -> datetime | None:
    """R2: een tijd zonder tijdzone geldt als UTC; geen datetime = None.
    WAAROM: één naïeve created_at gaf 'can't compare offset-naive and offset-aware'
    en de hele KPI-kop (en dus het dashboard) viel weg."""
    if not isinstance(t, datetime):
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t


def score_telt(getest: int, noemer: int) -> bool:
    """Zelfde drempel als de scoretabel: minstens 3 geslaagde scans, of alles wat
    op dit doel mag als dat minder is (zie index.html, review-punt 6)."""
    getest, noemer = _int(getest), _int(noemer)
    return noemer > 0 and getest >= min(3, noemer)


def bereken(open_findings: list[dict], over_termijn: list[dict], scores: list[dict],
            dekking: dict, noemer: dict, totaal_exploits: int, cycli: list[dict],
            in_lijst: set, nu: datetime | None = None) -> dict:
    nu = _utc(nu) or datetime.now(timezone.utc)
    per_ernst: dict[str, int] = {}
    for f in open_findings:
        # R2: ernst hoofdletterongevoelig ('hoog' telt als HOOG).
        ernst = str(f.get("severity") or "").strip().upper()
        per_ernst[ernst] = per_ernst.get(ernst, 0) + 1
    week = nu - timedelta(days=7)
    nieuw = sum(1 for f in open_findings
                if _utc(f.get("created_at")) is not None and _utc(f["created_at"]) >= week)
    # Gemiddelde enkel over doelen in de lijst (niet gearchiveerd, in scope) met
    # voldoende dekking: een amper getest doel staat op 100 en zou het gemiddelde
    # misleidend opkrikken.
    # R2: een score als tekst, NaN of buiten 0-100 telt niet mee (anders NaN of een
    # crash in het gemiddelde).
    telt = [_score(s.get("score")) for s in scores
            if s.get("target_id") in in_lijst
            and score_telt(dekking.get(s["target_id"], 0), noemer.get(s["target_id"], totaal_exploits))]
    telt = [x for x in telt if x is not None]
    gem = round(sum(telt) / len(telt)) if telt else None
    laatste = cycli[0] if cycli else None
    return {
        "kritiek": per_ernst.get("KRITIEK", 0),
        "hoog": per_ernst.get("HOOG", 0),
        "over_termijn": len(over_termijn),
        "nieuw_week": nieuw,
        "gem_score": gem,
        "score_doelen": len(telt),
        "laatste_cyclus": laatste,
    }
