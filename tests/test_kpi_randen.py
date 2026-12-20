# =============================================================================
# tests/test_kpi_randen.py  -  KPI-tegels met rare waarden (backlog R2)
# =============================================================================
# WAT:   (1) een created_at zonder tijdzone (of als tekst) laat de KPI-kop niet
#            crashen; zonder tijdzone geldt UTC;
#        (2) een score als tekst, NaN, None of buiten 0-100 telt niet mee in het
#            gemiddelde (nooit NaN op het dashboard);
#        (3) ernst in kleine letters telt mee; lege lijsten geven nullen en None;
#        (4) dekking of noemer als None/tekst crasht score_telt niet.
# WAAROM: één naïeve tijd of één NaN-score liet de hele KPI-kop, en dus het
#        dashboard, vallen of toonde "nan".
# =============================================================================
from datetime import datetime, timedelta, timezone

import pytest

from backend import kpi

NU = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _bereken(open_f=(), scores=(), dekking=None, noemer=None, nu=NU):
    return kpi.bereken(list(open_f), [], list(scores), dekking or {}, noemer or {}, 5, [], {1, 2, 3, 4}, nu)


def test_leeg():
    k = _bereken()
    assert (k["kritiek"], k["hoog"], k["nieuw_week"], k["gem_score"], k["laatste_cyclus"]) == (0, 0, 0, None, None)


def test_tijd_zonder_tijdzone_en_tekst():
    rijen = [{"severity": "HOOG", "created_at": datetime(2026, 11, 30, 9, 0)},              # naïef, recent
             {"severity": "HOOG", "created_at": datetime(2026, 11, 1, 9, 0)},               # naïef, oud
             {"severity": "hoog", "created_at": NU - timedelta(days=1)},
             {"severity": "KRITIEK", "created_at": "2026-11-30"},                          # tekst: telt niet als nieuw
             {"severity": None, "created_at": None}]
    k = _bereken(rijen)
    assert (k["hoog"], k["kritiek"], k["nieuw_week"]) == (3, 1, 2)
    assert _bereken(rijen, nu=datetime(2026, 12, 1, 12, 0))["nieuw_week"] == 2           # naïeve 'nu'


@pytest.mark.parametrize("score, telt", [
    (80, True), ("80", True), (float("nan"), False), (None, False), ("x", False), (150, False),
    (-1, False), (True, False)])
def test_rare_score(score, telt):
    scores = [{"target_id": 1, "score": 60}, {"target_id": 2, "score": score}]
    k = _bereken(scores=scores, dekking={1: 5, 2: 5}, noemer={1: 5, 2: 5})
    assert k["gem_score"] == (70 if telt else 60) and k["score_doelen"] == (2 if telt else 1)


@pytest.mark.parametrize("getest, noemer, verwacht", [
    (3, 5, True), (None, 5, False), ("x", 5, False), (2, 2, True), (5, None, False), (5, "5", True)])
def test_score_telt(getest, noemer, verwacht):
    assert kpi.score_telt(getest, noemer) is verwacht
