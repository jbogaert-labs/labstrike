# =============================================================================
# tests/test_risicoscore_randen.py  -  Ernst- en score-randen (backlog P9)
# =============================================================================
# WAT:   (1) rapport: een ernst in kleine letters, in het Engels of onbekend valt
#            niet uit de tellingen en de "hoogste ernst" van de samenvatting;
#        (2) rapport: een score NaN, oneindig of buiten 0..10 wordt geen "CVSS";
#            de volgende bron (AI, module) neemt het over;
#        (3) KPI-kop: geen bevindingen, enkel info, te weinig dekking, geen exploits;
#        (4) hardening-score in de DB: geen bevindingen = 100, enkel info = 100,
#            veel kritiek = 0 (nooit negatief), gesloten bevindingen tellen niet.
# WAAROM: de managementsamenvatting en de score zijn het eerste wat een klant leest.
# =============================================================================
import math
import os
import re
from datetime import datetime, timedelta, timezone

import pytest

from backend import kpi, rapport

NU = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("waarde, verwacht", [
    ("KRITIEK", "KRITIEK"), ("hoog", "HOOG"), (" Middel ", "MIDDEL"), ("Critical", "KRITIEK"),
    ("high", "HOOG"), ("medium", "MIDDEL"), ("low", "LAAG"), ("info", "INFO"),
    ("ONBEKEND", "INFO"), ("", "INFO"), (None, "INFO"),
])
def test_ernst_genormaliseerd(waarde, verwacht):
    assert rapport._ernst(waarde) == verwacht


@pytest.mark.parametrize("b, verwacht", [
    ({"cvss_score": float("nan"), "ai_score": 7.5}, (7.5, None, "AI")),
    ({"cvss_score": "inf", "default_score": 5}, (5.0, None, "module")),
    ({"cvss_score": 85, "ai_score": "NaN", "default_score": 4.3}, (4.3, None, "module")),
    ({"cvss_score": "9.8", "cvss_vector": "CVSS:3.1/AV:N"}, (9.8, "CVSS:3.1/AV:N", "CVSS v3.1")),
    ({"cvss_score": -1}, (None, None, "—")),
])
def test_cvss_enkel_eindig_op_schaal(b, verwacht):
    assert rapport._cvss(b, "HOOG") == verwacht


def _context(bevindingen):
    o = rapport.normaliseer_opdracht({"id": 5, "naam": "p9"})
    return rapport.bouw_context(o, {"doelen": [], "bevindingen": bevindingen, "fixes": [],
                                    "hertests": [], "stats": {}}, "nl", NU)


def test_kleine_letters_tellen_mee_in_samenvatting():
    ctx = _context([{"id": "F-p9-1", "title": "Redis open", "severity": "hoog", "status": "Bevestigd",
                     "cvss_score": float("nan")}])
    hoog = next(t for t in ctx["telling"] if t["ernst"] == "HOOG")
    assert hoog["open"] == 1 and ctx["hoogste"] == "HOOG"
    item = ctx["bevindingen"][0]
    assert item["ernst"] == "HOOG" and (item["cvss"] is None or not math.isnan(item["cvss"]))
    html = rapport.render_html(ctx)
    assert not re.search(r"\bnan\b", html, re.I)


def test_rapport_zonder_bevindingen():
    ctx = _context([])
    assert ctx["hoogste"] == "GEEN" and all(t["open"] == 0 for t in ctx["telling"])


# ---------------------------------------------------------------- KPI-kop
def _kpi(open_f=(), scores=(), dekking=None, noemer=None, totaal=10, in_lijst=None):
    return kpi.bereken(list(open_f), [], list(scores), dekking or {}, noemer or {}, totaal, [],
                       in_lijst if in_lijst is not None else {1, 2}, nu=NU)


def test_kpi_leeg():
    k = _kpi()
    assert (k["kritiek"], k["hoog"], k["nieuw_week"], k["gem_score"], k["score_doelen"]) == (0, 0, 0, None, 0)


def test_kpi_enkel_info_en_zonder_ernst():
    k = _kpi([{"severity": "INFO", "created_at": NU}, {"severity": None, "created_at": None}])
    assert k["kritiek"] == 0 and k["hoog"] == 0 and k["nieuw_week"] == 1


def test_kpi_score_enkel_met_genoeg_dekking():
    scores = [{"target_id": 1, "score": 40}, {"target_id": 2, "score": 100}]
    # doel 2 is amper getest (1 van 10): telt niet mee en krikt het gemiddelde niet op
    k = _kpi(scores=scores, dekking={1: 5, 2: 1})
    assert k["gem_score"] == 40 and k["score_doelen"] == 1
    # geen exploits in de catalogus: geen score, geen deling door nul
    assert _kpi(scores=scores, dekking={1: 5, 2: 5}, totaal=0)["gem_score"] is None


def test_kpi_nieuw_week_grens():
    k = _kpi([{"severity": "HOOG", "created_at": NU - timedelta(days=7)},
              {"severity": "HOOG", "created_at": NU - timedelta(days=7, seconds=1)}])
    assert k["hoog"] == 2 and k["nieuw_week"] == 1


# ---------------------------------------------------------------- DB-view
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.183"


@db_nodig
def test_hardening_score_randen():
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope) VALUES (%s, 'p9', TRUE) "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'p9', in_scope = TRUE RETURNING id",
                     (IP,))["id"]
    db.execute("DELETE FROM finding_events WHERE finding_id LIKE 'F-p9-%%'")
    db.execute("DELETE FROM findings WHERE id LIKE 'F-p9-%%'")

    def score():
        return db.query("SELECT score, open_findings FROM v_hardening_score WHERE target_id = %s",
                        (tid,))[0]

    assert score() == {"score": 100, "open_findings": 0}

    def f(fid, sev, status="Bevestigd", port=0):
        db.execute("INSERT INTO findings (id, target_id, host, port, title, severity, status) "
                   "VALUES (%s, %s, %s, %s, %s, %s, %s)", (fid, tid, IP, port, fid, sev, status))

    f("F-p9-i", "INFO")
    assert score()["score"] == 100
    for n in range(4):
        f(f"F-p9-k{n}", "KRITIEK", port=n + 1)
    assert score()["score"] == 0          # 4 x 40 = 160 aftrek: nooit onder 0
    db.execute("UPDATE findings SET status = 'Opgelost' WHERE id LIKE 'F-p9-k%%'")
    assert score()["score"] == 100        # gesloten bevindingen tellen niet
