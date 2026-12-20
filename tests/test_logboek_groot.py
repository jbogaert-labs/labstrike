# =============================================================================
# tests/test_logboek_groot.py  -  Logboek met veel regels (backlog S3)
# =============================================================================
# WAT:   (1) de logboekpagina controleert de hash-keten volledig hooguit om de
#            KETEN_VOLLEDIG_S seconden; daartussen enkel de nieuwe rijen;
#        (2) is de onthouden koprij weg of gewijzigd, of is de tijd om, dan
#            opnieuw volledig;
#        (3) de voorvoegsel-filters op actie/actor hebben een index.
# WAAROM: bij 100.000 regels kostte elke paginalading 0,75 s ketencontrole, bij
#        een miljoen ~7 s. Een zeldzaam voorvoegsel in de filter was een volledige
#        tabelscan. Gemeten op 100.000 regels: zie de PR.
# =============================================================================
import os

import pytest

from backend import actielog
from tests.test_actielog_randen import _keten, _rij

# Geen echte DB voor de ketentests: de gedeelde test-DB bevat bewust geknoeide
# rijen (test_actielog), dus een "intacte keten" kan je daar niet verwachten.
DB = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")


@pytest.fixture
def keten(monkeypatch):
    """In-memory keten + spion op verifieer_keten (volledig of 'vanaf')."""
    rijen = _keten(3)

    def query(sql, params):
        if sql.startswith("SELECT hash FROM action_log WHERE id"):
            return [{"hash": r["hash"]} for r in rijen if r["id"] == params[0]]
        na, limiet = params
        return [r for r in rijen if r["id"] > na][:limiet]
    monkeypatch.setattr(actielog.db, "query", query)
    echt = actielog.verifieer_keten
    oproepen = []

    def v(*a, **k):
        oproepen.append("vanaf" if k.get("vanaf") else "volledig")
        return echt(*a, **k)
    monkeypatch.setattr(actielog, "verifieer_keten", v)
    monkeypatch.setattr(actielog, "_keten_cache", {})
    return rijen, oproepen


def _erbij(rijen):
    rijen.append(_rij(len(rijen) + 1, rijen[-1]["hash"]))


def test_tussendoor_enkel_nieuwe_rijen(keten):
    rijen, spion = keten
    r1 = actielog.keten_voor_pagina(nu=1000.0)
    assert r1["ok"] and r1["aantal"] == 3 and spion == ["volledig"]
    _erbij(rijen)
    r2 = actielog.keten_voor_pagina(nu=1100.0)
    assert r2["ok"] and spion == ["volledig", "vanaf"]
    assert r2["aantal"] == 4 and r2["laatste_id"] == 4 and r2["laatste_hash"] == rijen[-1]["hash"]
    assert r2["volledig_om"] == 1000.0


def test_breuk_in_nieuwe_rij_valt_op(keten):
    rijen, spion = keten
    actielog.keten_voor_pagina(nu=1000.0)
    rijen.append(_rij(4, "0" * 64))  # wijst niet naar rij 3
    r = actielog.keten_voor_pagina(nu=1001.0)
    assert not r["ok"] and r["breuk_id"] == 4 and actielog._keten_cache == {}


def test_na_de_tijd_weer_volledig(keten):
    _, spion = keten
    actielog.keten_voor_pagina(nu=1000.0)
    actielog.keten_voor_pagina(nu=1000.0 + actielog.KETEN_VOLLEDIG_S)
    assert spion == ["volledig", "volledig"]
    # Klok terug (bv. NTP) telt ook als "te oud".
    actielog.keten_voor_pagina(nu=500.0)
    assert spion[-1] == "volledig"


def test_koprij_gewijzigd_of_weg_geeft_volledig(keten):
    rijen, spion = keten
    actielog.keten_voor_pagina(nu=1000.0)
    rijen[2] = _rij(3, rijen[1]["hash"], resultaat="herschreven")  # zelfde id, andere hash
    r = actielog.keten_voor_pagina(nu=1001.0)
    assert spion == ["volledig", "volledig"] and r["ok"]  # herschreven kop past nog in de keten
    del rijen[2]  # kop weggeknipt
    actielog.keten_voor_pagina(nu=1002.0)
    assert spion[-1] == "volledig"


def test_breuk_wordt_niet_onthouden(monkeypatch, keten):
    _, spion = keten
    monkeypatch.setattr(actielog, "reken_hash", lambda r: "x")  # alles lijkt gewijzigd
    r = actielog.keten_voor_pagina(nu=1000.0)
    assert not r["ok"] and actielog._keten_cache == {}
    actielog.keten_voor_pagina(nu=1001.0)
    assert spion == ["volledig", "volledig"]


@DB
def test_filter_indexen_bestaan():
    from backend import db
    rijen = db.query("SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'action_log'")
    defs = {r["indexname"]: r["indexdef"] for r in rijen}
    for naam, kolom in (("idx_action_log_actie", "actie"), ("idx_action_log_actor", "actor")):
        assert naam in defs and f"{kolom} text_pattern_ops" in defs[naam], defs
