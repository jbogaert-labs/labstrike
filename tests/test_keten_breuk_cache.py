# =============================================================================
# tests/test_keten_breuk_cache.py  -  Ketencache na een breuk (backlog T7)
# =============================================================================
# WAT:   de logboekpagina onthoudt sinds S3 haar laatste volledige controle. Vindt
#        een ANDERE controle (/logboek/verifieer, rapport, archief, of een anker dat
#        niet meer klopt) een breuk, dan vergeet de pagina die stand meteen: haar
#        volgende lading controleert weer volledig en toont de breuk.
# WAAROM: anders toonde /logboek tot 10 minuten lang "keten in orde" terwijl
#        /logboek/verifieer al een breuk meldde.
# =============================================================================
import pytest

from backend import actielog
from tests.test_actielog_randen import _keten, _rij


@pytest.fixture
def keten(monkeypatch):
    rijen = _keten(3)

    def query(sql, params):
        if sql.startswith("SELECT hash FROM action_log WHERE id"):
            return [{"hash": r["hash"]} for r in rijen if r["id"] == params[0]]
        na, limiet = params
        return [r for r in rijen if r["id"] > na][:limiet]
    monkeypatch.setattr(actielog.db, "query", query)
    monkeypatch.setattr(actielog, "_keten_cache", {})
    return rijen


def _geknoeid(rijen):
    """Rij 2 inhoudelijk gewijzigd (hash klopt niet meer), koprij 3 ongewijzigd."""
    rijen[1] = {**rijen[1], "resultaat": "geknoeid"}


def test_verifieer_route_wist_de_paginastand(keten):
    assert actielog.keten_voor_pagina(nu=1000.0)["ok"]
    _geknoeid(keten)
    # Zonder T7 zou de pagina nu nog 10 min "ok" geven (koprij ongewijzigd, geen nieuwe rijen).
    assert actielog.verifieer_keten()["ok"] is False        # bv. /logboek/verifieer
    assert actielog._keten_cache == {}
    r = actielog.keten_voor_pagina(nu=1001.0)
    assert r["ok"] is False and r["breuk_id"] == 2


def test_fout_anker_wist_ook(keten):
    actielog.keten_voor_pagina(nu=1000.0)
    assert actielog.verifieer_keten(anker=(3, "f" * 64))["ok"] is False
    assert actielog._keten_cache == {}


def test_db_fout_wist_ook(keten, monkeypatch):
    actielog.keten_voor_pagina(nu=1000.0)

    def kapot(*a, **k):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(actielog.db, "query", kapot)
    assert actielog.verifieer_keten()["ok"] is False and actielog._keten_cache == {}


def test_geslaagde_controle_laat_stand_staan(keten):
    actielog.keten_voor_pagina(nu=1000.0)
    stand = dict(actielog._keten_cache)
    assert actielog.verifieer_keten()["ok"] is True
    assert actielog._keten_cache == stand


def test_zonder_t7_zou_de_pagina_ok_zeggen(keten, monkeypatch):
    """Controle op de test zelf: enkel de pagina, zonder andere controle, ziet de
    knoeierij in een oude rij pas na KETEN_VOLLEDIG_S (bewuste afweging uit S3)."""
    actielog.keten_voor_pagina(nu=1000.0)
    _geknoeid(keten)
    assert actielog.keten_voor_pagina(nu=1001.0)["ok"] is True
    assert actielog.keten_voor_pagina(nu=1000.0 + actielog.KETEN_VOLLEDIG_S)["ok"] is False


def test_nieuwe_rij_erbij_blijft_incrementeel(keten):
    actielog.keten_voor_pagina(nu=1000.0)
    keten.append(_rij(4, keten[-1]["hash"]))
    r = actielog.keten_voor_pagina(nu=1001.0)
    assert r["ok"] and r["aantal"] == 4 and r["volledig_om"] == 1000.0
