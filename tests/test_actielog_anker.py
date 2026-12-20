# =============================================================================
# tests/test_actielog_anker.py  -  Actielogboek: anker tegen afgeknipte keten (M7)
# =============================================================================
# WAT:   (1) een gewijzigde of ontbrekende rij in het MIDDEN: de controle noemt de
#            eerste foute rij (ook met gaten in de id's en kleine batches);
#        (2) nieuw: rijen aan het EINDE weghalen laat de keten intact. Met een
#            eerder bewaard anker (kop_id + kop_hash) valt dat nu op, net als een
#            herschreven keten (zelfde id, andere hash);
#        (3) de route /logboek/verifieer?kop_id=&kop_hash= (400 bij een kapot anker)
#            en het formulier op /logboek.
# WAAROM: wie het logboek wil vervalsen, haalt het liefst de laatste regels weg:
#        die keten blijft "intact". Het anker uit een rapport of de opstartlog is
#        het enige bewijs dat er meer was.
# =============================================================================
from pathlib import Path

from fastapi.testclient import TestClient

from backend import actielog, main
from backend.config import config
from tests.test_actielog_randen import _keten, _nep_query, _rij


def test_eerste_foute_rij_met_gaten_en_batches(monkeypatch):
    k = _keten(6)
    # Gat in de id's (5 ontbreekt maar 6 wijst naar 4): dat IS een verwijderde rij.
    zonder5 = [r for r in k if r["id"] != 5]
    _nep_query(monkeypatch, zonder5)
    v = actielog.verifieer_keten(batch=2)
    assert not v["ok"] and v["breuk_id"] == 6 and v["aantal"] == 4
    # Een echt gat (id 3 nooit uitgegeven, keten loopt door) is in orde.
    gat = [_rij(1, actielog.GENESIS)]
    gat.append(_rij(4, gat[0]["hash"]))
    gat.append(_rij(7, gat[1]["hash"]))
    _nep_query(monkeypatch, gat)
    assert actielog.verifieer_keten(batch=1)["ok"]
    # Twee wijzigingen: de EERSTE wordt genoemd.
    k2 = [dict(r) for r in _keten(5)]
    k2[1]["resultaat"] = "x"
    k2[3]["resultaat"] = "y"
    _nep_query(monkeypatch, k2)
    assert actielog.verifieer_keten()["breuk_id"] == 2


def test_afgeknipte_keten_valt_op_met_anker(monkeypatch):
    k = _keten(5)
    anker = (5, k[4]["hash"])
    _nep_query(monkeypatch, k)
    assert actielog.verifieer_keten(anker=anker)["ok"]
    assert actielog.verifieer_keten(anker=(3, k[2]["hash"]))["ok"]        # ouder anker ook
    _nep_query(monkeypatch, k[:3])                                       # laatste 2 weg
    assert actielog.verifieer_keten()["ok"]                              # zonder anker: niets te zien
    v = actielog.verifieer_keten(anker=anker)
    assert not v["ok"] and v["breuk_id"] == 5 and "ontbreekt" in v["reden"]


def test_herschreven_keten_valt_op_met_anker(monkeypatch):
    k = _keten(4)
    anker = (4, k[3]["hash"])
    nieuw = _keten(3) + [_rij(4, _keten(3)[2]["hash"], resultaat="herschreven")]
    _nep_query(monkeypatch, nieuw)
    assert actielog.verifieer_keten()["ok"]                              # intern consistent
    v = actielog.verifieer_keten(anker=anker)
    assert not v["ok"] and v["breuk_id"] == 4 and "herschreven" in v["reden"]


def test_lees_anker():
    h = "a" * 64
    assert actielog.lees_anker("12", h.upper()) == (12, h)
    assert actielog.lees_anker(" 12 ", f" {h} ") == (12, h)
    for kapot in (("x", h), ("12", "a" * 63), ("12", "g" * 64), ("", ""), (None, None), ("-1", h)):
        assert actielog.lees_anker(*kapot) is None


def test_route_en_formulier(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    k = _keten(3)
    _nep_query(monkeypatch, k)
    c = TestClient(main.app)
    assert c.get("/logboek/verifieer").json()["ok"] is True
    r = c.get("/logboek/verifieer", params={"kop_id": 3, "kop_hash": k[2]["hash"]})
    assert r.json()["ok"] is True
    r = c.get("/logboek/verifieer", params={"kop_id": 9, "kop_hash": k[2]["hash"]})
    assert r.json()["ok"] is False and r.json()["breuk_id"] == 9
    r = c.get("/logboek/verifieer", params={"kop_id": "drie", "kop_hash": "x"})
    assert r.status_code == 400 and r.json()["ok"] is False
    html = (Path(__file__).resolve().parents[1] / "web" / "templates" / "logboek.html").read_text()
    assert 'action="/logboek/verifieer"' in html and 'name="kop_id"' in html and 'name="kop_hash"' in html
