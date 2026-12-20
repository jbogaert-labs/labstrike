# =============================================================================
# tests/test_rundiff_randen.py  -  Run-verschil met rare invoer (backlog R6)
# =============================================================================
# WAT:   (1) een ernst in kleine letters of een onbekende ernst staat genormaliseerd
#            in het verschil (HOOG of INFO), niet letterlijk;
#        (2) een bevinding die als 'Dubbel' of 'Buiten scope' stond, geeft geen
#            "erger"-melding (een mens zette die bewust weg);
#        (3) een id dat twee keer in de opgeloste lijst staat, telt één keer als weg;
#        (4) dezelfde run twee keer verwerkt: één melding.
# WAAROM: een herhaalde verwerking stuurde dezelfde ntfy-melding opnieuw, en
#        "erger" verscheen voor bevindingen die al weggezet waren.
# =============================================================================
from backend import ntfy, rundiff


def _f(fid, sev="HOOG"):
    return {"id": fid, "severity": sev, "title": "t", "port": 80, "proto": "tcp"}


def test_ernst_genormaliseerd():
    v = rundiff.bereken({}, [_f("a", "hoog"), _f("b", "raar"), _f("c", None)], [_f("d", " kritiek ")])
    assert [i["severity"] for i in v["nieuw"]] == ["HOOG", "INFO", "INFO"]
    assert v["weg"][0]["severity"] == "KRITIEK"


def test_weggezet_geeft_geen_erger():
    voor = {"a": {"status": "Dubbel", "severity": "LAAG"}, "b": {"status": "Buiten scope", "severity": "LAAG"},
            "c": {"status": "Bevestigd", "severity": "laag"}}
    v = rundiff.bereken(voor, [_f("a"), _f("b"), _f("c")], [])
    assert [i["id"] for i in v["erger"]] == ["c"] and v["erger"][0]["was"] == "LAAG" and v["nieuw"] == []


def test_dubbel_weg_telt_een_keer():
    v = rundiff.bereken({}, [], [_f("x"), _f("x"), _f("y")])
    assert [i["id"] for i in v["weg"]] == ["x", "y"]


def test_zelfde_run_twee_keer_een_melding(monkeypatch):
    rijen, verstuurd = set(), []

    def execute(sql, p=()):
        if "INSERT INTO run_diffs" in sql:
            if p[0] in rijen:
                return None
            rijen.add(p[0])
            return {"id": 1}
    monkeypatch.setattr(rundiff.db, "execute", execute)
    monkeypatch.setattr(rundiff.db, "query", lambda *a: [])
    monkeypatch.setattr(ntfy, "enabled", lambda: True)
    monkeypatch.setattr(ntfy, "verstuur", lambda t, x, **k: verstuurd.append(t))
    monkeypatch.setattr(rundiff.config, "NTFY_MIN_SEVERITY", "INFO")
    for _ in range(2):
        rundiff.verwerk_run({"id": 1, "ip": "10.0.250.186"}, 77, {}, [_f("a")], [])
    assert len(verstuurd) == 1
