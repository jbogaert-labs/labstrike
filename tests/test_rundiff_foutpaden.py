# =============================================================================
# tests/test_rundiff_foutpaden.py  -  Run-vergelijking: foutpaden (backlog N5)
# =============================================================================
# WAT:   (1) een vorige run zonder bevindingen: alles is 'nieuw', niets 'weg';
#        (2) een fout in de ntfy-melding die geen NtfyError is (bv. een kapotte
#            NTFY_URL) ontsnapt niet meer uit gebundeld() en niet uit verwerk_run;
#            de run_diffs-rij krijgt enkel het type fout, nooit de URL/het topic;
#        (3) een fout van de cyclus zelf wordt niet verborgen door de melding;
#        (4) een DB-fout bij het markeren is niet-fataal; een dubbele diff-rij
#            (ON CONFLICT) wordt niet nog eens gemeld (R6); vreemde severity's.
# WAAROM: de melding is puur informatief. Vroeger gaf een kapotte NTFY_URL een 500
#        op de hertest (de runs waren al gedaan) en verborg ze een cyclusfout.
# =============================================================================
import httpx
import pytest

from backend import ntfy, rundiff
from backend.config import config

GEHEIM_TOPIC = "klant-geheim-topic-n5"


def f(fid, sev="MIDDEL"):
    return {"id": fid, "severity": sev, "title": "t", "port": 22, "proto": "tcp"}


@pytest.fixture
def db(monkeypatch):
    calls = []

    def execute(sql, p=()):
        calls.append((sql, p))
        return {"id": 77} if "INSERT" in sql else None
    monkeypatch.setattr(rundiff.db, "execute", execute)
    monkeypatch.setattr(rundiff.db, "query", lambda sql, p=(): [])
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    monkeypatch.setattr(ntfy, "enabled", lambda: True)
    return calls


def _markering(calls):
    return [p for sql, p in calls if sql.startswith("UPDATE run_diffs")]


def test_vorige_run_zonder_bevindingen():
    v = rundiff.bereken({}, [f("F-1", "HOOG"), f("F-2", "info")], [])
    assert [i["id"] for i in v["nieuw"]] == ["F-1", "F-2"] and not v["weg"] and not v["erger"]
    assert rundiff.is_leeg(rundiff.bereken({}, [], []))


def test_vreemde_severity_en_status():
    voor = {"F-1": {"status": None, "severity": None}, "F-2": {"status": "?", "severity": "raar"}}
    v = rundiff.bereken(voor, [f("F-1", "kritiek"), f("F-2", None)], [])
    assert [i["id"] for i in v["erger"]] == ["F-1"] and v["erger"][0]["was"] == "INFO"
    assert rundiff.filter_min_severity(v, None)["erger"] == v["erger"]
    assert rundiff.filter_min_severity(v, "onzin")["erger"] == v["erger"]


@pytest.mark.parametrize("fout", [httpx.InvalidURL(f"https://ntfy/{GEHEIM_TOPIC}"),
                                  ValueError(GEHEIM_TOPIC), KeyError(GEHEIM_TOPIC)])
def test_vreemde_ntfy_fout_is_niet_fataal(db, monkeypatch, fout):
    def boem(*a, **k):
        raise fout
    monkeypatch.setattr(ntfy, "verstuur", boem)
    # zonder bundel (handmatige run)
    rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172"}, 5, {}, [f("F-1")], [])
    # met bundel (cyclus/hertest): het with-blok mag niet ontploffen
    with rundiff.gebundeld():
        rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172"}, 6, {}, [f("F-2")], [])
    m = _markering(db)
    assert len(m) == 2 and all(p[0] is False for p in m)
    assert all(GEHEIM_TOPIC not in p[1] and type(fout).__name__ in p[1] for p in m)


def test_cyclusfout_blijft_zichtbaar(db, monkeypatch):
    monkeypatch.setattr(ntfy, "verstuur", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    with pytest.raises(ZeroDivisionError):
        with rundiff.gebundeld():
            rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172"}, 7, {}, [f("F-1")], [])
            1 / 0
    assert rundiff._lokaal.bundel is None          # bundel netjes afgesloten


def test_fout_in_opmaak_is_niet_fataal(db, monkeypatch):
    from backend import meldproblemen
    # Fout in de opmaak (binnen het register) én in het register zelf: allebei
    # niet-fataal, de run_diffs-rij krijgt enkel het type fout.
    monkeypatch.setattr(meldproblemen, "tekst_bevindingen", lambda doel: lambda *a: 1 / 0)
    with rundiff.gebundeld():
        rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172"}, 8, {}, [f("F-1")], [])
    assert rundiff._lokaal.bundel is None
    assert _markering(db)[-1][:2] == (False, "meldproblemen-fout (ZeroDivisionError)")
    monkeypatch.setattr(meldproblemen, "bevindingen_bijwerken", lambda *a, **k: 1 / 0)
    rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172"}, 9, {}, [f("F-2")], [])
    assert _markering(db)[-1][:2] == (False, "ntfy-fout (ZeroDivisionError)")


def test_markeren_db_fout_niet_fataal(db, monkeypatch):
    def execute(sql, p=()):
        if sql.startswith("UPDATE"):
            raise RuntimeError("db weg")
        return {"id": 9}
    monkeypatch.setattr(rundiff.db, "execute", execute)
    monkeypatch.setattr(ntfy, "verstuur", lambda *a, **k: {"ok": True})
    rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172"}, 9, {}, [f("F-1")], [])


def test_dubbele_diff_rij_geeft_geen_tweede_melding(db, monkeypatch):
    # R6: bestaat de rij voor deze run al (ON CONFLICT: geen rij terug), dan is er
    # al gemeld. Vroeger kwam er een tweede melding zonder id.
    verstuurd = []
    monkeypatch.setattr(rundiff.db, "execute",
                        lambda sql, p=(): db.append((sql, p)) or None)  # ON CONFLICT: geen rij
    monkeypatch.setattr(ntfy, "verstuur", lambda t, x, **k: verstuurd.append(t))
    v = rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172", "hostname": "kloon"}, 10, {}, [f("F-1")], [])
    assert verstuurd == [] and [i["id"] for i in v["nieuw"]] == ["F-1"]
    assert _markering(db) == []


def test_weg_uit_db_met_opgeloste_ids(db, monkeypatch):
    monkeypatch.setattr(rundiff.db, "query", lambda sql, p=(): [f("F-oud", "HOOG")])
    monkeypatch.setattr(ntfy, "enabled", lambda: False)
    v = rundiff.verwerk_run({"id": 1, "ip": "10.0.250.172"}, 11, {}, [], ["F-oud"])
    assert [i["id"] for i in v["weg"]] == ["F-oud"]
    # Enkel 'weg' en er stond geen probleem open: niets te melden.
    assert _markering(db)[0][:2] == (False, "niets open")
