# =============================================================================
# tests/test_cfpatch_foutpaden.py  -  CF-patchstatus en herstelvoorstel (N7)
# =============================================================================
# WAT:   (1) een CF-status met een ontkenning ('unfixed', 'not_patched',
#            'fix_failed', 'niet opgelost', …) telt nooit als gefixt;
#        (2) CF geeft een lijst of tekst i.p.v. een object: een ClusterForgeError
#            (geen TypeError), en normaliseer_cf_status() crasht niet;
#        (3) CF weg (HTTP-fout, timeout): de hertest-lezing geeft ok=false;
#        (4) koppel() met een lege lijst, kapotte JSON of een vreemd type;
#        (5) herstelvoorstel zonder CVE, met lege CVE-gegevens en een onbekende taal.
# WAAROM: 'unfixed' bevat 'fixed': de doelpagina toonde zo "CF: gefixt" naast een
#        bevinding die CF juist NIET fixte. En een lijst als antwoord liet de
#        hertest crashen (enkel ClusterForgeError werd opgevangen).
# =============================================================================
import httpx
import pytest

from backend import cfpatch, clusterforge, hertest, herstel
from backend.config import config


@pytest.mark.parametrize("status", ["unfixed", "not fixed", "NOT_PATCHED", "unresolved",
                                    "fix_failed", "niet opgelost", "nog niet gefixt",
                                    "pending fix", "partially fixed", "reopened", "nonfixed"])
def test_ontkenning_telt_niet_als_gefixt(status):
    n = clusterforge.normaliseer_cf_status(
        {"ok": True, "items": [{"host": "10.0.250.174", "port": 22, "status": status}]})
    assert n["ok"] and n["aantal_gefixt"] == 0 and n["gefixt"] == []


@pytest.mark.parametrize("status", ["fixed", "Patched", "resolved", "remediated", "done",
                                    "gefixt", "opgelost", "auto-fixed", "fixed_by_cf"])
def test_echte_fix_telt_wel(status):
    n = clusterforge.normaliseer_cf_status({"ok": True, "fixed": [{"ip": "x", "status": status}]})
    assert n["aantal_gefixt"] == 1


@pytest.mark.parametrize("ruw", [None, {}, [], ["fixed"], "fixed", 7,
                                 {"ok": False}, {"ok": False, "fout": "CF weg"},
                                 {"ok": True}, {"ok": True, "items": "fixed"},
                                 {"ok": True, "items": [None, 3, "x"]}])
def test_normaliseer_rare_antwoorden(ruw):
    n = clusterforge.normaliseer_cf_status(ruw)
    assert set(n) == {"ok", "status", "aantal_gefixt", "gefixt"}
    assert n["gefixt"] == [] and n["aantal_gefixt"] == 0


@pytest.fixture
def cf(monkeypatch, tmp_path):
    tok = tmp_path / "tok"
    tok.write_text("cfi_test\n")
    monkeypatch.setattr(config, "CLUSTERFORGE_RUN_STATUS_URL", "https://cf.test/api/import/v1/runs/{id}")
    monkeypatch.setattr(config, "CLUSTERFORGE_TOKEN_FILE", str(tok), raising=False)
    monkeypatch.setattr(clusterforge, "_auth_headers", lambda: {"Authorization": "Bearer x"})

    def zet(antwoord):
        echt = httpx.Client

        def nep(*a, **k):
            k.pop("transport", None)
            return echt(*a, transport=httpx.MockTransport(antwoord), **k)
        monkeypatch.setattr(clusterforge.httpx, "Client", nep)
    return zet


@pytest.mark.parametrize("antwoord", [
    lambda r: httpx.Response(200, json=[{"status": "fixed"}]),
    lambda r: httpx.Response(200, json="fixed"),
    lambda r: httpx.Response(200, json=7),
    lambda r: httpx.Response(200, text="<html>proxy</html>"),
    lambda r: httpx.Response(502, text="weg"),
])
def test_run_status_geen_object_is_cf_fout(cf, antwoord):
    cf(antwoord)
    with pytest.raises(clusterforge.ClusterForgeError):
        clusterforge.run_status(42)


def test_cf_weg_in_hertest(cf, monkeypatch):
    def weg(r):
        raise httpx.ConnectTimeout("timeout")
    cf(weg)
    monkeypatch.setattr(hertest.db, "query", lambda sql, p=(): [{"cf_run_id": 42}])
    ruw = hertest.lees_cf_patchstatus(1)
    assert ruw["ok"] is False and "mislukt" in ruw["fout"]
    assert clusterforge.normaliseer_cf_status(ruw)["ok"] is False
    cf(lambda r: httpx.Response(200, json=[]))                    # lijst: ook geen crash
    assert hertest.lees_cf_patchstatus(1)["ok"] is False


@pytest.mark.parametrize("stand", [None, {}, {"ok": False, "gefixt": [{"port": 22}]},
                                   {"ok": True, "gefixt": []}, {"ok": True, "gefixt": "{kapot"},
                                   {"ok": True, "gefixt": "{}"}, {"ok": True, "gefixt": 5},
                                   {"ok": True, "gefixt": [None, "x", {"host": "a"}]}])
def test_koppel_rare_standen(stand):
    per, los = cfpatch.koppel([{"id": "F-1", "host": "10.0.250.174", "port": 22,
                                "title": "SSH"}], stand)
    assert per == {}
    assert los in ([], [{"host": "a"}])


def test_haal_op_zonder_cf_run_en_met_vreemde_door(monkeypatch):
    monkeypatch.setattr(cfpatch.db, "query", lambda sql, p=(): [])
    r = cfpatch.haal_op(1)
    assert r["ok"] is False and r["bewaard"] is False
    opgeslagen = []
    monkeypatch.setattr(cfpatch.db, "query", lambda sql, p=(): [{"cf_run_id": 9}])
    monkeypatch.setattr(cfpatch.db, "execute", lambda sql, p=(): opgeslagen.append(p) or {"id": 1})
    r = cfpatch.haal_op(1, door=None, ruw=["geen object"])
    assert r["ok"] is False and r["bewaard"] and opgeslagen[0][-1] == "?"


@pytest.mark.parametrize("cve", [None, {}, {"aantal": 0}, {"aantal": 2, "max_cvss": None, "top": []},
                                 {"aantal": 1, "max_cvss": 9.8, "kev": 1, "top": [{"id": "CVE-2026-1"}]}])
@pytest.mark.parametrize("taal", ["nl", "en", "fr", None])
def test_herstelvoorstel_randen(cve, taal):
    v = herstel.voorstel({"exploit_id": "EXP-onbekend", "categorie": None, "severity": None}, cve, taal)
    assert v["prioriteit"] in ("nu", "week", "gepland") and v["tekst"].strip()
    assert v["prioriteit_label"] in ("Nu", "Deze week", "Gepland", "Now", "This week", "Planned")
