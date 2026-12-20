# =============================================================================
# tests/test_cf_randen.py  -  Randen van de ClusterForge-koppeling (backlog J7)
# =============================================================================
# WAT:   zonder echte CF (httpx.MockTransport via de fixture uit test_cf_client.py):
#        (1) netwerkfout, HTTP 500 en kapotte JSON geven bij upload, run-status,
#            inventaris en findings-push een ClusterForgeError, nooit een crash
#            en nooit de sleutel in de foutmelding;
#        (2) findings-push: uit, niets te pushen, sleutel onleesbaar, findings niet
#            meer in de DB, en een antwoord zonder JSON;
#        (3) CF-status en inventaris in andere vormen ('hosts', geen lijst,
#            items die geen object zijn, status die niet 'gefixt' is);
#        (4) sync: CF onbereikbaar komt in het CF-paneel; het paneel-log zelf mag
#            falen; de achtergrondlus overleeft een kapotte sync en de start is
#            idempotent met een ondergrens van 5 min.
# WAAROM: CF is een extern systeem op het LAN. Valt het weg of antwoordt het raar,
#        dan mag dat nooit een run of de app laten vallen. clusterforge.py stond
#        op 87 %.
# =============================================================================
import httpx
import pytest

from backend import clusterforge as cf
from backend.config import config
from tests.test_cf_client import LEES, TOKEN, _xml, nep  # noqa: F401 (fixture)


# De echte client, vastgelegd bij het importeren (de fixture vervangt httpx.Client).
_ECHT = httpx.Client


def _netwerk_weg(monkeypatch):
    echt = _ECHT

    def weg(req):
        raise httpx.ConnectError("verbinding geweigerd")
    monkeypatch.setattr(cf.httpx, "Client",
                        lambda **kw: echt(transport=httpx.MockTransport(weg), trust_env=False, **kw))


# ---------------------------------------------------------------- (1) fouten
def test_netwerk_weg_overal_cf_fout(nep, monkeypatch):  # noqa: F811
    _, d = nep
    (d / "cfa").write_text(LEES)
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_TOKEN_FILE", str(d / "cfa"))
    monkeypatch.setattr(cf.db, "query", lambda sql, p=(): [
        {"id": "F-1", "host": "10.0.250.160", "port": 80, "proto": "tcp", "service": None,
         "severity": "HOOG", "title": "t", "status": "open", "refs": None, "ai_score": None}])
    _netwerk_weg(monkeypatch)
    for aanroep in (lambda: cf.upload_nmap_xml([_xml(d)]), lambda: cf.run_status(5),
                    cf.haal_inventory, lambda: cf.push_findings({}, ["F-1"])):
        with pytest.raises(cf.ClusterForgeError) as e:
            aanroep()
        assert "mislukt" in str(e.value)
        assert TOKEN not in str(e.value) and LEES not in str(e.value)


def test_run_status_500_en_kapotte_json(nep):  # noqa: F811
    n, _ = nep
    n.antwoord["/api/import/v1/runs/9"] = (500, {})
    with pytest.raises(cf.ClusterForgeError, match="HTTP 500"):
        cf.run_status(9)
    n.antwoord["/api/import/v1/runs/9"] = (200, "geen json")
    with pytest.raises(cf.ClusterForgeError, match="mislukt"):
        cf.run_status(9)


# ---------------------------------------------------------------- (2) findings-push
def test_findings_push_randen(nep, monkeypatch):  # noqa: F811
    n, d = nep
    assert cf.push_findings({}, [])["reden"] == "geen findings om te pushen"
    monkeypatch.setattr(cf.db, "query", lambda sql, p=(): [])
    assert cf.push_findings({}, ["F-weg"])["reden"] == "findings niet (meer) in DB"

    rij = {"id": "F-1", "host": "10.0.250.160", "port": 80, "proto": "tcp", "service": None,
           "severity": "HOOG", "title": "t", "status": "open", "refs": "CVE-2024-1", "ai_score": None}
    monkeypatch.setattr(cf.db, "query", lambda sql, p=(): [rij])
    n.antwoord["/api/import/v1/findings"] = (202, "aanvaard")       # geen JSON: geen crash
    res = cf.push_findings({"cf_node_id": "  "}, ["F-1"], xml_pad=str(d / "bestaat-niet.xml"))
    assert res["ok"] and res["run_id"] is None and res["status"] == 202
    n.antwoord["/api/import/v1/findings"] = (500, {})
    with pytest.raises(cf.ClusterForgeError, match="HTTP 500"):
        cf.push_findings({}, ["F-1"])

    monkeypatch.setattr(config, "CLUSTERFORGE_TOKEN_FILE", str(d / "weg"))
    with pytest.raises(cf.ClusterForgeError, match="niet leesbaar"):
        cf.push_findings({}, ["F-1"])
    monkeypatch.setattr(config, "CLUSTERFORGE_FINDINGS_URL", "")
    assert cf.push_findings({}, ["F-1"])["ok"] is False


# ---------------------------------------------------------------- (3) vormen
def test_cf_status_slaat_rommel_en_niet_gefixt_over():
    s = cf.normaliseer_cf_status({"ok": True, "items": [
        "geen object", {"host": "a", "status": "open"}, {"ip": "b", "state": "Patched", "poort": 22}]})
    assert s["aantal_gefixt"] == 1 and s["gefixt"][0]["host"] == "b"
    assert cf.normaliseer_cf_status({"ok": False, "fout": "x"})["status"] == "x"


def test_inventaris_onder_andere_sleutel_of_geen_lijst():
    assert cf._nodelijst({"hosts": [{"ip": "1"}]}) == [{"ip": "1"}]
    assert cf._nodelijst({"nodes": "geen lijst"}) == []
    assert cf._nodelijst(None) == []
    assert cf.normaliseer_inventory({"nodes": {"kapot": 1}}) == []


def test_leestoken_onleesbaar(nep, monkeypatch):  # noqa: F811
    def stuk():
        raise OSError("permission denied")
    monkeypatch.setattr(cf, "_inventory_auth_headers", stuk)
    with pytest.raises(cf.ClusterForgeError, match="leestoken niet leesbaar"):
        cf.haal_inventory()


# ---------------------------------------------------------------- (4) sync
def test_sync_cf_weg_komt_in_paneel(nep, monkeypatch):  # noqa: F811
    _, d = nep
    (d / "cfa").write_text(LEES)
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_TOKEN_FILE", str(d / "cfa"))
    paneel = []
    monkeypatch.setattr(cf, "log_sync", lambda soort, ok, sam="", **k: paneel.append((soort, ok, sam)))
    _netwerk_weg(monkeypatch)
    res = cf.sync_targets_vanuit_cf()
    assert res["ok"] is False and "mislukt" in res["fout"]
    assert paneel and paneel[0][:2] == ("inventaris", False)


def test_paneel_log_mag_falen(monkeypatch):
    def weg(*a, **k):
        raise RuntimeError("tabel ontbreekt")
    monkeypatch.setattr(cf.db, "execute", weg)
    from backend import actielog
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)
    cf.log_sync("inventaris", True, "x")          # geen exceptie


def test_lus_overleeft_kapotte_sync(monkeypatch):
    rondes, paneel = [], []

    def sync():
        rondes.append(1)
        raise RuntimeError("onverwacht")
    monkeypatch.setattr(cf, "sync_targets_vanuit_cf", sync)
    monkeypatch.setattr(cf, "log_sync", lambda soort, ok, sam="", **k: paneel.append(sam))
    wachten = iter([False, False, True])           # aanloop, na ronde 1, na ronde 2 -> stop
    monkeypatch.setattr(cf._sync_stop, "wait", lambda t: next(wachten))
    gezet = iter([False, False, True])
    monkeypatch.setattr(cf._sync_stop, "is_set", lambda: next(gezet))
    cf._sync_lus(5)
    assert len(rondes) == 2 and all("periodieke sync mislukt" in p for p in paneel)


def test_lus_stopt_tijdens_aanloop(monkeypatch):
    monkeypatch.setattr(cf._sync_stop, "wait", lambda t: True)
    monkeypatch.setattr(cf, "sync_targets_vanuit_cf", lambda: pytest.fail("mocht niet draaien"))
    cf._sync_lus(5)


def test_start_periodieke_sync(monkeypatch, caplog):
    gestart = []

    class NepThread:
        def __init__(self, target, args, name, daemon):
            self.args = args

        def start(self):
            gestart.append(self.args)

        def is_alive(self):
            return True
    monkeypatch.setattr(cf._threading, "Thread", NepThread)
    monkeypatch.setattr(cf, "_sync_thread", None)

    monkeypatch.setattr(config, "CF_SYNC_INTERVAL_MIN", 0)
    cf.start_periodieke_sync()
    monkeypatch.setattr(config, "CF_SYNC_INTERVAL_MIN", 2)
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_URL", "https://cf.test/nodes")
    monkeypatch.setattr(cf, "inventory_enabled", lambda: False)
    cf.start_periodieke_sync()
    assert gestart == [] and "geen sleutelbestand" in caplog.text

    monkeypatch.setattr(cf, "inventory_enabled", lambda: True)
    cf.start_periodieke_sync()
    cf.start_periodieke_sync()                      # al bezig: niet opnieuw
    assert gestart == [(5,)]                        # ondergrens 5 min
