# =============================================================================
# tests/test_proxmox_pad.py  -  Padstukken naar Proxmox + /proxmox/test, /ik (H10)
# =============================================================================
# WAT:   (1) een ongeldige node, vm_id of snapshotnaam bereikt Proxmox nooit: geen
#            request, geen logregel, wel een ProxmoxError (= aanval geblokkeerd);
#            geldige vormen (I9, pve-02.lan, preattack-20261130-120000) gaan door;
#        (2) /proxmox/test: een node uit de URL zoals '../access/acl' geeft ok=false
#            zonder request; een geldige node geeft versie + VM-lijst; de token
#            staat nooit in het antwoord;
#        (3) /ik en "sessies intrekken" met login uit: pagina laadt, intrekken doet
#            niets ('nvt').
# WAAROM: node en vm_id gaan als f-string in het API-pad. Een node uit de URL of
#        uit een CF-sync als '../access/acl' zou met de token van de orchestrator
#        een ander API-pad raken dan bedoeld.
# =============================================================================
import httpx
import pytest

from backend import actielog, proxmox
from backend.config import config

GEHEIM = "pve-geheim-token-h10"


@pytest.fixture
def px(tmp_path, monkeypatch):
    tok = tmp_path / "proxmox_token"
    tok.write_text(GEHEIM + "\n")
    monkeypatch.setattr(config, "PROXMOX_TOKEN_SECRET_FILE", str(tok))
    monkeypatch.setattr(config, "PROXMOX_TOKEN_ID", "orch@pve!snap")
    monkeypatch.setattr(config, "PROXMOX_HOST", "pve.test")
    monkeypatch.setattr(proxmox, "_token_cache", None, raising=False)
    monkeypatch.setattr(proxmox.time, "sleep", lambda s: None)
    monkeypatch.setattr(proxmox, "_doel_voor_vm", lambda n, v: (None, None))
    paden = []

    def nep(req):
        paden.append(req.url.path)
        if req.url.path.endswith("/version"):
            return httpx.Response(200, json={"data": {"version": "8.3.1"}})
        if req.url.path.endswith("/nodes"):
            return httpx.Response(200, json={"data": [{"node": "I9"}]})
        if req.url.path.endswith("/status"):
            return httpx.Response(200, json={"data": {"status": "stopped", "exitstatus": "OK"}})
        if req.method == "GET":
            return httpx.Response(200, json={"data": [{"vmid": 101, "name": "kloon", "status": "running"}]})
        return httpx.Response(200, json={"data": "UPID:I9:000A1B2C:0F3D2E1A:6745F0A1:vzrollback:9103:root@pam!orch:"})
    monkeypatch.setattr(proxmox, "_client", lambda: httpx.Client(
        base_url=proxmox._base_url(), headers=proxmox._auth_header(),
        transport=httpx.MockTransport(nep), trust_env=False))
    log = []
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **k: log.append(actie) or len(log))
    return paden, log


# ---------------------------------------------------------------- (1) padstukken
@pytest.mark.parametrize("node", ["../access/acl", "I9/qemu/101/status/stop?", "", ".", "-x", "a b", None])
def test_ongeldige_node_bereikt_proxmox_nooit(px, node):
    paden, log = px
    with pytest.raises(proxmox.ProxmoxError, match="ongeldige Proxmox-node"):
        proxmox.list_vms(node)
    with pytest.raises(proxmox.ProxmoxError):
        proxmox.create_snapshot(node, 101, "qemu", "preattack-x")
    assert paden == [] and log == []


@pytest.mark.parametrize("vm_id, snap", [
    (0, "preattack-x"), (-5, "preattack-x"), ("101", "preattack-x"), (True, "preattack-x"),
    (101, "../../status/stop"), (101, "preattack x"), (101, "1abc"), (101, "a" * 41),
])
def test_ongeldig_vm_id_of_snapshotnaam(px, vm_id, snap):
    paden, log = px
    for fn in (proxmox.rollback_snapshot, proxmox.delete_snapshot):
        with pytest.raises(proxmox.ProxmoxError, match="ongeldig"):
            fn("I9", vm_id, "lxc", snap)
    assert paden == [] and log == []


def test_geldige_vormen_gaan_door(px):
    paden, log = px
    assert proxmox.list_vms("pve-02.lan")[0]["vmid"] == 101
    proxmox.create_snapshot("I9", 9103, "qemu", "preattack-20261130-120000")
    proxmox.start_vm("I9", 9103, "lxc")
    assert "/api2/json/nodes/I9/qemu/9103/snapshot" in paden
    assert log[:2] == ["proxmox.snapshot.start", "proxmox.snapshot.einde"]


# ---------------------------------------------------------------- (2) /proxmox/test
@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


def test_proxmox_test_route(px, c):
    paden, _ = px
    r = c.get("/proxmox/test", params={"node": "../access/acl"})
    assert r.json()["ok"] is False and "ongeldige Proxmox-node" in r.json()["fout"]
    assert all("access" not in p for p in paden)
    assert c.get("/proxmox/test", params={"node": "pve-elders"}).json()["fout"] == "onbekende Proxmox-node"
    r = c.get("/proxmox/test", params={"node": "I9"}).json()
    assert r["ok"] and r["proxmox_versie"]["version"] == "8.3.1"
    assert {"vmid": 101, "naam": "kloon", "type": "qemu", "status": "running"} in r["vms"]
    assert GEHEIM not in str(r)


# ---------------------------------------------------------------- (3) /ik
def test_ik_en_intrekken_zonder_login(c):
    assert c.get("/ik").status_code == 200
    r = c.post("/auth/sessies-intrekken")
    assert r.status_code == 303 and r.headers["location"] == "/ik?ingetrokken=nvt"
