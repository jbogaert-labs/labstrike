# =============================================================================
# tests/test_security_doelvertrouwen.py  -  PT-06, PT-07, PT-08 (review 21-12)
# =============================================================================
# WAT:   (PT-08) de harde nooit-aanraken-lijst lost de host van OLLAMA_URL op, bevat
#        de eigen adressen en geldt ook voor catalogusaanvallen (scope.check_in_scope);
#        (PT-07) snapshot/rollback enkel binnen PROXMOX_VMID_RANGE en enkel als de
#        gast zelf het doeladres draagt (onbepaalbaar = weigeren);
#        (PT-06) de CF-sync trekt rechten van een bestaand doel enkel in, zet
#        toekenningen en een andere vm_id in cf_voorstel, vergelijkt node_type exact
#        en stuurt de sleutel niet over http://.
# VEILIG: nep-DNS, nep-Proxmox (MockTransport), nep-DB.
# =============================================================================
import httpx
import pytest

from backend import clusterforge, proxmox, scope, webscope
from backend.config import config


# ----------------------------------------------------------------------- PT-08
@pytest.fixture
def harde(monkeypatch):
    webscope._cache.clear()
    yield monkeypatch
    webscope._cache.clear()


def test_ollama_hostnaam_wordt_opgelost(harde):
    harde.setattr(config, "OLLAMA_URL", "http://ollama.lan:11434")
    harde.setattr(webscope, "_eigen_adressen", lambda: [])
    harde.setattr(webscope.socket, "getaddrinfo",
                  lambda h, *a, **k: [(2, 1, 6, "", ("10.0.10.151", 0))] if h == "ollama.lan" else [])
    assert webscope.harde_nooit() == ["10.0.10.151/32"]
    harde.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    harde.setattr(config, "SCOPE_NEVER_TOUCH", [])
    with pytest.raises(scope.ScopeError, match="AI-server"):
        scope.check_in_scope("10.0.10.151")           # ook de catalogus-poort
    scope.check_in_scope("10.0.10.152")


def test_eigen_adressen_altijd_geblokkeerd(harde):
    harde.setattr(config, "OLLAMA_URL", "")
    harde.setattr(webscope, "_eigen_adressen", lambda: ["10.0.20.5/32"])
    harde.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    harde.setattr(config, "SCOPE_NEVER_TOUCH", [])
    with pytest.raises(scope.ScopeError):
        scope.check_in_scope("10.0.20.5")
    with pytest.raises(webscope.WebScopeError):
        webscope.controleer_host("10.0.20.5", oplosser=lambda h: ["10.0.20.5"])


def test_eigen_adressen_uit_proc(harde, monkeypatch):
    harde.setattr(config, "SCOPE_EIGEN_ADRESSEN_BLOKKEREN", True)
    adressen = webscope._eigen_adressen()
    # Op elke Linux-machine: lijst van /32 of /128, nooit loopback.
    assert all(a.endswith(("/32", "/128")) for a in adressen)
    assert "127.0.0.1/32" not in adressen
    harde.setattr(config, "SCOPE_EIGEN_ADRESSEN_BLOKKEREN", False)
    webscope._cache.clear()
    assert webscope._eigen_adressen() == []


def test_onoplosbare_ollama_host_is_leeg_niet_fout(harde):
    harde.setattr(config, "OLLAMA_URL", "http://bestaat-niet.invalid:11434")

    def weg(*a, **k):
        raise OSError("nxdomain")
    harde.setattr(webscope.socket, "getaddrinfo", weg)
    assert webscope._ai_hosts() == []


# ----------------------------------------------------------------------- PT-07
@pytest.fixture
def px(tmp_path, monkeypatch):
    tok = tmp_path / "tok"
    tok.write_text("x\n")
    monkeypatch.setattr(config, "PROXMOX_TOKEN_SECRET_FILE", str(tok))
    monkeypatch.setattr(config, "PROXMOX_TOKEN_ID", "orch@pve!snap")
    monkeypatch.setattr(config, "PROXMOX_HOST", "pve.test")
    monkeypatch.setattr(config, "PROXMOX_VMID_RANGE", "")
    monkeypatch.setattr(proxmox, "_doel_voor_vm", lambda n, v: (None, None))
    monkeypatch.setattr(proxmox.actielog, "log_actie", lambda *a, **k: 1)
    monkeypatch.setattr(proxmox.time, "sleep", lambda s: None)
    stand = {"config": {}, "agent": None, "posts": []}

    def api(req):
        pad = req.url.path
        if req.method == "POST":
            stand["posts"].append(pad)
            return httpx.Response(200, json={"data": "UPID:I9:000A1B2C:0F3D2E1A:6745F0A1:vzsnapshot:9103:root@pam!orch:"})
        if "/tasks/" in pad:
            return httpx.Response(200, json={"data": {"status": "stopped", "exitstatus": "OK"}})
        if pad.endswith("/config"):
            return httpx.Response(200, json={"data": stand["config"]})
        if pad.endswith("/agent/network-get-interfaces"):
            if stand["agent"] is None:
                return httpx.Response(500, json={"data": None})
            return httpx.Response(200, json={"data": {"result": stand["agent"]}})
        if pad.endswith("/interfaces"):
            return httpx.Response(200, json={"data": [{"name": "eth0", "inet": "10.0.250.31/24"}]})
        return httpx.Response(404)

    monkeypatch.setattr(proxmox, "_client", lambda: httpx.Client(base_url="https://pve.test:8006/api2/json",
                                                                  transport=httpx.MockTransport(api)))
    return stand


def test_snapshot_enkel_als_gast_het_doeladres_draagt(px):
    px["config"] = {"net0": "name=eth0,bridge=vmbr0,ip=10.0.250.20/24,gw=10.0.250.1"}
    with pytest.raises(proxmox.ProxmoxError, match="niet het doeladres"):
        proxmox.create_snapshot("I9", 9103, "lxc", "preattack-x", verwacht_ip="10.0.250.21")
    assert px["posts"] == []                                   # geen snapshot gemaakt
    proxmox.create_snapshot("I9", 9103, "lxc", "preattack-x", verwacht_ip="10.0.250.20")
    assert len(px["posts"]) == 1


def test_adres_onbepaalbaar_weigert(px):
    px["config"] = {"net0": "name=eth0,ip=dhcp"}                # qemu zonder guest-agent
    with pytest.raises(proxmox.ProxmoxError, match="niet te bepalen"):
        proxmox.controleer_vm("I9", 9103, "qemu", "10.0.250.20")


def test_adres_via_guest_agent_en_lxc_interfaces(px):
    px["config"] = {"ipconfig0": "ip=dhcp"}
    px["agent"] = [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
                   {"name": "ens18", "ip-addresses": [{"ip-address": "10.0.250.30"}]}]
    proxmox.controleer_vm("I9", 9104, "qemu", "10.0.250.30")
    px["config"] = {"net0": "name=eth0,ip=dhcp"}
    proxmox.controleer_vm("I9", 9105, "lxc", "10.0.250.31")


def test_vmid_bereik(px, monkeypatch):
    monkeypatch.setattr(config, "PROXMOX_VMID_RANGE", "9100-9199")
    px["config"] = {"net0": "ip=10.0.250.20/24"}
    for f in (lambda: proxmox.rollback_snapshot("I9", 101, "lxc", "preattack-x"),
              lambda: proxmox.start_vm("I9", 101, "lxc"),
              lambda: proxmox.delete_snapshot("I9", 101, "lxc", "preattack-x"),
              lambda: proxmox.create_snapshot("I9", 101, "lxc", "preattack-x")):
        with pytest.raises(proxmox.ProxmoxError, match="PROXMOX_VMID_RANGE"):
            f()
    assert px["posts"] == []
    proxmox.rollback_snapshot("I9", 9150, "lxc", "preattack-x")
    monkeypatch.setattr(config, "PROXMOX_VMID_RANGE", "onzin")
    with pytest.raises(proxmox.ProxmoxError, match="onleesbaar"):
        proxmox.start_vm("I9", 9150, "lxc")


# ----------------------------------------------------------------------- PT-06
def test_node_type_exact():
    ruw = {"ok": True, "nodes": [{"ip": "10.0.250.40", "node_type": "clone-source", "pentest_allowed": True},
                     {"ip": "10.0.250.41", "node_type": "non-ephemeral", "pentest_allowed": True},
                     {"ip": "10.0.250.42", "node_type": "template-clone", "pentest_allowed": True}]}
    d = {x["ip"]: x for x in clusterforge.normaliseer_inventory(ruw)}
    assert d["10.0.250.40"]["doeltype"] == "productie" and not d["10.0.250.40"]["pentest_allowed"]
    assert d["10.0.250.41"]["doeltype"] == "productie"
    assert d["10.0.250.42"]["doeltype"] == "wegwerp" and d["10.0.250.42"]["pentest_allowed"]


class NepDB:
    def __init__(self, rij):
        self.rij, self.updates = rij, []

    def query(self, sql, args=()):
        return [self.rij] if "FROM targets WHERE ip" in sql else []

    def execute(self, sql, args=()):
        if sql.strip().startswith("UPDATE targets"):
            self.updates.append(args)


def _sync(monkeypatch, oud, node):
    nep = NepDB(oud)
    monkeypatch.setattr(clusterforge, "db", nep)
    monkeypatch.setattr(clusterforge, "haal_inventory", lambda: {"ok": True, "nodes": [node]})
    monkeypatch.setattr(clusterforge, "markeer_verdwenen", lambda ips: 0)
    monkeypatch.setattr(clusterforge, "log_sync", lambda *a, **k: None)
    monkeypatch.setattr(clusterforge, "inventory_enabled", lambda: True)
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_URL", "https://cf.test/api")
    clusterforge.sync_targets_vanuit_cf()
    return nep.updates[0]


def test_sync_kent_bestaand_productiedoel_geen_rechten_toe(monkeypatch):
    oud = {"id": 5, "doeltype": "productie", "pentest_allowed": False, "rollback_allowed": False,
           "vm_id": 9103, "proxmox_node": "I9"}
    node = {"ip": "10.0.250.50", "node_type": "template-clone", "pentest_allowed": True,
            "rollback_allowed": True, "proxmox": {"vmid": 101, "node": "I9", "type": "lxc"}}
    args = _sync(monkeypatch, oud, node)
    # (hostname, vlan, rol, node, vm_id, vm_type, doeltype, pentest, venster, rollback, cf_id, voorstel, ip)
    assert args[6] == "productie" and args[7] is False and args[9] is False
    import json
    voorstel = json.loads(args[11])
    assert voorstel == {"doeltype": "wegwerp", "pentest_allowed": True, "rollback_allowed": True, "vm_id": 101,
                        "vm_type": "lxc"}


def test_sync_trekt_rechten_wel_in(monkeypatch):
    oud = {"id": 6, "doeltype": "wegwerp", "pentest_allowed": True, "rollback_allowed": True,
           "vm_id": 9103, "proxmox_node": "I9"}
    node = {"ip": "10.0.250.51", "node_type": "production"}
    args = _sync(monkeypatch, oud, node)
    assert args[6] == "productie" and args[7] is False and args[9] is False and args[11] is None


def test_sync_houdt_bestaande_rechten_bij_kloon(monkeypatch):
    oud = {"id": 7, "doeltype": "wegwerp", "pentest_allowed": True, "rollback_allowed": True,
           "vm_id": 9103, "proxmox_node": "I9"}
    node = {"ip": "10.0.250.52", "node_type": "template-clone", "pentest_allowed": True,
            "rollback_allowed": True, "proxmox": {"vmid": 9103, "node": "I9"}}
    args = _sync(monkeypatch, oud, node)
    assert args[6] == "wegwerp" and args[7] is True and args[9] is True and args[11] is None


def test_cf_sleutel_niet_over_http(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "CLUSTERFORGE_HTTP_TOESTAAN", False)
    req = httpx.Request("GET", "http://cf.test/api/v1/pentest/nodes")
    with pytest.raises(clusterforge.ClusterForgeError, match="https"):
        clusterforge._alleen_https(req)
    clusterforge._alleen_https(httpx.Request("GET", "https://cf.test/x"))
    monkeypatch.setattr(config, "CLUSTERFORGE_HTTP_TOESTAAN", True)
    clusterforge._alleen_https(req)
