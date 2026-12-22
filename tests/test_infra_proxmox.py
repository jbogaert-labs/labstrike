# =============================================================================
# tests/test_infra_proxmox.py  -  Module Proxmox-API (13-12)
# =============================================================================
# WAT:   netwerkchecks (TLS 8006, spiceproxy/rpcbind, zwaar pvedaemon/VNC) en de
#        API-checks (versie/EOL, 2FA, tokens, ACL's, firewall, PBS, updates) tegen een
#        NAGEBOOTSTE API; token-vorm, 401/403, verbroken verbinding, en een run via de DB.
# WAAROM: de module mag enkel GET doen en het token nooit lekken.
# =============================================================================
import datetime as dt
import json
import os
import socket

import pytest

from backend import infra_proxmox as px
from backend import infrakern as k
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
H1, H2 = "10.0.10.50", "10.0.10.52"
TOKEN = "audit@pve!lezen=12345678-1234-1234-1234-123456789abc"
VANDAAG = dt.date(2026, 12, 13)


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    # De AI-server komt uit OLLAMA_URL (geen vast adres in de code): expliciet zetten.
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "PROXMOX_ALLOWLIST", ["10.0.10.50/31", "10.0.10.52"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))


API = {
    "/version": {"version": "8.4.1"},
    "/access/tfa": [{"userid": "jonas@pve", "entries": [{"type": "totp"}]}, {"userid": "oud@pve", "entries": []}],
    "/access/users?full=1": [
        {"userid": "root@pam", "enable": 1, "tokens": [{"tokenid": "ci", "privsep": 0, "expire": 0}]},
        {"userid": "jonas@pve", "enable": 1, "tokens": [{"tokenid": "lezen", "privsep": 1, "expire": 1900000000}]},
        {"userid": "oud@pve", "enable": 1},
        {"userid": "weg@pve", "enable": 0},
        {"userid": "sso@authentik", "enable": 1},
        "rommel",
    ],
    "/access/acl": [
        {"path": "/", "ugid": "root@pam", "roleid": "Administrator", "type": "user"},
        {"path": "/", "ugid": "jonas@pve", "roleid": "Administrator", "type": "user"},
        {"path": "/", "ugid": "audit@pve!lezen", "roleid": "PVEAuditor", "type": "token"},
        {"path": "/storage/pbs1", "ugid": "backup@pve", "roleid": "PVEDatastoreAdmin", "type": "user"},
        {"path": "/storage/pbs1", "ugid": "lezer@pve", "roleid": "PVEDatastoreUser", "type": "user"},
    ],
    "/cluster/firewall/options": {"enable": 0},
    "/cluster/resources?type=vm": [
        {"node": "i9", "type": "qemu", "vmid": 100}, {"node": "i9", "type": "lxc", "vmid": 151},
        {"node": "../x", "type": "qemu", "vmid": 1}, {"node": "i9", "type": "storage", "vmid": 2},
    ],
    "/nodes/i9/qemu/100/firewall/options": {"enable": 1},
    "/nodes/i9/lxc/151/firewall/options": {},
    "/storage": [{"storage": "pbs1", "type": "pbs"}, {"storage": "pbs2", "type": "pbs", "encryption-key": "xx"},
                 {"storage": "local", "type": "dir"}],
    "/nodes": [{"node": "i9", "status": "online"}, {"node": "uit", "status": "offline"}, {"node": "a b"}],
    "/nodes/i9/apt/update": [{"Package": "pve-manager", "Origin": "Proxmox"},
                             {"Package": "openssl", "Origin": "Debian-Security"}],
}


class NepNet(k.Net):
    def __init__(self, open_=None, api=None, status=None, tls=None, **kw):
        super().__init__(config.PROXMOX_ALLOWLIST, **kw)
        self.open = open_ if open_ is not None else {(H1, 8006), (H1, 3128), (H1, 85), (H2, 111)}
        self.api, self.status, self.tls_data = api if api is not None else API, status or {}, tls
        self.verzoeken = []

    def _socket(self, host, poort, timeout):
        if (host, poort) not in self.open:
            raise ConnectionRefusedError()
        a, b = socket.socketpair()
        b.close()
        return a

    def _tls(self, host, poort, timeout, sni):
        return self.tls_data or {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "dagen_geldig": 300,
                                 "zelfondertekend": True, "sleutel_bits": 2048, "handtekening": "sha256"}

    def _http(self, methode, url, headers, content, verify=False):
        assert methode == "GET"
        self.verzoeken.append((url, headers))
        pad = url.split("/api2/json", 1)[1]
        if pad in self.status:
            st = self.status[pad]
            if st is None:
                import httpx
                raise httpx.ConnectError("weg")
            return k.Antwoord(st, {}, b"{}")
        if pad not in self.api:
            return k.Antwoord(403, {}, b'{"data":null}')
        return k.Antwoord(200, {}, json.dumps({"data": self.api[pad]}).encode())


def _run(profiel="licht", net=None, geheim=TOKEN, hosts=(H1, H2)):
    return k.Run(px.MODULE, net or NepNet(), {"hosts": list(hosts)}, profiel, geheim=geheim)


def _ids(r):
    return {(b["check"], b["onderwerp"]) for b in r.bevindingen}


def test_valideer():
    assert px.MODULE.valideer({"hosts": f"{H1} {H2}"})[0] == {"hosts": [H1, H2]}
    for slecht in ("", "10.0.10.151", "10.0.0.1", "pve.lan"):
        with pytest.raises((k.InfraError, k.ScopeFout)):
            px.MODULE.valideer({"hosts": slecht})


def test_licht_volledig():
    net = NepNet()
    r = _run(net=net)
    px.checks(r, VANDAAG)
    ids = _ids(r)
    assert ("pve-eol", "versie") in ids                         # 8.x na 31-08-2026
    assert ("root-zonder-2fa", "root@pam") in ids and ("gebruiker-zonder-2fa", "oud@pve") in ids
    assert not any(o in ("jonas@pve", "weg@pve", "sso@authentik") for c, o in ids if "2fa" in c)
    assert ("token-zonder-privsep", "root@pam!ci") in ids and ("token-verloopt-niet", "root@pam!ci") in ids
    assert ("token-verloopt-niet", "jonas@pve!lezen") not in ids
    assert ("admin-acl", "jonas@pve") in ids and ("admin-acl", "root@pam") not in ids
    assert ("opslag-acl-breed", "backup@pve /storage/pbs1") in ids
    assert not any(c == "opslag-acl-breed" and "lezer" in o for c, o in ids)
    assert ("cluster-firewall-uit", "cluster") in ids
    assert ("pbs-zonder-encryptie", "pbs1") in ids and ("pbs-zonder-encryptie", "pbs2") not in ids
    assert ("tls-zelfondertekend", "8006") in ids
    assert ("dienst-open", "3128") in ids and ("dienst-open", "111") in ids and ("dienst-open", "85") not in ids
    assert not any(c in ("vm-firewall-uit", "updates-open") for c, _ in ids)        # enkel zwaar
    assert any("SSO-realm" in n for n in r.notities)
    assert r.software[0]["cpe"].startswith("cpe:2.3:a:proxmox:virtual_environment:8.4.1")
    # enkel GET naar de eerste node met API, token als header, nooit in de URL
    assert all(TOKEN not in u and h["Authorization"] == f"PVEAPIToken={TOKEN}" for u, h in net.verzoeken)
    assert all(f"//{H1}:8006/" in u for u, _ in net.verzoeken)
    assert TOKEN not in json.dumps(k.resultaat(r))
    assert r.waarnemingen["tabel"]["rijen"][1] == [H2, "dicht", "111"]


def test_zwaar():
    r = _run("zwaar")
    px.checks(r, VANDAAG)
    per = {b["check"]: b for b in r.bevindingen}
    assert per["vm-firewall-uit"]["detail"] == "1 VM/CT: 151"
    assert per["updates-open"]["ernst"] == "middel" and "1 beveiliging" in per["updates-open"]["detail"]
    assert [b["ernst"] for b in r.bevindingen if b["check"] == "dienst-open" and b["onderwerp"] == "85"] == ["middel"]


def test_versies_en_beleid():
    api = dict(API, **{"/version": {"version": "9.1.2"},
                       "/cluster/firewall/options": {"enable": 1, "policy_in": "ACCEPT"}})
    r = _run(net=NepNet(api=api))
    px.checks(r, VANDAAG)
    ids = _ids(r)
    assert ("pve-eol", "versie") not in ids and ("firewall-beleid-accept", "cluster") in ids
    for versie, eol in (("4.4", True), ("7.4", True), ("8.4", False), ("rommel", False)):
        r = _run(net=NepNet(api=dict(API, **{"/version": {"version": versie}})))
        px.check_versie(r, px.Api(r, H1), dt.date(2026, 1, 1))
        assert any(b["check"] == "pve-eol" for b in r.bevindingen) is eol, versie
    # firewall aan + DROP: niets
    r = _run(net=NepNet(api=dict(API, **{"/cluster/firewall/options": {"enable": 1, "policy_in": "DROP"}})))
    px.check_firewall(r, px.Api(r, H1))
    assert r.bevindingen == []


def test_zonder_of_fout_token_en_zonder_api():
    r = _run(geheim=None)
    px.checks(r, VANDAAG)
    assert any("Geen API-token" in n for n in r.notities) and not any(b["check"] == "pve-eol" for b in r.bevindingen)
    r = _run(geheim="root@pam:wachtwoord")
    px.checks(r, VANDAAG)
    assert any("niet de vorm" in n for n in r.notities)
    assert "wachtwoord" not in " ".join(r.notities)
    r = _run(net=NepNet(open_={(H2, 111)}))
    px.checks(r, VANDAAG)
    assert any("Geen node met een bereikbare API" in n for n in r.notities)


def test_401_403_en_verbroken():
    r = _run(net=NepNet(status={"/version": 401}))
    px.checks(r, VANDAAG)
    assert any("weigerde het token" in n for n in r.notities)
    api = {kk: v for kk, v in API.items() if kk not in ("/access/tfa", "/storage")}
    r = _run(net=NepNet(api=api))
    px.checks(r, VANDAAG)
    assert any("Geen rechten voor: /access/tfa, /storage" in n for n in r.notities)
    r = _run(net=NepNet(status={"/access/acl": None}))
    px.checks(r, VANDAAG)
    assert any("verbroken bij /access/acl" in n for n in r.notities)
    # API geeft geen dict terug
    net = NepNet(api=dict(API, **{"/version": "x"}))
    net.api = dict(API)
    r = _run(net=net)
    r.net._http = lambda m, u, h, c, **_: k.Antwoord(200, {}, b"[1,2]")
    assert px.Api(r, H1).get("/version") is None


def test_module_geregistreerd():
    assert k.module("proxmox") is px.MODULE
    assert [v.soort for v in px.MODULE.velden] == ["tekst", "geheim"]
    for c in px.CATALOGUS.values():
        assert c["a"] and c["e"] in ("kritiek", "hoog", "middel", "laag", "info")


@db_nodig
def test_run_via_db():
    import secrets
    naam = f"pve-{secrets.token_hex(3)}"
    did = k.bewaar_doel("proxmox", naam, {"hosts": H1, "token": TOKEN})
    assert k.get_doel(did)["hint"].endswith("9abc") and TOKEN not in json.dumps(k.get_doel(did), default=str)
    run = k.get_run(k.start(did, profiel="licht", door="t", bevestig_naam=naam, eigen_doel=True,
                            zwaar_bevestigd=False, net=NepNet(), synchroon=True))
    assert run["status"] == "klaar" and run["oordeel"]["cijfer"] in ("D", "E", "F")
    assert TOKEN not in json.dumps(run, default=str)
    k.verwijder_doel(did)
