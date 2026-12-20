# =============================================================================
# tests/test_proxmox_client.py  -  Proxmox-client tegen een nep-API (backlog E1)
# =============================================================================
# WAT:   backend/proxmox.py zonder echte Proxmox: een httpx.MockTransport speelt de
#        API na. Getest: token-bestand (ontbreekt/leeg), de exacte API-paden en
#        parameters (vmstate enkel bij qemu), het wachten op de taak (UPID), elke
#        foutweg (HTTP-fout, geen UPID, taak faalt, time-out), dat het geheim nooit
#        in een foutmelding of logregel staat, en dat elke schrijfactie een strenge
#        start- en een eindregel in het actielogboek krijgt.
# WAAROM: dit is de snapshot-poort. "Geen snapshot = geen aanval" werkt enkel als
#        elke fout hier echt een ProxmoxError wordt en nooit stil verdwijnt.
# =============================================================================
import httpx
import pytest

from backend import actielog, proxmox
from backend.config import config

GEHEIM = "s3cr3t-proxmox-token-waarde"


class NepProxmox:
    """Minimale Proxmox-API: onthoudt elke call en antwoordt per pad."""

    def __init__(self):
        self.calls = []
        self.taak = ["running", "stopped"]   # statusreeks voor de taak
        self.exit = "OK"
        self.fout = None                      # (methode, pad-fragment, statuscode)
        self.upid = "UPID:I9:000A1B2C:0F3D2E1A:6745F0A1:vzsnapshot:9103:root@pam!orch:"

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        pad = req.url.path.removeprefix("/api2/json")
        if self.fout and req.method == self.fout[0] and self.fout[1] in pad:
            return httpx.Response(self.fout[2], json={"errors": "nep"})
        if "/tasks/" in pad:
            st = self.taak.pop(0) if len(self.taak) > 1 else self.taak[0]
            return httpx.Response(200, json={"data": {"status": st, "exitstatus": self.exit}})
        if pad == "/version":
            return httpx.Response(200, json={"data": {"version": "8.3.1"}})
        if pad.endswith("/snapshot") and req.method == "GET":
            return httpx.Response(200, json={"data": [{"name": "current"}, {"name": "preattack-1", "snaptime": 1}]})
        if pad.endswith("/qemu") or pad.endswith("/lxc"):
            return httpx.Response(200, json={"data": [{"vmid": 101}]})
        return httpx.Response(200, json={"data": self.upid})


@pytest.fixture
def px(tmp_path, monkeypatch):
    tok = tmp_path / "proxmox_token"
    tok.write_text(GEHEIM + "\n")
    monkeypatch.setattr(config, "PROXMOX_TOKEN_SECRET_FILE", str(tok))
    monkeypatch.setattr(config, "PROXMOX_TOKEN_ID", "orch@pve!snap")
    monkeypatch.setattr(config, "PROXMOX_HOST", "pve.test")
    monkeypatch.setattr(config, "PROXMOX_TASK_TIMEOUT", 30)
    monkeypatch.setattr(proxmox.time, "sleep", lambda s: None)
    monkeypatch.setattr(proxmox, "_doel_voor_vm", lambda n, v: (None, None))
    nep = NepProxmox()
    def client():
        # Echte base_url en header (uit proxmox.py), nep-netwerk. trust_env=False:
        # anders stuurt httpx https-verkeer via de proxy uit de omgeving i.p.v. de mock.
        return httpx.Client(base_url=proxmox._base_url(), headers=proxmox._auth_header(),
                            transport=httpx.MockTransport(nep), trust_env=False)

    monkeypatch.setattr(proxmox, "_client", client)
    log = []

    def log_actie(actie, **k):
        log.append((actie, k))
        return len(log)

    monkeypatch.setattr(actielog, "log_actie", log_actie)
    return nep, log, tok


def _alles(log) -> str:
    return repr(log)


def test_snapshot_qemu_paden_header_en_taak(px):
    nep, log, _ = px
    assert proxmox.create_snapshot("I9", 9103, "qemu", "preattack-x", beschrijving="vóór EXP-1") == "preattack-x"
    post = nep.calls[0]
    assert post.method == "POST" and post.url.path == "/api2/json/nodes/I9/qemu/9103/snapshot"
    assert post.url.host == "pve.test" and post.url.port == 8006
    assert post.headers["authorization"] == f"PVEAPIToken=orch@pve!snap={GEHEIM}"
    body = post.content.decode()
    assert "snapname=preattack-x" in body and "vmstate=0" in body
    # Gewacht tot de taak 'stopped' was: twee status-calls.
    assert [c.url.path.rsplit("/", 1)[-1] for c in nep.calls[1:]] == ["status", "status"]
    assert [a for a, _ in log] == ["proxmox.snapshot.start", "proxmox.snapshot.einde"]
    assert log[0][1]["streng"] is True and log[1][1]["resultaat"] == "ok"


def test_snapshot_lxc_zonder_vmstate(px):
    nep, _, _ = px
    proxmox.create_snapshot("I9", 255, "lxc", "preattack-y")
    assert nep.calls[0].url.path.endswith("/nodes/I9/lxc/255/snapshot")
    assert "vmstate" not in nep.calls[0].content.decode()


@pytest.mark.parametrize("opzet, verwacht", [
    (lambda n: setattr(n, "fout", ("POST", "/snapshot", 500)), "mislukt"),
    (lambda n: setattr(n, "upid", None), "geen taak-id"),
    (lambda n: setattr(n, "exit", "ERROR: zfs vol"), "zfs vol"),
    (lambda n: setattr(n, "fout", ("GET", "/tasks/", 403)), "mislukt"),
])
def test_elke_fout_wordt_proxmoxerror_zonder_geheim(px, opzet, verwacht):
    nep, log, _ = px
    opzet(nep)
    with pytest.raises(proxmox.ProxmoxError) as e:
        proxmox.create_snapshot("I9", 9103, "qemu", "preattack-x")
    assert verwacht in str(e.value) and GEHEIM not in str(e.value)
    assert log[-1][0] == "proxmox.snapshot.einde" and log[-1][1]["resultaat"].startswith("FOUT")
    assert GEHEIM not in _alles(log)


def test_taak_time_out(px, monkeypatch):
    nep, _, _ = px
    nep.taak = ["running"]                      # blijft eeuwig lopen
    monkeypatch.setattr(config, "PROXMOX_TASK_TIMEOUT", 0)
    with pytest.raises(proxmox.ProxmoxError, match="duurde te lang"):
        proxmox.create_snapshot("I9", 9103, "qemu", "preattack-x")


@pytest.mark.parametrize("inhoud", [None, "  \n"])
def test_token_ontbreekt_of_leeg_geen_http_call(px, inhoud):
    nep, _, tok = px
    if inhoud is None:
        tok.unlink()
    else:
        tok.write_text(inhoud)
    with pytest.raises(proxmox.ProxmoxError, match="token"):
        proxmox.create_snapshot("I9", 9103, "qemu", "preattack-x")
    assert nep.calls == []


def test_strenge_log_faalt_dan_geen_call(px, monkeypatch):
    nep, _, _ = px

    def weiger(actie, **k):
        raise actielog.ActielogFout("logboek onbereikbaar")

    monkeypatch.setattr(actielog, "log_actie", weiger)
    with pytest.raises(proxmox.ProxmoxError, match="logboek"):
        proxmox.rollback_snapshot("I9", 9103, "qemu", "preattack-x")
    assert nep.calls == []


@pytest.mark.parametrize("fn, args, methode, pad", [
    (proxmox.rollback_snapshot, ("preattack-x",), "POST", "/nodes/I9/qemu/9103/snapshot/preattack-x/rollback"),
    (proxmox.start_vm, (), "POST", "/nodes/I9/qemu/9103/status/start"),
    (proxmox.delete_snapshot, ("preattack-x",), "DELETE", "/nodes/I9/qemu/9103/snapshot/preattack-x"),
])
def test_rollback_start_verwijderen(px, fn, args, methode, pad):
    nep, log, _ = px
    fn("I9", 9103, None, *args)                 # vm_type None = qemu
    assert nep.calls[0].method == methode and nep.calls[0].url.path == "/api2/json" + pad
    assert log[0][1]["commando"] == f"{methode} {pad}"
    assert log[-1][1]["resultaat"] == "ok"


def test_alleen_lezen(px):
    nep, log, _ = px
    assert proxmox.test_connection() == {"version": "8.3.1"}
    assert [s["name"] for s in proxmox.list_snapshots("I9", 9103, "lxc")] == ["preattack-1"]
    assert {v["vm_type"] for v in proxmox.list_vms("I9")} == {"qemu", "lxc"}
    assert all(c.method == "GET" for c in nep.calls) and log == []   # lezen = geen logregel


def test_gezondheid(px, monkeypatch):
    nep, _, _ = px
    proxmox._refresh_health()
    assert proxmox._health_cache["ok"] is True and "8.3.1" in proxmox._health_cache["info"]
    nep.fout = ("GET", "/version", 401)
    proxmox._refresh_health()
    assert proxmox._health_cache["ok"] is False and GEHEIM not in proxmox._health_cache["info"]
    monkeypatch.setattr(config, "PROXMOX_HOST", "")
    proxmox._refresh_health()
    assert proxmox._health_cache["ok"] is None
