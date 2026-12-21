# =============================================================================
# tests/test_snapshot_hapert.py  -  Snapshot hapert: geen aanval (U1)
# =============================================================================
# WAT:   runner.execute_run met de ECHTE proxmox.create_snapshot tegen een nep-API
#        (httpx.MockTransport). Voor elke manier waarop de snapshot kan haperen:
#        netwerk-time-out, verbinding geweigerd, HTTP 401/500, een taak die faalt,
#        een taak die te lang duurt, een HTML-foutpagina, geen taak-id en een
#        ontbrekend tokenbestand. Telkens:
#        (1) de run is 'geblokkeerd' met "snapshot mislukt" en een herkenbare reden;
#        (2) de aanval (run_attack) wordt niet aangeroepen en er komt geen
#            snapshots-rij in de DB;
#        (3) het actielogboek heeft een strenge startregel en een eindregel "FOUT";
#        (4) het token staat nergens in de reden of in het logboek.
# WAAROM: test_proxmox_client dekt elke foutweg van de client, test_runner_poorten
#        de poortvolgorde met een nep-snapshot. Nergens zat de keten samen: haalt
#        een fout ergens de runner niet als ProxmoxError, dan valt de poort weg of
#        crasht de cyclus zonder spoor.
# =============================================================================
import httpx
import pytest

from backend import actielog, proxmox, runner
from backend.config import config

GEHEIM = "geheim-u1-proxmox-token"
UPID = "UPID:I9:000A1B2C:0F3D2E1A:6745F0A1:vzsnapshot:9103:root@pam!orch:"
DOEL = {"id": 7, "ip": "10.0.250.20", "in_scope": True, "doeltype": "wegwerp",
        "pentest_allowed": True, "rollback_allowed": True, "vm_id": 9103,
        "proxmox_node": "I9", "vm_type": "lxc", "vlan": 250}
EXPLOIT = {"id": "EXP-x", "destructiveness": "exploit", "tool_template": "x {ip}", "categorie": "test"}


def _taak(status, exit_="OK"):
    return httpx.Response(200, json={"data": {"status": status, "exitstatus": exit_}})


# Per geval: (antwoord op POST snapshot, antwoord op de taakstatus, verwachte reden).
# Een antwoord mag een uitzondering zijn: dan "valt het netwerk weg".
GEVALLEN = {
    "time-out": (httpx.ConnectTimeout("timed out"), None, "timed out"),
    "geweigerd": (httpx.ConnectError("Connection refused"), None, "Connection refused"),
    "http-401": (httpx.Response(401, json={"errors": "auth"}), None, "401"),
    "http-500": (httpx.Response(500, text="boem"), None, "500"),
    "html": (httpx.Response(200, text="<html>502 Bad Gateway</html>"), None, "geen JSON"),
    "geen-upid": (httpx.Response(200, json={"data": None}), None, "geen taak-id"),
    "taak-faalt": (httpx.Response(200, json={"data": UPID}), _taak("stopped", "snapshot failed: no space"),
                   "snapshot failed: no space"),
    "taak-hangt": (httpx.Response(200, json={"data": UPID}), _taak("running"), "duurde te lang"),
    "taak-status-weg": (httpx.Response(200, json={"data": UPID}), httpx.ReadTimeout("read timed out"),
                        "read timed out"),
}


@pytest.fixture
def keten(tmp_path, monkeypatch):
    tok = tmp_path / "proxmox_token"
    tok.write_text(GEHEIM + "\n")
    monkeypatch.setattr(config, "PROXMOX_TOKEN_SECRET_FILE", str(tok))
    monkeypatch.setattr(config, "PROXMOX_TOKEN_ID", "orch@pve!snap")
    monkeypatch.setattr(config, "PROXMOX_HOST", "pve.test")
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151"])
    monkeypatch.setattr(proxmox, "_doel_voor_vm", lambda n, v: (7, "10.0.250.20"))
    # Klok: elke sleep schuift 2 s op, zodat "taak-hangt" echt de deadline haalt.
    klok = [1000.0]
    monkeypatch.setattr(proxmox.time, "time", lambda: klok[0])
    monkeypatch.setattr(proxmox.time, "sleep", lambda s: klok.__setitem__(0, klok[0] + s))
    monkeypatch.setattr(config, "PROXMOX_TASK_TIMEOUT", 10)

    stand = {"geval": None, "aanval": [], "sql": [], "log": [], "blok": []}

    def api(req: httpx.Request) -> httpx.Response:
        # PT-07: vóór de snapshot leest de client het adres van de gast; dat klopt hier.
        if req.method == "GET" and req.url.path.endswith("/config"):
            return httpx.Response(200, json={"data": {"net0": "name=eth0,ip=10.0.250.20/24"}})
        post, taak, _ = GEVALLEN[stand["geval"]]
        antwoord = taak if "/tasks/" in req.url.path else post
        if isinstance(antwoord, Exception):
            raise antwoord
        return antwoord

    def client():
        return httpx.Client(base_url=proxmox._base_url(), headers=proxmox._auth_header(),
                            transport=httpx.MockTransport(api), trust_env=False)
    monkeypatch.setattr(proxmox, "_client", client)

    def log_actie(actie, **k):
        stand["log"].append((actie, k))
        return len(stand["log"])
    monkeypatch.setattr(actielog, "log_actie", log_actie)

    def blokkeer(tid, eid, reden):
        stand["blok"].append(reden)
        return {"status": "geblokkeerd", "reden": reden, "run_id": None}
    monkeypatch.setattr(runner, "_blokkeer", blokkeer)
    monkeypatch.setattr(runner.engagements, "check_run", lambda t, d: {"id": 1})
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: stand["aanval"].append(a))
    monkeypatch.setattr(runner.db, "execute", lambda sql, p=(): stand["sql"].append(sql) or {"id": 1})
    monkeypatch.setattr(runner.db, "query", lambda sql, p=(): [])
    return stand


@pytest.mark.parametrize("geval", sorted(GEVALLEN))
def test_haperende_snapshot_blokkeert_de_aanval(keten, geval):
    keten["geval"] = geval
    res = runner.execute_run(DOEL, EXPLOIT)
    assert res["status"] == "geblokkeerd", res
    assert res["reden"].startswith("GEBLOKKEERD: snapshot mislukt")
    assert GEVALLEN[geval][2] in res["reden"], res["reden"]
    assert keten["aanval"] == [] and keten["sql"] == []
    acties = [a for a, _ in keten["log"]]
    assert acties == ["proxmox.snapshot.start", "proxmox.snapshot.einde"]
    assert keten["log"][0][1].get("streng") is True
    assert keten["log"][1][1]["resultaat"].startswith("FOUT:")
    assert GEHEIM not in res["reden"] and GEHEIM not in repr(keten["log"])


def test_tokenbestand_weg(keten, tmp_path, monkeypatch):
    keten["geval"] = "http-500"   # wordt nooit bereikt: zonder token geen call
    monkeypatch.setattr(config, "PROXMOX_TOKEN_SECRET_FILE", str(tmp_path / "bestaat-niet"))
    res = runner.execute_run(DOEL, EXPLOIT)
    assert res["status"] == "geblokkeerd" and "token-bestand niet leesbaar" in res["reden"]
    assert keten["aanval"] == [] and keten["sql"] == []


def test_strenge_logregel_faalt_dan_geen_snapshot_en_geen_aanval(keten, monkeypatch):
    # Kan het logboek de start niet vastleggen, dan gaat zelfs de snapshot-call niet uit.
    keten["geval"] = "taak-faalt"
    calls = []

    def weiger(actie, **k):
        raise actielog.ActielogFout("logboek onbereikbaar")
    monkeypatch.setattr(actielog, "log_actie", weiger)
    monkeypatch.setattr(proxmox, "_client", lambda: calls.append(1))
    res = runner.execute_run(DOEL, EXPLOIT)
    assert res["status"] == "geblokkeerd" and "logboek onbereikbaar" in res["reden"]
    assert calls == [] and keten["aanval"] == []
