# =============================================================================
# tests/test_proxmox_geen_json.py  -  Proxmox-antwoord zonder JSON (backlog N2)
# =============================================================================
# WAT:   een antwoord met status 200 maar een HTML-foutpagina, een lege body, een
#        JSON-lijst of een 'data' van het verkeerde type wordt bij ELKE oproep
#        (snapshot, start, rollback, verwijderen, lijsten, verbindingstest) een
#        ProxmoxError. Bugfix: vroeger een ValueError/AttributeError, die buiten
#        'except ProxmoxError' viel. In de runner: een kapot antwoord bij het
#        herstarten of opruimen na de rollback breekt _rollback niet meer af.
# WAAROM: tussen de box en Proxmox kan een proxy of een verkeerde host een
#        HTML-pagina teruggeven. Na een aanval moet de rollback dan netjes falen
#        (snapshot blijft staan, luide logregel), niet met een vreemde exceptie.
# =============================================================================
import httpx
import pytest

from backend import proxmox, runner
from tests.test_proxmox_pad import px  # noqa: F401  (fixture)

ANTWOORDEN = {
    "html": lambda: httpx.Response(200, text="<html><body>502 Bad Gateway</body></html>"),
    "leeg": lambda: httpx.Response(200, content=b""),
    "lijst": lambda: httpx.Response(200, json=["data"]),
    "verkeerd-type": lambda: httpx.Response(200, json={"data": 12345}),
}
OPROEPEN = {
    "snapshot": lambda: proxmox.create_snapshot("I9", 9103, "lxc", "preattack-1"),
    "start": lambda: proxmox.start_vm("I9", 9103, "lxc"),
    "rollback": lambda: proxmox.rollback_snapshot("I9", 9103, "lxc", "preattack-1"),
    "verwijderen": lambda: proxmox.delete_snapshot("I9", 9103, "lxc", "preattack-1"),
    "vm-lijst": lambda: proxmox.list_vms("I9"),
    "snapshotlijst": lambda: proxmox.list_snapshots("I9", 9103, "lxc"),
}


def _nep(monkeypatch, antwoord):
    monkeypatch.setattr(proxmox, "_client", lambda: httpx.Client(
        base_url="https://pve.test:8006/api2/json",
        transport=httpx.MockTransport(lambda req: antwoord()), trust_env=False))


@pytest.mark.parametrize("soort", sorted(ANTWOORDEN))
@pytest.mark.parametrize("oproep", sorted(OPROEPEN))
def test_elk_kapot_antwoord_is_proxmoxerror(px, monkeypatch, soort, oproep):  # noqa: F811
    _nep(monkeypatch, ANTWOORDEN[soort])
    with pytest.raises(proxmox.ProxmoxError):
        OPROEPEN[oproep]()


def test_lijsten_slaan_vreemde_elementen_over(px, monkeypatch):  # noqa: F811
    _nep(monkeypatch, lambda: httpx.Response(200, json={"data": ["x", {"name": "current"},
                                                                {"name": "preattack-1"}, 7]}))
    assert proxmox.list_snapshots("I9", 9103, "lxc") == [{"name": "preattack-1"}]
    assert [v["vm_type"] for v in proxmox.list_vms("I9")] == ["qemu", "qemu", "lxc", "lxc"]


def test_rollback_in_runner_breekt_niet_af(monkeypatch):
    # Rollback lukt, maar herstarten en opruimen krijgen een HTML-pagina terug.
    gelogd = []
    monkeypatch.setattr(runner.db, "query", lambda sql, p=(): [{"proxmox_snapname": "preattack-1"}])
    monkeypatch.setattr(runner.db, "execute", lambda *a, **k: {"id": 1})
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", lambda *a: None)

    def html(*a):
        raise proxmox.ProxmoxError("Proxmox gaf geen JSON (HTTP 200)")
    monkeypatch.setattr(runner.proxmox, "start_vm", html)
    monkeypatch.setattr(runner.proxmox, "delete_snapshot", html)
    monkeypatch.setattr(runner._log, "warning", lambda *a: gelogd.append(a[0]))
    runner._rollback({"vm_id": 9103, "proxmox_node": "I9", "vm_type": "lxc"}, 1)
    assert len(gelogd) == 2
