# =============================================================================
# tests/test_cf_velden.py  -  De CF-sync overschrijft geen ingevulde VM-gegevens
# =============================================================================
# WAT:   vm_id, proxmox_node, vm_type en pentest_venster worden enkel ingevuld als ze nog
#        leeg zijn; wijkt CF af, dan staat dat in cf_voorstel en beslist de beheerder.
#        Noemt CF geen VM-type, dan is er ook niets voor te stellen.
# =============================================================================
import os

import pytest

from backend import clusterforge as cf

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.77"


@pytest.fixture
def sync(monkeypatch):
    from backend import db
    monkeypatch.setattr(cf, "inventory_enabled", lambda: True)
    monkeypatch.setattr(cf, "markeer_verdwenen", lambda ips: 0)

    def doe(proxmox, venster=":45-:00", **doel):
        db.execute("DELETE FROM targets WHERE ip = %s", (IP,))
        velden = {"ip": IP, "hostname": "kloon", "doeltype": "wegwerp", "pentest_allowed": True, **doel}
        db.execute(f"INSERT INTO targets ({', '.join(velden)}) VALUES ({', '.join(['%s'] * len(velden))})",
                   tuple(velden.values()))
        monkeypatch.setattr(cf, "haal_inventory", lambda: {"ok": True, "nodes": [
            {"ip": IP, "hostname": "kloon", "node_type": "template-clone", "pentest_allowed": True,
             "pentest_window": venster, "proxmox": proxmox}]})
        assert cf.sync_targets_vanuit_cf()["ok"]
        return db.query("SELECT * FROM targets WHERE ip = %s", (IP,))[0]
    yield doe
    db.execute("DELETE FROM targets WHERE ip = %s", (IP,))


def test_leeg_wordt_ingevuld(sync):
    t = sync({"node": "n1", "vmid": 9101, "type": "lxc"})
    assert (t["vm_type"], t["vm_id"], t["proxmox_node"], t["pentest_venster"]) == ("lxc", 9101, "n1", ":45-:00")
    assert t["cf_voorstel"] is None


def test_ingevuld_blijft_en_wordt_voorgesteld(sync):
    t = sync({"node": "n1", "vmid": 9101, "type": "lxc"}, venster=":00-:59",
             vm_id=9101, vm_type="qemu", proxmox_node="n1", pentest_venster=":45-:50")
    assert (t["vm_type"], t["pentest_venster"]) == ("qemu", ":45-:50")
    assert t["cf_voorstel"] == {"vm_type": "lxc", "pentest_venster": ":00-:59"}


def test_onbekend_vm_type_en_leeg_venster_veranderen_niets(sync):
    t = sync({"node": "n1", "vmid": 9101}, venster="", vm_id=9101, vm_type="lxc",
             proxmox_node="n1", pentest_venster=":45-:50")
    assert (t["vm_type"], t["pentest_venster"], t["cf_voorstel"]) == ("lxc", ":45-:50", None)
