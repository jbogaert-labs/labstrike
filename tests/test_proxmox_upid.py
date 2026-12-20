# =============================================================================
# tests/test_proxmox_upid.py  -  Proxmox-paden: regeleinde en taak-id (backlog N1)
# =============================================================================
# WAT:   (1) een node of snapshotnaam met een regeleinde aan het einde ('pve1\n')
#            wordt geweigerd (bugfix: '^…$' liet dat door);
#        (2) het taak-id (UPID) uit het Proxmox-antwoord gaat enkel terug in een
#            URL als het met 'UPID:' begint en enkel veilige tekens bevat. Een '/',
#            '?', '#', '%' of witruimte geeft een Proxmox-fout en er wordt geen
#            ander pad opgevraagd (de vorm zelf is ruim: een te streng filter zou
#            ook de rollback na een aanval laten falen);
#        (3) echte UPID's (VM, container, API-token als gebruiker) werken.
# WAAROM: de node komt uit de DB/CF-inventaris en het taak-id uit een HTTP-antwoord.
#        Geen van beide mag bepalen welk Proxmox-API-pad de orchestrator aanroept;
#        snapshot en rollback zijn de enige stappen die iets veranderen op Proxmox.
# =============================================================================
import httpx
import pytest

from backend import proxmox
from tests.test_proxmox_pad import px  # noqa: F401  (fixture)

ECHT = ["UPID:I9:000A1B2C:0F3D2E1A:6745F0A1:vzsnapshot:9103:root@pam!orch:",
        "UPID:pve-node-1:00001A2B:0000ABCD:5F2B3C4D:qmrollback:101:orch@pve!snap:",
        "UPID:pve:003F1C2B:0A1B2C3D4E:6745F0A1:qmstart:100:root@pam:",
        "UPID:pve:003F1C2B:0A1B2C3D:6745F0A1:vzdelsnapshot::root@pam:",
        "UPID:I9:0001:snap"]                      # andere vorm: tekens kloppen, dus ok
KAPOT = [None, 42, "", "UPID:", "UPID:../../access/acl:", "upid:I9:1", "UPID:I9 1",
         "UPID:I9:%2e%2e:x", "UPID:I9:1#frag",
         "UPID:I9:000A1B2C:0F3D2E1A:6745F0A1:vzsnapshot:9103:root@pam:/../../../access",
         "UPID:I9:000A1B2C:0F3D2E1A:6745F0A1:vzsnapshot:9103:root@pam:?x=1",
         ECHT[0] + "\n"]


@pytest.mark.parametrize("upid", ECHT)
def test_echte_upid(upid):
    assert proxmox._controleer_upid(upid) == upid


@pytest.mark.parametrize("upid", KAPOT)
def test_kapotte_upid(upid):
    with pytest.raises(proxmox.ProxmoxError, match="onverwacht taak-id"):
        proxmox._controleer_upid(upid)


@pytest.mark.parametrize("node, snap", [("I9\n", "preattack-1"), ("I9", "preattack-1\n"),
                                        ("I9\r\n", "x"), ("I9", "pre attack")])
def test_regeleinde_aan_het_einde_geweigerd(node, snap):
    with pytest.raises(proxmox.ProxmoxError, match="ongeldige"):
        proxmox._controleer_pad(node, 9103, snap)


def test_vreemd_taak_id_vraagt_geen_ander_pad(px, monkeypatch):  # noqa: F811
    paden, _ = px
    vreemd = "UPID:I9:0:0:0:x:1:root@pam:/../../../access/acl"   # bevat '/' 

    def nep(req):
        paden.append(req.url.path)
        return httpx.Response(200, json={"data": vreemd})
    monkeypatch.setattr(proxmox, "_client", lambda: httpx.Client(
        base_url=proxmox._base_url(), transport=httpx.MockTransport(nep), trust_env=False))
    with pytest.raises(proxmox.ProxmoxError, match="onverwacht taak-id"):
        proxmox.rollback_snapshot("I9", 9103, "lxc", "preattack-1")
    assert paden == ["/api2/json/nodes/I9/lxc/9103/snapshot/preattack-1/rollback"]
