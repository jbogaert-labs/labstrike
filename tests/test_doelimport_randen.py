# =============================================================================
# tests/test_doelimport_randen.py  -  CSV-import van doelen: randen (O3)
# =============================================================================
# WAT:   lees() en beoordeel() met BOM, ';' en ',', lege en commentaarregels,
#        Windows-regeleindes, dubbele IP's (ook als '::ffff:…'), 500/501 regels,
#        een cel groter dan de csv-limiet, een kapot aanhalingsteken, NUL-tekens,
#        een rol vol stuurtekens, vm_id's die niet in de kolom passen of geen
#        ASCII-cijfers zijn, en een Proxmox-node als '../access/acl'.
# WAAROM: bugs: een cel > 128 KB of een kapot aanhalingsteken gaf een 500; een
#        NUL in de rol en een vm_id als 99999999999 gaven een ruwe DB-fout;
#        '::ffff:10.0.250.5' kwam als apart IPv6-doel binnen; een node als
#        '../access/acl' werd bewaard (de Proxmox-client weigerde hem pas later).
# =============================================================================
import pytest

from backend import doelimport
from backend.config import config

OPDRACHT = {"id": 7, "scope_subnets": ["10.0.250.0/24"], "scope_uitsluiten": []}


@pytest.fixture
def beoordeel(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(doelimport.engagements, "get", lambda eid: OPDRACHT)
    monkeypatch.setattr(doelimport.db, "query", lambda sql, p=(): [])

    def doe(tekst):
        regels, fout = doelimport.lees(tekst)
        assert fout is None, fout
        return doelimport.beoordeel(regels, 7)
    return doe


@pytest.mark.parametrize("tekst", [
    "\ufeffip;hostname\r\n10.0.250.176;a\r\n\r\n# x\r\n10.0.250.177;b\r\n",
    "ip,hostname\n10.0.250.176,a\n,,\n10.0.250.177,b",
    "10.0.250.176\n  \n10.0.250.177  ,  b  \n",
])
def test_scheiding_bom_en_lege_regels(tekst):
    regels, fout = doelimport.lees(tekst)
    assert fout is None and [r["ip"] for r in regels] == ["10.0.250.176", "10.0.250.177"]


@pytest.mark.parametrize("tekst, fout", [
    ("10.0.250.1," + "a" * 200_000, "onleesbare CSV"),
    ('10.0.250.1,"web', "onleesbare CSV"),
    ('10.0.250.1,"we"b"', "onleesbare CSV"),
    ("\n".join(f"10.0.250.{i % 250}" for i in range(501)), "te veel regels"),
    ("x" * (doelimport.MAX_BYTES + 1), "te groot"),
    ("\n\n# enkel commentaar\n", "geen doelen"),
])
def test_onleesbaar_geeft_melding(tekst, fout):
    regels, f = doelimport.lees(tekst)
    assert regels == [] and fout in f


def test_500_regels_mag():
    regels, f = doelimport.lees("\n".join(f"10.0.{i // 250}.{i % 250}" for i in range(500)))
    assert f is None and len(regels) == 500


@pytest.mark.parametrize("regel, reden", [
    ("10.0.250.176,web\x00", "hostnaam"),
    ("10.0.250.176,web,r\x00l", "rol"),
    ("10.0.250.176,web,\x1b[31mrood", "rol"),
    ("10.0.250.176,web," + "r" * 51, "rol"),
    ("10.0.250.176,web,,99999999999", "vm_id"),
    ("10.0.250.176,web,,0", "vm_id"),
    ("10.0.250.176,web,,٣", "vm_id"),
    ("10.0.250.176,web,,-5", "vm_id"),
    ("10.0.250.176,web,,9103,../access/acl", "Proxmox-node"),
    ("10.0.250.176,web,,9103,pve1/qemu", "Proxmox-node"),
    ("10.0.250.176,web,,9103,I9,docker", "vm_type"),
    ("10.0.250.176\x00", "geen geldig IP"),
    ("fe80::1%eth0", "zone"),
])
def test_rare_waarden_geweigerd(beoordeel, regel, reden):
    b = beoordeel(regel)[0]
    assert b["status"] == "geweigerd" and reden in b["reden"], b


def test_geldige_regel_met_alles(beoordeel):
    b = beoordeel("10.0.250.176,web-01.lan,web server,9103,pve-02.lan,LXC")[0]
    assert b["status"] == "nieuw", b


def test_ipv4_in_ipv6_wordt_ipv4_en_telt_als_dubbel(beoordeel):
    uit = beoordeel("10.0.250.176\n::ffff:10.0.250.176\n::FFFF:0a00:fab0")
    assert [b["ip"] for b in uit] == ["10.0.250.176"] * 3
    assert [b["status"] for b in uit] == ["nieuw", "geweigerd", "geweigerd"]
    assert uit[1]["reden"] == "dubbel in dit bestand"
