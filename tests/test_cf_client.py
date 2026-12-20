# =============================================================================
# tests/test_cf_client.py  -  ClusterForge-client tegen een nep-API (backlog E2)
# =============================================================================
# WAT:   backend/clusterforge.py zonder echte CF: een httpx.MockTransport speelt de
#        import-, findings-, run-status- en inventaris-endpoints na. Getest:
#        auth-stijl (Bearer/X-API-Key, apart leestoken gaat voor), multipart-velden,
#        foutmeldingen zonder token, de fail-safe vertaling van de inventaris
#        (enkel een kloon wordt wegwerp; productie kan nooit toestemming krijgen),
#        en met test-DB de sync zelf: nieuw = nooit in scope, bestaande in_scope
#        blijft, kloon -> productie trekt de toestemming in, geen node_type = weigeren.
#        Run-status: een run-id die geen korte code is, gaat nooit in de URL (I1).
# WAAROM: CF bepaalt mee wat aanvalbaar is. Een fout in deze vertaling kan een
#        productie-node aanvalbaar maken; dat moet een test tegenhouden.
# =============================================================================
import json
import os

import httpx
import pytest

from backend import clusterforge as cf
from backend.config import config

TOKEN = "cfi_geheim_importsleutel_123"
LEES = "cfa_geheim_leestoken_456"
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


class NepCF:
    def __init__(self):
        self.calls = []
        self.antwoord = {}          # pad -> (status, json-of-tekst)

    def __call__(self, req):
        self.calls.append(req)
        status, body = self.antwoord.get(req.url.path, (200, {}))
        if isinstance(body, str):
            return httpx.Response(status, text=body)
        return httpx.Response(status, json=body)


@pytest.fixture
def nep(tmp_path, monkeypatch):
    (tmp_path / "cfi").write_text(TOKEN + "\n")
    monkeypatch.setattr(config, "CLUSTERFORGE_TOKEN_FILE", str(tmp_path / "cfi"))
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_TOKEN_FILE", str(tmp_path / "geen"))
    monkeypatch.setattr(config, "CLUSTERFORGE_AUTH_STYLE", "bearer")
    monkeypatch.setattr(config, "CLUSTERFORGE_URL", "https://cf.test/api/import/v1/nmap")
    monkeypatch.setattr(config, "CLUSTERFORGE_FINDINGS_URL", "https://cf.test/api/import/v1/findings")
    monkeypatch.setattr(config, "CLUSTERFORGE_RUN_STATUS_URL", "https://cf.test/api/import/v1/runs/{id}")
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_URL", "https://cf.test/api/v1/pentest/nodes")
    n = NepCF()
    echt = httpx.Client
    # trust_env=False: anders gaat https-verkeer via de proxy uit de omgeving.
    monkeypatch.setattr(cf.httpx, "Client",
                        lambda **kw: echt(transport=httpx.MockTransport(n), trust_env=False, **kw))
    return n, tmp_path


def _xml(d, naam="scan.xml", inhoud=b"<nmaprun/>"):
    p = d / naam
    p.write_bytes(inhoud)
    return str(p)


# --- nmap-upload --------------------------------------------------------------

def test_upload_bearer_multipart_en_run_id(nep):
    n, d = nep
    n.antwoord["/api/import/v1/nmap"] = (201, {"run_id": "r-9", "hosts_up": 1})
    leeg = _xml(d, "leeg.xml", b"")
    res = cf.upload_nmap_xml([_xml(d), leeg, str(d / "bestaatniet.xml")])
    req = n.calls[0]
    assert req.headers["authorization"] == f"Bearer {TOKEN}"
    body = req.content
    assert b'name="file"; filename="scan.xml"' in body and b"leeg.xml" not in body
    assert res["status"] == 201 and res["run_id"] == "r-9"


def test_upload_apikey_stijl(nep, monkeypatch):
    n, d = nep
    monkeypatch.setattr(config, "CLUSTERFORGE_AUTH_STYLE", "apikey")
    cf.upload_nmap_xml([_xml(d)])
    assert n.calls[0].headers["x-api-key"] == TOKEN and "authorization" not in n.calls[0].headers


@pytest.mark.parametrize("code, hint", [(401, "foute/ontbrekende importsleutel"),
                                        (429, "rate-limit"), (500, "HTTP 500")])
def test_upload_foutcodes_zonder_token(nep, code, hint):
    n, d = nep
    n.antwoord["/api/import/v1/nmap"] = (code, {"error": "x"})
    with pytest.raises(cf.ClusterForgeError) as e:
        cf.upload_nmap_xml([_xml(d)])
    assert hint in str(e.value) and TOKEN not in str(e.value)


def test_upload_zonder_bestanden_of_token(nep, monkeypatch):
    n, d = nep
    with pytest.raises(cf.ClusterForgeError, match="geen"):
        cf.upload_nmap_xml([_xml(d, "leeg.xml", b"")])
    monkeypatch.setattr(config, "CLUSTERFORGE_TOKEN_FILE", str(d / "weg"))
    with pytest.raises(cf.ClusterForgeError, match="niet leesbaar"):
        cf.upload_nmap_xml([_xml(d)])
    assert n.calls == []


def test_upload_geen_json_antwoord(nep):
    n, d = nep
    n.antwoord["/api/import/v1/nmap"] = (201, "OK")
    res = cf.upload_nmap_xml([_xml(d)])
    assert res["run_id"] is None and res["body"] == "OK"


# --- run-status ---------------------------------------------------------------

def test_run_status(nep, monkeypatch):
    n, _ = nep
    n.antwoord["/api/import/v1/runs/r-9"] = (200, {"status": "klaar", "fixed": [{"port": 22}]})
    st = cf.run_status("r-9")
    assert st["ok"] and n.calls[0].url.path == "/api/import/v1/runs/r-9"
    assert cf.normaliseer_cf_status(st)["aantal_gefixt"] == 1
    n.antwoord["/api/import/v1/runs/r-10"] = (404, {})
    with pytest.raises(cf.ClusterForgeError, match="404"):
        cf.run_status("r-10")
    assert cf.run_status("")["ok"] is False
    monkeypatch.setattr(config, "CLUSTERFORGE_RUN_STATUS_URL", "")
    assert cf.run_status("r-9")["ok"] is False


@pytest.mark.parametrize("rid", ["../../v1/pentest/nodes", "r-9?scope=alles", "r 9", "r/9", "a" * 65])
def test_run_status_weigert_vreemde_run_id(nep, rid):
    """Backlog I1: een run-id die geen korte code is, gaat nooit in een URL."""
    n, _ = nep
    with pytest.raises(cf.ClusterForgeError, match="ongeldige CF-run-id"):
        cf.run_status(rid)
    assert n.calls == []


def test_run_status_getal_als_id(nep):
    n, _ = nep
    n.antwoord["/api/import/v1/runs/42"] = (200, {"status": "klaar"})
    assert cf.run_status(42)["ok"] and n.calls[0].url.path == "/api/import/v1/runs/42"


# --- inventaris ---------------------------------------------------------------

def test_inventaris_leestoken_gaat_voor(nep, monkeypatch):
    n, d = nep
    n.antwoord["/api/v1/pentest/nodes"] = (200, {"items": []})
    cf.haal_inventory()
    assert n.calls[-1].headers["authorization"] == f"Bearer {TOKEN}"       # terugval op cfi_
    (d / "cfa").write_text(LEES)
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_TOKEN_FILE", str(d / "cfa"))
    cf.haal_inventory()
    assert n.calls[-1].headers["authorization"] == f"Bearer {LEES}"


def test_inventaris_vormen_en_fouten(nep):
    n, _ = nep
    n.antwoord["/api/v1/pentest/nodes"] = (200, [{"ip": "10.0.0.1", "node_type": "production"}])
    assert cf.haal_inventory()["nodes"][0]["ip"] == "10.0.0.1"           # kale lijst
    n.antwoord["/api/v1/pentest/nodes"] = (200, "geen json")
    with pytest.raises(cf.ClusterForgeError, match="mislukt"):
        cf.haal_inventory()
    n.antwoord["/api/v1/pentest/nodes"] = (403, {})
    with pytest.raises(cf.ClusterForgeError, match="403"):
        cf.haal_inventory()


def test_vertaling_is_fail_safe():
    ruw = {"ok": True, "items": [
        # Productie die (per fout) toestemming meekrijgt: moet UIT.
        {"primary_ip": "10.0.0.1", "node_type": "production", "pentest_allowed": True,
         "rollback_allowed": True, "pentest_window": "ma 20-22"},
        # Kloon met toestemming als object + venster.
        {"ip": "10.0.250.10", "node_type": "template-clone", "id": "uuid-1",
         "pentest_allowed": {"enabled": True, "window": "ma-vr 20-22"}, "rollback_allowed": "ja",
         "proxmox": {"type": "lxc", "vmid": 9103, "host": "I9"}},
        # Onbekend type met een 'pentest'-tag: blijft productie.
        {"ip": "10.0.0.2", "node_type": "unknown", "tags": ["pentest"], "pentest_allowed": True},
        # Geen node_type maar wel de kloon-tag: wegwerp, toestemming default uit.
        {"ip": "10.0.250.11", "tags": ["wegwerp"]},
        {"hostname": "zonder-ip", "node_type": "template-clone"},
        "rommel",
    ]}
    uit = {d["ip"]: d for d in cf.normaliseer_inventory(ruw)}
    assert set(uit) == {"10.0.0.1", "10.0.250.10", "10.0.0.2", "10.0.250.11"}
    p = uit["10.0.0.1"]
    assert (p["doeltype"], p["pentest_allowed"], p["rollback_allowed"], p["pentest_venster"]) == \
        ("productie", False, False, "")
    k = uit["10.0.250.10"]
    assert (k["doeltype"], k["pentest_allowed"], k["rollback_allowed"], k["pentest_venster"]) == \
        ("wegwerp", True, True, "ma-vr 20-22")
    assert (k["vm_type"], k["vm_id"], k["proxmox_node"], k["cf_node_id"]) == ("lxc", 9103, "I9", "uuid-1")
    assert uit["10.0.0.2"]["doeltype"] == "productie" and uit["10.0.0.2"]["pentest_allowed"] is False
    assert uit["10.0.250.11"]["doeltype"] == "wegwerp" and uit["10.0.250.11"]["pentest_allowed"] is False
    assert cf.levert_node_type(ruw) and not cf.levert_node_type({"items": [{"ip": "1.2.3.4"}]})
    assert cf.normaliseer_inventory({"ok": False, "items": ruw["items"]}) == []


# --- findings-push ------------------------------------------------------------

def test_findings_push(nep, monkeypatch):
    n, d = nep
    n.antwoord["/api/import/v1/findings"] = (201, {"run_id": "r-11"})
    monkeypatch.setattr(cf.db, "query", lambda q, p: [
        {"id": "F-1", "host": "10.0.250.10", "port": 22, "proto": "tcp", "service": "ssh",
         "severity": "HOOG", "title": "Terrapin", "status": "Bevestigd",
         "refs": "zie cve-2023-48795", "ai_score": 7.5}])
    res = cf.push_findings({"cf_node_id": ""}, ["F-1"], _xml(d))
    assert res == {"ok": True, "run_id": "r-11", "aantal": 1, "status": 201}
    body = n.calls[0].content.decode()
    deel = body.split('name="findings"')[1].split("\r\n\r\n", 1)[1].split("\r\n--", 1)[0]
    payload = json.loads(deel)
    assert "cf_node_id" not in payload                    # leeg = weglaten (CF verwacht een UUID)
    assert payload["findings"][0]["cve"] == "CVE-2023-48795" and payload["findings"][0]["host"] == "10.0.250.10"
    assert 'name="file"; filename="scan.xml"' in body
    # Zonder XML-bijlage stuurt httpx een gewoon formulier (urlencoded); het veld
    # 'findings' is hetzelfde.
    from urllib.parse import parse_qs
    cf.push_findings({"cf_node_id": "uuid-1"}, ["F-1"])
    tweede = json.loads(parse_qs(n.calls[1].content.decode())["findings"][0])
    assert tweede["cf_node_id"] == "uuid-1"
    assert cf.push_findings({}, [])["ok"] is False
    n.antwoord["/api/import/v1/findings"] = (502, {})
    with pytest.raises(cf.ClusterForgeError, match="502"):
        cf.push_findings({}, ["F-1"])


# --- de sync zelf, met test-DB ------------------------------------------------

@db_nodig
def test_sync_regels(nep, monkeypatch):
    from backend import db
    n, _ = nep
    monkeypatch.setattr(cf, "markeer_verdwenen", lambda ips: 0)   # B2 heeft eigen tests
    db.execute("INSERT INTO targets (ip, hostname, in_scope, doeltype, pentest_allowed) "
               "VALUES ('10.0.250.141', 'was-kloon', TRUE, 'wegwerp', TRUE) "
               "ON CONFLICT (ip) DO UPDATE SET in_scope = TRUE, doeltype = 'wegwerp', "
               "pentest_allowed = TRUE RETURNING id")
    db.execute("DELETE FROM targets WHERE ip = '10.0.250.142' RETURNING id") if db.query(
        "SELECT 1 FROM targets WHERE ip = '10.0.250.142'") else None
    n.antwoord["/api/v1/pentest/nodes"] = (200, {"items": [
        {"ip": "10.0.250.141", "node_type": "production", "pentest_allowed": True},
        {"ip": "10.0.250.142", "node_type": "template-clone", "pentest_allowed": True,
         "hostname": "nieuwe-kloon"},
    ]})
    res = cf.sync_targets_vanuit_cf()
    assert res["ok"] and res["nieuw"] == 1 and res["bijgewerkt"] == 1
    rij = {str(r["ip"]): r for r in db.query(
        "SELECT ip, in_scope, doeltype, pentest_allowed FROM targets "
        "WHERE ip IN ('10.0.250.141', '10.0.250.142')")}
    oud, nieuw = rij["10.0.250.141"], rij["10.0.250.142"]
    # Kloon -> productie: toestemming ingetrokken, maar in_scope blijft Jonas' keuze.
    assert (oud["doeltype"], oud["pentest_allowed"], oud["in_scope"]) == ("productie", False, True)
    # Nieuw doel: nooit automatisch in scope, ook niet als CF toestemming geeft.
    assert (nieuw["doeltype"], nieuw["pentest_allowed"], nieuw["in_scope"]) == ("wegwerp", True, False)

    # Zonder node_type: hele sync geweigerd, niets gewijzigd.
    n.antwoord["/api/v1/pentest/nodes"] = (200, {"items": [{"ip": "10.0.250.141"}]})
    assert "node_type" in cf.sync_targets_vanuit_cf()["fout"]
    assert db.query("SELECT doeltype FROM targets WHERE ip = '10.0.250.141'")[0]["doeltype"] == "productie"
