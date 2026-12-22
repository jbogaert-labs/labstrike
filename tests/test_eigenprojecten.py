# =============================================================================
# tests/test_eigenprojecten.py  -  Plugin: eigen projecten als pentest-doelen
# =============================================================================
# WAT:   (1) zonder DB: het manifest laadt en valideert (6 projecten, unieke slugs,
#            aiverslag = nooit-aanvallen op de AI-box); aanvalsplan is leeg en raakt
#            de DB NIET voor een nooit-aanvallen-project; aanvalsplan ordent
#            read-only -> exploit en meldt ontbrekende exploit-id's; registreren
#            weigert een nooit-aanvallen-project, een ongeldig IP en een IP dat de
#            scope-poort blokkeert (o.a. de AI-box); de API-routes (lijst/plan/doel)
#            met nagebootste logica, incl. 403 zonder beheerrechten en 400 bij een
#            fout.
#        (2) met test-DB: registreren is fail-safe (doeltype 'productie', in_scope
#            FALSE, geen pentest/rollback-recht) en idempotent; status() telt; en
#            aanvalsplan lost de echt-geseede exploits op.
# WAAROM: dit is de rem die ervoor zorgt dat "mijn projecten pentesten" nooit per
#        ongeluk een productie-doel live of destructief-aanvalbaar maakt, en de
#        AI-box nooit raakt.
# =============================================================================
import os

import pytest

from backend import eigenprojecten
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


# --- 1. manifest -------------------------------------------------------------
def test_manifest_laadt():
    projecten = eigenprojecten.lijst()
    slugs = [p["slug"] for p in projecten]
    # De projecten die de beheerder noemde (+ cssthema voor de web-pentestmodule, 13-12).
    assert set(slugs) == {"media-platform", "homepage", "vaultx", "cssthema", "clusterforge",
                          "aiverslag"}  # cssthema: 13-12, web-pentestmodule
    assert len(slugs) == len(set(slugs))  # unieke slugs
    for p in projecten:
        assert p["naam"] and p["repo"].startswith("https://github.com/")


def test_aiverslag_nooit_aanvallen():
    p = eigenprojecten.get("aiverslag")
    assert p and p["nooit_aanvallen"] is True
    # De AI-box CT 151: staat bewust in het manifest, maar met het nooit-aanvallen-vlag.
    # Publieke release: geen eigen IP meer in het manifest; nooit_aanvallen beschermt.
    assert p["ip"] == ""
    assert p["exploits"] == []


def test_get_onbekend():
    assert eigenprojecten.get("bestaat-niet") is None


# --- 2. aanvalsplan ----------------------------------------------------------
def test_aanvalsplan_nooit_aanvallen_raakt_db_niet(monkeypatch):
    # Een nooit-aanvallen-project geeft een leeg plan zónder de DB te raken.
    def _ontplof(*a, **k):
        raise AssertionError("db.query zou niet aangeroepen mogen worden")
    monkeypatch.setattr(eigenprojecten.db, "query", _ontplof)
    plan = eigenprojecten.aanvalsplan("aiverslag")
    assert plan["nooit_aanvallen"] is True and plan["aanvallen"] == [] and plan["ontbrekend"] == []


def test_aanvalsplan_ordent_en_meldt_ontbrekend(monkeypatch):
    # homepage verwijst naar meerdere exploit-id's; boots de catalogus na met een
    # exploit (gevaarlijk) vóór een read-only, en laat er één ontbreken.
    def _fake_query(sql, params=()):
        return [
            {"id": "EXP-web-sqlmap", "naam": "sqlmap", "categorie": "web",
             "beschrijving": "x", "destructiveness": "exploit", "default_score": 9.0, "enabled": True},
            {"id": "EXP-recon-nmap-top100", "naam": "nmap", "categorie": "recon",
             "beschrijving": "y", "destructiveness": "read-only", "default_score": 0.0, "enabled": True},
        ]
    monkeypatch.setattr(eigenprojecten.db, "query", _fake_query)
    plan = eigenprojecten.aanvalsplan("homepage")
    # Read-only eerst, gevaarlijk achteraan.
    assert plan["aanvallen"][0]["destructiveness"] == "read-only"
    assert plan["aanvallen"][-1]["destructiveness"] == "exploit"
    assert plan["aanvallen"][0]["toegestaan_op"].startswith("productie")
    assert "wegwerp" in plan["aanvallen"][-1]["toegestaan_op"]
    # Alle manifest-id's die niet in de (nagebootste) catalogus zaten -> ontbrekend.
    assert "EXP-pg-exposed" in plan["ontbrekend"]


def test_aanvalsplan_onbekend_project():
    with pytest.raises(eigenprojecten.ProjectError):
        eigenprojecten.aanvalsplan("bestaat-niet")


# --- 3. registreren weigeren (zonder DB) -------------------------------------
def test_registreer_weigert_nooit_aanvallen():
    with pytest.raises(eigenprojecten.ProjectError):
        eigenprojecten.registreer_doel("aiverslag", "10.0.250.5", door="test")


def test_registreer_weigert_ongeldig_ip():
    with pytest.raises(eigenprojecten.ProjectError):
        eigenprojecten.registreer_doel("homepage", "geen-ip", door="test")


def test_registreer_weigert_scope_block(monkeypatch):
    # De AI-box op de nooit-aanraken-lijst: de scope-poort weigert vóór de DB.
    monkeypatch.setattr(config, "ONLY_PRIVATE_RANGES", False)
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151/32"])
    with pytest.raises(eigenprojecten.ProjectError) as e:
        eigenprojecten.registreer_doel("homepage", "10.0.10.151", door="test")
    assert "scope" in str(e.value).lower()


# --- 4. API-routes (nagebootste logica, zonder DB) ---------------------------
@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app, follow_redirects=False)


def test_api_lijst(client, monkeypatch):
    monkeypatch.setattr(eigenprojecten, "status", lambda: [{"slug": "homepage", "geregistreerd": 0}])
    r = client.get("/api/eigenprojecten")
    assert r.status_code == 200 and r.json()[0]["slug"] == "homepage"


def test_api_plan_ok_en_fout(client, monkeypatch):
    monkeypatch.setattr(eigenprojecten, "aanvalsplan",
                        lambda slug: {"slug": slug, "aanvallen": [], "ontbrekend": []})
    assert client.get("/api/eigenprojecten/homepage/plan").status_code == 200

    def _fout(slug):
        raise eigenprojecten.ProjectError("onbekend")
    monkeypatch.setattr(eigenprojecten, "aanvalsplan", _fout)
    r = client.get("/api/eigenprojecten/x/plan")
    assert r.status_code == 400 and "fout" in r.json()


def test_api_registreer_403_zonder_rechten(client, monkeypatch):
    # Login AAN + geen beheerder -> 403, en registreer_doel wordt NIET aangeroepen.
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    from backend import eigenprojecten_web
    monkeypatch.setattr(eigenprojecten_web.auth, "mag_beheren_request", lambda req: False)

    def _ontplof(*a, **k):
        raise AssertionError("registreer_doel zou niet aangeroepen mogen worden")
    monkeypatch.setattr(eigenprojecten_web.eigenprojecten, "registreer_doel", _ontplof)
    r = client.post("/api/eigenprojecten/homepage/doel", data={"ip": "10.0.250.5"})
    assert r.status_code == 403


def test_api_registreer_ok_en_fout(client, monkeypatch):
    from backend import eigenprojecten_web
    monkeypatch.setattr(eigenprojecten_web.eigenprojecten, "registreer_doel",
                        lambda slug, ip, door, hostname="": {"slug": slug, "ip": ip, "actie": "nieuw"})
    r = client.post("/api/eigenprojecten/homepage/doel", data={"ip": "10.0.250.5"})
    assert r.status_code == 200 and r.json()["actie"] == "nieuw"

    def _fout(slug, ip, door, hostname=""):
        raise eigenprojecten.ProjectError("buiten scope")
    monkeypatch.setattr(eigenprojecten_web.eigenprojecten, "registreer_doel", _fout)
    r = client.post("/api/eigenprojecten/homepage/doel", data={"ip": "1.2.3.4"})
    assert r.status_code == 400 and "fout" in r.json()


# --- 5. met test-DB ----------------------------------------------------------
@db_nodig
def test_registreer_fail_safe_en_idempotent(monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "ONLY_PRIVATE_RANGES", False)
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    # Eigen IP dat geen andere test gebruikt. WAAROM: test_e2e_keten laat op
    # 10.0.250.77 runs + findings achter; de DELETE hieronder faalde dan op de
    # foreign key findings.first_run_id (CI rood op main sinds #279).
    ip = "10.0.247.77"
    db.execute("DELETE FROM targets WHERE ip = %s", (ip,))

    r1 = eigenprojecten.registreer_doel("homepage", ip, door="test")
    assert r1["actie"] == "nieuw"
    rij = db.query("""SELECT doeltype, in_scope, pentest_allowed, rollback_allowed, eigen_project
                      FROM targets WHERE ip = %s""", (ip,))[0]
    # Fail-safe: productie, niet live, geen enkele destructieve toestemming.
    assert rij["doeltype"] == "productie"
    assert rij["in_scope"] is False
    assert rij["pentest_allowed"] is False and rij["rollback_allowed"] is False
    assert rij["eigen_project"] == "homepage"

    # Opnieuw hetzelfde IP: enkel koppelen, verandert de veiligheidsvelden niet.
    db.execute("UPDATE targets SET in_scope = FALSE WHERE ip = %s", (ip,))
    r2 = eigenprojecten.registreer_doel("homepage", ip, door="test")
    assert r2["actie"] == "gekoppeld"
    rij2 = db.query("SELECT doeltype, in_scope FROM targets WHERE ip = %s", (ip,))[0]
    assert rij2["doeltype"] == "productie" and rij2["in_scope"] is False

    st = {s["slug"]: s for s in eigenprojecten.status()}
    assert st["homepage"]["geregistreerd"] >= 1 and ip in st["homepage"]["ips"]
    db.execute("DELETE FROM targets WHERE ip = %s", (ip,))


@db_nodig
def test_aanvalsplan_lost_geseede_exploits_op():
    # homepage verwijst naar o.a. EXP-recon-nmap-top100 (read-only) die in seed.sql staat.
    plan = eigenprojecten.aanvalsplan("homepage")
    ids = [a["id"] for a in plan["aanvallen"]]
    assert "EXP-recon-nmap-top100" in ids
    # Read-only staat vooraan.
    assert plan["aanvallen"][0]["destructiveness"] == "read-only"
