# =============================================================================
# tests/test_doelimport.py  -  doelen importeren via CSV (backlog D8)
# =============================================================================
# WAT:   lezen (komma/puntkomma, kopregel, BOM, commentaar, limieten), beoordelen
#        tegen de globale poort en de opdrachtscope, en importeren: nieuwe doelen
#        altijd 'productie', in_scope enkel op verzoek, bestaande doelen van een
#        andere opdracht nooit overgenomen, en de server beoordeelt opnieuw.
# WAAROM: een bulk-import is een snelle manier om veel doelen tegelijk binnen te
#        halen; elke rem die bij handmatig invoeren geldt, moet hier ook gelden.
# =============================================================================
import os

import pytest

from backend import doelimport
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


def test_lees():
    r, f = doelimport.lees("\ufeffip;hostname;rol\n10.0.250.10;web-01;web\n\n# commentaar\n10.0.250.11\n")
    assert f is None and [x["ip"] for x in r] == ["10.0.250.10", "10.0.250.11"]
    assert r[0]["hostname"] == "web-01" and r[1]["hostname"] == ""
    assert doelimport.lees("")[1] == "geen doelen gevonden"
    assert "te veel" in doelimport.lees("\n".join(f"10.0.0.{i % 250}" for i in range(600)))[1]
    assert "te groot" in doelimport.lees("x" * (doelimport.MAX_BYTES + 1))[1]


@pytest.fixture
def opdracht(monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.250.66/32"])
    eid = db.execute("""INSERT INTO engagements (naam, scope_subnets, scope_uitsluiten)
                        VALUES ('import-test', '{10.0.250.0/24}', '{10.0.250.99/32}')
                        ON CONFLICT (naam) DO UPDATE SET scope_subnets = EXCLUDED.scope_subnets
                        RETURNING id""")["id"]
    ander = db.execute("""INSERT INTO engagements (naam, scope_subnets) VALUES ('import-ander', '{10.0.0.0/16}')
                          ON CONFLICT (naam) DO UPDATE SET naam = EXCLUDED.naam RETURNING id""")["id"]
    db.execute("DELETE FROM targets WHERE ip << '10.0.250.0/24' AND hostname LIKE 'imp-%%'")
    db.execute("""INSERT INTO targets (ip, hostname, engagement_id) VALUES ('10.0.250.40', 'imp-ander', %s)
                  ON CONFLICT (ip) DO UPDATE SET engagement_id = EXCLUDED.engagement_id""", (ander,))
    db.execute("""INSERT INTO targets (ip, hostname, engagement_id, doeltype) VALUES ('10.0.250.41', 'imp-los', NULL, 'productie')
                  ON CONFLICT (ip) DO UPDATE SET engagement_id = NULL""")
    return db, eid


CSV = """ip,hostname,rol,vm_id,proxmox_node,vm_type
10.0.250.30,imp-nieuw,web,250,I9,lxc
10.0.250.30,imp-dubbel
10.0.250.40,imp-x
10.0.250.41
10.0.250.99
10.0.250.66
10.0.251.5
8.8.8.8
niet-een-ip
10.0.250.31,slecht<script>
10.0.250.32,,,abc
"""


@db_nodig
def test_beoordeel(opdracht):
    _, eid = opdracht
    regels, _ = doelimport.lees(CSV)
    b = {x["regel"]: x for x in doelimport.beoordeel(regels, eid)}
    assert b[2]["status"] == "nieuw"
    assert "dubbel" in b[3]["reden"]
    assert "import-ander" in b[4]["reden"]
    assert b[5]["status"] == "koppelen"
    assert "uitgesloten" in b[6]["reden"]
    assert "nooit-aanraken" in b[7]["reden"]
    assert "buiten de scope-subnetten" in b[8]["reden"]
    assert "privé" in b[9]["reden"] or "buiten" in b[9]["reden"]
    assert "geen geldig IP" in b[10]["reden"]
    assert "hostnaam" in b[11]["reden"]
    assert "vm_id" in b[12]["reden"]


@db_nodig
def test_importeer(opdracht):
    db, eid = opdracht
    t = doelimport.importeer(CSV, eid, in_scope=False, door="test")
    assert t == {"nieuw": 1, "koppelen": 1, "al-gekoppeld": 0, "geweigerd": 9}
    nieuw = db.query("SELECT * FROM targets WHERE ip = '10.0.250.30'")[0]
    assert nieuw["doeltype"] == "productie" and nieuw["in_scope"] is False
    assert nieuw["engagement_id"] == eid and nieuw["vm_id"] == 250 and nieuw["vm_type"] == "lxc"
    assert db.query("SELECT engagement_id FROM targets WHERE ip = '10.0.250.41'")[0]["engagement_id"] == eid
    # Het doel van de andere opdracht is niet overgenomen.
    assert db.query("SELECT engagement_id FROM targets WHERE ip = '10.0.250.40'")[0]["engagement_id"] != eid
    # Tweede keer: alles wat lukte staat nu op 'al gekoppeld'.
    t2 = doelimport.importeer(CSV, eid, in_scope=True, door="test")
    assert t2["nieuw"] == 0 and t2["al-gekoppeld"] == 2


@db_nodig
def test_routes(opdracht, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    db, eid = opdracht
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c = TestClient(app, follow_redirects=False)
    r = c.post(f"/opdrachten/{eid}/doelen-import", data={"tekst": CSV, "actie": "voorbeeld"})
    assert r.status_code == 200 and "geweigerd" in r.text and "Importeren" in r.text
    assert "&lt;script&gt;" in r.text or "<script>" not in r.text.split("<main>")[1].split("</main>")[0]
    assert not db.query("SELECT 1 FROM targets WHERE ip = '10.0.250.30'")   # voorbeeld slaat niets op
    r = c.post(f"/opdrachten/{eid}/doelen-import", data={"tekst": CSV, "actie": "opslaan", "in_scope": "aan"})
    assert r.status_code == 303 and "ok=" in r.headers["location"]
    assert db.query("SELECT in_scope FROM targets WHERE ip = '10.0.250.30'")[0]["in_scope"] is True
