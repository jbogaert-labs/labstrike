# =============================================================================
# tests/test_doelknoppen.py  -  De knoppen op de doelpagina (backlog G6)
# =============================================================================
# WAT:   via de echte app (TestClient, test-DB): doel toevoegen (VLAN uit het IP,
#        rommel als doeltype = productie), doeltype wegwerp/productie (terug naar
#        productie trekt de toestemmingen in), pentest_allowed enkel op wegwerp,
#        rollback_allowed, archiveren (buiten scope + toestemmingen weg) en
#        herstellen (scope blijft uit), 'terug' nooit als open redirect, en elke
#        knop in het actielogboek.
# WAAROM: dit zijn de knoppen die een doel aanvalbaar maken. Elk moet fail-safe
#        zijn; main.py stond op 58 %.
# =============================================================================
import os

import pytest

from backend.config import config

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.148"


@pytest.fixture
def c(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import db
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    db.execute("DELETE FROM targets WHERE ip = %s RETURNING id", (IP,))
    yield TestClient(app, follow_redirects=False)
    db.execute("UPDATE targets SET in_scope = FALSE, doeltype = 'productie', pentest_allowed = FALSE, "
               "rollback_allowed = FALSE WHERE ip = %s RETURNING id", (IP,))


def _doel():
    from backend import db
    return db.query("SELECT * FROM targets WHERE ip = %s", (IP,))[0]


def _post(c, pad, **data):
    r = c.post(pad, data=data)
    assert r.status_code == 303, r.text[:200]
    return r.headers["location"]


def test_toevoegen_en_opnieuw_als_productie(c):
    assert _post(c, "/targets", ip=IP, hostname="g6", in_scope="true", doeltype="WEGWERP!") == "/"
    d = _doel()
    assert d["vlan"] == 250 and d["in_scope"] and d["doeltype"] == "productie"   # rommel = productie
    _post(c, "/targets", ip=IP, hostname="g6", doeltype="wegwerp", vm_id="9103", vm_type="lxc")
    tid = _doel()["id"]
    _post(c, f"/targets/{tid}/pentest_allowed", aan="aan")
    _post(c, f"/targets/{tid}/rollback_allowed", aan="aan")
    assert _doel()["pentest_allowed"] and _doel()["vm_id"] == 9103 and _doel()["vm_type"] == "lxc"
    # Opnieuw toevoegen als productie: toestemmingen weg (vroeger bleven ze staan).
    _post(c, "/targets", ip=IP, hostname="g6")
    d = _doel()
    assert d["doeltype"] == "productie" and not d["pentest_allowed"] and not d["rollback_allowed"]


def test_doeltype_en_toestemmingen(c):
    _post(c, "/targets", ip=IP, hostname="g6")
    tid = _doel()["id"]
    # Op productie kan pentest_allowed niet aan, en sinds O1 zegt de melding dat ook
    # (vroeger "pentest=aan" terwijl er niets veranderde).
    assert _post(c, f"/targets/{tid}/pentest_allowed", aan="aan", terug=f"/targets/{tid}") == \
        f"/targets/{tid}?pentest=fout:enkel%20op%20een%20wegwerp-doel"
    assert _doel()["pentest_allowed"] is False

    assert _post(c, f"/targets/{tid}/doeltype", doeltype="wegwerp").endswith("doeltype=wegwerp")
    _post(c, f"/targets/{tid}/pentest_allowed", aan="ja")
    _post(c, f"/targets/{tid}/rollback_allowed", aan="1")
    d = _doel()
    assert d["doeltype"] == "wegwerp" and d["pentest_allowed"] and d["rollback_allowed"]

    _post(c, f"/targets/{tid}/rollback_allowed", aan="uit")
    assert _doel()["rollback_allowed"] is False
    _post(c, f"/targets/{tid}/rollback_allowed", aan="aan")
    # Terug naar productie (ook met rommel als waarde): alles in één keer ingetrokken.
    _post(c, f"/targets/{tid}/doeltype", doeltype="iets-anders")
    d = _doel()
    assert d["doeltype"] == "productie" and not d["pentest_allowed"] and not d["rollback_allowed"]


def test_archiveren_en_herstellen(c):
    _post(c, "/targets", ip=IP, hostname="g6", in_scope="true", doeltype="wegwerp")
    tid = _doel()["id"]
    _post(c, f"/targets/{tid}/pentest_allowed", aan="aan")
    assert _post(c, f"/targets/{tid}/archiveer").endswith("archief=weg")
    d = _doel()
    assert d["gearchiveerd"] and not d["in_scope"] and not d["pentest_allowed"]
    assert d["gearchiveerd_door"].startswith("ui")
    _post(c, f"/targets/{tid}/herstel")
    d = _doel()
    # Terug zichtbaar, maar scope en toestemming blijven uit tot iemand ze aanzet.
    assert not d["gearchiveerd"] and not d["in_scope"] and not d["pentest_allowed"]


@pytest.mark.parametrize("terug, basis", [
    ("https://evil.example/", "/"), ("//evil.example", "/"), ("/targets/5/../../logboek", "/"),
    ("/targets/5", "/targets/5"), ("", "/"),
])
def test_terug_nooit_open_redirect(c, terug, basis):
    _post(c, "/targets", ip=IP, hostname="g6")
    tid = _doel()["id"]
    loc = _post(c, f"/targets/{tid}/rollback_allowed", aan="uit", terug=terug)
    assert loc.split("?")[0] == basis


def test_elke_knop_in_het_logboek(c):
    from backend import db
    _post(c, "/targets", ip=IP, hostname="g6")
    tid = _doel()["id"]
    voor = db.query("SELECT COALESCE(MAX(id), 0) AS m FROM action_log")[0]["m"]
    for pad, data in ((f"/targets/{tid}/doeltype", {"doeltype": "wegwerp"}),
                      (f"/targets/{tid}/pentest_allowed", {"aan": "aan"}),
                      (f"/targets/{tid}/archiveer", {})):
        _post(c, pad, **data)
    rijen = db.query("SELECT actie, target_id, details FROM action_log WHERE id > %s AND target_id = %s",
                     (voor, tid))
    assert len(rijen) == 3 and all(r["actie"] == "http.POST" for r in rijen)
