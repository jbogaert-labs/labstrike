# =============================================================================
# tests/test_invoer_robuust.py  -  Invalid input gives 400, never 500 (deep scan 20-12)
# =============================================================================
# WHAT:  (1) POST /targets with something that is not an IP address, with a NUL
#            character, with a Unicode "digit" or with a huge number answers 400
#            (or ignores the bad optional field) instead of a 500 from PostgreSQL;
#        (2) a valid target is still stored, normalised (IP canonical, control
#            characters removed, fields capped);
#        (3) the middleware safety net turns any psycopg DataError into a 400 page
#            with security headers, in the visitor's language; other errors stay 500.
# WHY:   the ZAP active scan produced 443 HTTP 500s on POST /targets (column type
#        inet). Each one was a full traceback in the log and no useful message.
# =============================================================================
import os

import psycopg
import pytest
from fastapi.testclient import TestClient
from starlette.applications import Starlette
from starlette.routing import Route

from backend import actielog, db, webbeveiliging as wb
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def c(monkeypatch):
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)
    return TestClient(app, follow_redirects=False)


@pytest.mark.parametrize("ip", ["ZAP", "www.example.org", "../../etc/passwd", "10.0.0.256",
                                "10.0.0.1\x00", "", "'\"<script>alert(1)</script>"])
def test_ongeldig_ip_geeft_400(c, monkeypatch, ip):
    monkeypatch.setattr(db, "execute", lambda *a, **k: pytest.fail("ongeldig IP naar de DB"))
    r = c.post("/targets", data={"ip": ip})
    assert r.status_code in (400, 422), r.text[:200]
    assert "<script>" not in r.text


@db_nodig
@pytest.mark.parametrize("veld,waarde", [("hostname", "a\x00b"), ("rol", "x\x00"), ("vlan", "²"),
                                         ("vlan", "99999999999999"), ("vm_id", "99999999999999"),
                                         ("vm_id", "٣"), ("proxmox_node", "n\x00")])
def test_rare_optionele_velden_geen_500(c, veld, waarde):
    ip = "10.20.30.231"
    try:
        r = c.post("/targets", data={"ip": ip, veld: waarde})
        assert r.status_code == 303, r.text[:200]
        rij = db.query("SELECT hostname, rol, vlan, vm_id, proxmox_node FROM targets WHERE ip = %s", (ip,))[0]
        assert all("\x00" not in str(v) for v in rij.values())
    finally:
        db.execute("DELETE FROM targets WHERE ip = %s RETURNING id", (ip,))


@db_nodig
def test_geldig_doel_wordt_bewaard_en_genormaliseerd(c):
    try:
        r = c.post("/targets", data={"ip": " 10.20.30.232 ", "hostname": "web\x1b[31m-1\n" + "x" * 400,
                                     "vlan": "30", "vm_id": "123"})
        assert r.status_code == 303
        rij = db.query("SELECT hostname, vlan, vm_id, doeltype, in_scope FROM targets WHERE ip = '10.20.30.232'")[0]
        assert rij["hostname"].startswith("web-1 x") and len(rij["hostname"]) == 253
        assert (rij["vlan"], rij["vm_id"], rij["doeltype"], rij["in_scope"]) == (30, 123, "productie", False)
    finally:
        db.execute("DELETE FROM targets WHERE ip = '10.20.30.232' RETURNING id")


def _app(fout):
    async def kapot(request):
        raise fout
    app = Starlette(routes=[Route("/", kapot, methods=["GET"])])
    app.add_middleware(wb.WebBeveiligingMiddleware)
    return TestClient(app, base_url="http://10.0.10.151:8090", raise_server_exceptions=False)


@pytest.mark.parametrize("fout", [psycopg.DataError("PostgreSQL text fields cannot contain NUL (0x00) bytes"),
                                  psycopg.errors.InvalidTextRepresentation("invalid input syntax for type inet"),
                                  psycopg.errors.NumericValueOutOfRange("integer out of range")])
def test_vangnet_dataerror_is_400(fout):
    c = _app(fout)
    c.cookies.set("taal", "en")
    r = c.get("/")
    assert r.status_code == 400 and "Invalid input" in r.text
    assert r.headers["x-frame-options"] == "DENY"
    c.cookies.set("taal", "nl")
    assert "Ongeldige invoer" in c.get("/").text


@pytest.mark.parametrize("fout", [RuntimeError("stuk"), psycopg.OperationalError("db weg")])
def test_andere_fouten_blijven_500(fout):
    r = _app(fout).get("/")
    assert r.status_code == 500
