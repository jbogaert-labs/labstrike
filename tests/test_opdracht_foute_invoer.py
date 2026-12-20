# =============================================================================
# tests/test_opdracht_foute_invoer.py  -  Opdrachtroutes met foute invoer (N6)
# =============================================================================
# WAT:   elke opdrachtroute met een onbekend, negatief, nul- of te groot nummer, en
#        het opslaan/koppelen met rare formulierwaarden (NUL-teken, 5.000 tekens,
#        tekst als nummer, kapotte datum/uur, dubbele naam). Telkens een leesbare
#        melding of een 404/422, nooit een 500 en nooit de ruwe Python/DB-fout.
# WAAROM: drie bugs: 'stop' op een onbekend nummer gaf een 500 (en logde een stop
#        die nooit gebeurde); een onbekend doel koppelen meldde "Doel gekoppeld";
#        meldingen toonden ruwe tekst als "duplicate key value … DETAIL …".
# =============================================================================
import os
import uuid
from urllib.parse import parse_qs, urlparse

import pytest

from backend.config import config

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

GROOT = "99999999999"


@pytest.fixture
def c(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from backend import db, engagements
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    voor = engagements.actief()
    yield TestClient(app, follow_redirects=False, raise_server_exceptions=False)
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE engagements SET actief = (id = %s)", (voor["id"] if voor else -1,))
        conn.commit()


def _fout(r) -> str:
    assert r.status_code == 303, (r.status_code, r.text[:200])
    q = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
    assert "ok" not in q, q
    return q["fout"]


@pytest.mark.parametrize("eid", ["999999", GROOT, "-1", "0"])
def test_onbekend_nummer_nooit_500(c, eid):
    from backend import engagements
    aantal = len(engagements.events(None, 1000))
    for m, pad, kw in [
        ("post", "activeer", {}), ("post", "stop", {}),
        ("post", "toestemming", {"files": {"document": ("a.pdf", b"%PDF-1.4")}}),
        ("post", "doelen-import", {"data": {"tekst": "10.0.250.173"}}),
        ("post", "huisstijl", {"data": {"kleur": "#ffffff"}}),
        ("get", "toestemming", {}), ("get", "archief.zip", {}), ("get", "bevindingen.csv", {}),
    ]:
        r = getattr(c, m)(f"/opdrachten/{eid}/{pad}", **kw)
        assert r.status_code < 500, (m, pad, r.status_code)
    assert c.get(f"/opdrachten?bewerk={eid}").status_code == 200
    assert "onbekende opdracht" in _fout(c.post(f"/opdrachten/{eid}/stop"))
    assert len(engagements.events(None, 1000)) == aantal      # geen spook-event


@pytest.mark.parametrize("velden, melding", [
    ({"naam": "x\x00y"}, "ongeldig teken"),
    ({"naam": "a" * 5000}, "te lang"),
    ({"eid": "abc"}, "ongeldig nummer"),
    ({"eid": GROOT}, "onbekende opdracht"),
    ({"venster_start": "gisteren"}, "ongeldige datum"),
    ({"dag_start": "25:99", "dag_eind": "26:00"}, "ongeldige datum"),
    ({"contact_email": "a\x00b"}, "ongeldig teken"),
    ({"scope_subnets": "kapot/99"}, "geen geldig IP"),
])
def test_rare_formulierwaarden(c, velden, melding):
    form = {"naam": f"N6 {uuid.uuid4().hex[:8]}", **velden}
    r = c.post("/opdrachten", data=form)
    tekst = _fout(r)
    assert melding in tekst, tekst
    assert "invalid literal" not in tekst and "PostgreSQL" not in tekst
    assert "bewerk=abc" not in r.headers["location"]


def test_dubbele_naam_leesbaar(c):
    naam = f"N6 dubbel {uuid.uuid4().hex[:8]}"
    assert c.post("/opdrachten", data={"naam": naam}).status_code == 303
    tekst = _fout(c.post("/opdrachten", data={"naam": naam}))
    assert tekst == "er bestaat al een opdracht met die naam"


def test_onbekend_doel_koppelen(c):
    from backend import engagements
    aantal = len(engagements.events(None, 1000))
    for tid in ("999999", GROOT, "-1"):
        assert _fout(c.post("/opdrachten/doel", data={"target_id": tid})) == "onbekend doel"
    assert _fout(c.post("/opdrachten/doel", data={"target_id": "1", "eid": "abc"})) == "ongeldig nummer"
    assert c.post("/opdrachten/doel", data={"target_id": "abc"}).status_code == 422
    assert len(engagements.events(None, 1000)) == aantal


def test_import_met_nul_teken(c):
    eid = int(parse_qs(urlparse(c.post("/opdrachten", data={"naam": f"N6 imp {uuid.uuid4().hex[:6]}"})
                                .headers["location"]).query)["bewerk"][0])
    for t in ("\x00", "10.0.250.173\x00,x"):
        assert c.post(f"/opdrachten/{eid}/doelen-import", data={"tekst": t}).status_code == 200
        r = c.post(f"/opdrachten/{eid}/doelen-import", data={"tekst": t, "actie": "opslaan"})
        assert r.status_code == 303
