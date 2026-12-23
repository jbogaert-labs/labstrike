# =============================================================================
# tests/test_opdrachten_web.py  -  De opdracht-routes van het dashboard (F2)
# =============================================================================
# WAT:   via de echte app (TestClient, test-DB): opdracht aanmaken en foute
#        invoer, activeren zonder en met toestemmingsdocument, het document
#        terughalen (altijd als download), stoppen, een doel koppelen, en de
#        JSON-API zonder serverpaden. Elke stap: de juiste melding in de redirect
#        en de juiste stand in de DB.
# WAAROM: de poort zelf is getest in test_opdrachtpoort.py; dit test dat de knoppen
#        er ook echt naartoe leiden, dat een fout als melding terugkomt in plaats
#        van als 500, en dat er geen bestandspad naar buiten lekt.
# =============================================================================
import os
import uuid
from urllib.parse import parse_qs, urlparse

import pytest

from backend.config import config

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def c(monkeypatch, tmp_path):
    """TestClient zonder login, met eigen RESULTS_DIR, en na afloop dezelfde actieve
    opdracht als ervoor (andere tests in deze DB rekenen daarop)."""
    from fastapi.testclient import TestClient
    from backend import db, engagements
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.0.0/16"])
    voor = engagements.actief()
    yield TestClient(app, follow_redirects=False)
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE engagements SET actief = (id = %s)", (voor["id"] if voor else -1,))
        conn.commit()


def _q(r) -> dict:
    """Querystring van de redirect als dict met enkelvoudige waarden."""
    assert r.status_code == 303, r.text[:300]
    loc = urlparse(r.headers["location"])
    assert loc.path == "/opdrachten"
    return {k: v[0] for k, v in parse_qs(loc.query).items()}


def _nieuw(c, **kw) -> int:
    form = {"naam": f"F2 {uuid.uuid4().hex[:8]}", "klant": "Klant bv",
            "scope_subnets": "10.0.251.0/28", "contact_naam": "Piet",
            "max_destructiveness": "read-only"}
    form.update(kw)
    q = _q(c.post("/opdrachten", data=form))
    assert q.get("ok") == "Opdracht opgeslagen", q
    return int(q["bewerk"])


def test_aanmaken_en_foute_invoer(c):
    from backend import engagements
    eid = _nieuw(c, autonoom_toegestaan="aan")
    e = engagements.get(eid)
    assert e["autonoom_toegestaan"] is True and e["eigen_omgeving"] is False
    assert engagements.events(eid)[0]["door"].startswith("ui")

    # Foute invoer: melding terug, geen 500, en bij bewerken blijft het formulier open.
    q = _q(c.post("/opdrachten", data={"naam": "x", "scope_subnets": "8.8.8.0/24"}))
    assert "globale scope" in q["fout"] and "bewerk" not in q
    q = _q(c.post("/opdrachten", data={"eid": str(eid), "naam": "x", "max_destructiveness": "alles"}))
    assert "onbekende destructiviteit" in q["fout"] and q["bewerk"] == str(eid)

    # De pagina toont waarom ze (nog) niet actief kan.
    pagina = c.get("/opdrachten").text
    assert e["naam"] in pagina and "geen toestemmingsdocument" in pagina


def test_activeren_toestemming_stoppen(c):
    from backend import engagements
    eid = _nieuw(c)

    q = _q(c.post(f"/opdrachten/{eid}/activeer"))
    assert "toestemmingsdocument" in q["fout"]
    assert (engagements.actief() or {}).get("id") != eid

    q = _q(c.post(f"/opdrachten/{eid}/toestemming",
                  files={"document": ("script.sh", b"#!/bin/sh", "text/plain")}))
    assert "niet toegestaan" in q["fout"] and q["bewerk"] == str(eid)

    pdf = b"%PDF-1.7 getekend " + uuid.uuid4().bytes
    q = _q(c.post(f"/opdrachten/{eid}/toestemming",
                  files={"document": ("Getekend contract.pdf", pdf, "application/pdf")}))
    assert q["ok"].startswith("Toestemming bewaard (sha256 ")

    q = _q(c.post(f"/opdrachten/{eid}/activeer"))
    assert q["ok"].startswith("Opdracht actief")
    actief = c.get("/api/opdrachten/actief").json()
    assert actief["id"] == eid
    # Geen serverpaden naar buiten, wel naam + hash.
    assert "toestemming_bestand" not in actief and "rapport_logo" not in actief
    assert actief["toestemming_naam"] == "Getekend contract.pdf" and len(actief["toestemming_sha256"]) == 64
    assert all("toestemming_bestand" not in e for e in c.get("/api/opdrachten").json())

    # Document terughalen: zelfde bytes, altijd als download.
    r = c.get(f"/opdrachten/{eid}/toestemming")
    assert r.status_code == 200 and r.content == pdf
    assert r.headers["content-disposition"].startswith("attachment")
    # De download staat in het actielogboek, met naam + hash, zonder pad.
    from backend import db
    log = db.query("SELECT * FROM action_log WHERE actie = 'opdracht.toestemming_download' "
                   "AND doel = %s ORDER BY id DESC LIMIT 1", (f"opdracht {eid}",))
    assert log and log[0]["resultaat"] == "Getekend contract.pdf"
    assert actief["toestemming_sha256"] in log[0]["details"] and "/opdrachten/" not in log[0]["details"]

    q = _q(c.post(f"/opdrachten/{eid}/stop"))
    assert q["ok"].startswith("Opdracht gestopt")
    assert c.get("/api/opdrachten/actief").json() is None


def test_toestemming_ophalen_zonder_document(c):
    eid = _nieuw(c)
    assert "geen toestemmingsdocument" in _q(c.get(f"/opdrachten/{eid}/toestemming"))["fout"]
    assert "geen toestemmingsdocument" in _q(c.get("/opdrachten/999999/toestemming"))["fout"]


def test_doel_koppelen_en_loskoppelen(c):
    from backend import db
    eid = _nieuw(c)
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES ('10.0.251.5', 'f2') "
                     "ON CONFLICT (ip) DO UPDATE SET engagement_id = NULL RETURNING id")["id"]
    assert _q(c.post("/opdrachten/doel", data={"target_id": tid, "eid": str(eid)}))["ok"] == "Doel gekoppeld"
    assert db.query("SELECT engagement_id FROM targets WHERE id = %s", (tid,))[0]["engagement_id"] == eid
    _q(c.post("/opdrachten/doel", data={"target_id": tid, "eid": ""}))
    assert db.query("SELECT engagement_id FROM targets WHERE id = %s", (tid,))[0]["engagement_id"] is None
    assert "onbekende opdracht" in _q(c.post("/opdrachten/doel",
                                             data={"target_id": tid, "eid": "999999"}))["fout"]


def test_import_en_archief_van_onbekende_opdracht(c):
    q = _q(c.post("/opdrachten/999999/doelen-import", data={"tekst": "10.0.251.6"}))
    assert q["fout"] == "onbekende opdracht"
    assert "fout" in _q(c.get("/opdrachten/999999/archief.zip"))


def test_banner_nu_open_of_dicht(c):
    """De banner zegt of er nu iets mag draaien, en wanneer weer."""
    from backend import db, engagements
    eid = _nieuw(c, eigen_omgeving="aan", toestemming_notitie="eigen lab")
    _q(c.post(f"/opdrachten/{eid}/activeer"))
    assert 'id="nu-open"' in c.get("/opdrachten").text
    assert "<b>Nu open</b>" in c.get("/opdrachten").text
    engagements.stop(eid)
    # Dagvenster dat nu dicht is: één minuut breed, een uur geleden.
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo
    t = (datetime.now(ZoneInfo("Europe/Brussels")) - timedelta(hours=1)).time().replace(second=0, microsecond=0)
    t2 = (datetime.combine(datetime.today(), t) + timedelta(minutes=1)).time()
    db.execute("UPDATE engagements SET dag_start = %s, dag_eind = %s WHERE id = %s RETURNING id", (t, t2, eid))
    _q(c.post(f"/opdrachten/{eid}/activeer"))
    pagina = c.get("/opdrachten").text
    assert "<b>Nu dicht</b>: buiten het dagvenster" in pagina and "Gaat open op" in pagina


def test_dashboard_toont_nu_open_of_dicht(c):
    """Dezelfde 'Nu open / Nu dicht' als op /opdrachten, op het dashboard."""
    from backend import engagements
    eid = _nieuw(c, eigen_omgeving="aan", toestemming_notitie="eigen lab")
    _q(c.post(f"/opdrachten/{eid}/activeer"))
    pagina = c.get("/").text
    assert 'id="nu-open"' in pagina and "● Nu open" in pagina
    engagements.stop(eid)
    from backend import db
    db.execute("UPDATE engagements SET venster_start = now() + interval '2 days' WHERE id = %s RETURNING id", (eid,))
    _q(c.post(f"/opdrachten/{eid}/activeer"))
    pagina = c.get("/").text
    assert "● Nu dicht</span>: tijdvenster is nog niet begonnen" in pagina and "gaat open op" in pagina


@pytest.mark.parametrize("taal, tip", [("nl", "destructief alleen op wegwerp-klonen in 10.20.30.0/24"),
                                       ("en", "destructive only on disposable clones in 10.20.30.0/24")])
def test_dashboard_toont_het_ingestelde_venster_en_net(c, monkeypatch, taal, tip):
    """Geen vaste ':00' of vast VLAN: het dashboard volgt de instellingen."""
    import re
    from backend import main, scheduler
    from backend.config import config
    monkeypatch.setattr(config, "SCHEDULER_WINDOW_START_MIN", 20)
    monkeypatch.setattr(config, "SCHEDULER_WINDOW_END_MIN", 50)
    monkeypatch.setattr(config, "SCHEDULER_DESTRUCTIVE_SUBNETS", ["10.20.30.0/24"])
    monkeypatch.setattr(main, "_heeft_vlan250_doel", lambda doelen: True)
    monkeypatch.setattr(main, "editie_licht", lambda: False, raising=False)
    assert scheduler.venster_tekst() == ":20–:50"
    pagina = c.get("/", headers={"cookie": f"taal={taal}"}).text
    assert ":20–:50" in pagina and tip in pagina
    assert not re.search(r":20–:00|VLAN-250|af op :00|at :00", pagina)
