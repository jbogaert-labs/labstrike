# =============================================================================
# tests/test_xss_scaninhoud.py  -  HTML uit scanuitvoer wordt nergens uitgevoerd (K6)
# =============================================================================
# WAT:   met test-DB: een doel, opdracht, run en bevinding waarvan elk vrij tekstveld
#        dat uit een scan of een import kan komen een HTML/JS-payload bevat
#        (hostname, dienst, titel, waarom, bewijs, commando, ruwe output, naam en
#        klant van de opdracht). Op het dashboard, de doelpagina, de runlijst, de
#        runpagina en het klantrapport (HTML) mag de payload enkel ge-escaped staan.
#        Plus: geen enkel template gebruikt '|safe', zodat dit zo blijft.
# WAAROM: de doelen bepalen zelf wat er in banners, paden en foutmeldingen staat.
#        Een webserver die "<script>" in zijn Server-header zet, mag zo geen code
#        laten draaien in het dashboard van de operator of het rapport van de klant
#        (dat laatste met de sessie van wie het opent).
# =============================================================================
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.166"
P = '<script>alert("k6")</script><img src=x onerror=alert(1)>'
TEMPLATES = Path(__file__).resolve().parent.parent / "web" / "templates"


def test_geen_safe_filter_in_templates():
    for t in TEMPLATES.glob("*.html"):
        tekst = t.read_text()
        assert "|safe" not in tekst.replace(" ", ""), t.name
        assert "autoescape false" not in tekst, t.name


@pytest.fixture
def vergiftigd(monkeypatch, tmp_path):
    from backend import actielog, db
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)
    ruw = tmp_path / "k6.log"
    ruw.write_text(f"=== stdout ===\nServer: {P}\n")
    eid = db.execute("INSERT INTO engagements (naam, klant, scope_subnets) VALUES (%s, %s, '{10.0.250.0/24}') "
                     "RETURNING id", (f"k6 {P}", f"klant {P}"))["id"]
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope, engagement_id) VALUES (%s, %s, TRUE, %s) "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname, in_scope = TRUE, "
                     "engagement_id = EXCLUDED.engagement_id RETURNING id", (IP, f"h{P}", eid))["id"]
    rid = db.execute("INSERT INTO attack_runs (target_id, exploit_id, engine, status, command, raw_output_path, "
                     "engagement_id) VALUES (%s, 'EXP-recon-nmap-top100', 'docker', 'geslaagd', %s, %s, %s) "
                     "RETURNING id", (tid, f"nmap {P}", str(ruw), eid))["id"]
    db.execute("INSERT INTO findings (id, target_id, host, port, proto, service, severity, title, why, evidence, "
               "status, exploit_id, first_run_id, last_seen_run) VALUES ('F-k6xss001', %s, %s, 80, 'tcp', %s, "
               "'HOOG', %s, %s, %s, 'Te verifiëren', 'EXP-recon-nmap-top100', %s, %s) RETURNING id",
               (tid, IP, f"http {P}", f"Titel {P}", f"Waarom {P}", f"Bewijs {P}", rid, rid))
    from backend.main import app
    yield TestClient(app, follow_redirects=False), tid, rid, eid
    db.execute("DELETE FROM finding_events WHERE finding_id = 'F-k6xss001' RETURNING id")
    db.execute("DELETE FROM findings WHERE id = 'F-k6xss001' RETURNING id")
    db.execute("DELETE FROM attack_runs WHERE id = %s RETURNING id", (rid,))
    db.execute("UPDATE targets SET engagement_id = NULL, in_scope = FALSE, hostname = 'k6' WHERE id = %s "
               "RETURNING id", (tid,))
    db.execute("DELETE FROM engagements WHERE id = %s RETURNING id", (eid,))


def _schoon(tekst: str, waar: str):
    assert '<script>alert("k6")' not in tekst, f"payload onge-escaped op {waar}"
    assert "<img src=x" not in tekst, f"payload onge-escaped op {waar}"


@db_nodig
def test_payload_enkel_geescaped(vergiftigd):
    c, tid, rid, eid = vergiftigd
    paginas = {"dashboard": "/", "doel": f"/targets/{tid}", "runs": "/runs", "run": f"/runs/{rid}",
               "rapport": f"/opdrachten/{eid}/rapport"}
    gezien = 0
    for waar, url in paginas.items():
        r = c.get(url)
        assert r.status_code == 200, (waar, r.status_code, r.text[:300])
        _schoon(r.text, waar)
        gezien += "&lt;script&gt;" in r.text
    # De payload staat wel degelijk op de pagina's (anders bewijst de test niets).
    assert gezien >= 3
