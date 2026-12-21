# =============================================================================
# tests/test_archief_groot.py  -  Archief van een grote opdracht (U10)
# =============================================================================
# WAT:   met test-DB: een opdracht met 20 doelen, 10.000 bevindingen, 2.000 runs en
#        20.000 actielog-regels. Daarna archief.bouw():
#        (1) de zip komt er (geen fout, geen crash) binnen een ruime tijdsgrens;
#        (2) MANIFEST.sha256 klopt voor ELK bestand en noemt geen bestand dat er
#            niet in zit (behalve zichzelf);
#        (3) data/bevindingen.json heeft alle 10.000 bevindingen, runs.json alle
#            2.000 runs, actielog.jsonl alle 20.000 regels (+ wat de opdracht al had);
#        (4) elke regel van actielog.jsonl is geldige JSON;
#        (5) boven ARCHIEF_PDF_MAX_BEVINDINGEN geen PDF's (WeasyPrint deed er vele
#            minuten over), wel de HTML en een uitleg in FOUTEN.txt; eronder wel.
# WAAROM: het archief wordt in één web-request in het geheugen gebouwd. Bij een
#        opdracht van een paar maanden mag dat niet omvallen of iets weglaten: het
#        is het dossier dat naar de klant gaat.
# =============================================================================
import hashlib
import io
import json
import os
import time
import uuid
import zipfile

import pytest

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")

NAAM = "u10-groot-archief"
NET = "10.0.247."
# Eigen actienaam per testrun: logregels kunnen niet gewist worden (append-only).
ACTIE = f"u10.regel.{uuid.uuid4().hex[:8]}"


@pytest.fixture
def opdracht():
    from backend import db
    eid = db.execute("""INSERT INTO engagements (naam, scope_subnets) VALUES (%s, '{10.0.247.0/24}')
                        ON CONFLICT (naam) DO UPDATE SET naam = EXCLUDED.naam RETURNING id""", (NAAM,))["id"]
    db.execute("""INSERT INTO exploit_catalog (id, naam, categorie, beschrijving, tool_template,
                      destructiveness, default_score)
                  VALUES ('EXP-u10', 'EXP-u10', 'test', 'U10', 'true {ip}', 'read-only', 1)
                  ON CONFLICT (id) DO NOTHING""")
    db.execute("""INSERT INTO targets (ip, hostname, in_scope, engagement_id)
                  SELECT (%s || g)::inet, 'u10-' || g, TRUE, %s FROM generate_series(1, 20) g
                  ON CONFLICT (ip) DO UPDATE SET engagement_id = EXCLUDED.engagement_id, in_scope = TRUE""", (NET, eid))
    tids = [r["id"] for r in db.query("SELECT id FROM targets WHERE engagement_id = %s ORDER BY id", (eid,))]
    db.execute("""INSERT INTO findings (id, target_id, host, port, title, severity, status, engagement_id)
                  SELECT 'F-u10-' || g, (%s::int[])[1 + g %% 20], (%s || (1 + g %% 20))::inet, 1 + g %% 60000,
                         'U10 bevinding ' || g,
                         (ARRAY['KRITIEK','HOOG','MIDDEL','LAAG']::text[])[1 + g %% 4]::severity_t,
                         'Bevestigd', %s
                  FROM generate_series(1, 10000) g ON CONFLICT (id) DO NOTHING""", (tids, NET, eid))
    db.execute("""INSERT INTO attack_runs (target_id, exploit_id, status, command, engagement_id)
                  SELECT (%s::int[])[1 + g %% 20], 'EXP-u10', 'geslaagd', 'nmap -sV x', %s
                  FROM generate_series(1, 2000) g""", (tids, eid))
    db.execute("""INSERT INTO action_log (actor, actie, doel, target_id, resultaat)
                  SELECT 'test', %s, 'doel', (%s::int[])[1 + g %% 20], 'ok ' || g
                  FROM generate_series(1, 20000) g""", (ACTIE, tids))
    yield eid
    db.execute("DELETE FROM findings WHERE engagement_id = %s", (eid,))
    db.execute("DELETE FROM attack_runs WHERE engagement_id = %s", (eid,))
    db.execute("UPDATE targets SET engagement_id = NULL, in_scope = FALSE WHERE engagement_id = %s", (eid,))


@db_nodig
def test_groot_archief(opdracht):
    from backend import archief
    t0 = time.perf_counter()
    data, naam = archief.bouw(opdracht)
    duur = time.perf_counter() - t0
    assert naam.startswith("archief-u10-groot-archief-") and naam.endswith(".zip")
    assert duur < 60, f"archief duurde {duur:.1f} s"
    z = zipfile.ZipFile(io.BytesIO(data))
    assert z.testzip() is None
    namen = set(z.namelist())
    manifest = {}
    for regel in z.read("MANIFEST.sha256").decode().splitlines():
        hexd, bestand = regel.split("  ", 1)
        manifest[bestand] = hexd
    assert set(manifest) == namen - {"MANIFEST.sha256"}
    for bestand, hexd in manifest.items():
        assert hashlib.sha256(z.read(bestand)).hexdigest() == hexd, bestand
    bev = json.loads(z.read("data/bevindingen.json"))
    assert sum(1 for b in bev if str(b["id"]).startswith("F-u10-")) == 10000
    runs = json.loads(z.read("data/runs.json"))
    assert sum(1 for r in runs if r["exploit_id"] == "EXP-u10") == 2000
    regels = z.read("logboek/actielog.jsonl").decode().splitlines()
    assert sum(1 for r in regels if json.loads(r)["actie"] == ACTIE) == 20000
    assert "rapport/rapport-nl.html" in namen and "rapport/rapport-en.html" in namen
    assert not any(n.endswith(".pdf") for n in namen)
    assert "niet in dit archief, de opdracht heeft 10000 bevindingen" in z.read("FOUTEN.txt").decode()
    print(f"archief: {len(data) / 1e6:.1f} MB in {duur:.1f} s")


def test_grens_voor_pdf(monkeypatch):
    # Zonder DB-werk: enkel de beslissing. Op de grens wel een PDF, erboven niet.
    from backend import actielog, archief, rapport
    from backend.config import config
    gevraagd = []
    monkeypatch.setattr(config, "ARCHIEF_PDF_MAX_BEVINDINGEN", 3)
    monkeypatch.setattr(archief.db, "query", lambda *a, **k: [])
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: {"id": oid, "naam": "k"})
    monkeypatch.setattr(actielog, "verifieer_keten", lambda: {"ok": True})
    monkeypatch.setattr(rapport, "genereer", lambda oid, taal, f, **_: gevraagd.append(f) or (
        ("<h1>r</h1>", "r") if f == "html" else (b"%PDF", "r")))
    for n, pdf in ((3, True), (4, False)):
        gevraagd.clear()
        monkeypatch.setattr(rapport, "laad_gegevens",
                            lambda o, n=n: {"doelen": [], "bevindingen": [{"id": f"F{i}"} for i in range(n)]})
        z = zipfile.ZipFile(io.BytesIO(archief.bouw(1)[0]))
        assert ("rapport/rapport-nl.pdf" in z.namelist()) is pdf
        assert gevraagd.count("pdf") == (2 if pdf else 0)
