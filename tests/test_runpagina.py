# =============================================================================
# tests/test_runpagina.py  -  /runs/{id}: ruwe output veilig lezen + pagina (H4)
# =============================================================================
# WAT:   (1) zonder DB: _lees_ruwe_output toont enkel een .log/.xml die rechtstreeks
#            in RESULTS_DIR staat. Een pad erbuiten, in een submap (bv. een
#            toestemmingsdocument), via een symlink naar buiten of met een andere
#            extensie geeft een melding, nooit de inhoud. Een groot bestand wordt
#            ingekort tot het laatste stuk; een ontbrekend bestand geeft de
#            opruimmelding;
#        (2) met test-DB: onbekende run = terug naar het dashboard; een run toont
#            commando, ruwe output, de bevindingen van die run, het verschil
#            (nieuw/weg/erger + melding) en de link naar de vorige geslaagde run.
# WAAROM: het pad van de ruwe output komt uit de DB. Zonder controle is de
#        runpagina een bestandslezer voor alles wat de container mag lezen.
#        Een log van tientallen MB in één pagina legt bovendien de worker plat.
# =============================================================================
import os

import pytest

from backend import main
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.150"


@pytest.fixture
def res(tmp_path, monkeypatch):
    d = tmp_path / "results"
    d.mkdir()
    monkeypatch.setattr(config, "RESULTS_DIR", str(d))
    return d


# ---------------------------------------------------------------- (1) lezen
def test_gewone_log_wordt_getoond(res):
    (res / "run_1.log").write_text("PORT 22/tcp open ssh\n")
    (res / "run_1.xml").write_text("<nmaprun/>")
    assert main._lees_ruwe_output(str(res / "run_1.log")) == "PORT 22/tcp open ssh\n"
    assert main._lees_ruwe_output(str(res / "run_1.xml")) == "<nmaprun/>"
    assert main._lees_ruwe_output(None) == "" and main._lees_ruwe_output("") == ""


def test_niets_buiten_de_resultatenmap(res, tmp_path):
    geheim = tmp_path / "geheim.log"
    geheim.write_text("GEHEIM-buiten")
    sub = res / "opdrachten" / "3"
    sub.mkdir(parents=True)
    (sub / "toestemming.log").write_text("GEHEIM-toestemming")
    (res / "link.log").symlink_to(geheim)
    (res / "notities.txt").write_text("GEHEIM-txt")
    for pad in (geheim, sub / "toestemming.log", res / "link.log", res / "notities.txt",
                res / ".." / "geheim.log"):
        uit = main._lees_ruwe_output(str(pad))
        assert "GEHEIM" not in uit and "niet in de resultatenmap" in uit, pad


def test_ontbrekend_bestand_geeft_opruimmelding(res):
    assert "niet (meer) gevonden" in main._lees_ruwe_output(str(res / "weg.log"))


def test_groot_bestand_wordt_ingekort(res, monkeypatch):
    monkeypatch.setattr(main, "RUWE_OUTPUT_MAX", 1000)
    (res / "groot.log").write_text("A" * 3000 + "EINDE")
    uit = main._lees_ruwe_output(str(res / "groot.log"))
    assert uit.startswith("(ingekort") and uit.endswith("EINDE")
    assert uit.count("A") == 1000 - len("EINDE")


# ---------------------------------------------------------------- (2) pagina
@pytest.fixture
def run_met_alles(res):
    from fastapi.testclient import TestClient
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'h4') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'h4' RETURNING id", (IP,))["id"]
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' "
                   "ORDER BY id LIMIT 1")[0]["id"]
    # Eerst de bevindingen: die verwijzen naar de runs (tweede run op dezelfde DB).
    db.execute("DELETE FROM findings WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))
    (res / "h4.log").write_text("Nmap scan report for h4\n")
    oud = db.execute("INSERT INTO attack_runs (target_id, exploit_id, status, created_at) "
                     "VALUES (%s, %s, 'geslaagd', now() - interval '1 day') RETURNING id", (tid, exp))["id"]
    rid = db.execute("INSERT INTO attack_runs (target_id, exploit_id, status, command, raw_output_path) "
                     "VALUES (%s, %s, 'geslaagd', 'nmap -sV 10.0.250.150', %s) RETURNING id",
                     (tid, exp, str(res / "h4.log")))["id"]
    db.execute("INSERT INTO findings (id, target_id, host, port, title, severity, last_seen_run) "
               "VALUES ('F-h4-1', %s, '10.0.250.150', 22, 'Oude OpenSSH h4', 'HOOG', %s) "
               "ON CONFLICT (id) DO UPDATE SET last_seen_run = EXCLUDED.last_seen_run RETURNING id",
               (tid, rid))
    db.execute("INSERT INTO run_diffs (run_id, target_id, n_nieuw, gemeld, melding_info, details) "
               "VALUES (%s, %s, 1, FALSE, 'stille uren', "
               "'{\"nieuw\": [{\"severity\": \"HOOG\", \"title\": \"Oude OpenSSH h4\"}]}') RETURNING id",
               (rid, tid))
    return TestClient(main.app, follow_redirects=False), rid, oud


@db_nodig
def test_runpagina_toont_alles(run_met_alles, monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c, rid, oud = run_met_alles
    html = c.get(f"/runs/{rid}").text
    assert "nmap -sV 10.0.250.150" in html and "Nmap scan report for h4" in html
    assert "Oude OpenSSH h4" in html
    assert "1 nieuw" in html and "stille uren" in html
    assert f"/vergelijk?a={oud}&amp;b={rid}" in html


@db_nodig
def test_onbekende_run_gaat_terug(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    r = TestClient(main.app, follow_redirects=False).get("/runs/999999999")
    assert r.status_code == 303 and r.headers["location"] == "/"
