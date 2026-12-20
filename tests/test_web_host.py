# =============================================================================
# tests/test_web_host.py  -  nikto/sqlmap-bevindingen op het juiste doel (K1)
# =============================================================================
# WAT:   (1) sqlmap-uitvoer zonder URL: met het doel-IP krijgt de bevinding dat
#            IP (vroeger host '' -> INSERT faalde op de inet-kolom -> run crashte);
#        (2) een IP in de uitvoer dat niet het doel is (redirect, link in een
#            antwoord, een ander 'Target IP') wint nooit van het doel-IP;
#        (3) de runner geeft het IP van het doel mee aan de tekstparser;
#        (4) met test-DB: de bevinding wordt echt opgeslagen onder het doel-IP.
# WAAROM: tooluitvoer is onvertrouwde invoer; het doel bepaalt wat erin staat.
#        Een bevinding hoort bij het doel dat we aanvielen, niet bij een IP dat
#        het doel ons toespeelt.
# =============================================================================
import os

import pytest

from backend import findings, runner
from tests.test_runner_verwerking import NIKTO, _doel, nep  # noqa: F401 (fixture)

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
DOEL = "10.0.250.163"
SQLMAP_EXP = {"id": "EXP-web-sqlmap", "tool_template": "sqlmap -u http://{ip}/", "default_score": 9}
NIKTO_EXP = {"id": "EXP-web-nikto", "tool_template": "nikto -h {ip}", "default_score": 5}

# Echte sqlmap-uitvoer schrijft de doel-URL niet; enkel de injectie.
SQLMAP_ZONDER_URL = """
[11:02:13] [INFO] testing connection to the target URL
[11:02:14] [INFO] GET parameter 'id' appears to be 'AND boolean-based blind - WHERE or HAVING clause' injectable
sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 5420=5420
---
"""

# Het doel stuurt door naar een ander IP; dat staat dan als eerste URL in de tekst.
SQLMAP_MET_REDIRECT = ("[11:02:13] [INFO] got a 302 redirect to 'http://10.0.10.50:8006/'.\n"
                       + SQLMAP_ZONDER_URL)

NIKTO_ANDER_IP = """- Nikto v2.5.0
+ Target IP:          10.20.30.66
+ Target Hostname:    doel.lan
+ /admin/: Admin login page/section found.
"""


def test_sqlmap_zonder_url_krijgt_doel_ip():
    zonder = findings.parse_web_text_findings(SQLMAP_ZONDER_URL, SQLMAP_EXP)
    assert zonder[0].host == ""        # vroeger: zo naar de DB -> inet-fout
    met = findings.parse_web_text_findings(SQLMAP_ZONDER_URL, SQLMAP_EXP, host=DOEL)
    assert met[0].host == DOEL and met[0].title == "Web: SQL-injectie bevestigd"


@pytest.mark.parametrize("tekst, exp", [(SQLMAP_MET_REDIRECT, SQLMAP_EXP), (NIKTO_ANDER_IP, NIKTO_EXP)],
                         ids=["sqlmap-redirect", "nikto-ander-ip"])
def test_ip_uit_uitvoer_wint_nooit_van_doel(tekst, exp):
    f = findings.parse_web_text_findings(tekst, exp, host=DOEL)
    assert [x.host for x in f] == [DOEL]
    # De finding-id hangt van de host af: zelfde doel = zelfde id bij een hertest.
    assert f[0].finding_id() == findings.parse_web_text_findings(SQLMAP_ZONDER_URL if exp is SQLMAP_EXP
                                                                 else "+ /admin/: Admin login page found.",
                                                                 exp, host=DOEL)[0].finding_id()


def test_runner_geeft_doel_ip_mee(nep, monkeypatch):  # noqa: F811
    gezien = []
    monkeypatch.setattr(findings, "parse_web_text_findings",
                        lambda tekst, exp, host=None: gezien.append(host) or [])
    nep.res.update(xml_pad=None, stdout=NIKTO_ANDER_IP)
    runner.execute_run(_doel(), NIKTO)
    assert gezien == [str(_doel()["ip"])]


@db_nodig
def test_opgeslagen_onder_doel_ip():
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'k1') ON CONFLICT (ip) "
                     "DO UPDATE SET hostname = 'k1' RETURNING id", (DOEL,))["id"]
    rid = db.execute("INSERT INTO attack_runs (target_id, exploit_id, engine, status) "
                     "VALUES (%s, 'EXP-recon-nmap-top100', 'docker', 'geslaagd') RETURNING id", (tid,))["id"]
    try:
        f = findings.parse_web_text_findings(SQLMAP_MET_REDIRECT, SQLMAP_EXP, host=DOEL)
        ids = findings.opslaan(f, tid, rid)
        rij = db.query("SELECT host(host) AS h FROM findings WHERE id = %s", (ids[0],))[0]
        assert rij["h"] == DOEL
    finally:
        db.execute("DELETE FROM findings WHERE target_id = %s RETURNING id", (tid,))
        db.execute("DELETE FROM attack_runs WHERE id = %s RETURNING id", (rid,))
