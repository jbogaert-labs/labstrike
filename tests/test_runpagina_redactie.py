# =============================================================================
# tests/test_runpagina_redactie.py  -  Runpagina toont geen gevonden geheimen (M2)
# =============================================================================
# WAT:   /runs/{id} toont ruwe output en commando geredigeerd: hydra-, nmap-brute-
#        en snmp-brute-wachtwoorden (ook in XML met '&#xa;'), password=..., Bearer,
#        en een wachtwoord op de opdrachtregel (--password, user:pass@). Het bestand op schijf blijft
#        onaangeroerd. Gewone output (poorten, banners) blijft leesbaar. Een
#        falende redactie toont niets in plaats van de ruwe tekst.
# WAAROM: brute-force-tools schrijven gevonden wachtwoorden letterlijk weg. De
#        runpagina is voor elke ingelogde gebruiker zichtbaar en wordt gedeeld.
# =============================================================================
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.config import config

LOG = """Nmap scan report for 10.0.250.169
22/tcp open  ssh     OpenSSH 8.9p1
| ssh-brute:
|   Accounts:
|     root:Zomer2026! - Valid credentials
|_  Statistics: Performed 120 guesses
161/udp open  snmp
| snmp-brute:
|   geheimcommunity - Valid credentials
|_  public - Valid credentials
[22][ssh] host: 10.0.250.169   login: admin   password: Hydra-Pw-77
http-config: db_password=MySqlGeheim9
"""
XML = ('<nmaprun><host><ports><port portid="161"><script id="snmp-brute" '
       'output="&#xa;  xmlcommunity99 - Valid credentials&#xa;"/></port></ports></host></nmaprun>')
GEHEIMEN = ("Zomer2026!", "geheimcommunity", "Hydra-Pw-77", "MySqlGeheim9", "xmlcommunity99",
            "CmdPw12345")


@pytest.fixture
def pagina(tmp_path, monkeypatch):
    d = tmp_path / "results"
    d.mkdir()
    monkeypatch.setattr(config, "RESULTS_DIR", str(d))
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    run = {"id": 5, "target_id": 1, "exploit_id": "EXP-x", "ip": "10.0.250.169", "hostname": "h",
           "exploit_naam": "x", "status": "geslaagd", "created_at": datetime.now(timezone.utc),
           "command": "sqlmap -u http://admin:CmdPw12345@10.0.250.169/x --password CmdPw12345"}

    def query(sql, params=()):
        if "FROM attack_runs r" in sql:
            return [dict(run)]
        return []
    monkeypatch.setattr(main.db, "query", query)

    def open_(naam, inhoud):
        (d / naam).write_text(inhoud)
        run["raw_output_path"] = str(d / naam)
        return TestClient(main.app).get("/runs/5").text, (d / naam).read_text()
    return open_


@pytest.mark.parametrize("naam, inhoud", [("run_5.log", LOG), ("run_5.xml", XML)])
def test_geen_geheim_op_de_pagina(pagina, naam, inhoud):
    html, op_schijf = pagina(naam, inhoud)
    for g in GEHEIMEN:
        assert g not in html, g
    assert op_schijf == inhoud                         # bestand onaangeroerd
    if naam.endswith(".log"):
        assert "OpenSSH 8.9p1" in html and "public - Valid credentials" in html
        assert "root:***" in html
    assert "sqlmap -u http://admin:***@" in html      # commando zelf blijft leesbaar


def test_falende_redactie_toont_niets(monkeypatch):
    def stuk(_):
        raise RuntimeError("x")
    monkeypatch.setattr(main.findings_mod, "_redigeer_secrets", stuk)
    assert main._toon_geredigeerd("root:Geheim - Valid credentials") == \
        "(output verborgen: redactie mislukt)"
    assert main._toon_geredigeerd("") == "" and main._toon_geredigeerd(None) is None
