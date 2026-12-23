# =============================================================================
# tests/test_parsers_rest.py  -  Resterende takken van backend/findings.py (I4)
# =============================================================================
# WAT:   (1) bugfix: smb2-security-mode "signing enabled but not required" gaf
#            nooit een bevinding (de negeer-regel 'required' ving ook 'not
#            required' af); "enabled and required" blijft stil;
#        (2) parser-randen: kapotte XML, host down, host zonder IP, host-scripts,
#            negeer-regels, het generieke VULNERABLE-vangnet (web en niet-web),
#            severity uit de score, host_up_in_xml (enkel 'filtered' = offline),
#            een certificaat met een onmogelijke datum, onleesbaar XML-bestand;
#        (3) met test-DB: opvolging (eigenaar/deadline) met audit-regel enkel bij
#            een echte wijziging, en een onbekend hertest-resultaat wordt 'onbeslist'.
# WAAROM: de parser bepaalt welke bevindingen er bestaan. Een regel die nooit
#        afgaat, valt pas op als een klant ernaar vraagt. findings.py stond op 83 %.
# =============================================================================
import os
from xml.sax.saxutils import quoteattr

import pytest

from backend import findings

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
IP = "10.0.250.154"


def _xml(scripts="", host_scripts="", state="up", addr=IP, port_state="open"):
    s = "".join(f'<script id="{i}" output={quoteattr(o)}/>' for i, o in scripts)
    hs = "".join(f'<script id="{i}" output={quoteattr(o)}/>' for i, o in host_scripts)
    adres = f'<address addr="{addr}" addrtype="ipv4"/>' if addr else '<address addr="aa:bb" addrtype="mac"/>'
    return (f'<?xml version="1.0"?><nmaprun><host><status state="{state}"/>{adres}'
            f'<ports><port protocol="tcp" portid="445"><state state="{port_state}"/>'
            f'<service name="microsoft-ds"/>{s}</port></ports>'
            + (f"<hostscript>{hs}</hostscript>" if hs else "") + "</host></nmaprun>")


# ---------------------------------------------------------------- (1) bugfix
def test_smb_signing_niet_verplicht_geeft_bevinding():
    f = findings.parse_findings(_xml([("smb2-security-mode",
                                       "\n  3:1:1: \n    Message signing enabled but not required")]))
    assert [x.title for x in f] == ["SMB: message-signing niet verplicht"]
    assert f[0].severity == "MIDDEL"
    stil = findings.parse_findings(_xml([("smb2-security-mode",
                                          "\n  3:1:1: \n    Message signing enabled and required")]))
    assert stil == []


# ---------------------------------------------------------------- (2) randen
@pytest.mark.parametrize("score, ernst", [
    (9.8, "KRITIEK"), (9.0, "KRITIEK"), (7, "HOOG"), ("4.0", "MIDDEL"), (0.1, "LAAG"),
    (0, "INFO"), (None, "INFO"), ("geen", "INFO")])
def test_severity_uit_score(score, ernst):
    assert findings._score_naar_severity(score) == ernst


def test_parser_slaat_onbruikbare_hosts_over():
    assert findings.parse_findings("<nmaprun><host>") == []
    assert findings.parse_findings("   ") == []
    eb = [("smb-vuln-ms17-010", "VULNERABLE: Remote Code Execution")]
    assert findings.parse_findings(_xml(eb, state="down")) == []
    assert findings.parse_findings(_xml(eb, addr=None)) == []
    assert len(findings.parse_findings(_xml(eb))) == 1


def test_negeer_regel_en_hostscript():
    niet = [("smb-vuln-ms17-010", "State: NOT VULNERABLE")]
    assert findings.parse_findings(_xml(niet)) == []
    f = findings.parse_findings(_xml(host_scripts=[("smb-protocols", "dialects:\n  NT LM 0.12 (SMBv1)")]))
    assert len(f) == 1 and f[0].port == 0 and f[0].title == "SMB: SMBv1 ingeschakeld"


def test_generiek_vangnet():
    # Niet-web: geredigeerde output blijft; zonder score = HOOG. Geen geheim leesbaar.
    out = ("VULNERABLE:\n  password=Geheim123\n  Authorization: Bearer abcdefSECRET\n"
           "  dump ftp://root:Toor99@10.0.0.5/ cfi_abcdefghijkl")
    f = findings.parse_findings(_xml([("ftp-vsftpd-backdoor", out)]))
    assert len(f) == 1 and f[0].severity == "HOOG"
    for geheim in ("Geheim123", "abcdefSECRET", "Toor99", "abcdefghijkl"):
        assert geheim not in f[0].evidence, geheim
    assert "VULNERABLE" in f[0].evidence
    # Met score uit de catalogus.
    f = findings.parse_findings(_xml([("ftp-vsftpd-backdoor", "VULNERABLE")]), {"id": "EXP-x", "default_score": 5})
    assert f[0].severity == "MIDDEL"
    # 'LIKELY VULNERABLE' telt niet; onbekend script zonder VULNERABLE ook niet.
    assert findings.parse_findings(_xml([("x-vuln", "LIKELY VULNERABLE")])) == []
    assert findings.parse_findings(_xml([("x-info", "versie 1.2")])) == []


def test_host_up():
    assert findings.host_up_in_xml("") is False and findings.host_up_in_xml("<kapot") is False
    assert findings.host_up_in_xml(_xml(port_state="filtered")) is False
    assert findings.host_up_in_xml(_xml(port_state="closed")) is True
    assert findings.host_up_in_xml(_xml(), ip="10.0.0.1") is False
    assert findings.host_up_in_xml(_xml(), ip=IP) is True


def test_cert_met_onmogelijke_datum_breekt_niet():
    from datetime import date
    out = "Subject: commonName=x\nNot valid after:  2026-02-30T00:00:00"
    assert findings._hardening_regels("ssl-cert", out, vandaag=date(2026, 11, 30)) == []
    out = "Subject: commonName=x\nNot valid after:  2026-01-01T00:00:00"
    assert [t for t, _, _ in findings._hardening_regels("ssl-cert", out, vandaag=date(2026, 11, 30))] \
        == ["TLS: certificaat verlopen"]


def test_tool_uit_exploit_en_onleesbaar_bestand(tmp_path):
    assert findings._tool_uit_exploit({"id": "EXP-web-nikto"}) == "nikto"
    assert findings._tool_uit_exploit({"tool_template": "sqlmap -u x"}) == "sqlmap"
    assert findings._tool_uit_exploit(None) == "web"
    assert findings.parse_web_text_findings("  ", {"id": "EXP-web-nikto"}) == []
    assert findings.parse_en_opslaan(str(tmp_path / "weg.xml"), None, 1, 1) == []


# ---------------------------------------------------------------- (3) DB
@pytest.fixture
def bevinding():
    from backend import db
    tid = db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, 'i4') "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = 'i4' RETURNING id", (IP,))["id"]
    db.execute("INSERT INTO findings (id, target_id, host, port, title) "
               "VALUES ('F-i4-1', %s, %s, 445, 'I4-test') "
               "ON CONFLICT (id) DO UPDATE SET eigenaar = NULL, deadline = NULL RETURNING id", (tid, IP))
    db.execute("DELETE FROM finding_events WHERE finding_id = 'F-i4-1'")
    return db


def _events(db, soort):
    return db.query("SELECT * FROM finding_events WHERE finding_id = 'F-i4-1' AND soort = %s "
                    "ORDER BY id", (soort,))


@db_nodig
def test_opvolging(bevinding):
    db = bevinding
    assert findings.zet_opvolging("F-bestaat-niet", "x", "")["ok"] is False
    assert "JJJJ-MM-DD" in findings.zet_opvolging("F-i4-1", "piet", "volgende week")["fout"]
    assert findings.zet_opvolging("F-i4-1", "", "")["gewijzigd"] is False       # niets veranderd
    assert _events(db, "opvolging") == []
    uit = findings.zet_opvolging("F-i4-1", "  piet  ", "2026-12-15", "via mail", door="ui:alice")
    assert uit == {"ok": True, "finding_id": "F-i4-1", "gewijzigd": True}
    (ev,) = _events(db, "opvolging")
    assert "eigenaar: — → piet" in ev["detail"] and "deadline: — → 2026-12-15" in ev["detail"]
    assert ev["door"] == "ui:alice" and ev["notitie"] == "via mail"
    findings.zet_opvolging("F-i4-1", "", "")                                    # wissen
    assert "deadline: 2026-12-15 → —" in _events(db, "opvolging")[-1]["detail"]


@db_nodig
def test_hertest_onbekend_resultaat_wordt_onbeslist(bevinding):
    db = bevinding
    findings.leg_hertest_vast("F-i4-1", "helemaal-opgelost!", "  detail  ", None)
    assert db.query("SELECT hertest_resultaat, hertest_detail FROM findings WHERE id = 'F-i4-1'") \
        == [{"hertest_resultaat": "onbeslist", "hertest_detail": "detail"}]
    assert _events(db, "hertest")[-1]["detail"].endswith("detail")
    assert findings.triage_historiek(-1) == {}
