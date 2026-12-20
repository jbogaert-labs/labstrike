# =============================================================================
# tests/test_nikto_sqlmap_echt.py  -  nikto en sqlmap tegen echte uitvoer (K4)
# =============================================================================
# WAT:   uitvoer zoals nikto 2.5 en sqlmap 1.8 ze echt schrijven:
#        (1) nikto: de paden op het doel komen in het bewijs; referentie-URL's
#            ("See: https://cve.mitre.org/cgi-bin/...") en URL's naar andere sites
#            niet; een scan zonder iets interessants geeft geen bevinding;
#        (2) sqlmap: een bevestigde injectie geeft één KRITIEK-bevinding met enkel
#            type, pad en parameternaam; een vermoeden dat sqlmap zelf afwijst
#            ("false positive") en "niet injecteerbaar" geven niets; een sessie die
#            sqlmap hervat telt als bevestigd;
#        (3) een gedumpte tabelcel "Parameter: ..." wordt nooit als parameternaam
#            in het bewijs gezet.
# WAAROM: J2 deed dit voor de nmap-regels. Bij sqlmap gaf het vermoeden al een
#        KRITIEK-bevinding (vals positief), en bij nikto kwamen paden van externe
#        documentatiesites als "pad op het doel" in het rapport.
# =============================================================================
import pytest

from backend import findings

DOEL = "10.0.250.164"
NIKTO = {"id": "EXP-web-nikto", "tool_template": "nikto -h {ip}", "default_score": 5}
SQLMAP = {"id": "EXP-web-sqlmap", "tool_template": "sqlmap -u http://{ip}/", "default_score": 9}

NIKTO_ECHT = f"""- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          {DOEL}
+ Target Hostname:    {DOEL}
+ Target Port:        80
+ Start Time:         2026-11-30 10:00:00 (GMT1)
---------------------------------------------------------------------------
+ Server: Apache/2.4.41 (Ubuntu)
+ /: The anti-clickjacking X-Frame-Options header is not present. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
+ No CGI Directories found (use '-C all' to force check all possible dirs)
+ /: Server may leak inodes via ETags, header found with file /, inode: 29cd, size: 5b7b5b2e7b6c0, mtime: gzip. See: http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2003-1418
+ Apache/2.4.41 appears to be outdated (current is at least Apache/2.4.54).
+ /server-status: This reveals Apache information. Comment out appropriate line in the Apache conf file or restrict access to allowed sources. See: OSVDB-561
+ /icons/README: Apache default file found. See: https://www.vntweb.co.uk/apache-restricting-access-to-iconsreadme/
+ /admin/: This might be interesting.
+ /.git/config: Git config file found. Infos about repo details may be present.
+ /backup.zip: Potentially interesting backup/cert file found. Redirects to http://10.20.30.99/elders/
+ 8102 requests: 0 error(s) and 10 item(s) reported on remote host
+ End Time:           2026-11-30 10:02:00 (GMT1) (120 seconds)
---------------------------------------------------------------------------
+ 1 host(s) tested
"""

NIKTO_SAAI = f"""- Nikto v2.5.0
+ Target IP:          {DOEL}
+ Server: nginx
+ /: The X-Content-Type-Options header is not set. See: https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/
+ No CGI Directories found (use '-C all' to force check all possible dirs)
+ 8074 requests: 0 error(s) and 1 item(s) reported on remote host
"""

SQLMAP_BEVESTIGD = """        ___
       __H__
 ___ ___[.]_____ ___ ___  {1.8.2#stable}
[10:00:01] [INFO] testing connection to the target URL
[10:00:02] [INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable (possible DBMS: 'MySQL')
[10:00:05] [INFO] GET parameter 'id' appears to be 'AND boolean-based blind - WHERE or HAVING clause' injectable
GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N
sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 5420=5420
---
[10:00:09] [INFO] the back-end DBMS is MySQL
Database: shop
Table: users
+----+------------------------+
| id | notitie                |
+----+------------------------+
| 1  | Parameter: Zomer2024   |
+----+------------------------+
[10:00:12] [INFO] fetched data logged to text files under '/root/.local/share/sqlmap/output/10.0.250.164'
"""

SQLMAP_VALS_POSITIEF = """[10:00:01] [INFO] testing connection to the target URL
[10:00:05] [INFO] GET parameter 'id' appears to be 'MySQL >= 5.0.12 AND time-based blind (query SLEEP)' injectable
[10:00:30] [WARNING] false positive or unexploitable injection point detected
[10:00:31] [WARNING] GET parameter 'id' does not seem to be injectable
[10:00:31] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--level'/'--risk' options
"""

SQLMAP_NIETS = """[10:00:01] [INFO] testing connection to the target URL
[10:00:02] [WARNING] heuristic (basic) test shows that GET parameter 'id' might not be injectable
[10:00:20] [WARNING] GET parameter 'id' does not seem to be injectable
[10:00:20] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--level'/'--risk' options
"""

SQLMAP_HERVAT = """[10:00:01] [INFO] resuming back-end DBMS 'mysql'
sqlmap resumed the following injection point(s) from stored session:
---
Parameter: cat (GET)
    Type: UNION query
    Payload: cat=1 UNION ALL SELECT NULL,CONCAT(0x7176,0x71)-- -
---
"""


# ---------------------------------------------------------------- (1) nikto
def test_nikto_enkel_paden_op_het_doel():
    f = findings.parse_web_text_findings(NIKTO_ECHT, NIKTO, host=DOEL)
    assert len(f) == 1 and f[0].host == DOEL
    ev = f[0].evidence
    for pad in ("/server-status", "/icons/README", "/admin/", "/.git/config", "/backup.zip"):
        assert pad in ev, ev
    # Referenties en een redirect naar een andere host zijn geen pad op het doel.
    for vreemd in ("/cgi-bin/cvename.cgi", "/apache-restricting-access-to-iconsreadme/",
                   "/en-US/docs", "/elders/"):
        assert vreemd not in ev, ev


def test_nikto_niets_interessants_geen_bevinding():
    assert findings.parse_web_text_findings(NIKTO_SAAI, NIKTO, host=DOEL) == []


# ---------------------------------------------------------------- (2) sqlmap
def test_sqlmap_bevestigd():
    f = findings.parse_web_text_findings(SQLMAP_BEVESTIGD, SQLMAP, host=DOEL)
    assert [x.title for x in f] == ["Web: SQL-injectie bevestigd"]
    assert f[0].severity == "KRITIEK"
    # sqlmap schrijft de doel-URL niet; het pad valt dan terug op "/".
    assert f[0].evidence == "type: SQL-injectie | pad: / | parameter: id"


@pytest.mark.parametrize("tekst", [SQLMAP_VALS_POSITIEF, SQLMAP_NIETS], ids=["vals-positief", "niets"])
def test_sqlmap_afgewezen_of_niets_geeft_geen_bevinding(tekst):
    # K4: het vermoeden ("appears to be ... injectable") gaf vroeger al KRITIEK.
    assert findings.parse_web_text_findings(tekst, SQLMAP, host=DOEL) == []


def test_sqlmap_hervatte_sessie_telt():
    f = findings.parse_web_text_findings(SQLMAP_HERVAT, SQLMAP, host=DOEL)
    assert len(f) == 1 and f[0].evidence.endswith("parameter: cat")


# ---------------------------------------------------------------- (3) dump
def test_tabelcel_is_geen_parameternaam():
    ev = findings.parse_web_text_findings(SQLMAP_BEVESTIGD, SQLMAP, host=DOEL)[0].evidence
    assert "Zomer2024" not in ev and "notitie" not in ev and "/root" not in ev
