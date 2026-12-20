# =============================================================================
# tests/test_redactie.py  -  Redactie bewezen met kwaadaardige uitvoer (backlog G4)
# =============================================================================
# WAT:   echte vormen van nikto-, sqlmap- en nmap-NSE-uitvoer waarin geheimen,
#        broncode en gedumpte DB-rijen staan. Geen enkel van die geheimen mag in
#        het bewijs van een bevinding of in het rapport belanden. Daarnaast: de
#        paden die er WEL in moeten (wat + waar) blijven behouden.
# WAAROM: bij het schrijven van deze test lekte de oude padherkenning stukken van
#        gedumpte waarden: elk token met een '/' telde als pad, dus een wachtwoord
#        "Zomer2024/Geheim!" werd "/Geheim" in de DB, en een bcrypt-hash met '/'
#        idem. G4 beperkt paden tot URL's, host:poort/pad en het begin van een regel.
#        En smb-brute ('user:wachtwoord => Valid credentials') bewaarde het
#        wachtwoord leesbaar, omdat de redactie enkel 'user:wachtwoord - Valid' kende.
# =============================================================================
import pytest

from backend import findings, rapport

GEHEIMEN = ["Geheim", "hunter2", "xyz", "SECRETTOKEN123", "Secret123", "vwxyzABCDEFG",
            "toor", "S3cr3t", "AKIAIOSFODNN7", "define", "DB_PASSWORD", "BEGIN RSA"]


def _geen_geheim(tekst: str):
    for g in GEHEIMEN:
        assert g not in tekst, f"geheim {g!r} gelekt in {tekst!r}"


SQLMAP = """[12:00:01] [INFO] testing URL 'http://10.0.250.12:80/shop/item.php?id=1&token=SECRETTOKEN123'
sqlmap identified the following injection point(s) with a total of 50 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Payload: id=1 AND 5711=5711
---
Database: shop
Table: users
+----+-------+--------------------------------------------------------------+
| id | user  | password                                                     |
+----+-------+--------------------------------------------------------------+
| 1  | admin | $2y$10$abcdEFGHijklMNOPqrstu/vwxyzABCDEFGHIJKLmnopqrstuvwx12 |
| 2  | piet  | Zomer2024/Geheim!                                            |
| 3  | /root | AKIAIOSFODNN7EXAMPLE/abc                                     |
+----+-------+--------------------------------------------------------------+
"""

NIKTO = """- Nikto v2.5.0
+ Target IP:          10.0.250.12
+ /config.php.bak: Backup file found. Contents: DB_PASSWORD=hunter2/xyz
+ /.git/HEAD: Git HEAD file found. Full repo details may be present: ref: refs/heads/main
+ /admin/: Admin login page/section found.
+ [999986] GET /index.php?user=admin&pass=Secret123: Possible injection
+ /id_rsa: -----BEGIN RSA PRIVATE KEY----- /S3cr3t/key
"""


def test_sqlmap_bewaart_enkel_type_pad_en_parameternaam():
    f = findings.parse_web_text_findings(SQLMAP, {"id": "EXP-web-sqlmap", "tool_template": "sqlmap", "default_score": 9})
    assert len(f) == 1
    ev = f[0].evidence
    assert ev == "type: SQL-injectie | pad: /shop/item.php | parameter: id"
    _geen_geheim(ev)
    assert "/root" not in ev  # zelfs een "pad" in een gedumpte rij telt niet


def test_nikto_bewaart_enkel_paden_vooraan_de_regel():
    f = findings.parse_web_text_findings(NIKTO, {"id": "EXP-web-nikto", "tool_template": "nikto", "default_score": 5})
    ev = f[0].evidence
    assert ev.startswith("type: nikto-bevindingen | pad: ")
    for pad in ("/config.php.bak", "/.git/HEAD", "/admin/", "/index.php"):
        assert pad in ev
    _geen_geheim(ev)
    assert "/heads/main" not in ev and "/section" not in ev  # ruis van midden in de regel


def _xml(script_id: str, output: str, port: int = 80) -> str:
    from xml.sax.saxutils import quoteattr
    return f"""<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.0.250.12" addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}">
<state state="open"/><service name="http"/>
<script id="{script_id}" output={quoteattr(output)}/></port></ports></host></nmaprun>"""


@pytest.mark.parametrize("script, output, moet", [
    ("http-config-backup",
     "\n  /%23wp-config.php%23\n    define('DB_NAME', 'shop');\n    define('DB_PASSWORD', 'hunter2/xyz');\n",
     ["/%23wp-config.php%23"]),
    ("http-git",
     "\n  10.0.250.12:80/.git/\n    Git repository found!\n    Last commit message: remove S3cr3t/key\n"
     "    Remotes:\n      https://github.com/klant/shop.git\n",
     ["/.git/"]),
    ("http-enum",
     "\n  /admin/: Possible admin folder\n  /backup/: Backup folder (contains hunter2/xyz.sql)\n",
     ["/admin/", "/backup/"]),
    ("http-vuln-cve2017-5638",
     "\n  VULNERABLE:\n  Apache Struts RCE\n    State: VULNERABLE\n    Response: <html>-----BEGIN RSA PRIVATE KEY-----"
     "/S3cr3t</html>\n    References:\n      https://cwiki.apache.org/confluence/display/WW/S2-045\n",
     ["/confluence/display/WW/S2-045"]),
])
def test_nse_webscripts(script, output, moet):
    f = findings.parse_findings(_xml(script, output), {"id": "EXP-web-x", "default_score": 7})
    web = [x for x in f if x.evidence.startswith("type:")]
    assert len(web) == 1, [x.evidence for x in f]
    for pad in moet:
        assert pad in web[0].evidence
    _geen_geheim(web[0].evidence)


@pytest.mark.parametrize("script, output", [
    ("ssh-brute", "\n  Accounts:\n    root:toor - Valid credentials\n  Statistics: Performed 50 guesses\n"),
    ("mysql-brute", "\n  Accounts:\n    root:S3cr3t - Valid credentials\n"),
    ("smb-brute", "\n  Accounts:\n    administrator:toor => Valid credentials\n"),
])
def test_brute_force_wachtwoord_nooit_bewaard(script, output):
    f = findings.parse_findings(_xml(script, output, port=22), {"id": "EXP-x", "default_score": 8})
    assert f, "brute-bevinding verwacht"
    for x in f:
        _geen_geheim(x.evidence)
        assert "root" in x.evidence or "administrator" in x.evidence  # gebruikersnaam mag


def test_rapport_herbouwt_oude_webrij_zonder_lek():
    """Een web-bevinding van vóór de redactie (bewijs = ruwe body) wordt in het
    rapport opnieuw opgebouwd tot type + pad, ook met de strengere padregels."""
    b = {"title": "Web: blootgestelde config-/backup-bestanden", "exploit_id": "EXP-web-git-config-leak",
         "evidence": "/wp-config.php~ define('DB_PASSWORD', 'hunter2/xyz'); AKIAIOSFODNN7EXAMPLE/abc"}
    uit = rapport.veilig_bewijs(b)
    assert uit.startswith("type: ") and "/wp-config.php~" in uit
    _geen_geheim(uit)


def test_padherkenning_behoudt_de_gewone_vormen():
    tekst = ("http://10.0.0.5:8080/app/login.jsp?x=1\n"
             "|   10.0.0.5:80/.svn/\n"
             "|_  /phpmyadmin/: phpMyAdmin\n"
             "+ OSVDB-3092: /admin/: This might be interesting\n")
    assert findings._paden_uit_output(tekst) == ["/app/login.jsp", "/.svn/", "/phpmyadmin/", "/admin/"]
    assert findings._paden_uit_output(tekst, alleen_urls=True) == ["/app/login.jsp"]
