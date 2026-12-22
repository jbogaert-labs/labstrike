# =============================================================================
# tests/test_diep_profiel.py  -  Web-pentestprofiel "diep (niet-destructief)" (13-12)
# =============================================================================
# WAT:   (1) de commando's van backend/scanner.py: harde uitsluitingen (nuclei-tags,
#            nmap-categorieën) die geen config kan opheffen, geen interactsh, IP-pin;
#        (2) de parsers bewaren enkel naam/ernst/pad, nooit inhoud van de server;
#        (3) voer_uit: actielog VOOR het commando (streng), STOP doodt de tool in de
#            container, ontbrekende container = ScannerFout;
#        (4) check_diep: verse scope-controle vóór elke tool, notitie i.p.v. mislukte
#            run als een tool niet kan draaien, STOP -> 'gestopt';
#        (5) start/DB: diep vraagt extra bevestiging (code én DB-CHECK).
# WAAROM: Jonas (logreview 13-12): dieper scannen, maar niets kapot en geen Kali. De
#        tests vallen om zodra een veiligheidsgrens lekt.
# =============================================================================
import json
import os

import httpx
import pytest

from backend import actielog, scanner, webpentest, webscope
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture(autouse=True)
def _scope(monkeypatch):
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["*.example.com"])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "WEBPENTEST_PAUZE_MS", 0)


# --- (1) commando's -----------------------------------------------------------------
def test_nuclei_harde_uitsluitingen_en_geen_interactsh(monkeypatch):
    monkeypatch.setattr(config, "DIEP_NUCLEI_TAGS", "tech, intrusive,RCE,default-login,x;rm,misconfig,tech")
    argv = scanner.cmd_nuclei("https://app.example.com", 600)
    assert argv[:3] == ["timeout", "600", "nuclei"]
    tags = argv[argv.index("-tags") + 1].split(",")
    assert tags == ["tech", "misconfig"]          # aanvallende en rare tags eruit, ontdubbeld
    etags = argv[argv.index("-etags") + 1].split(",")
    for hard in ("intrusive", "dos", "fuzz", "bruteforce", "default-login", "oast", "rce", "sqli"):
        assert hard in etags
    assert "-ni" in argv and "-or" in argv and "-duc" in argv
    assert argv[argv.index("-rl") + 1] == str(config.DIEP_NUCLEI_RATE)
    assert argv[argv.index("-pt") + 1] == "http,ssl"


def test_nuclei_enkel_harde_tags_valt_terug_op_tech(monkeypatch):
    monkeypatch.setattr(config, "DIEP_NUCLEI_TAGS", "intrusive,dos")
    argv = scanner.cmd_nuclei("https://app.example.com", 60)
    assert argv[argv.index("-tags") + 1] == "tech"


def test_nmap_veilig_en_zonder_raw_sockets():
    argv = scanner.cmd_nmap("10.0.250.60", 900)
    assert "-sT" in argv and "-p-" in argv and argv[-1] == "10.0.250.60"
    script = argv[argv.index("--script") + 1]
    for cat in ("intrusive", "exploit", "brute", "dos", "vuln", "external", "broadcast"):
        assert cat in script.split("not", 1)[1]
    assert "-sS" not in argv


def test_testssl_pint_ip_en_zap_passief():
    argv = scanner.cmd_testssl("app.example.com", 8443, "10.0.250.60", "/tmp/x.json", 60)
    assert argv[argv.index("--ip") + 1] == "10.0.250.60" and argv[-1] == "app.example.com:8443"
    zap = scanner.cmd_zap("https://app.example.com", "r.json", 60)
    assert zap[2] == "zap-baseline.py" and "-I" in zap
    assert zap[zap.index("-z") + 1] == "-silent -Xmx1024m"
    assert "zap-full-scan.py" not in zap and "-a" not in zap


# --- (2) parsers ----------------------------------------------------------------------
def test_parse_nuclei_bewaart_geen_inhoud():
    regels = [
        json.dumps({"template-id": "Exposed-Env!", "info": {"name": "Env <b>file</b>", "severity": "high",
                    "reference": ["https://ref.example.com"], "remediation": "Remove it"},
                    "matched-at": "https://app.example.com/.env?x=1", "extracted-results": ["DB_PASS=geheim"],
                    "response": "DB_PASS=geheim"}),
        json.dumps({"template-id": "tech-detect", "info": {"name": "Tech", "severity": "unknown"},
                    "matched-at": "https://app.example.com/"}),
        "geen json", "{kapot", json.dumps({"info": {}}),
    ]
    uit = scanner.parse_nuclei("\n".join(regels))
    assert [b["check"] for b in uit] == ["nuclei:exposed-env", "nuclei:tech-detect"]
    assert uit[0]["ernst"] == "hoog" and uit[0]["pad"] == "/.env" and uit[0]["titel"] == "Env file"
    assert uit[0]["ref"] == "https://ref.example.com" and uit[1]["ernst"] == "info"
    assert "geheim" not in json.dumps(uit)


def test_parse_testssl_vlak_en_pretty():
    vlak = json.dumps([
        {"id": "TLS1", "severity": "MEDIUM", "finding": "offered (deprecated)"},
        {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable"},
        {"id": "BEAST", "severity": "LOW", "finding": "x", "cve": "CVE-2011-3389"},
        "rommel",
    ])
    uit = scanner.parse_testssl(vlak)
    assert [(b["check"], b["ernst"]) for b in uit] == [("testssl:TLS1", "middel"), ("testssl:BEAST", "laag")]
    assert uit[1]["ref"] == "CVE-2011-3389"
    pretty = json.dumps({"scanResult": [{"protocols": [{"id": "SSLv3", "severity": "HIGH", "finding": "offered"}],
                                         "x": "y"}]})
    assert scanner.parse_testssl(pretty)[0]["ernst"] == "hoog"
    assert scanner.parse_testssl("kapot") == [] and scanner.parse_testssl('"tekst"') == []


def test_parse_zap_zonder_evidence():
    rapport = {"site": [{"alerts": [
        {"pluginid": "10038", "name": "CSP Header Not Set", "riskcode": "2", "confidence": "2",
         "solution": "<p>Set the <b>CSP</b> header.</p>", "count": "3", "cweid": "693",
         "instances": [{"uri": "https://app.example.com/login?next=/", "evidence": "GEHEIM-TOKEN"}]},
        {"pluginid": "1", "name": "Vals", "riskcode": "3", "confidence": "0", "instances": []},
        {"pluginid": "2", "alert": "Info", "riskcode": "0", "confidence": "1", "instances": [], "cweid": "-1"},
    ]}]}
    uit = scanner.parse_zap(json.dumps(rapport))
    assert [(b["check"], b["ernst"]) for b in uit] == [("zap:10038", "middel"), ("zap:2", "info")]
    assert uit[0]["pad"] == "/login" and uit[0]["advies"] == "Set the CSP header." and uit[0]["ref"] == "CWE-693"
    assert uit[1]["ref"] == "OWASP ZAP baseline"
    assert "GEHEIM" not in json.dumps(uit)
    assert scanner.parse_zap("kapot") == []


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="10.0.250.60" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1">
<cpe>cpe:/a:openbsd:openssh:9.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service>
<script id="ssh-hostkey" output="GEHEIME-SLEUTEL"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"><cpe>cpe:/a:nginx:nginx</cpe></service></port>
<port protocol="tcp" portid="81"><state state="closed"/></port>
<port protocol="tcp" portid="10050"><state state="open"/></port>
</ports></host></nmaprun>"""


def test_parse_nmap_poorten_en_cpe_zonder_scriptuitvoer():
    poorten, software = scanner.parse_nmap(NMAP_XML)
    assert [p["poort"] for p in poorten] == [22, 443, 10050]
    assert poorten[2]["dienst"] == ""
    assert software == [{"product": "OpenSSH", "versie": "9.2p1",
                         "cpe": "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*", "bron": "nmap -sV poort 22"}]
    assert "GEHEIME" not in json.dumps([poorten, software])
    assert scanner.parse_nmap("<kapot") == ([], [])
    assert scanner.parse_nmap('<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>') == ([], [])


# --- (3) voer_uit -----------------------------------------------------------------------
class NepExec:
    def __init__(self, code=0, out=b"ok"):
        self.exit_code, self.output = code, (out, b"")


class NepContainer:
    def __init__(self, traag=None, code=0, out=b"ok", status="running"):
        self.cmds, self.traag, self.code, self.out, self.status = [], traag, code, out, status

    def exec_run(self, cmd, demux=False, **k):
        self.cmds.append(cmd)
        if cmd[0] == "pkill" and self.traag:
            self.traag.set()
        if cmd[0] == "timeout" and self.traag:
            self.traag.wait(5)
        if cmd[0] == "cat":
            return NepExec(self.code, self.out)
        return NepExec(self.code, self.out)


class NepDocker:
    def __init__(self, c):
        self.containers = self
        self.c = c

    def get(self, naam):
        if self.c is None:
            raise LookupError(naam)
        return self.c


@pytest.fixture
def logboek(monkeypatch):
    regels = []

    def log_actie(actie, **k):
        regels.append((actie, k))
        return len(regels)
    monkeypatch.setattr(actielog, "log_actie", log_actie)
    return regels


def test_voer_uit_logt_voor_en_na(monkeypatch, logboek):
    c = NepContainer(out=b"<xml/>")
    monkeypatch.setattr(scanner, "_client", NepDocker(c))
    code, out = scanner.voer_uit("pentest-scanner", ["timeout", "5", "nmap", "x"], doel="app.example.com",
                                 run_id=3)
    assert (code, out) == (0, "<xml/>")
    assert [a for a, _ in logboek] == ["diep.start", "diep.einde"]
    assert logboek[0][1]["streng"] is True and logboek[0][1]["commando"] == "timeout 5 nmap x"
    assert logboek[1][1]["resultaat"] == "exit 0"


def test_voer_uit_actielog_faalt_dan_niets(monkeypatch):
    c = NepContainer()
    monkeypatch.setattr(scanner, "_client", NepDocker(c))

    def faalt(*a, **k):
        raise actielog.ActielogFout("DB weg")
    monkeypatch.setattr(actielog, "log_actie", faalt)
    with pytest.raises(scanner.ScannerFout, match="DB weg"):
        scanner.voer_uit("pentest-scanner", ["timeout", "5", "nmap", "x"], doel="d")
    assert c.cmds == []


def test_voer_uit_container_weg(monkeypatch, logboek):
    monkeypatch.setattr(scanner, "_client", NepDocker(None))
    with pytest.raises(scanner.ScannerFout, match="niet bruikbaar"):
        scanner.voer_uit("pentest-zap", ["timeout", "5", "zap-baseline.py"], doel="d")
    assert logboek[-1][1]["resultaat"].startswith("FOUT")
    assert scanner.container_status("pentest-zap") == "ontbreekt"


def test_voer_uit_stop_doodt_tool_in_container(monkeypatch, logboek):
    import threading
    c = NepContainer(traag=threading.Event())
    monkeypatch.setattr(scanner, "_client", NepDocker(c))
    with pytest.raises(scanner.ScannerGestopt):
        scanner.voer_uit("pentest-zap", ["timeout", "60", "zap-baseline.py", "-t", "u"], doel="d",
                         stop=lambda: True)
    pkills = [cmd for cmd in c.cmds if cmd[0] == "pkill"]
    assert pkills[0][-1] == "^timeout [0-9]+ zap\\-baseline\\.py" and pkills[1][-1] == "java"
    assert logboek[-1][1]["resultaat"] == "gestopt"


def test_voer_uit_exec_crasht(monkeypatch, logboek):
    class Kapot(NepContainer):
        def exec_run(self, cmd, **k):
            raise ConnectionError("socket weg")
    monkeypatch.setattr(scanner, "_client", NepDocker(Kapot()))
    with pytest.raises(scanner.ScannerFout, match="ConnectionError"):
        scanner.voer_uit("pentest-scanner", ["timeout", "5", "nuclei"], doel="d")


def test_docker_socket_weg(monkeypatch):
    monkeypatch.setattr(scanner, "_client", None)
    import docker
    monkeypatch.setattr(docker, "from_env", lambda: (_ for _ in ()).throw(RuntimeError("geen socket")))
    with pytest.raises(scanner.ScannerFout, match="docker-socket"):
        scanner._docker()
    assert scanner.container_status("x") == "ontbreekt"


def test_lees_bestand(monkeypatch):
    c = NepContainer(out=b"[]")
    monkeypatch.setattr(scanner, "_client", NepDocker(c))
    assert scanner.lees_bestand("pentest-scanner", "/tmp/a.json") == "[]"
    assert c.cmds == [["cat", "/tmp/a.json"], ["rm", "-f", "/tmp/a.json"]]
    monkeypatch.setattr(scanner, "_client", NepDocker(NepContainer(code=1)))
    assert scanner.lees_bestand("pentest-scanner", "/tmp/a.json") == ""
    monkeypatch.setattr(scanner, "_client", NepDocker(None))
    assert scanner.lees_bestand("pentest-scanner", "/tmp/a.json") == ""


# --- (4) check_diep -----------------------------------------------------------------------
def _run(url="https://app.example.com", stop=lambda: False):
    oplos = []

    def oplosser(h):
        oplos.append(h)
        return ["10.0.250.60"]

    def backend(req):
        return httpx.Response(200, html="<html>hoi</html>")
    c = webpentest.Client(url, transport=httpx.MockTransport(backend), oplosser=oplosser,
                          slaap=lambda s: None, stop=stop)
    r = webpentest.Run(c, "app.example.com", "diep")
    r.run_id = 9
    return r, oplos


@pytest.fixture
def nep_tools(monkeypatch):
    # Deze tests gaan over de vier oorspronkelijke tools; dns en whatweb (v0.10.0)
    # staan in tests/test_scanner_nieuwe_tools.py. Vast zetten = onafhankelijk van de default.
    monkeypatch.setattr(config, "DIEP_TOOLS", ["nmap", "testssl", "nuclei", "zap"])
    gedraaid = []
    uitvoer = {
        "nmap": NMAP_XML,
        "nuclei": json.dumps({"template-id": "git-config", "info": {"name": "Git config", "severity": "medium"},
                              "matched-at": "https://app.example.com/.git/config"}),
    }
    bestanden = {
        "testssl": json.dumps([{"id": "TLS1_1", "severity": "LOW", "finding": "offered"}]),
        "zap": json.dumps({"site": [{"alerts": [{"pluginid": "10020", "name": "Anti-clickjacking",
                                                 "riskcode": "2", "confidence": "2", "instances": []}]}]}),
    }

    def voer_uit(container, argv, *, doel, stop, run_id, omgeving=None):
        tool = {"nmap": "nmap", "testssl.sh": "testssl", "nuclei": "nuclei", "zap-baseline.py": "zap"}[argv[2]]
        gedraaid.append((tool, container, argv, doel, run_id))
        return 0, uitvoer.get(tool, "")

    def lees(container, pad):
        return bestanden["zap" if "zap" in pad else "testssl"]
    monkeypatch.setattr(scanner, "voer_uit", voer_uit)
    monkeypatch.setattr(scanner, "lees_bestand", lees)
    monkeypatch.setattr(scanner, "zet_hosts", lambda *a: {})
    return gedraaid


def test_check_diep_alle_tools(nep_tools, caplog):
    r, oplos = _run()
    caplog.set_level("INFO", logger="orchestrator")
    webpentest.check_diep(r)
    assert [t for t, *_ in nep_tools] == ["nmap", "testssl", "nuclei", "zap"]
    # Verse scope-controle vóór ELKE tool (+1: interne VIP?, +1: PT-05, ZAP kijkt eerst
    # of de start-URL buiten de scope doorstuurt).
    assert len(oplos) == 6
    nmap = nep_tools[0]
    assert nmap[1] == config.SCANNER_CONTAINER and nmap[2][-1] == "10.0.250.60" and nmap[4] == 9
    assert nep_tools[3][1] == config.ZAP_CONTAINER
    checks = {b["check"]: b for b in r.bevindingen}
    assert set(checks) == {"diep-poorten", "testssl:TLS1_1", "nuclei:git-config", "zap:10020"}
    assert "22/ssh" in checks["diep-poorten"]["detail"] and "10050/?" in checks["diep-poorten"]["detail"]
    assert r.software[0]["cpe"].startswith("cpe:2.3:a:openbsd:openssh:9.2:p1")
    assert "diep-tool nuclei op app.example.com: 1 nieuwe bevinding(en)" in caplog.text


def test_check_diep_http_slaat_testssl_over(nep_tools, monkeypatch):
    monkeypatch.setattr(config, "DIEP_TOOLS", ["testssl", "onbekend"])
    r, _ = _run("http://app.example.com")
    webpentest.check_diep(r)
    assert nep_tools == [] and any("testssl overgeslagen" in n for n in r.notities)


def test_check_diep_geen_tools(monkeypatch):
    monkeypatch.setattr(config, "DIEP_TOOLS", [])
    r, _ = _run()
    webpentest.check_diep(r)
    assert any("geen tools" in n for n in r.notities)


def test_check_diep_tool_kapot_is_notitie_en_tijdslimiet(monkeypatch):
    monkeypatch.setattr(config, "DIEP_TOOLS", ["nmap", "nuclei"])

    def voer_uit(container, argv, **k):
        if argv[2] == "nmap":
            raise scanner.ScannerFout("container pentest-scanner niet bruikbaar")
        return 124, ""
    monkeypatch.setattr(scanner, "voer_uit", voer_uit)
    r, _ = _run()
    webpentest.check_diep(r)
    assert any("nmap niet gedraaid" in n for n in r.notities)
    assert any("nuclei liep tegen de tijdslimiet" in n for n in r.notities)


def test_check_diep_stop(monkeypatch):
    monkeypatch.setattr(config, "DIEP_TOOLS", ["nuclei"])

    def voer_uit(*a, **k):
        raise scanner.ScannerGestopt("gestopt")
    monkeypatch.setattr(scanner, "voer_uit", voer_uit)
    r, _ = _run()
    with pytest.raises(webpentest._Gestopt):
        webpentest.check_diep(r)
    r2, _ = _run(stop=lambda: True)
    with pytest.raises(webpentest._Gestopt):
        webpentest.check_diep(r2)


def test_check_diep_scope_verandert_onderweg(nep_tools, monkeypatch):
    # DNS-rebinding: de host wijst plots buiten de LAN-VIP's -> de tool draait NIET.
    r, _ = _run()
    r.c._oplosser = lambda h: ["10.20.30.99"]
    with pytest.raises(webscope.WebScopeError):
        webpentest.check_diep(r)
    assert nep_tools == []


def test_check_diep_geen_poortscan_op_publiek_adres(nep_tools, monkeypatch):
    # Naam achter Cloudflare: nmap -p- zou een derde scannen -> overgeslagen; de
    # web-tools (via de eigen URL) draaien wel.
    r, _ = _run()
    r.c._oplosser = lambda h: ["104.21.1.1"]
    webpentest.check_diep(r)
    assert [t for t, *_ in nep_tools] == ["testssl", "nuclei", "zap"]
    assert any("nmap overgeslagen" in n for n in r.notities)


def test_voer_uit_profiel_diep_roept_check_diep(monkeypatch):
    geroepen = []
    monkeypatch.setattr(webpentest, "check_diep", lambda r: geroepen.append(r.profiel))
    r, _ = _run()
    monkeypatch.setattr(webpentest, "check_tls", lambda r: None)
    webpentest.voer_uit(r)
    assert geroepen == ["diep"]


# --- (5) start + DB ---------------------------------------------------------------------
def test_start_diep_vraagt_extra_bevestiging(monkeypatch):
    monkeypatch.setattr(webpentest.db, "execute", lambda *a, **k: (_ for _ in ()).throw(AssertionError("geen DB")))
    with pytest.raises(webpentest.WebPentestError, match="diepe profiel"):
        webpentest.start("https://app.example.com", app="", profiel="diep", door="t",
                         bevestig_host="app.example.com", eigen_server=True, zwaar_bevestigd=False,
                         oplosser=lambda h: ["10.0.250.60"])
    assert "diep" in webpentest.PROFIELEN


@db_nodig
def test_db_weigert_diep_zonder_bevestiging():
    import psycopg
    from backend import db
    with pytest.raises(psycopg.errors.CheckViolation):
        db.execute("""INSERT INTO webpentest_runs (basis_url, host, profiel, bevestigd_host, zwaar_bevestigd)
                      VALUES ('https://a.example.com', 'a.example.com', 'diep', 'a.example.com', FALSE)
                      RETURNING id""")
    rij = db.execute("""INSERT INTO webpentest_runs (basis_url, host, profiel, bevestigd_host, zwaar_bevestigd,
                                                     status)
                        VALUES ('https://a.example.com', 'a.example.com', 'diep', 'a.example.com', TRUE, 'klaar')
                        RETURNING id""")
    assert rij["id"]


# --- aanvulling 3 (13-12): vals-positieven ------------------------------------------------
def test_weeg_cert_op_interne_vip_en_zap_csrf():
    cert = {"check": "testssl:cert_chain_of_trust", "ernst": "kritiek", "detail": "self signed"}
    assert scanner.weeg(cert, intern=True)["ernst"] == "info"
    assert scanner.weeg(cert, intern=False)["ernst"] == "kritiek"     # publiek blijft
    nuc = {"check": "nuclei:self-signed-ssl", "ernst": "laag", "detail": "x"}
    assert scanner.weeg(nuc, intern=True)["ernst"] == "info"
    csrf = {"check": "zap:10202", "ernst": "middel", "detail": "x"}
    assert scanner.weeg(csrf, intern=False)["ernst"] == "info"
    ander = {"check": "testssl:TLS1", "ernst": "middel", "detail": "x"}
    assert scanner.weeg(ander, intern=True) is ander


def test_nmap_cpe_met_expliciete_update_blijft():
    xml = NMAP_XML.replace("cpe:/a:openbsd:openssh:9.2p1", "cpe:/a:nginx:nginx:1.24.0:beta")
    _, software = scanner.parse_nmap(xml)
    assert software[0]["cpe"] == "cpe:2.3:a:nginx:nginx:1.24.0:beta:*:*:*:*:*:*"


def test_interne_vip_en_diep_testssl_self_signed(nep_tools, monkeypatch):
    # Doel = naam die enkel naar een eigen LAN-VIP wijst: self-signed CRITICAL -> info.
    monkeypatch.setattr(config, "DIEP_TOOLS", ["testssl"])
    monkeypatch.setattr(scanner, "lees_bestand", lambda c, p: json.dumps(
        [{"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "self signed"}]))
    r, _ = _run()
    webpentest.check_diep(r)
    assert r.bevindingen[0]["ernst"] == "info"
    assert webpentest.oordeel(r.bevindingen)["cijfer"] == "A"
    # Publiek adres (Cloudflare): blijft kritiek.
    r2, _ = _run()
    r2.c._oplosser = lambda h: ["104.21.1.1"]
    webpentest.check_diep(r2)
    assert r2.bevindingen[0]["ernst"] == "kritiek"


def test_interne_vip_randen():
    c = webpentest.Client("https://app.example.com", oplosser=lambda h: ["10.20.30.99"])
    assert webpentest._interne_vip(webpentest.Run(c, "app.example.com")) is False      # buiten scope
    c2 = webpentest.Client("https://app.example.com", via="10.0.250.40")
    assert webpentest._interne_vip(webpentest.Run(c2, "app.example.com")) is False     # via = echte naam
    c3 = webpentest.Client("https://app.example.com", oplosser=lambda h: ["104.21.1.1"])
    assert webpentest._interne_vip(webpentest.Run(c3, "app.example.com", achter_npm=True)) is True
