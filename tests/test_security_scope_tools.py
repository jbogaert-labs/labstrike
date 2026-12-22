# =============================================================================
# tests/test_security_scope_tools.py  -  PT-02 + PT-05 (security review 21-12)
# =============================================================================
# WAT:   externe tools blijven op het gecontroleerde adres:
#        (1) elke sqlmap-catalogusregel heeft --ignore-redirects, en de engine voegt
#            die optie zelf toe als een oude rij ze mist;
#        (2) nuclei volgt geen redirects (-dr) en wordt in het diepe profiel altijd
#            op het gecontroleerde IP vastgezet; whatweb volgt geen redirects;
#        (3) ZAP draait niet als de start-URL buiten de scope doorstuurt, en vindt enkel
#            de geteste host, op het gecontroleerde IP;
#        (4) twee-listener-test met de echte sqlmap (enkel als sqlmap geïnstalleerd
#            is): een doel op 127.0.0.1 stuurt door naar 127.0.0.2; die tweede
#            listener moet stil blijven.
# WAAROM: de scope-poort controleert enkel het adres waarmee een commando start.
# VEILIG: enkel loopback; geen container, geen echte doelen.
# =============================================================================
import http.server
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

import httpx
import pytest

from backend import engine, scanner, webpentest
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _scope(monkeypatch):
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["*.example.com"])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "WEBPENTEST_PAUZE_MS", 0)


def _sjablonen() -> list[str]:
    uit = []
    for f in sorted((ROOT / "db").glob("seed*.sql")):
        uit += re.findall(r"'((?:sqlmap|nuclei|whatweb)\s[^']*)'", f.read_text())
    return uit


def test_seed_sqlmap_volgt_geen_redirects():
    sql = [t for t in _sjablonen() if t.startswith("sqlmap -u")]
    assert sql, "geen sqlmap-sjabloon gevonden"
    assert all("--ignore-redirects" in t for t in sql)
    # De idempotente UPDATE voor bestaande installaties staat er ook in.
    assert "NOT LIKE '%--ignore-redirects%'" in (ROOT / "db" / "seed_web.sql").read_text()


def test_engine_voegt_optie_toe_aan_oude_rij():
    oud = "sqlmap -u http://10.0.250.9:80/ --batch --crawl=2"
    assert engine._blijf_op_doel(oud) == oud + " --ignore-redirects"
    nieuw = oud + " --ignore-redirects"
    assert engine._blijf_op_doel(nieuw) == nieuw              # idempotent
    assert engine._blijf_op_doel("nmap -sV 10.0.250.9") == "nmap -sV 10.0.250.9"
    assert engine._blijf_op_doel("") == ""


def test_nuclei_en_whatweb_volgen_geen_redirects():
    argv = scanner.cmd_nuclei("https://app.example.com", 60)
    assert "-dr" in argv
    argv = scanner.cmd_whatweb("https://app.example.com", "/tmp/x.json", 60)
    assert "--follow-redirect=never" in argv and "--max-redirects" not in argv


def _run(antwoord):
    c = webpentest.Client("https://app.example.com", transport=httpx.MockTransport(antwoord),
                          oplosser=lambda h: ["10.0.250.60"] if h == "app.example.com" else ["10.20.30.7"],
                          slaap=lambda s: None, stop=lambda: False)
    r = webpentest.Run(c, "app.example.com", "diep")
    r.run_id = 3
    return r


omgevingen: list = []     # omgeving van elk commando in 'gedraaid'


class _Zap:
    """Voert het commando voor het hosts-bestand echt uit, in een tijdelijke map."""
    def __init__(self, map_, code=0):
        self.map, self.code = map_, code
        self.containers = self

    def get(self, naam):
        return self

    def exec_run(self, cmd):
        pad = self.map / Path(cmd[-1]).name
        r = subprocess.run([*cmd[:-1], str(pad)])
        return type("R", (), {"exit_code": self.code or r.returncode})


@pytest.fixture
def gedraaid(monkeypatch):
    lijst = []
    omgevingen.clear()

    def voer_uit(container, argv, *, doel, stop, run_id, omgeving=None):
        lijst.append(argv)
        omgevingen.append(omgeving)
        return 0, ""
    monkeypatch.setattr(scanner, "voer_uit", voer_uit)
    monkeypatch.setattr(scanner, "lees_bestand", lambda c, p: "")
    return lijst


def test_nuclei_vastgezet_op_gecontroleerd_ip(monkeypatch, gedraaid):
    monkeypatch.setattr(config, "DIEP_TOOLS", ["nuclei"])
    r = _run(lambda req: httpx.Response(200, html="ok"))
    webpentest.check_diep(r)
    argv = gedraaid[0]
    url = argv[argv.index("-u") + 1]
    assert url.startswith("https://10.0.250.60")            # IP, geen hostnaam
    assert argv[argv.index("-sni") + 1] == "app.example.com"
    assert "-dr" in argv


def test_zap_overgeslagen_bij_redirect_buiten_scope(monkeypatch, gedraaid):
    monkeypatch.setattr(config, "DIEP_TOOLS", ["zap"])
    r = _run(lambda req: httpx.Response(302, headers={"location": "https://sso.elders.example/login"}))
    webpentest.check_diep(r)
    assert gedraaid == []
    assert any("ZAP overgeslagen" in n and "sso.elders.example" in n for n in r.notities)


def test_zap_draait_enkel_op_gecontroleerd_ip(monkeypatch, gedraaid, tmp_path):
    monkeypatch.setattr(config, "DIEP_TOOLS", ["zap"])
    monkeypatch.setattr(scanner, "_client", _Zap(tmp_path))
    r = _run(lambda req: httpx.Response(200, html="ok"))
    webpentest.check_diep(r)
    assert len(gedraaid) == 1 and "zap-baseline.py" in gedraaid[0]
    bestand, = tmp_path.iterdir()
    regels = bestand.read_text().splitlines()
    assert regels[0].startswith("127.0.0.1 localhost") and regels[1:] == ["10.0.250.60 app.example.com"]
    assert omgevingen == [{"JAVA_TOOL_OPTIONS": f"-Djdk.net.hosts.file=/zap/wrk/{bestand.name}"}]


def test_zap_draait_niet_zonder_hostsbestand(monkeypatch, gedraaid, tmp_path):
    monkeypatch.setattr(config, "DIEP_TOOLS", ["zap"])
    monkeypatch.setattr(scanner, "_client", _Zap(tmp_path, code=1))
    r = _run(lambda req: httpx.Response(200, html="ok"))
    webpentest.check_diep(r)
    assert gedraaid == [] and any("zap niet gedraaid" in n for n in r.notities)


# --- (4) twee listeners, echte sqlmap (optioneel) -----------------------------
class _Teller(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.hits += 1
        if self.server.ander and self.path.startswith("/go"):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.2:{self.server.ander}/landing?id=1")
            self.end_headers()
            return
        body = b'<html><a href="/go?id=1">x</a></html>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _listener(adres, ander=None):
    s = http.server.ThreadingHTTPServer((adres, 0), _Teller)
    s.hits, s.ander = 0, ander
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


@pytest.mark.skipif(not shutil.which("sqlmap"), reason="sqlmap niet geïnstalleerd")
def test_sqlmap_twee_listeners(tmp_path):
    try:
        ander = _listener("127.0.0.2")
    except OSError:
        pytest.skip("127.0.0.2 niet bruikbaar op dit systeem")
    doel = _listener("127.0.0.1", ander=ander.server_address[1])
    try:
        sjabloon = next(t for t in _sjablonen() if t.startswith("sqlmap -u"))
        cmd = sjabloon.replace("http://{ip}:80/", f"http://127.0.0.1:{doel.server_address[1]}/")
        # Zonder proxy uit de omgeving: anders gaat het verkeer naar 127.0.0.2 via de
        # proxy en ziet de tweede listener het nooit (vals groen).
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        subprocess.run(cmd.split() + ["--output-dir", str(tmp_path)], timeout=240,
                       capture_output=True, check=False, env=env)
        assert doel.hits > 0
        assert ander.hits == 0, f"sqlmap volgde de redirect: {ander.hits} verzoeken buiten scope"
    finally:
        doel.shutdown()
        ander.shutdown()
