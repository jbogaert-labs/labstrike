# =============================================================================
# tests/test_infra_grenzen.py  -  Grote inventarissen en grote API-antwoorden
# =============================================================================
# WAT:   (1) een geplakte inventaris wordt nooit stil afgeknipt: hij past, of er komt een
#        duidelijke melding; (2) een JSON-antwoord boven 64 KB wordt volledig gelezen; past
#        het zelfs dan niet, dan zegt de run dat de controle onvolledig is.
# =============================================================================
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from backend import i18n, infra_docker, infra_ssh, infra_web, main
from backend import infrakern as k
from backend.config import config

HOST = "10.0.20.21"
CONTAINER = {"naam": "app", "image": "app:1.0", "user": "1000", "mounts": [{"bron": "/srv/" + "x" * 150, "doel": "/d"}]}


@pytest.fixture
def plak(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "DOCKER_ALLOWLIST", ["10.0.0.0/16"])
    bewaard = []
    monkeypatch.setattr(infra_web.k, "bewaar_doel",
                        lambda slug, naam, w, doel_id=None: bewaard.append(infra_docker.valideer(w)[0]) or 1)
    c = TestClient(main.app, follow_redirects=False)

    def post(tekst):
        r = c.post("/infra/docker/doelen", data={"naam": "dock", "hosts": HOST, "inventaris": tekst})
        return bewaard, {a: b[0] for a, b in parse_qs(urlparse(r.headers["location"]).query).items()}
    return post


def test_grote_inventaris_komt_heel_aan(plak):
    tekst = json.dumps([CONTAINER] * 200)
    assert len(tekst) > 40_000
    bewaard, q = plak(tekst)
    assert "fout" not in q and len(bewaard[0]["inventaris"]) == 200


def test_te_grote_inventaris_geeft_een_melding(plak):
    bewaard, q = plak(json.dumps([CONTAINER] * 6000))
    assert not bewaard and "te groot" in q["fout"] and "1000000" in q["fout"]
    en = i18n.reden(q["fout"], "en")
    assert "too large" in en and "te groot" not in en
    bewaard, q = plak(json.dumps([{"naam": "a"}] * 501))
    assert not bewaard and "hoogstens 500" in q["fout"] and "too many items" in i18n.reden(q["fout"], "en")
    with pytest.raises(k.InfraError, match="hoogstens 64"):
        infra_ssh.lees_inventaris(json.dumps([{"ip": HOST}] * 65), [HOST])


@pytest.fixture
def server():
    antwoord = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            soort, body = antwoord[self.path.split("?")[0]]
            self.send_response(200)
            self.send_header("Content-Type", soort)
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:          # de client las genoeg en sloot de verbinding
                pass

        def log_message(self, *a):
            pass
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield antwoord, s.server_port
    s.shutdown()


def test_groot_json_antwoord(server, monkeypatch):
    antwoord, poort = server
    monkeypatch.setattr(k, "controleer_ip", lambda host, allowlist: host)
    net = k.Net(["127.0.0.0/8"], stop=lambda: False)
    lijst = json.dumps([{"Id": "a" * 64}] * 3000).encode()
    antwoord["/containers/json"] = ("application/json; charset=utf-8", lijst)
    antwoord["/pagina"] = ("text/html", b"x" * 200_000)
    a = net.http("127.0.0.1", poort, "/containers/json", https=False)
    assert len(a.json()) == 3000 and net.meldingen == []
    # Een gewone pagina: het begin volstaat, zonder melding.
    assert len(net.http("127.0.0.1", poort, "/pagina", https=False).body) == k._MAX_BODY and net.meldingen == []
    monkeypatch.setattr(k, "_MAX_JSON", 100_000)
    a = net.http("127.0.0.1", poort, "/containers/json?limit=1", https=False)
    assert a.json() is None and len(net.meldingen) == 1
    assert "/containers/json:" in net.meldingen[0] and "onvolledig" in net.meldingen[0]
    assert "incomplete" in i18n.waarde(net.meldingen[0], "en")
