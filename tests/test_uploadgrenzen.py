# =============================================================================
# tests/test_uploadgrenzen.py  -  Uploadgrenzen (backlog M8)
# =============================================================================
# WAT:   (1) nieuw: een request-body boven WEB_MAX_BODY_BYTES krijgt een 413 vóór
#            er iets geparst of op schijf gezet wordt: op de Content-Length, én
#            tellend bij een upload zonder (of met een liegende) Content-Length;
#            kleine uploads en GET's merken niets; 0 = grens uit;
#        (2) de echte uploadroute (toestemmingsdocument) met 30 MB: 413, en het
#            opdracht-handler wordt niet eens aangeroepen;
#        (3) per bestand blijven de eigen grenzen gelden: leeg, verkeerd type,
#            hernoemd bestand (toestemming), logo geen PNG/JPEG, CSV te groot;
#        (4) geen enkel Python-bestand geeft een SyntaxWarning (ongeldige escape).
# WAAROM: Starlette zet een upload eerst volledig in een tijdelijk bestand. Zonder
#        grens vult één grote upload de schijf van de box, nog vóór de route zijn
#        eigen limiet kan controleren.
# =============================================================================
import warnings
from pathlib import Path

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from backend import doelimport, engagements, huisstijl, webbeveiliging
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def mini(monkeypatch):
    monkeypatch.setattr(config, "WEB_MAX_BODY_BYTES", 1000)
    gezien = []

    async def ontvang(request: Request):
        body = await request.body()
        gezien.append(len(body))
        return PlainTextResponse(f"ok {len(body)}")
    app = Starlette(routes=[Route("/up", ontvang, methods=["POST", "GET"])])
    app.add_middleware(webbeveiliging.WebBeveiligingMiddleware)
    return TestClient(app, raise_server_exceptions=False), gezien


def test_grens_op_content_length(mini):
    c, gezien = mini
    assert c.post("/up", content=b"x" * 999).text == "ok 999"
    r = c.post("/up", content=b"x" * 1001)
    assert r.status_code == 413 and "Te groot" in r.text
    assert r.headers["x-frame-options"] == "DENY"
    assert gezien == [999]                                # de route zag de grote nooit


def test_grens_tellend_zonder_content_length(mini):
    c, gezien = mini

    def stukken(n):
        for _ in range(n):
            yield b"y" * 300
    assert c.post("/up", content=stukken(3)).text == "ok 900"
    r = c.post("/up", content=stukken(5))                   # chunked, geen Content-Length
    assert r.status_code == 413 and gezien == [900]


def test_get_en_grens_uit(mini, monkeypatch):
    c, _ = mini
    assert c.get("/up").status_code == 200
    monkeypatch.setattr(config, "WEB_MAX_BODY_BYTES", 0)
    assert c.post("/up", content=b"z" * 5000).text == "ok 5000"


def test_echte_toestemmingsroute(monkeypatch):
    from backend import main
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    aangeroepen = []
    monkeypatch.setattr(engagements, "bewaar_toestemming", lambda *a, **k: aangeroepen.append(a) or "0" * 64)
    c = TestClient(main.app, raise_server_exceptions=False)
    groot = b"%PDF-" + b"0" * (30 * 1024 * 1024)
    r = c.post("/opdrachten/1/toestemming", files={"document": ("t.pdf", groot, "application/pdf")})
    assert r.status_code == 413 and aangeroepen == []
    klein = c.post("/opdrachten/1/toestemming", files={"document": ("t.pdf", b"%PDF-1.7 x", "application/pdf")},
                   follow_redirects=False)
    assert klein.status_code == 303 and len(aangeroepen) == 1


def test_eigen_grenzen_per_bestand(monkeypatch):
    monkeypatch.setattr(engagements, "get", lambda eid: {"id": eid, "actief": False})
    for naam, inhoud, fout in (("t.pdf", b"", "leeg"), ("t.exe", b"MZ", "niet toegestaan"),
                               ("t.pdf", b"PK\x03\x04 eigenlijk een zip", "geen geldig")):
        with pytest.raises(ValueError, match=fout):
            engagements.bewaar_toestemming(1, naam, inhoud)
    assert huisstijl.logo_type(b"<svg onload=alert(1)>") is None
    assert huisstijl.logo_type(b"\x89PNG\r\n\x1a\n...")[0] == "image/png"
    regels, fout = doelimport.lees("ip\n" + "10.0.0.1\n" * 40000)
    assert regels == [] and "te groot" in fout


def test_geen_syntaxwarnings():
    for p in sorted([*ROOT.glob("backend/*.py"), *ROOT.glob("scripts/*.py"), *ROOT.glob("tests/*.py")]):
        with warnings.catch_warnings():
            warnings.simplefilter("error", SyntaxWarning)
            compile(p.read_text(encoding="utf-8"), str(p), "exec")
