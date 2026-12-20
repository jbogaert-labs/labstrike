# =============================================================================
# tests/test_downloadnamen.py  -  Veilige downloadnamen (backlog M4)
# =============================================================================
# WAT:   webbeveiliging.bijlage() geeft een Content-Disposition die altijd in een
#        HTTP-header past: ASCII in 'filename', de Unicode-naam enkel ge-escaped in
#        'filename*'; aanhalingstekens, regeleindes, / en \ vallen weg. De export-
#        route met een opdrachtnaam vol Unicode geeft 200 (bugfix: gaf een 500).
#        Geen enkele route bouwt de header nog met de hand.
# WAAROM: opdrachtnamen komen van mensen (klantnamen met Ł, é, 株). HTTP-headers
#        zijn latin-1: de oude 'veilige' naam hield elke Unicode-letter over en
#        de download crashte. Een " of regeleinde mocht de header nooit splitsen.
# =============================================================================
import re
from pathlib import Path
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from starlette.responses import Response

from backend import main, webbeveiliging
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("naam, ascii_", [
    ("rapport-Gewoon-nl-20261130.pdf", "rapport-Gewoon-nl-20261130.pdf"),
    ("rapport-Łódź-nl.pdf", "rapport-odz-nl.pdf"),
    ("bevindingen-Café-Bölle.csv", "bevindingen-Cafe-Bolle.csv"),
    ("archief-株式会社-20261130.zip", "archief-20261130.zip"),
    ('a"b\r\nSet-Cookie: x=1.csv', "a-b-Set-Cookie-x-1.csv"),
    ("../../etc/passwd", "etc-passwd"),
    ("", "download"), (None, "download"), ("€€€", "download"),
])
def test_bijlage(naam, ascii_):
    h = webbeveiliging.bijlage(naam)["Content-Disposition"]
    assert h.startswith(f'attachment; filename="{ascii_}"')
    assert "\r" not in h and "\n" not in h and h.count('"') == 2
    h.encode("latin-1")                                  # past altijd in een header
    Response(b"", headers=webbeveiliging.bijlage(naam))  # zo crashte het vroeger
    m = re.search(r"filename\*=UTF-8''(\S+)$", h)
    if m:
        uni = unquote(m.group(1))
        assert "/" not in uni and "\\" not in uni and '"' not in uni
        assert re.fullmatch(r"[\w.\-]+", uni)
    else:                                                # niets dan ASCII: geen tweede naam
        assert "filename*" not in h


def test_export_met_unicode_opdrachtnaam(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    monkeypatch.setattr(main.export, "items",
                        lambda oid, taal: ({"id": oid, "naam": "Łódź Bakkerij 株"}, []))
    monkeypatch.setattr(main.actielog, "log_actie", lambda *a, **k: None)
    r = TestClient(main.app).get("/opdrachten/7/bevindingen.csv")
    assert r.status_code == 200
    h = r.headers["content-disposition"]
    assert h.startswith('attachment; filename="bevindingen-odz-Bakkerij.csv"')
    assert "filename*=UTF-8''" in h


def test_geen_handgemaakte_content_disposition_meer():
    for p in (ROOT / "backend").glob("*.py"):
        code = p.read_text(encoding="utf-8")
        assert not re.search(r"""["']Content-Disposition["']\s*:\s*f["']""", code), p.name
