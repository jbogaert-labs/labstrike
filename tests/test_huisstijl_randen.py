# =============================================================================
# tests/test_huisstijl_randen.py  -  Huisstijl met rare invoer (backlog P1)
# =============================================================================
# WAT:   logo op schijf met rechten 600 (map 700), opsteller/label zonder stuurtekens
#        of bidi-overrides, paginavoet van het rapport blijft een geldige CSS-string
#        (ook met `\` of regeleinde in de opdrachtnaam), en de route toont geen ruwe
#        fout of serverpad.
# WAAROM: het logo was tot de volgende herstart leesbaar voor iedereen op de box, en
#        een backslash in de naam liet de voet van het klantrapport wegvallen.
# =============================================================================
import os
import re
import stat
from datetime import datetime, timezone

import pytest

from backend import huisstijl, rapport

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
NU = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
RLO = chr(0x202E)   # bidi-override (als escape: zie de lint-test in test_ci_lint)


@pytest.fixture
def nep_db(monkeypatch, tmp_path):
    from backend import db, engagements
    calls = []
    monkeypatch.setattr(engagements, "get", lambda eid: {"id": eid, "actief": True})
    monkeypatch.setattr(engagements, "_event", lambda *a, **k: None)
    monkeypatch.setattr(engagements, "_opslagmap", lambda eid: str(tmp_path / "opdr"))
    monkeypatch.setattr(db, "execute", lambda sql, p=None: calls.append((sql, p)))
    # Q9: geen echte DB: het slot per opdracht wordt een lege context.
    monkeypatch.setattr(huisstijl, "_slot", lambda eid: __import__("contextlib").nullcontext())
    return calls


def test_logo_krijgt_rechten_600_en_map_700(nep_db, tmp_path):
    oud = os.umask(0o022)   # de gewone umask: zonder fix werd het bestand 644
    try:
        huisstijl.bewaar(1, logo=PNG)
    finally:
        os.umask(oud)
    pad = nep_db[0][1][3]
    assert stat.S_IMODE(os.stat(pad).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tmp_path / "opdr").st_mode) == 0o700


def test_zelfde_logo_opnieuw_zet_rechten_terug(nep_db, tmp_path):
    huisstijl.bewaar(1, logo=PNG)
    pad = nep_db[0][1][3]
    os.chmod(pad, 0o644)
    huisstijl.bewaar(1, logo=PNG)
    assert stat.S_IMODE(os.stat(pad).st_mode) == 0o600


def test_opsteller_en_label_zonder_stuurtekens(nep_db):
    huisstijl.bewaar(1, label=f"TLP{RLO}:AMBER\x1b[31m", opsteller=f"Jo\x00nas{RLO}\nX\x7f")
    params = nep_db[0][1]
    assert params[1] == "TLP:AMBER"
    assert "\x00" not in params[2] and RLO not in params[2] and "\n" not in params[2]
    assert "\x7f" not in params[2] and params[2].startswith("Jonas")


def test_opsteller_enkel_stuurtekens_wordt_leeg(nep_db):
    huisstijl.bewaar(1, opsteller="\x00\x01")
    assert nep_db[0][1][2] is None


@pytest.mark.parametrize("waarde, verwacht", [
    ('a"b', "ab"), ("eind\\", "eind"), ("twee\nregels", "tweeregels"),
    ("cr\rff\f", "crff"), (None, ""), (12, "12"),
])
def test_css_tekst(waarde, verwacht):
    assert huisstijl.css_tekst(waarde) == verwacht


def _voet(html: str) -> str:
    m = re.search(r"@bottom-left \{ content: \"(.*?)\"; font-family", html)
    assert m, "paginavoet ontbreekt of is geen geldige CSS-string meer"
    return m.group(1)


@pytest.mark.parametrize("naam", ["Klant\\", "Klant\nY", 'Klant "Y"', "Klant </style><b>"])
def test_paginavoet_blijft_geldige_css_string(naam):
    o = rapport.normaliseer_opdracht({"id": 3, "naam": naam, "rapport_label": "TLP:AMBER"})
    ctx = rapport.bouw_context(o, {"doelen": [], "bevindingen": [], "fixes": [], "hertests": [],
                                   "stats": {}}, "nl", NU)
    html = rapport.render_html(ctx)
    voet = _voet(html)
    assert "\\" not in voet and "\n" not in voet and '"' not in voet
    assert "</style>" not in html.split("<body", 1)[0].split("<style>", 1)[1].split("</style>", 1)[0]
    assert voet.startswith("TLP:AMBER · Klant")


def test_route_toont_geen_ruwe_fout_of_pad(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import opdrachten_web
    from backend.config import config
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)

    def stuk(*a, **k):
        raise PermissionError(13, "Permission denied", "/app/results/opdrachten/3/logo-x.png")
    monkeypatch.setattr(opdrachten_web.huisstijl, "bewaar", stuk)
    c = TestClient(app, follow_redirects=False)
    r = c.post("/opdrachten/3/huisstijl", data={"kleur": "#ffffff"})
    loc = r.headers["location"]
    assert r.status_code == 303 and "fout=" in loc
    assert "results" not in loc and "Permission" not in loc


def test_route_toont_leesbare_validatiefout(monkeypatch):
    from fastapi.testclient import TestClient
    from urllib.parse import unquote
    from backend import opdrachten_web
    from backend.config import config
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)

    def fout(*a, **k):
        raise ValueError("kleur moet de vorm #rrggbb hebben")
    monkeypatch.setattr(opdrachten_web.huisstijl, "bewaar", fout)
    c = TestClient(app, follow_redirects=False)
    r = c.post("/opdrachten/3/huisstijl", data={"kleur": "rood"})
    assert "kleur moet de vorm #rrggbb hebben" in unquote(r.headers["location"])
