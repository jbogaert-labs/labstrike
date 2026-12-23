# =============================================================================
# tests/test_static_cache.py  -  app.js en thema.css: op elke pagina, juist gecachet
# =============================================================================
# WAAROM: zonder versie in het adres bleef een browser na een update het oude app.js
#        gebruiken, en op een pagina zonder app.js vraagt geen enkele knop om bevestiging.
# =============================================================================
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import main, uiterlijk
from backend.config import config

SJABLONEN = Path(main.__file__).parent.parent / "web" / "templates"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(main.app)


def test_adres_met_versie_mag_blijven(client):
    adressen = re.findall(r'(?:href|src)="(/static/[^"]+)"', str(uiterlijk.thema_kop()))
    assert sorted(a.split("?")[0] for a in adressen) == ["/static/app.js", "/static/icoon.svg", "/static/thema.css"]
    for a in adressen:
        r = client.get(a)
        assert r.status_code == 200
        assert r.headers["cache-control"] == "public, max-age=31536000, immutable"


@pytest.mark.parametrize("zoek", ["", "?v=anders", "?v="])
def test_ander_adres_wordt_nagevraagd(client, zoek):
    r = client.get("/static/app.js" + zoek)
    assert r.headers["cache-control"] == "no-cache"
    r = client.get("/static/app.js" + zoek, headers={"if-none-match": r.headers["etag"]})
    assert r.status_code == 304 and r.headers["cache-control"] == "no-cache"


def test_onbekend_bestand_en_paginas_niet_bewaren(client):
    assert client.get("/static/weg.js").headers["cache-control"] == "no-store"
    assert client.get("/bestaat-niet").headers["cache-control"] == "no-store"


def test_elk_sjabloon_met_head_heeft_app_js_een_keer():
    for p in SJABLONEN.glob("*.html"):
        s = p.read_text(encoding="utf-8")
        if "<head>" in s and p.name != "rapport.html":      # het klantrapport staat los
            assert s.count("thema_kop()") == 1 and "app.js\"" not in s, p.name


def test_wissen_en_afbreken_vragen_bevestiging():
    """Een formulier dat iets wist of een run afbreekt, heeft altijd data-bevestig."""
    vergeten = []
    for p in SJABLONEN.glob("*.html"):
        for tag in re.findall(r"<form\b(?:\"[^\"]*\"|[^>\"])*>", p.read_text(encoding="utf-8")):
            if re.search(r'action="[^"]*/(verwijder|wissen|afbreken|geheim-wissen|wachtwoord-wissen)"', tag) \
                    and "data-bevestig" not in tag:
                vergeten.append((p.name, tag))
    assert not vergeten
