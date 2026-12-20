# =============================================================================
# tests/test_upload_randen.py  -  Uploads op en rond de grens (T10)
# =============================================================================
# WAT:   toestemmingsdocument (20 MB) en logo (512 KB), telkens via de echte route:
#        (1) precies de grens wordt bewaard;
#        (2) 1 byte erboven geeft een nette melding (geen 413, geen crash);
#        (3) leeg geeft een nette melding, ook een gekozen maar leeg logo (vroeger
#            stil genegeerd met "Huisstijl bewaard");
#        (4) verkeerde inhoud (hernoemd bestand) geeft een nette melding;
#        (5) een schrijffout (schijf vol, rechten) toont geen serverpad in de UI
#            (de toestemmingsroute gaf vroeger str(e) door).
#        Bij een weigering komt er niets op schijf.
# WAAROM: de grenzen zelf waren getest, maar niet de randen via de route: dat het
#        WEB_MAX_BODY_BYTES-slot (25 MB) een document van net 20 MB doorlaat, dat
#        een te groot bestand een leesbare melding krijgt i.p.v. een kale 413, en
#        dat geen enkele fout een pad op de box prijsgeeft.
# =============================================================================
from urllib.parse import parse_qs, unquote, urlparse

import pytest
from fastapi.testclient import TestClient

from backend import engagements, huisstijl
from backend.config import config

PDF = b"%PDF-1.7 "
PNG = b"\x89PNG\r\n\x1a\n"


@pytest.fixture
def client(monkeypatch, tmp_path):
    from backend import db
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    monkeypatch.setattr(engagements, "get", lambda eid: {"id": eid, "actief": False})
    monkeypatch.setattr(engagements, "_event", lambda *a, **k: None)
    monkeypatch.setattr(engagements, "_opslagmap", lambda eid: str(tmp_path / "opdr"))
    monkeypatch.setattr(db, "execute", lambda sql, p=None: None)
    monkeypatch.setattr(huisstijl, "_slot", lambda eid: __import__("contextlib").nullcontext())
    monkeypatch.setattr(huisstijl, "ruim_oude_logos", lambda *a, **k: None)
    return TestClient(app, follow_redirects=False), tmp_path / "opdr"


def _melding(r):
    assert r.status_code == 303, r.status_code
    q = parse_qs(urlparse(r.headers["location"]).query)
    return ("ok", q["ok"][0]) if "ok" in q else ("fout", unquote(q["fout"][0]))


def _toestemming(c, inhoud, naam="t.pdf"):
    return _melding(c.post("/opdrachten/1/toestemming", files={"document": (naam, inhoud, "application/pdf")}))


def _logo(c, inhoud, naam="logo.png"):
    return _melding(c.post("/opdrachten/1/huisstijl", data={"kleur": "#112233"},
                           files={"logo": (naam, inhoud, "image/png")}))


def _bestanden(map_):
    return sorted(p.name for p in map_.iterdir()) if map_.exists() else []


def test_toestemming_precies_de_grens(client):
    c, map_ = client
    soort, tekst = _toestemming(c, PDF + b"x" * (engagements.MAX_DOC_BYTES - len(PDF)))
    assert soort == "ok" and "Toestemming bewaard" in tekst
    assert len(_bestanden(map_)) == 1


@pytest.mark.parametrize("inhoud, verwacht", [
    (PDF + b"x" * (engagements.MAX_DOC_BYTES - len(PDF) + 1), "groter dan 20 MB"),
    (b"", "leeg bestand"),
    (b"<html>nep</html>", "geen geldig .pdf-bestand"),
])
def test_toestemming_geweigerd_met_nette_melding(client, inhoud, verwacht):
    c, map_ = client
    soort, tekst = _toestemming(c, inhoud)
    assert soort == "fout" and verwacht in tekst
    assert _bestanden(map_) == []


def test_logo_precies_de_grens(client):
    c, map_ = client
    soort, tekst = _logo(c, PNG + b"\x00" * (huisstijl.MAX_LOGO_BYTES - len(PNG)))
    assert soort == "ok" and "Huisstijl" in tekst
    assert len(_bestanden(map_)) == 1


@pytest.mark.parametrize("inhoud, verwacht", [
    (PNG + b"\x00" * (huisstijl.MAX_LOGO_BYTES - len(PNG) + 1), "logo is groter dan 512 KB"),
    (b"", "logo is leeg (0 bytes)"),
    (b"GIF89a....", "logo moet een PNG of JPEG zijn"),
    (b"<svg onload=alert(1)>", "logo moet een PNG of JPEG zijn"),
])
def test_logo_geweigerd_met_nette_melding(client, inhoud, verwacht):
    c, map_ = client
    assert _logo(c, inhoud) == ("fout", verwacht)
    assert _bestanden(map_) == []


def test_geen_logo_gekozen_blijft_gewoon_bewaren(client):
    # Formulier zonder bestand: enkel kleur bewaren, geen "logo is leeg".
    c, _ = client
    assert _melding(c.post("/opdrachten/1/huisstijl", data={"kleur": "#112233"}))[0] == "ok"


def test_schrijffout_toont_geen_serverpad(client, monkeypatch):
    c, map_ = client

    def vol(*a, **k):
        raise OSError(28, "No space left on device", f"{map_}/toestemming-abc.pdf")
    monkeypatch.setattr(engagements.os, "open", vol)
    soort, tekst = _toestemming(c, PDF + b"ok")
    assert soort == "fout" and "opslaan mislukt" in tekst
    assert "opdr" not in tekst and "No space" not in tekst and "/" not in tekst
