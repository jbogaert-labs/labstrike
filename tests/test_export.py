# =============================================================================
# tests/test_export.py  -  Bevindingen als CSV/JSON (backlog B5), zonder DB
# =============================================================================
# WAT:   zelfde redactie als het rapport (geen wachtwoord, geen web-body), vals
#        positief niet mee, CSV-injectie geneutraliseerd, JSON leesbaar, en de
#        route geeft een download met de juiste naam.
# WAAROM: een export verlaat het platform; ze mag niet meer lekken dan het rapport.
# =============================================================================
import csv
import io
import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from backend import export, main, rapport
from backend.config import config

NU = datetime(2026, 11, 30, tzinfo=timezone.utc)
OPDRACHT = rapport.normaliseer_opdracht({"id": 9, "naam": "Klant Z", "klant": "Z BV"})


def _bev(**kw):
    b = {"id": "F-1", "target_id": 1, "host_txt": "10.0.0.5", "hostname": "web1", "port": 22,
         "proto": "tcp", "severity_txt": "HOOG", "title": "SSH: zwakke inloggegevens",
         "why": "x", "evidence": "Account found: admin:Geheim123 - Valid credentials",
         "status_txt": "Bevestigd", "exploit_id": "EXP-ssh-weakcreds", "categorie": "network",
         "eerst_op": NU, "laatst_op": NU}
    b.update(kw)
    return b


def _gegevens():
    return {"doelen": [], "fixes": [], "hertests": [], "stats": {},
            "bevindingen": [_bev(),
                            _bev(id="F-2", title="=HYPERLINK(\"http://x\")", severity_txt="LAAG"),
                            _bev(id="F-3", title="vals", status_txt="Vals positief")]}


def _nep(monkeypatch):
    monkeypatch.setattr(rapport, "laad_opdracht", lambda oid: OPDRACHT)
    monkeypatch.setattr(rapport, "laad_gegevens", lambda o: _gegevens())
    from backend import actielog
    monkeypatch.setattr(actielog, "log_actie", lambda *a, **k: None)


def test_csv_redactie_en_injectie(monkeypatch):
    _nep(monkeypatch)
    _, rijen = export.items(9)
    tekst = export.naar_csv(rijen)
    assert tekst.startswith("\ufeff") and "Geheim123" not in tekst
    lezer = list(csv.DictReader(io.StringIO(tekst.lstrip("\ufeff")), delimiter=";"))
    assert {r["id"] for r in lezer} == {"F-1", "F-2"}          # vals positief niet mee
    f2 = next(r for r in lezer if r["id"] == "F-2")
    assert f2["titel"].startswith("'=")                         # geen formule in Excel
    assert next(r for r in lezer if r["id"] == "F-1")["prioriteit"] == "Deze week"


def test_json_en_route(monkeypatch):
    _nep(monkeypatch)
    # PT-01: zonder login is er niets te lezen; deze test gaat over de export zelf.
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c = TestClient(main.app)
    r = c.get("/opdrachten/9/bevindingen.json")
    assert r.status_code == 200 and "bevindingen-Klant-Z.json" in r.headers["content-disposition"]
    data = json.loads(r.text)
    assert data["opdracht"]["naam"] == "Klant Z" and len(data["bevindingen"]) == 2
    assert "Geheim123" not in r.text
    assert c.get("/opdrachten/9/bevindingen.csv").headers["content-type"].startswith("text/csv")
    assert c.get("/opdrachten/9/bevindingen.xml").status_code == 404
