# =============================================================================
# tests/test_metrics_privacy.py  -  /metrics zonder klantnaam of geheim (L7)
# =============================================================================
# WAT:   (1) met een doel, opdracht (klantnaam) en bevinding met herkenbare
#            waarden in de DB: niets daarvan staat in /metrics; enkel de vaste
#            labelnamen ernst/status/doeltype/thread/versie;
#        (2) een labelwaarde met " of een regeleinde maakt geen extra meetregel
#            (Prometheus-escaping) en de versie blijft één onschuldig woord;
#        (3) het metrics-token komt nooit terug in een 401, en het staat (net als
#            ntfy-, OIDC-, sessie- en NVD-geheimen) in de lijst die log en
#            actielogboek redigeren (bugfix: die bestanden ontbraken).
# WAAROM: /metrics staat buiten de login, voor een scraper. Wat Prometheus bewaart,
#        belandt in dashboards en back-ups buiten dit platform.
# =============================================================================
import os
import re

import pytest

from backend import actielog, gezondheid, metrics
from backend.config import config

TOKEN = "metrics-L7-token-abcdefghijkl"
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
LABELS = {"ernst", "status", "doeltype", "thread", "versie"}


def _labels(tekst):
    for regel in tekst.splitlines():
        if not regel.startswith("#") and "{" in regel:
            yield from re.findall(r'([a-z_]+)="', regel)


def test_labelwaarde_kan_geen_regel_verzinnen(monkeypatch):
    kwaad = 'x"} 1\nnep_metric 99\n'
    monkeypatch.setattr(gezondheid, "toestand", lambda: {
        "database": "stuk", "versie": kwaad, "threads": {kwaad: True},
        "killswitch": False, "ai_gepauzeerd": False})
    tekst = metrics.tekst()
    assert not any(r.startswith("nep_metric") for r in tekst.splitlines())
    # T3: eerste woord, enkel [A-Za-z0-9-._] (vroeger alle woorden aaneen: "x1nep_metric99").
    assert 'orch_info{versie="x"} 1' in tekst
    # Q6: regeleinde wordt een spatie (stuurtekens), aanhalingsteken ge-escaped: één regel
    assert 'thread="x\\"} 1 nep_metric 99 "' in tekst
    assert set(_labels(tekst)) <= LABELS


def test_token_niet_in_401_en_geredigeerd(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    pad = tmp_path / "metrics_token"
    pad.write_text(TOKEN)
    monkeypatch.setattr(config, "METRICS_TOKEN_FILE", str(pad))
    r = TestClient(app).get("/metrics", headers={"Authorization": "Bearer " + TOKEN[:-1] + "X"})
    assert r.status_code == 401 and TOKEN[:-1] not in r.text

    # Elk eigen geheim-bestand telt mee voor de redactie.
    geheimen = {}
    for naam in actielog._GEHEIM_BESTANDEN:
        p = tmp_path / naam.lower()
        geheimen[naam] = f"geheim-{naam.lower()}-0123456789"
        p.write_text(geheimen[naam] + "\n")
        monkeypatch.setattr(config, naam, str(p))
    monkeypatch.setattr(actielog, "_bekende_geheimen", None)
    for naam, waarde in geheimen.items():
        assert actielog.redigeer(f"fout bij x: {waarde} (code 3)") == "fout bij x: *** (code 3)", naam
    assert {"METRICS_TOKEN_FILE", "NTFY_TOKEN_FILE", "AUTH_OIDC_CLIENT_SECRET_FILE",
            "AUTH_SESSION_SECRET_FILE", "NVD_API_KEY_FILE"} <= set(actielog._GEHEIM_BESTANDEN)
    monkeypatch.setattr(actielog, "_bekende_geheimen", None)


@db_nodig
def test_geen_klant_doel_of_bevinding_in_metrics():
    from backend import db
    eid = db.execute("INSERT INTO engagements (naam, klant) VALUES ('L7-opdracht-Zonnebloem', "
                     "'Klant Bakkerij Peeters NV') ON CONFLICT (naam) DO UPDATE SET klant = "
                     "EXCLUDED.klant RETURNING id")["id"]
    tid = db.execute("INSERT INTO targets (ip, hostname, engagement_id, in_scope) VALUES "
                     "('10.0.250.168', 'peeters-kassa-01', %s, TRUE) ON CONFLICT (ip) DO UPDATE "
                     "SET hostname = EXCLUDED.hostname, engagement_id = EXCLUDED.engagement_id, "
                     "in_scope = TRUE RETURNING id", (eid,))["id"]
    db.execute("INSERT INTO findings (id, target_id, host, port, title, severity) VALUES "
               "('F-l7-1', %s, '10.0.250.168', 443, 'Kassa-API lekt pincodes', 'KRITIEK') "
               "ON CONFLICT (id) DO NOTHING", (tid,))
    tekst = metrics.tekst()
    for woord in ("Zonnebloem", "Peeters", "Bakkerij", "peeters-kassa", "10.0.250.168",
                  "Kassa-API", "pincodes", "F-l7-1", "L7-opdracht"):
        assert woord not in tekst, woord
    assert set(_labels(tekst)) <= LABELS
    assert re.search(r'orch_open_bevindingen\{ernst="KRITIEK"\} [1-9]', tekst)
