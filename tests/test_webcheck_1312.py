# =============================================================================
# tests/test_webcheck_1312.py  -  Bugfixes uit de webcheck vóór online (13-12)
# =============================================================================
# WAT:   per punt van de webcheck een test, zonder database:
#          1  nooit-aanraken/gearchiveerd telt niet mee (scope.finding_telt_mee),
#             ook niet in het rapport (laad_gegevens) en /metrics;
#          2  het label 'nooit aanraken' is als template-global beschikbaar;
#          3  UPDATE_BEHEER=auto raadt geen ClusterForge meer uit CF-URL's; builddatum-
#             terugval uit het bestand dat de image-build schrijft;
#          4  /webpentest, /infra, /dbpentest tonen dezelfde versie als het dashboard;
#          5  /docs, /redoc en /openapi.json staan standaard uit;
#          8  de reden van een mislukte lichte scan zit in de status voor /infra;
#         12  /.well-known/security.txt bestaat, ook zonder login;
#         13  de taalkiezer rekt niet uit op subpagina's.
# WAAROM: de webcheck vond deze punten op de productiebox; een test per punt houdt
#        ze dicht bij volgende wijzigingen.
# =============================================================================
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import auth, metrics, over, rapport, scope
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _nooit(monkeypatch):
    # Voorbeeldadressen (TEST-NET), geen echte homelab-IP's.
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["198.51.100.42/32"])


# --- punt 1 -------------------------------------------------------------------
def test_nooit_aanraken_en_telt_mee():
    assert scope.in_nooit_aanraken("198.51.100.42")
    assert scope.in_nooit_aanraken("::ffff:198.51.100.42")
    assert not scope.in_nooit_aanraken("198.51.100.43")
    assert not scope.in_nooit_aanraken(None) and not scope.in_nooit_aanraken("geen-ip")
    assert scope.finding_telt_mee({"tgt_ip": "198.51.100.43"})
    assert not scope.finding_telt_mee({"tgt_ip": "198.51.100.42"})
    assert not scope.finding_telt_mee({"tgt_ip": "198.51.100.43", "tgt_gearchiveerd": True})
    # Bevinding zonder doel: zoals vroeger (verweesd, valt elders af).
    assert scope.finding_telt_mee({})


def test_foute_nooit_regel_telt_niet_mee(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["kapot/99"])
    assert scope.in_nooit_aanraken("198.51.100.43")   # fail-safe, zoals de scope-poort


def test_rapport_filtert_nooit_aanraken_en_archief(monkeypatch):
    doelen = [
        {"id": 1, "ip": "198.51.100.10", "hostname": "a", "rol": None, "doeltype": "productie",
         "gearchiveerd": False, "in_scope": True},
        {"id": 2, "ip": "198.51.100.42", "hostname": "lab", "rol": "wegwerp-lab",
         "doeltype": "productie", "gearchiveerd": False, "in_scope": True},
        {"id": 3, "ip": "198.51.100.11", "hostname": "oud", "rol": None, "doeltype": "productie",
         "gearchiveerd": True, "in_scope": True},
    ]
    bev = [
        {"id": 10, "target_id": 1, "tgt_ip": "198.51.100.10", "tgt_gearchiveerd": False, "tgt_in_scope": True},
        {"id": 11, "target_id": 2, "tgt_ip": "198.51.100.42", "tgt_gearchiveerd": False, "tgt_in_scope": True},
        {"id": 12, "target_id": 3, "tgt_ip": "198.51.100.11", "tgt_gearchiveerd": True, "tgt_in_scope": True},
    ]
    gezien = {}

    def q(sql, params=None):
        if "FROM targets WHERE" in sql:
            return [dict(d) for d in doelen]
        if "FROM findings f" in sql:
            return [dict(b) for b in bev]
        if "attack_runs WHERE target_id" in sql or "is_hertest" in sql:
            gezien["doel_ids"] = params[0]
            return []
        return []
    monkeypatch.setattr(rapport, "_kolom_bestaat", lambda t, k: True)
    monkeypatch.setattr(rapport.db, "query", q)
    from backend import cve
    monkeypatch.setattr(cve, "voor_bevindingen", lambda b: {})
    g = rapport.laad_gegevens({"id": 1})
    assert [d["id"] for d in g["doelen"]] == [1]
    assert [b["id"] for b in g["bevindingen"]] == [10]
    assert gezien["doel_ids"] == [1]


def test_metrics_telt_nooit_aanraken_niet(monkeypatch):
    rijen = [{"severity": "KRITIEK", "deadline": None, "created_at": None, "status": "Open",
              "tgt_ip": "198.51.100.42", "tgt_gearchiveerd": False},
             {"severity": "HOOG", "deadline": None, "created_at": None, "status": "Open",
              "tgt_ip": "198.51.100.10", "tgt_gearchiveerd": False}]
    monkeypatch.setattr(metrics.db, "query", lambda *a, **k: [dict(r) for r in rijen])
    monkeypatch.setattr(metrics.sla, "verrijk", lambda f, d: [])
    uit = []
    metrics._bevindingen(uit)
    tekst = "\n".join(uit)
    assert 'orch_open_bevindingen{ernst="KRITIEK"} 0' in tekst
    assert 'orch_open_bevindingen{ernst="HOOG"} 1' in tekst


# --- punt 2 + 4 ---------------------------------------------------------------
def test_template_globals_label_en_versie(monkeypatch):
    from backend import main, opdrachten_web, webpentest_web
    assert main.TEMPLATES.env.globals["nooit_aanraken"]("198.51.100.42") is True
    monkeypatch.setattr(config, "ORCH_VERSIE", "abc1234")
    monkeypatch.setattr(config, "ORCH_APP_VERSIE", "")
    verwacht = over.versie_label()
    assert "abc1234" in verwacht and verwacht != "abc1234"
    for env in (main.TEMPLATES.env, webpentest_web.TEMPLATES.env, opdrachten_web.TEMPLATES.env):
        assert env.globals["versie"]() == verwacht
    # Zonder commit: enkel de semver, nooit "onbekend".
    monkeypatch.setattr(config, "ORCH_VERSIE", "onbekend")
    assert webpentest_web.TEMPLATES.env.globals["versie"]() == over.huidige_versie()


def test_label_in_templates():
    for naam in ("target.html", "index.html"):
        assert "nooit_aanraken(t.ip)" in (ROOT / "web" / "templates" / naam).read_text()


# --- punt 3 -------------------------------------------------------------------
def test_beheer_auto_is_zelf_ook_met_cf_koppeling(monkeypatch):
    monkeypatch.setattr(config, "UPDATE_BEHEER", "auto")
    monkeypatch.setattr(config, "CLUSTERFORGE_ENABLED", True)
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_URL", "https://cf.example/api/v1/pentest/nodes")
    assert over.beheer_modus() == "zelf"
    monkeypatch.setattr(config, "UPDATE_BEHEER", "clusterforge")
    assert over.beheer_modus() == "clusterforge"


def test_builddatum_terugval(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "ORCH_BUILD_DATUM", "")
    monkeypatch.setattr(over, "BUILDDATUM_BESTAND", tmp_path / "BUILD_DATUM")
    assert over.versie_info()["builddatum"] == ""
    (tmp_path / "BUILD_DATUM").write_text("2026-12-14T00:10:00Z\n")
    assert over.versie_info()["builddatum"] == "2026-12-14T00:10:00Z"
    monkeypatch.setattr(config, "ORCH_BUILD_DATUM", "2026-12-01T00:00:00Z")
    assert over.versie_info()["builddatum"] == "2026-12-01T00:00:00Z"   # build-arg wint


def test_dockerfile_schrijft_builddatum():
    assert "> /app/BUILD_DATUM" in (ROOT / "Dockerfile.orchestrator").read_text()


# --- punt 5 + 12 --------------------------------------------------------------
@pytest.fixture
def client(monkeypatch):
    from backend import main
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(main.app)


def test_docs_standaard_uit(client):
    for pad in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(pad).status_code == 404, pad


def test_security_txt(client, monkeypatch):
    monkeypatch.setattr(config, "SECURITY_CONTACT", "")
    monkeypatch.setattr(config, "BRONCODE_URL", "https://github.com/voorbeeld/app")
    for pad in ("/.well-known/security.txt", "/security.txt"):
        r = client.get(pad)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
        assert "Contact: https://github.com/voorbeeld/app/security/advisories/new" in r.text
        assert "Expires: " in r.text and "Policy: " in r.text
    monkeypatch.setattr(config, "SECURITY_CONTACT", "mailto:x@example.org\nContact: kwaad")
    tekst = client.get("/.well-known/security.txt").text
    # Geen veldinjectie via een regeleinde: de foute waarde valt terug op GitHub.
    assert [r for r in tekst.splitlines() if r.startswith("Contact:")] == [
        "Contact: https://github.com/voorbeeld/app/security/advisories/new"]
    monkeypatch.setattr(config, "SECURITY_CONTACT", "mailto:security@example.org")
    assert "Contact: mailto:security@example.org" in client.get("/security.txt").text


def test_security_txt_open_zonder_login():
    assert "/.well-known/security.txt" in auth.OPEN_PADEN and "/security.txt" in auth.OPEN_PADEN


# --- punt 8 -------------------------------------------------------------------
def test_lichte_scan_status_toont_reden():
    bron = (ROOT / "backend" / "lichtescans.py").read_text()
    assert "klaar_op, reden" in bron
    assert "r.reden" in (ROOT / "web" / "templates" / "infra.html").read_text()


# --- punt 13 ------------------------------------------------------------------
def test_taalkiezer_rekt_niet_uit():
    html = (ROOT / "web" / "templates" / "_gebruiker.html").read_text()
    assert 'id="taalkeuze"' in html and "min-width:0" in html


# --- 14-12: hulpscripts met versie + sha256 via de UI ----------------------------
def test_hulpscripts_versie_sha_en_download(client):
    import hashlib
    from backend import hulpscripts
    lijst = hulpscripts.lijst()
    assert [h["naam"] for h in lijst] == list(hulpscripts.NAMEN)
    for h in lijst:
        data = (ROOT / "scripts" / h["naam"]).read_bytes()
        assert h["beschikbaar"] and h["versie"] == "1.0.0"
        assert h["sha256"] == hashlib.sha256(data).hexdigest()
        r = client.get(f"/infra/scripts/{h['naam']}")
        assert r.status_code == 200 and r.content == data
        assert "attachment" in r.headers["content-disposition"]
    # Enkel de vaste lijst: geen andere bestanden, geen pad uit de URL.
    for slecht in ("configref.py", "..%2Fbackend%2Fconfig.py", "nope.py"):
        assert client.get(f"/infra/scripts/{slecht}").status_code == 404


def test_hulpscripts_in_image_en_op_pagina():
    df = (ROOT / "Dockerfile.orchestrator").read_text()
    assert all(f"scripts/{n}" in df for n in ("segmentatie-meetpunt.py", "docker-inventaris.py",
                                              "host-inventaris.py"))
    assert "/infra/scripts/{{ h.naam }}" in (ROOT / "web" / "templates" / "infra.html").read_text()
