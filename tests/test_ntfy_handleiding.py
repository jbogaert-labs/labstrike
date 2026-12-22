# =============================================================================
# tests/test_ntfy_handleiding.py  -  ntfy volgens de handleiding van 8/12/2026
# =============================================================================
# WAT:   (1) token = schakelaar (env NTFY_TOKEN gaat voor het 600-bestand), standaard
#            URL/topic = centrale server + 'pentest';
#        (2) prioriteit volgens de centrale tabel (8/12: kritiek/hoog=4, middel=3,
#            laag=2, info/opgelost=1) en de minimale prioriteit;
#        (3) ontdubbelen: zelfde melding hooguit 1x per NTFY_DEDUP_MIN; herhalingen
#            van een open probleem worden enkel geteld (meldproblemen.py);
#        (4) klik-link naar de juiste UI-pagina; time-out hooguit 5 s;
#        (5) melding zonder IP-adres;
#        (6) pagina /instellingen/meldingen + testknop, zonder het token te tonen.
# WAAROM: de server staat op deny-all en de beheerder wil rust: enkel nieuw/erger, de juiste
#        prioriteit, met één tik naar het probleem, en nooit een token in de UI.
# =============================================================================
import httpx
import pytest
from fastapi.testclient import TestClient

from backend import main, meldproblemen, ntfy, rundiff
from backend.config import config

TOKEN = "tk_zeer_geheim_42"


@pytest.fixture
def server(monkeypatch, tmp_path):
    """ntfy aan met een token uit de omgeving; httpx.post vangt de verzonden JSON op."""
    monkeypatch.setattr(config, "NTFY_URL", "http://10.0.109.10")
    monkeypatch.setattr(config, "NTFY_TOPIC", "pentest")
    monkeypatch.setattr(config, "NTFY_TOKEN", TOKEN)
    monkeypatch.setattr(config, "NTFY_TOKEN_FILE", str(tmp_path / "geen"))
    monkeypatch.setattr(config, "NTFY_MIN_PRIORITEIT", 3)
    monkeypatch.setattr(config, "NTFY_DEDUP_MIN", 60)
    monkeypatch.setattr(config, "NTFY_TIMEOUT", 5)
    monkeypatch.setattr(config, "ORCHESTRATOR_UI_URL", "https://pentest.lan/")
    gezien = []

    def post(url, json=None, headers=None, timeout=None, **k):
        gezien.append({"url": url, "json": json, "headers": headers, "timeout": timeout})
        return httpx.Response(200)
    monkeypatch.setattr(ntfy.httpx, "post", post)
    return gezien


# ------------------------------------------------------------------ (1) token
def test_standaard_url_en_topic():
    # Zonder (of met lege) env-waarde: centrale server (VIP, poort 80) en topic 'pentest',
    # token leeg (= uit). In een apart proces, want config wordt bij import gelezen.
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if not k.startswith("NTFY_")}
    env.update(NTFY_URL="", NTFY_TOPIC="")
    out = subprocess.run([sys.executable, "-c", "from backend.config import config as c; "
                          "print(c.NTFY_URL, c.NTFY_TOPIC, repr(c.NTFY_TOKEN), c.NTFY_TIMEOUT)"],
                         env=env, capture_output=True, text=True, check=True).stdout.split()
    # Publieke release: geen standaard-URL meer (leeg = uit), topic blijft "pentest".
    assert out == ["pentest", "''", "5"]


def test_zonder_token_uit(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "NTFY_URL", "http://10.0.109.10")
    monkeypatch.setattr(config, "NTFY_TOPIC", "pentest")
    monkeypatch.setattr(config, "NTFY_TOKEN", "")
    monkeypatch.setattr(config, "NTFY_TOKEN_FILE", str(tmp_path / "geen"))
    assert not ntfy.enabled() and ntfy.token_bron() == ""
    with pytest.raises(ntfy.NtfyError):
        ntfy.verstuur("a", "b")
    assert ntfy.testmelding() == {"ok": False, "info": "ntfy staat uit: geen token ingesteld"}


def test_token_uit_bestand_en_env_gaat_voor(monkeypatch, tmp_path, server):
    (tmp_path / "tok").write_text("tk_uit_bestand\n")
    monkeypatch.setattr(config, "NTFY_TOKEN_FILE", str(tmp_path / "tok"))
    monkeypatch.setattr(config, "NTFY_TOKEN", "")
    assert ntfy.enabled() and ntfy.token_bron() == "bestand"
    ntfy.verstuur("a", "b")
    assert server[-1]["headers"]["Authorization"] == "Bearer tk_uit_bestand"
    monkeypatch.setattr(config, "NTFY_TOKEN", TOKEN)
    assert ntfy.token_bron() == "omgeving"
    ntfy.verstuur("a", "c")
    assert server[-1]["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert server[-1]["json"]["topic"] == "pentest" and server[-1]["url"] == "http://10.0.109.10"


# ------------------------------------------------------------- (2) prioriteit
@pytest.mark.parametrize("sev,prio", [
    ("KRITIEK", 4), ("HOOG", 4), ("MIDDEL", 3), ("LAAG", 2), ("INFO", 1), ("onzin", 1), (None, 1),
])
def test_prioriteit_per_ernst_centrale_tabel(sev, prio):
    # Centrale tabel (8/12): 5 = dienst plat (ClusterForge), 4 = degraded/mislukt,
    # 3 = waarschuwing, 2 = info, 1 = ruis. Pentest gebruikt 5 nooit.
    assert meldproblemen.prio_voor_severity(sev) == prio


def test_onder_minimale_prioriteit_niet_verstuurd(server, monkeypatch):
    with pytest.raises(ntfy.NtfyOvergeslagen):
        ntfy.verstuur("laag", "x", prioriteit=ntfy.PRIORITEIT_LAAG)
    assert server == []
    monkeypatch.setattr(config, "NTFY_MIN_PRIORITEIT", 9)      # onzin = default (3)
    assert ntfy.min_prioriteit() == 3
    ntfy.verstuur("hoog", "x", prioriteit=7)                   # afgekapt tot 5
    assert server[-1]["json"]["priority"] == 5


# ------------------------------------------------------------ (3) ontdubbelen
def test_zelfde_melding_een_keer_per_uur(server, monkeypatch):
    ntfy.verstuur("t", "x")
    with pytest.raises(ntfy.NtfyOvergeslagen):
        ntfy.verstuur("t", "x")
    ntfy.verstuur("t", "anders")                  # andere inhoud = ander probleem
    assert len(server) == 2
    monkeypatch.setattr(config, "NTFY_DEDUP_MIN", 0)  # venster 0 = niet ontdubbelen
    ntfy.verstuur("t", "x")
    assert len(server) == 3


def test_mislukte_melding_telt_niet_als_gemeld(server, monkeypatch):
    monkeypatch.setattr(ntfy.httpx, "post", lambda *a, **k: httpx.Response(403))
    with pytest.raises(ntfy.NtfyError) as e:
        ntfy.verstuur("t", "x")
    assert not isinstance(e.value, ntfy.NtfyOvergeslagen) and "403" in str(e.value)
    assert not ntfy.recent_gemeld("diff:nieuw:F-1")


# ------------------------------------------------------- (4) klik + time-out
def test_klik_link_en_timeout(server, monkeypatch):
    ntfy.verstuur("t", "x", click=ntfy.link("/targets/7"))
    assert server[-1]["json"]["click"] == "https://pentest.lan/targets/7"
    assert server[-1]["timeout"] == 5
    monkeypatch.setattr(config, "NTFY_TIMEOUT", 30)       # langer dan 5 s = afgekapt
    ntfy.verstuur("t", "y", click="javascript:alert(1)")  # geen http(s) = geen klik
    assert server[-1]["timeout"] == 5 and "click" not in server[-1]["json"]


def test_klik_basis_uit_auth_redirect(monkeypatch):
    monkeypatch.setattr(config, "ORCHESTRATOR_UI_URL", "")
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "https://pentest.example.org/auth/callback")
    assert ntfy.link("samenvatting") == "https://pentest.example.org/samenvatting"
    monkeypatch.setattr(config, "AUTH_REDIRECT_URL", "")
    assert ntfy.link("/x") == "" and ntfy.ui_url() == ""


# ------------------------------------------- (5) rundiff: geen IP, klik, ontdubbelen
def test_rundiff_melding_klik_zonder_ip_en_gebundeld(server, monkeypatch):
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    gemarkeerd = []
    monkeypatch.setattr(rundiff, "_markeer", lambda ids, ok, info: gemarkeerd.append((ok, info)))
    monkeypatch.setattr(rundiff.db, "execute", lambda sql, p=(): {"id": 1})
    doel = {"id": 7, "ip": "10.0.250.178", "hostname": "kloon-7"}
    bev = [{"id": "F-1", "severity": "HOOG", "title": "Zwakke SSH", "port": 22, "proto": "tcp"}]
    rundiff.verwerk_run(doel, 5, {}, bev, [])
    p = server[-1]["json"]
    assert p["click"] == "https://pentest.lan/targets/7" and p["priority"] == 4
    assert p["sequence_id"] == "pentest-doel-7"            # vaste probleem-ID
    assert "10.0.250.178" not in p["title"] + p["message"] and "kloon-7" in p["title"]
    # Zelfde bevinding opnieuw 'nieuw' (flapt): herhaling van een open probleem ->
    # enkel geteld, geen tweede melding.
    rundiff.verwerk_run(doel, 6, {}, bev, [])
    assert len(server) == 1 and gemarkeerd[-1][0] is False and "herhaling" in gemarkeerd[-1][1]
    # Opgelost: dezelfde ID, prioriteit 1, ook al is het minimum 3.
    monkeypatch.setattr(rundiff.db, "query",                          # de 'weg'-rij uit de DB
                        lambda sql, p=(): bev if "FROM findings" in sql else [])
    rundiff.verwerk_run(doel, 7, {}, [], ["F-1"])
    p = server[-1]["json"]
    assert len(server) == 2 and p["sequence_id"] == "pentest-doel-7" and p["priority"] == 1
    assert p["title"] == "Opgelost: bevindingen op kloon-7" and gemarkeerd[-1] == (True, "Opgelost verstuurd")
    # Zonder hostnaam: 'doel #id', nog steeds geen IP.
    assert rundiff._doel_label({"id": 9, "ip": "10.0.0.9"}) == "doel #9"


def test_rundiff_meerdere_doelen_eigen_probleem_en_laag_overgeslagen(server, monkeypatch):
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    gemarkeerd = []
    monkeypatch.setattr(rundiff, "_markeer", lambda ids, ok, info: gemarkeerd.append((ok, info)))
    monkeypatch.setattr(rundiff.db, "execute", lambda sql, p=(): {"id": 1})
    hoog = lambda i: [{"id": i, "severity": "HOOG", "title": "t", "port": 80, "proto": "tcp"}]  # noqa: E731
    with rundiff.gebundeld():
        rundiff.verwerk_run({"id": 1, "hostname": "a"}, 1, {}, hoog("F-a"), [])
        rundiff.verwerk_run({"id": 2, "hostname": "b"}, 2, {}, hoog("F-b"), [])
    assert sorted(m["json"]["sequence_id"] for m in server) == ["pentest-doel-1", "pentest-doel-2"]
    assert {m["json"]["click"] for m in server} == {"https://pentest.lan/targets/1",
                                                    "https://pentest.lan/targets/2"}
    # Enkel een LAAG-verschil: prioriteit 2 < minimum 3 -> niet verstuurd, wel genoteerd.
    rundiff.verwerk_run({"id": 3, "hostname": "c"}, 3, {},
                        [{"id": "F-c", "severity": "LAAG", "title": "t", "port": 80}], [])
    assert len(server) == 2 and "minimale prioriteit" in gemarkeerd[-1][1]


# ------------------------------------------------- (6) instellingenpagina + test
def test_pagina_toont_geen_token_en_testknop_werkt(server, monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    c = TestClient(main.app)
    r = c.get("/instellingen/meldingen")
    assert r.status_code == 200
    assert "Meldingen (ntfy)" in r.text and "Testmelding sturen" in r.text
    assert TOKEN not in r.text and "ingesteld via omgeving" in r.text
    assert "pentest" in r.text and "10.0.109.10" in r.text
    r = c.post("/instellingen/meldingen/test", follow_redirects=True)
    assert r.status_code == 200 and "testmelding verstuurd" in r.text
    assert server[-1]["json"]["click"] == "https://pentest.lan/instellingen/meldingen"
    # Testknop negeert ontdubbelen: twee keer drukken = twee meldingen.
    c.post("/instellingen/meldingen/test")
    assert len(server) == 2
    # Fout van de server: zichtbaar, zonder token of URL in de melding.
    monkeypatch.setattr(ntfy.httpx, "post", lambda *a, **k: httpx.Response(403))
    r = c.post("/instellingen/meldingen/test", follow_redirects=True)
    assert "niet verstuurd" in r.text and "HTTP 403" in r.text and TOKEN not in r.text
