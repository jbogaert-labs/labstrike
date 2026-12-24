"""Tests voor Beheer > Over & updates (changelog tussen versies, live updatelog) en de
crashreporter (vastleggen, ontdubbelen, redactie, export, GitHub-link). Geen netwerk,
geen database: de DB-lezingen vallen terug op de omgeving (zoals in productie als de
DB weg is), en UPDATE_DIR/RESULTS_DIR wijzen naar een tijdelijke map."""
from __future__ import annotations

import glob
import json
import logging
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from backend import crashrapport, over
from backend.config import config

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def geen_db(monkeypatch, tmp_path):
    """Elke DB-lezing faalt (zoals zonder database) en alle bestanden in tmp_path."""
    def kapot(*a, **k):
        raise RuntimeError("geen db in tests")
    monkeypatch.setattr("backend.db.query", kapot)
    monkeypatch.setattr(config, "UPDATE_DIR", str(tmp_path / "update"), raising=False)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"), raising=False)
    monkeypatch.setattr(config, "CRASH_RAPPORT", True, raising=False)
    monkeypatch.setattr(config, "CRASH_MAX", 50, raising=False)
    monkeypatch.setenv("LOG_BESTAND", str(tmp_path / "results" / "logs" / "orchestrator.log"))
    (tmp_path / "update").mkdir()
    crashrapport._cache_aan.clear()
    yield


# --- Changelog tussen versies ------------------------------------------------------
def _rel(tag, body="", draft=False, pre=False):
    return {"tag_name": tag, "body": body, "draft": draft, "prerelease": pre,
            "html_url": f"https://github.com/x/y/releases/tag/{tag}", "published_at": "2026-12-19T00:00:00Z"}


def test_tussen_releases_alle_nieuwere_nieuwste_eerst():
    data = [_rel("v0.9.1"), _rel("v0.9.2"), _rel("v0.10.0", "nieuw"), _rel("v0.9.3"),
            _rel("v0.11.0-rc.1", pre=True), _rel("v0.12.0", draft=True), _rel("rommel")]
    uit = over._tussen_releases(data, False, "0.9.2", "v0.10.0")
    assert [r["tag"] for r in uit] == ["v0.10.0", "v0.9.3"]
    assert uit[0]["notes"] == "nieuw" and uit[0]["url"].startswith("https://")


def test_tussen_releases_met_prereleases_en_grens():
    data = [_rel("v1.0.0-rc.1", pre=True), _rel("v1.0.0"), _rel("v0.9.0")]
    assert [r["tag"] for r in over._tussen_releases(data, True, "0.9.0", "v1.0.0")] == ["v1.0.0", "v1.0.0-rc.1"]
    assert over._tussen_releases(data, False, "1.0.0", "v1.0.0") == []
    assert over._tussen_releases({"tag_name": "v1.0.0"}, False, "0.1.0", "v1.0.0") == []


def test_notes_ingekort():
    assert over._notes({"body": "x" * (over.MAX_NOTES + 50)}).endswith("…")


# --- Live updatelog ----------------------------------------------------------------
def test_update_log_enkel_nieuwe_volledige_regels(tmp_path):
    log = tmp_path / "update" / "update.log"
    assert over.update_log() == {"regels": [], "positie": 0, "ingekort": False}
    log.write_bytes(b"regel 1\n\x1b[31mrood\x1b[0m\nhalf")
    eerste = over.update_log()
    assert eerste["regels"] == ["regel 1", "rood"]
    with log.open("ab") as f:
        f.write(b" af\nregel 4\n")
    tweede = over.update_log(eerste["positie"])
    assert tweede["regels"] == ["half af", "regel 4"]
    # Nieuwe update: bestand kromp -> opnieuw vanaf het begin.
    log.write_bytes(b"nieuw\n")
    assert over.update_log(tweede["positie"])["regels"] == ["nieuw"]


def test_update_log_stuurtekens_weg_en_begrensd(tmp_path, monkeypatch):
    monkeypatch.setattr(over, "MAX_LOG_BYTES", 30)
    (tmp_path / "update" / "update.log").write_bytes(b"a" * 50 + b"\n<script>\x07ok</script>\nlaatste\n")
    uit = over.update_log()
    assert uit["ingekort"] and uit["regels"][-1] == "laatste"
    assert all("\x07" not in r for r in uit["regels"])


# --- Instellingen ------------------------------------------------------------------
def test_sponsor_url_valt_terug_op_omgeving(monkeypatch):
    monkeypatch.setattr(config, "SPONSOR_URL", "https://github.com/sponsors/iemand")
    assert over.sponsor_url() == "https://github.com/sponsors/iemand"
    monkeypatch.setattr(config, "SPONSOR_URL", "javascript:alert(1)")
    assert over.sponsor_url() == ""


# --- Crashreporter -----------------------------------------------------------------
def _crash(bericht="kapot"):
    try:
        raise ValueError(bericht)
    except ValueError:
        return crashrapport.leg_vast(*sys.exc_info(), bron="test")


def test_crash_ontdubbeld_per_vingerafdruk():
    a = _crash("eerste")
    b = _crash("tweede")
    assert a and a == b
    [c] = crashrapport.lijst()
    assert c["aantal"] == 2 and c["bericht"] == "tweede" and c["soort"] == "ValueError"
    assert c["plaats"].startswith("tests/") or "test_over_crashrapport.py" in c["plaats"]
    assert crashrapport.wis() == 1 and crashrapport.lijst() == []


def test_crash_redigeert_geheimen():
    _crash("verbinding https://admin:supergeheim@host faalde, password=hunter2")
    [c] = crashrapport.lijst()
    assert "supergeheim" not in c["bericht"] + c["traceback"]
    assert "hunter2" not in c["bericht"] + c["traceback"]


def test_crash_uit_bewaart_niets(monkeypatch):
    monkeypatch.setattr(config, "CRASH_RAPPORT", False)
    crashrapport._cache_aan.clear()
    assert _crash() is None and crashrapport.lijst() == []


def test_crash_max(monkeypatch):
    monkeypatch.setattr(config, "CRASH_MAX", 3)
    for i in range(5):
        try:
            exec("\n" * i + f"raise KeyError({i})", {})  # andere regel = andere vingerafdruk
        except KeyError:
            crashrapport.leg_vast(*sys.exc_info(), bron="test")
    assert len(crashrapport.lijst()) == 3


def test_loghandler_enkel_met_traceback():
    h = crashrapport.CrashLogHandler()
    lg = logging.getLogger("orchestrator.testmodule")
    lg.addHandler(h)
    try:
        lg.error("gewone fout zonder traceback")
        assert crashrapport.lijst() == []
        try:
            {}["x"]
        except KeyError:
            lg.exception("achtergrondtaak faalde")
        [c] = crashrapport.lijst()
        assert c["bron"] == "log" and "achtergrondtaak" in c["context"]
    finally:
        lg.removeHandler(h)


def test_export_maskeert_ip_en_email(tmp_path):
    logpad = tmp_path / "results" / "logs" / "orchestrator.log"
    logpad.parent.mkdir(parents=True)
    logpad.write_text("x\n" * 10 + "doel 10.20.30.40 en alice@example.com\n", encoding="utf-8")
    # Voorbeeldadres uit 10.0.0.0/16 (20-12): 10.0.1.x faalde de lekscan van de publicatie.
    _crash("host 10.0.250.5 onbereikbaar")
    tekst = crashrapport.export()
    assert "10.0.250.5" not in tekst and "10.20.30.40" not in tekst
    assert "alice@example.com" not in tekst and "<ip>" in tekst
    assert "## Crashes (1)" in tekst and "## Last" in tekst
    assert "10.0.250.5" in crashrapport.export(maskeren=False)


def test_issue_url_ingevuld_zonder_traceback(monkeypatch):
    monkeypatch.setattr(config, "BRONCODE_URL", "https://github.com/jbogaert-labs/labstrike")
    monkeypatch.setattr(config, "CRASH_ISSUE_URL", "")
    _crash("host 10.0.0.1 weg")
    [c] = crashrapport.lijst()
    url = crashrapport.issue_url(c)
    d = urlsplit(url)
    assert d.scheme == "https" and d.path == "/jbogaert-labs/labstrike/issues/new"
    q = parse_qs(d.query)
    assert q["template"] == ["bug_report.yml"] and q["version"][0].startswith(over.huidige_versie())
    assert "ValueError" in q["title"][0] and "10.0.0.1" not in url
    assert "Traceback" not in q["what"][0]
    monkeypatch.setattr(config, "CRASH_ISSUE_URL", "javascript:alert(1)")
    assert crashrapport.issue_url(c) == ""


# --- Vertalingen -------------------------------------------------------------------
def test_template_sleutels_bestaan_in_elke_taal():
    """Elke vaste _t('x.y')/_th('x.y') in een template staat in elk vertaalbestand.
    Sleutels die in de template worden samengesteld ('over.fase.' ~ ...) tellen niet."""
    talen = {Path(p).stem: json.loads(Path(p).read_text(encoding="utf-8"))
             for p in glob.glob(str(ROOT / "web" / "locales" / "*.json"))}
    ontbreekt = []
    for pad in glob.glob(str(ROOT / "web" / "templates" / "*.html")):
        tekst = Path(pad).read_text(encoding="utf-8")
        for m in re.finditer(r"_th?\(\s*'([a-z_]+\.[a-z0-9_.]*[a-z0-9_])'\s*[,)]", tekst):
            for taal, d in talen.items():
                if m.group(1) not in d:
                    ontbreekt.append(f"{Path(pad).name}: {m.group(1)} ({taal})")
    assert not ontbreekt, ontbreekt


# --- Controle 20-12: maskering en redactie aangescherpt -----------------------------
@pytest.mark.parametrize("adres", ["fe80::1", "2001:db8::5", "::1",
                                   "2001:0db8:0000:0000:0000:ff00:0042:8329"])
def test_export_maskeert_ook_verkorte_ipv6(adres):
    """Het oude patroon ving enkel de volle schrijfwijze; fe80::1 bleef leesbaar."""
    assert crashrapport.maskeer(f"verbinding met {adres} mislukt") == "verbinding met <ip6> mislukt"


@pytest.mark.parametrize("tekst", ["om 12:30:45 gestart", "hash deadbeef", "a:b en c::d::e",
                                   "C:\\pad\\naar"])
def test_ipv6_maskering_laat_gewone_tekst_staan(tekst):
    assert crashrapport.maskeer(tekst) == tekst


def test_update_log_redigeert_geheimen(tmp_path):
    """Elke ingelogde gebruiker mag het updatelog lezen: tokens en wachtwoorden eruit."""
    (tmp_path / "update" / "update.log").write_bytes(
        b"git fetch https://alice:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/x/y\n"
        b"POSTGRES_PASSWORD=supergeheim123\n")
    tekst = "\n".join(over.update_log()["regels"])
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in tekst
    assert "supergeheim123" not in tekst
