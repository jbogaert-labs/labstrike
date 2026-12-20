# =============================================================================
# tests/test_health_zonder_db.py  -  /health als de DB weg is (backlog P8)
# =============================================================================
# WAT:   (1) /health geeft 503 met JSON, zonder DSN, wachtwoord, host of foutdetail;
#        (2) de kill-switch is "onbekend" (None) zonder DB, of True als het
#            sentinel-bestand er ligt; nooit een geruststellende False;
#        (3) een onverwachte fout in toestand() geeft JSON (503), geen 500-pagina;
#        (4) de verbindingsstring quote rare wachtwoorden correct en heeft een
#            connect_timeout, zodat een weggevallen DB-host snel een 503 geeft.
# WAAROM: /health is wat de deploy-timer en een monitor lezen. Zonder DB moet het
#        snel, duidelijk en zonder geheimen antwoorden.
# =============================================================================
import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict

from backend import db, gezondheid, main
from backend.config import config

GEHEIM = "Zeer'geheim wachtwoord\\x"


@pytest.fixture
def db_weg(monkeypatch):
    monkeypatch.setattr(config, "DB_PASSWORD", GEHEIM)
    monkeypatch.setattr(config, "DB_HOST", "db-intern.voorbeeld")

    def kapot(*a, **k):
        raise RuntimeError(f"connection to server at db-intern.voorbeeld failed: {config.dsn()}")
    monkeypatch.setattr(db, "query", kapot)


def test_health_zonder_db_lekt_niets(db_weg, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "SCHEDULER_KILLSWITCH_FILE", str(tmp_path / "SCHEDULER_STOP"))
    r = TestClient(main.app).get("/health")
    assert r.status_code == 503
    j = r.json()
    assert j["database"] == "fout" and j["ok"] is False
    for lek in ("geheim", "db-intern", "password", "connection to server", "Traceback"):
        assert lek not in r.text


def test_killswitch_onbekend_zonder_db(db_weg, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "SCHEDULER_KILLSWITCH_FILE", str(tmp_path / "SCHEDULER_STOP"))
    assert gezondheid.toestand()["killswitch"] is None
    (tmp_path / "SCHEDULER_STOP").touch()
    assert gezondheid.toestand()["killswitch"] is True


def test_onverwachte_fout_geeft_json(monkeypatch):
    def stuk():
        raise ImportError("kan /app/backend/iets.py niet laden")
    monkeypatch.setattr(gezondheid, "toestand", stuk)
    r = TestClient(main.app, raise_server_exceptions=False).get("/health")
    assert r.status_code == 503 and r.headers["content-type"].startswith("application/json")
    j = r.json()
    assert j["ok"] is False and j["fout"] == "ImportError" and "/app" not in r.text
    assert r.headers.get("cache-control") == "no-store"


@pytest.mark.parametrize("wachtwoord", [GEHEIM, "met spatie", "a'b", "c\\d", "", "x=y z=w"])
def test_dsn_quote_wachtwoord(monkeypatch, wachtwoord):
    monkeypatch.setattr(config, "DB_PASSWORD", wachtwoord)
    d = conninfo_to_dict(config.dsn())
    assert d.get("password", "") == wachtwoord
    assert d["dbname"] == config.DB_NAME and d["user"] == config.DB_USER
    assert "z" not in d   # 'x=y z=w' mag geen extra parameter worden


def test_dsn_heeft_connect_timeout(monkeypatch):
    monkeypatch.setattr(config, "DB_CONNECT_TIMEOUT", 7)
    assert conninfo_to_dict(config.dsn())["connect_timeout"] == "7"
