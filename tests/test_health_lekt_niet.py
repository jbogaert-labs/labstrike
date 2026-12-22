# =============================================================================
# tests/test_health_lekt_niet.py  -  /health en /metrics lekken niets (backlog T3)
# =============================================================================
# WAT:   /health en /metrics staan buiten de login. Met een DB-fout die een pad,
#        IP en wachtwoord noemt, een kapotte toestand() en een ORCH_VERSIE vol
#        rommel bevat het antwoord:
#        - enkel bekende sleutels (geen nieuwe zonder deze test aan te passen);
#        - enkel vaste woorden, booleans, getallen en een versie van [A-Za-z0-9._-];
#        - nergens het pad, IP, wachtwoord of de fouttekst.
# WAAROM: een monitor of scraper bewaart wat hij ziet, buiten dit platform. Wat
#        daar terechtkomt, moet zonder context onschuldig zijn.
# =============================================================================
import re

import pytest
from fastapi.testclient import TestClient

from backend import gezondheid
from backend.config import config
from backend.main import app

GEHEIM = ('connection to server at "10.20.30.40", port 5432 failed: FATAL: password '
          'authentication failed for user "orch" (wachtwoord=Geheim99) in /var/lib/postgresql')
VERBODEN = ("10.20.30.40", "Geheim99", "/var/lib", "password", "orch\"", "FATAL")
SLEUTELS = {"versie", "database", "threads", "killswitch", "ai_gepauzeerd", "dode_threads", "ok",
            "schijf", "fout", "vrij_procent", "laag"}
THREADS = {"scheduler", "watchdog", "lichtescans", "ai_sweep", "cf_sync", "weekoverzicht", "meldingen", "opruimen", "risico",
           "cve", "rapport_pdf"}
WOORDEN = {"ok", "fout", "onbekend"}
VERSIE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")


def _controleer(j, pad="", ouder=""):
    if isinstance(j, dict):
        for k, v in j.items():
            toegelaten = THREADS if ouder == "threads" else SLEUTELS
            assert k in toegelaten, f"onbekende sleutel {pad}/{k}"
            _controleer(v, f"{pad}/{k}", k)
    elif isinstance(j, list):
        for v in j:
            assert v in THREADS, f"{pad}: {v!r}"
    elif isinstance(j, str):
        if ouder == "versie":
            assert VERSIE.match(j), j
        elif ouder == "fout":
            assert re.fullmatch(r"[A-Za-z]{1,60}", j), j  # enkel een fouttype
        else:
            assert j in WOORDEN, f"{pad}: {j!r}"
    else:
        assert j is None or isinstance(j, (bool, int, float)), f"{pad}: {j!r}"


@pytest.fixture
def c(monkeypatch):
    monkeypatch.setattr(config, "ORCH_VERSIE", "abc123 /opt/build host=pentest.lan\n\x1b[31m")
    return TestClient(app)


def test_db_fout_lekt_niet(c, monkeypatch):
    def kapot(*a, **k):
        raise RuntimeError(GEHEIM)
    monkeypatch.setattr(gezondheid.db, "query", kapot)
    r = c.get("/health")
    assert r.status_code == 503
    _controleer(r.json())
    assert not any(v in r.text for v in VERBODEN) and "/opt" not in r.text and "pentest.lan" not in r.text
    assert r.json()["versie"] == "abc123"


def test_toestand_kapot_lekt_niet(c, monkeypatch):
    def kapot():
        raise ValueError(GEHEIM)
    monkeypatch.setattr(gezondheid, "toestand", kapot)
    r = c.get("/health")
    _controleer(r.json())
    assert r.json()["fout"] == "ValueError" and not any(v in r.text for v in VERBODEN)


def test_gezond_heeft_enkel_bekende_velden(c, monkeypatch):
    monkeypatch.setattr(gezondheid.db, "query", lambda *a, **k: [{"ok": 1}])
    r = c.get("/health")
    assert r.status_code == 200
    _controleer(r.json())


def test_metrics_versie_en_fout(c, monkeypatch, tmp_path):
    from backend import metrics
    monkeypatch.setattr(gezondheid, "toestand", lambda: (_ for _ in ()).throw(RuntimeError(GEHEIM)))
    tekst = metrics.tekst()
    assert not any(v in tekst for v in VERBODEN) and "/opt" not in tekst and " host=" not in tekst
    versie = re.search(r'orch_info\{versie="([^"]*)"\}', tekst).group(1)
    assert VERSIE.match(versie)


@pytest.mark.parametrize("ruw, verwacht", [
    ("abc123", "abc123"), ("", "onbekend"), ("   ", "onbekend"), ("é٣", "onbekend"),
    ("v1.2-rc_3", "v1.2-rc_3"), ("x" * 60, "x" * 40), ("abc /opt host=x.lan", "abc"),
    ("\x1b[31mabc", "31mabc"),
])
def test_veilige_versie(monkeypatch, ruw, verwacht):
    monkeypatch.setattr(config, "ORCH_VERSIE", ruw)
    assert gezondheid.veilige_versie() == verwacht
