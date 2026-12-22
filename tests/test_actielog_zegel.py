# =============================================================================
# tests/test_actielog_zegel.py  -  Zegels (HMAC) en wisbare contactgegevens
# =============================================================================
# WAT:   tegen een echte Postgres: nieuwe regels krijgen een zegel, oude regels zonder zegel
#        blijven geldig, een volledig herberekende keten valt op, en contactgegevens zijn te
#        wissen terwijl de keten intact blijft.
# WAAROM: de keten alleen bewijst niets tegen iemand met beheerrechten in de database.
# DB-tests: enkel met ORCH_TEST_DB=1 en een WEGWERP-database (ze knoeien met de tabel).
# =============================================================================
import json
import os

import pytest

from backend import actielog, db, geheimkluis
from backend.config import config

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="geen testdatabase")


def _leeg():
    with db.connect() as c:
        for t in ("action_log_zegel", "action_log"):
            c.execute(f"ALTER TABLE {t} DISABLE TRIGGER USER")
        c.execute("DELETE FROM action_log_zegel")
        c.execute("DELETE FROM action_log")
        c.execute("DELETE FROM action_log_persoon")
        for t in ("action_log_zegel", "action_log"):
            c.execute(f"ALTER TABLE {t} ENABLE TRIGGER USER")
        c.commit()


@pytest.fixture(autouse=True)
def schoon(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "SLEUTEL_DIR", "")
    monkeypatch.setattr(config, "GEHEIM_SLEUTEL_FILE", "")
    monkeypatch.setattr(geheimkluis, "_sleutel_cache", None)
    monkeypatch.setattr(actielog, "_ZEGEL_WACHT", actielog.timedelta(0))
    actielog._keten_cache.clear()
    _leeg()
    yield
    _leeg()
    actielog._keten_cache.clear()
    geheimkluis._sleutel_cache = None


def _zonder_zegel(actie="oud"):
    """Een regel zoals een oudere versie (of iemand in de database) ze schrijft."""
    db.execute("INSERT INTO action_log (actor, actie) VALUES ('ui', %s)", (actie,))


def _herschrijf(sql):
    """Een beheerder van de database wijzigt een regel en berekent de hele keten opnieuw."""
    with db.connect() as c:
        c.execute("ALTER TABLE action_log DISABLE TRIGGER USER")
        c.execute(sql)
        vorige = actielog.GENESIS
        for r in c.execute("SELECT * FROM action_log ORDER BY id").fetchall():
            r["prev_hash"] = vorige
            vorige = actielog.reken_hash(r)
            c.execute("UPDATE action_log SET prev_hash = %s, hash = %s WHERE id = %s", (r["prev_hash"], vorige, r["id"]))
        c.execute("ALTER TABLE action_log ENABLE TRIGGER USER")
        c.commit()


def test_oude_regels_geldig_nieuwe_verzegeld():
    _zonder_zegel()
    _zonder_zegel()
    actielog.log_actie("a")
    actielog.log_actie("b")
    v = actielog.verifieer_keten()
    assert v["ok"] and v["aantal"] == 4
    assert v["zegels"]["verzegeld"] == 2 and v["zegels"]["zonder"] == 0
    assert actielog.zegel_melding(v) == []


def test_herberekende_keten_valt_op():
    for a in "abc":
        actielog.log_actie(a)
    _herschrijf("UPDATE action_log SET actor = 'iemand anders' WHERE actie = 'b'")
    assert actielog._verifieer_keten()["ok"]                       # de keten alleen ziet niets
    v = actielog.verifieer_keten()
    assert not v["ok"] and "zegel" in v["reden"]
    assert v["breuk_id"] == db.query("SELECT id FROM action_log WHERE actie = 'b'")[0]["id"]


def test_regel_buiten_de_app_wordt_gemeld():
    actielog.log_actie("a")
    _zonder_zegel("ingevoegd")
    v = actielog.verifieer_keten()
    assert v["ok"] and v["zegels"]["zonder"] == 1
    assert [s for s, _ in actielog.zegel_melding(v)] == ["log.zegel_zonder"]


def test_alle_zegels_gewist_wordt_gemeld():
    actielog.log_actie("a")
    with db.connect() as c:
        c.execute("ALTER TABLE action_log_zegel DISABLE TRIGGER USER")
        c.execute("DELETE FROM action_log_zegel")
        c.execute("ALTER TABLE action_log_zegel ENABLE TRIGGER USER")
        c.commit()
    v = actielog.verifieer_keten()
    assert [s for s, _ in actielog.zegel_melding(v)] == ["log.zegel_start"]


def test_andere_sleutel_is_geen_breuk(monkeypatch, tmp_path):
    actielog.log_actie("a")
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "nieuw"))
    monkeypatch.setattr(geheimkluis, "_sleutel_cache", None)
    actielog.log_actie("b")
    v = actielog.verifieer_keten()
    assert v["ok"] and v["zegels"]["onbekend"] == 1 and v["zegels"]["verzegeld"] == 1


def test_zonder_sleutel_blijft_loggen(monkeypatch, tmp_path):
    (tmp_path / "kapot").write_text("geen sleutel")
    monkeypatch.setattr(config, "GEHEIM_SLEUTEL_FILE", str(tmp_path / "kapot"))
    assert actielog.log_actie("a", streng=True)
    v = actielog.verifieer_keten()
    assert v["ok"] and not v["zegels"]["beschikbaar"]
    assert actielog.zegel_melding(v) == [("log.zegel_niet", {})]


def test_zegel_onveranderlijk():
    import psycopg
    actielog.log_actie("a")
    for sql in ("UPDATE action_log_zegel SET hmac = 'x'", "DELETE FROM action_log_zegel", "TRUNCATE action_log_zegel"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="action_log_zegel is onveranderlijk"):
            db.execute(sql)


def test_pagina_telt_zegels_op():
    actielog.log_actie("a")
    _zonder_zegel()
    assert actielog.keten_voor_pagina(nu=1000.0)["zegels"]["zonder"] == 1
    actielog.log_actie("b")
    r = actielog.keten_voor_pagina(nu=1001.0)
    assert r["zegels"]["zonder"] == 1 and r["zegels"]["verzegeld"] == 2 and r["aantal"] == 3


def test_contactgegevens_apart_en_wisbaar():
    from fastapi.testclient import TestClient
    from backend.main import app
    with_auth = config.AUTH_ENABLED
    config.AUTH_ENABLED = False
    try:
        c = TestClient(app)
        c.post("/opdrachten", data={"naam": "Zegeltest", "contact_naam": "An Voorbeeld", "klant": "Klant BV",
                                    "contact_email": "an@example.org", "contact_telefoon": "+32 2 555 01 01"},
               follow_redirects=False)
        rij = db.query("SELECT * FROM action_log WHERE actie = 'http.POST' ORDER BY id DESC LIMIT 1")[0]
        for w in ("An Voorbeeld", "an@example.org", "555 01 01"):
            assert w not in rij["details"]
        assert "Klant BV" in rij["details"] and json.loads(rij["details"])["persoon_ref"]
        assert "an@example.org" in c.get("/logboek").text
        r = c.post("/logboek/persoonsgegevens/wissen", data={"persoon_zoek": "AN@example.org"}, follow_redirects=False)
        assert r.headers["location"] == "/logboek?gewist=1"
        pagina = c.get("/logboek?gewist=1").text
        assert "an@example.org" not in pagina.lower() and "An Voorbeeld" not in pagina
        assert not any("example.org" in (x["details"] or "").lower() for x in db.query("SELECT details FROM action_log"))
        assert actielog.verifieer_keten()["ok"]
        assert actielog.wis_persoonsgegevens("  ") == 0
        assert c.post("/logboek/persoonsgegevens/wissen", data={"persoon_zoek": ""},
                      follow_redirects=False).headers["location"] == "/logboek"
    finally:
        config.AUTH_ENABLED = with_auth
        db.execute("DELETE FROM engagements WHERE naam = 'Zegeltest'")


def test_elk_veld_met_enkel_een_adres_gaat_apart():
    velden, apart = actielog._splits_persoonsgegevens({"eigenaar": "jan@example.org", "notitie": "mail jan@example.org", "x": ""})
    assert velden == {"eigenaar": actielog.APART, "notitie": "mail jan@example.org", "x": ""}
    assert apart == {"eigenaar": "jan@example.org"}
    assert actielog._splits_persoonsgegevens(None) == (None, {})
