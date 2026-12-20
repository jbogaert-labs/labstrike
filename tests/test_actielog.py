# =============================================================================
# tests/test_actielog.py  -  Tests voor het onveranderlijke actielogboek
# =============================================================================
# WAT:   (1) redactie van secrets, (2) de HTTP-middleware (body wordt gelogd én
#        ongewijzigd doorgegeven), (3) optioneel tegen een echte Postgres: de keten,
#        de geweigerde UPDATE/DELETE/TRUNCATE en het detecteren van geknoei.
# WAAROM: dit logboek is bewijs; als de redactie of de keten stilletjes breekt,
#        merk je dat pas als het te laat is.
# Draaien:  pip install -r backend/requirements.txt pytest && pytest tests/
# DB-tests: enkel met ORCH_TEST_DB=1 en DB_HOST/DB_PORT/POSTGRES_* naar een
#           WEGWERP-database (de tests knoeien bewust met de tabel). NOOIT tegen
#           de database op de box.
# =============================================================================
import os

import pytest

from backend import actielog


# --------------------------------------------------------------------- redactie
@pytest.mark.parametrize("invoer, mag_niet_bevatten", [
    ("hydra -l admin -p Geheim123 ssh://10.0.0.5", None),  # -p kort: blijft (nmap-poorten!)
    ("curl https://jonas:SuperGeheim@10.0.0.5/api", "SuperGeheim"),
    ("Authorization: PVEAPIToken=orch@pve!snap=8c1f-aa-bb-cc", "8c1f-aa-bb-cc"),
    ("curl -H 'Authorization: Bearer abcdef123456' x", "abcdef123456"),
    ("token cfi_ABCdef1234567890 gelekt", "ABCdef1234567890"),
    ("sqlmap -u http://x/ --cookie=PHPSESSID=deadbeef99 --batch", "deadbeef99"),
    ("sqlmap --auth-cred 'admin:hunter22' -u http://x", "hunter22"),
    ("nmap --script-args 'http.password=Zomer2026,user=jonas' 10.0.0.5", "Zomer2026"),
    ("api_key=abcdEFGH1234 andere=waarde", "abcdEFGH1234"),
    ("admin:letmein99 - Valid credentials", "letmein99"),
    # Backlog I4: een key=waarde binnen de waarde van een andere sleutel.
    ("Status: password=Geheim77", "Geheim77"),
    ("VULNERABLE:\n  token=abcXYZ987", "abcXYZ987"),
    ("a: b: secret=s3cr3tW", "s3cr3tW"),
])
def test_redactie_haalt_secrets_weg(invoer, mag_niet_bevatten):
    uit = actielog.redigeer(invoer)
    if mag_niet_bevatten:
        assert mag_niet_bevatten not in uit, uit
        assert "***" in uit


def test_redactie_laat_nuttige_info_staan():
    # Poortlijst, wordlist-paden en script-namen zijn geen geheimen.
    cmd = "nmap -sV -p 22,80,443 --script ssh-auth-methods --script-args passdb=/usr/share/wl.txt 10.0.0.5"
    assert actielog.redigeer(cmd) == cmd
    assert actielog.redigeer(None) is None


def test_bekende_geheimen_letterlijk(monkeypatch):
    monkeypatch.setattr(actielog, "_bekende_geheimen", ["mijn-eigen-db-wachtwoord"])
    assert "mijn-eigen-db-wachtwoord" not in actielog.redigeer("fout: login mijn-eigen-db-wachtwoord mislukt")


def test_kanoniek_null_en_volgorde():
    from datetime import datetime, timezone
    r = {"prev_hash": "0" * 64, "id": 1, "ts": datetime(2026, 1, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
         "actor": "ui", "actie": "x", "doel": None, "target_id": None, "run_id": 7,
         "commando": "", "resultaat": None, "details": None}
    k = actielog.kanoniek(r)
    assert k.split(chr(31)) == ["0" * 64, "1", "2026-01-02T03:04:05.000006", "ui", "x",
                                "\\N", "\\N", "7", "", "\\N", "\\N"]


# ------------------------------------------------------------------ middleware
def test_middleware_logt_en_geeft_body_door(monkeypatch):
    from fastapi import FastAPI, Form
    from fastapi.testclient import TestClient
    from backend.config import config

    # Integratie: de proxy-header telt enkel met ACTIELOG_PROXY_HEADERS=true (anders
    # kan elke client hem vervalsen; de echte naam komt dan uit de OIDC-sessie).
    monkeypatch.setattr(config, "ACTIELOG_PROXY_HEADERS", True)

    gelogd = []
    monkeypatch.setattr(actielog, "log_actie", lambda actie, **kw: gelogd.append((actie, kw)))

    app = FastAPI()
    app.add_middleware(actielog.ActieLogMiddleware)

    @app.post("/targets/{tid}/doeltype")
    def zet(tid: int, doeltype: str = Form(...), token: str = Form("")):
        # De route moet de body nog steeds volledig kunnen lezen.
        return {"tid": tid, "doeltype": doeltype, "actor": actielog.huidige_actor()}

    @app.get("/lees")
    def lees():
        return {}

    c = TestClient(app)
    r = c.post("/targets/5/doeltype", data={"doeltype": "wegwerp", "token": "geheim99"},
               headers={"X-authentik-username": "jonas"})
    assert r.json() == {"tid": 5, "doeltype": "wegwerp", "actor": "ui:jonas"}
    c.get("/lees")  # GET wordt niet gelogd
    assert len(gelogd) == 1
    actie, kw = gelogd[0]
    assert actie == "http.POST" and kw["target_id"] == 5 and kw["actor"] == "ui:jonas"
    assert kw["details"]["velden"] == {"doeltype": "wegwerp", "token": "***"}
    assert kw["resultaat"].startswith("HTTP 200")


# ------------------------------------------------------- echte DB (optioneel)
db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@db_nodig
def test_keten_en_onveranderlijkheid():
    import psycopg
    from backend import db

    for i in range(3):
        assert actielog.log_actie("test.actie", doel=f"10.0.0.{i}", commando="nmap password=x1234567",
                                  details={"i": i}, actor="pytest", streng=True)
    v = actielog.verifieer_keten()
    assert v["ok"], v
    laatste = db.query("SELECT * FROM action_log ORDER BY id DESC LIMIT 1")[0]
    assert "x1234567" not in laatste["commando"]
    assert laatste["hash"] == actielog.reken_hash(laatste)

    # De DB weigert wijzigen, wissen en leegmaken.
    for sql in ("UPDATE action_log SET actor = 'x'", "DELETE FROM action_log", "TRUNCATE action_log"):
        with pytest.raises(psycopg.Error):
            db.execute(sql)

    # Iemand met beheerrechten schakelt de trigger uit en knoeit: de keten verraadt het.
    with db.connect() as conn:
        conn.execute("ALTER TABLE action_log DISABLE TRIGGER trg_action_log_geen_wijziging")
        conn.execute("UPDATE action_log SET doel = 'vervalst' WHERE id = %s", (laatste["id"],))
        conn.execute("ALTER TABLE action_log ENABLE TRIGGER trg_action_log_geen_wijziging")
        conn.commit()
    v = actielog.verifieer_keten()
    assert not v["ok"] and v["breuk_id"] == laatste["id"], v


@db_nodig
def test_aanval_wordt_gelogd_met_exact_commando(monkeypatch, tmp_path):
    """Nep-attacker-container: het exact uitgevoerde commando + exit-code komen in het
    logboek, gekoppeld aan doel en run, met secrets geredigeerd."""
    from types import SimpleNamespace
    from backend import engine, db
    from backend.config import config

    class NepContainer:
        def exec_run(self, cmd, demux=False):
            return SimpleNamespace(exit_code=0, output=(b"ok", b"") if demux else b"")

    monkeypatch.setattr(engine, "_get_client",
                        lambda: SimpleNamespace(containers=SimpleNamespace(get=lambda n: NepContainer())))
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    engine.run_attack("10.20.30.99", None, "curl --password=Zeer-Geheim-1 http://{ip}/", target_id=42, run_id=4242)
    rijen = db.query("SELECT * FROM action_log WHERE run_id = 4242 ORDER BY id")
    assert [r["actie"] for r in rijen] == ["aanval.start", "aanval.einde"]
    assert "timeout" in rijen[0]["commando"] and "http://10.20.30.99/" in rijen[0]["commando"]
    assert "Zeer-Geheim-1" not in rijen[0]["commando"] + (rijen[0]["details"] or "")
    assert rijen[1]["resultaat"] == "exit 0" and rijen[0]["target_id"] == 42


def test_streng_zonder_logboek_geen_aanval_en_geen_rollback(monkeypatch):
    """Fail-closed: kan de logregel niet geschreven worden, dan draait er geen
    commando in de container en gaat er geen Proxmox-call uit."""
    from backend import engine, proxmox, db

    def kapot(*a, **k):
        raise RuntimeError("DB weg")
    monkeypatch.setattr(db, "execute", kapot)
    monkeypatch.setattr(db, "query", lambda *a, **k: [])
    monkeypatch.setattr(actielog, "STRENG", True)
    monkeypatch.setattr(engine, "_get_client", lambda: pytest.fail("container mocht niet aangesproken worden"))
    with pytest.raises(engine.EngineError):
        engine.run_attack("10.20.30.99", None, "nmap {ip}")
    monkeypatch.setattr(proxmox, "_client", lambda: pytest.fail("Proxmox mocht niet aangesproken worden"))
    with pytest.raises(proxmox.ProxmoxError):
        proxmox.rollback_snapshot("I9", 9103, "lxc", "preattack-x")
