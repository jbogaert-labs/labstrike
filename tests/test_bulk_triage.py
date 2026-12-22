# =============================================================================
# tests/test_bulk_triage.py  -  bulkacties op bevindingen (backlog D11)
# =============================================================================
# WAT:   zet_status_bulk() en de route: dezelfde regels als één voor één
#        (whitelist, verplichte reden, vervaldatum), alles-of-niets bij foute
#        invoer, nooit bevindingen van een ander doel, 'Opgelost' en "al die status"
#        overgeslagen, en per bevinding een eigen audit-regel met '[bulk: N]'.
# WAAROM: één klik die veel bevindingen sluit, is precies waar een fout pijn doet.
# =============================================================================
import os
from datetime import date

import pytest

from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
VANDAAG = date(2026, 12, 1)


@pytest.fixture
def twee_doelen():
    from backend import db
    tids = []
    for ip, naam in (("10.0.250.132", "bulk-a"), ("10.0.250.133", "bulk-b")):
        tids.append(db.execute("INSERT INTO targets (ip, hostname) VALUES (%s, %s) ON CONFLICT (ip) "
                               "DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id", (ip, naam))["id"])
    rijen = [("F-bulk01", 0, "Bevestigd"), ("F-bulk02", 0, "Te verifiëren"), ("F-bulk03", 0, "Opgelost"),
             ("F-bulk04", 0, "Vals positief"), ("F-bulk05", 1, "Bevestigd")]
    for fid, i, st in rijen:
        ip = "10.0.250.132" if i == 0 else "10.0.250.133"
        db.execute("INSERT INTO findings (id, target_id, host, title, status) VALUES (%s, %s, %s, 'bulk', %s) "
                   "ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, target_id = EXCLUDED.target_id "
                   "RETURNING id", (fid, tids[i], ip, st))
    # Schone audit-trail per test. WAAROM de if: db.execute verwacht een rij terug.
    if db.query("SELECT 1 FROM finding_events WHERE finding_id LIKE 'F-bulk%%' LIMIT 1"):
        db.execute("DELETE FROM finding_events WHERE finding_id LIKE 'F-bulk%%' RETURNING 1")
    return db, tids


def _status(db):
    return {r["id"]: r["status"] for r in db.query("SELECT id, status FROM findings WHERE id LIKE 'F-bulk%%'")}


@db_nodig
def test_invoerfouten_wijzigen_niets(twee_doelen):
    from backend import findings as f
    db, (ta, _) = twee_doelen
    voor = _status(db)
    assert f.zet_status_bulk([], "Bevestigd", target_id=ta)["ok"] is False
    assert f.zet_status_bulk(["F-bulk01"], "Opgelost", target_id=ta)["ok"] is False       # niet handmatig
    assert f.zet_status_bulk(["F-bulk01"], "Buiten scope", "", target_id=ta)["ok"] is False  # reden verplicht
    assert f.zet_status_bulk(["F-bulk01", "F-bestaatniet"], "Bevestigd", target_id=ta)["ok"] is False
    # Een bevinding van een ander doel in de selectie: ALLES geweigerd, ook F-bulk01.
    r = f.zet_status_bulk(["F-bulk01", "F-bulk05"], "Vals positief", "x", target_id=ta)
    assert r["ok"] is False and "ander doel" in r["fout"]
    assert f.zet_status_bulk(["F-bulk01"], "Geaccepteerd risico", "x", risico_tot="2020-01-01",
                             target_id=ta, vandaag=VANDAAG)["ok"] is False
    assert f.zet_status_bulk([f"F-{i}" for i in range(f.BULK_MAX + 1)], "Bevestigd")["ok"] is False
    assert _status(db) == voor


@db_nodig
def test_bulk_zet_en_logt_per_bevinding(twee_doelen):
    from backend import findings as f
    db, (ta, _) = twee_doelen
    r = f.zet_status_bulk(["F-bulk01", "F-bulk02", "F-bulk03", "F-bulk04", "F-bulk01"],
                          "Vals positief", "scanner-artefact", door="ui:test", target_id=ta)
    assert r["ok"] and sorted(r["gewijzigd"]) == ["F-bulk01", "F-bulk02"]
    assert sorted(r["overgeslagen"]) == ["F-bulk03", "F-bulk04"]   # opgelost + al die status
    st = _status(db)
    assert st["F-bulk01"] == st["F-bulk02"] == "Vals positief" and st["F-bulk03"] == "Opgelost"
    ev = db.query("SELECT finding_id, notitie, door FROM finding_events WHERE finding_id LIKE 'F-bulk%%' "
                  "ORDER BY id")
    assert [e["finding_id"] for e in ev] == ["F-bulk01", "F-bulk02"]
    assert all(e["notitie"] == "scanner-artefact [bulk: 2]" and e["door"] == "ui:test" for e in ev)


@db_nodig
def test_aanvaard_risico_krijgt_vervaldatum(twee_doelen):
    from backend import findings as f
    db, (ta, _) = twee_doelen
    r = f.zet_status_bulk(["F-bulk01", "F-bulk02"], "Geaccepteerd risico", "klant aanvaardt",
                          risico_tot="2027-01-15", target_id=ta, vandaag=VANDAAG)
    assert r["ok"] and len(r["gewijzigd"]) == 2
    tot = {x["risico_tot"] for x in db.query(
        "SELECT risico_tot FROM findings WHERE id IN ('F-bulk01','F-bulk02')")}
    assert tot == {date(2027, 1, 15)}


@db_nodig
def test_route_en_pagina(twee_doelen, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    db, (ta, tb) = twee_doelen
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c = TestClient(app, follow_redirects=False)
    pagina = c.get(f"/targets/{ta}").text
    assert 'id="bulkform"' in pagina and 'value="F-bulk01" form="bulkform"' in pagina
    assert 'value="F-bulk03" form="bulkform"' not in pagina   # Opgelost: geen vinkje
    r = c.post(f"/targets/{ta}/bevindingen-bulk",
               data={"ids": ["F-bulk01", "F-bulk02"], "status": "In behandeling"})
    assert r.status_code == 303 and "bulk=2%7C0%7CIn%20behandeling" in r.headers["location"]
    assert "2 bevinding(en) op &#39;In behandeling&#39; gezet" in c.get(r.headers["location"]).text
    # Via de route van doel B kan je doel A's bevindingen niet raken.
    r = c.post(f"/targets/{tb}/bevindingen-bulk", data={"ids": ["F-bulk01"], "status": "Bevestigd"})
    assert "triage=fout" in r.headers["location"] and _status(db)["F-bulk01"] == "In behandeling"
