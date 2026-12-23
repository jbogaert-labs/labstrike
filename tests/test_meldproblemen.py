# =============================================================================
# tests/test_meldproblemen.py  -  Centraal meldsysteem: problemen i.p.v. berichtenstroom
# =============================================================================
# WAT:   (1) vaste probleem-ID = ntfy sequence_id (geldig formaat, anders NtfyError);
#        (2) herhalingen bundelen: wat al open staat wordt geteld, niet opnieuw gestuurd;
#            een probleem maakt hooguit 1x per NTFY_DEDUP_MIN geluid, tenzij het erger wordt;
#        (3) "Opgelost" met dezelfde ID (prioriteit 1, los van het minimum), enkel als het
#            probleem op de gsm stond; een mislukte "Opgelost" wordt later opnieuw geprobeerd;
#        (4) handmatig afgehandelde bevindingen vallen uit het probleem;
#        (5) "scan mislukt" (prioriteit 4): alle mislukte scans in één probleem, opgelost
#            bij de volgende geslaagde run; binnen een cyclus één melding;
#        (6) de echte DB-opslag (meld_problemen) en de pagina /instellingen/meldingen.
# WAAROM: centraal meldingsysteem (Jonas 8/12/2026): vaste probleem-ID + Opgelost,
#        herhalingen bundelen, vaste prioriteitentabel, geen infra-meldingen.
# =============================================================================
import os
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from backend import db, main, meldproblemen, ntfy, rundiff
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture
def server(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "NTFY_URL", "http://10.0.109.10")
    monkeypatch.setattr(config, "NTFY_TOPIC", "pentest")
    monkeypatch.setattr(config, "NTFY_TOKEN", "tk_test")
    monkeypatch.setattr(config, "NTFY_MIN_PRIORITEIT", 3)
    monkeypatch.setattr(config, "NTFY_DEDUP_MIN", 60)
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    monkeypatch.setattr(config, "ORCHESTRATOR_UI_URL", "https://pentest.lan")
    gezien = []

    def post(url, json=None, **k):
        gezien.append(json)
        return httpx.Response(200)
    monkeypatch.setattr(ntfy.httpx, "post", post)
    return gezien


def _b(fid, sev="HOOG"):
    return {"id": fid, "severity": sev, "title": f"titel {fid}", "port": 22, "proto": "tcp"}


def _bev(erbij=(), eraf=(), tid=5):
    return meldproblemen.bevindingen_bijwerken(tid, "kloon", erbij=list(erbij), eraf=list(eraf),
                                               open_statussen=rundiff.OPEN_STATUSSEN)


# ------------------------------------------------------------ (1) probleem-ID
def test_probleem_id_als_sequence_id(server):
    ntfy.verstuur("t", "x", probleem_id="pentest-doel-7")
    assert server[-1]["sequence_id"] == "pentest-doel-7"
    ntfy.verstuur("t", "y")                                  # zonder ID: geen veld
    assert "sequence_id" not in server[-1]
    for fout in ("met spatie", "a/b", "x" * 65):
        with pytest.raises(ntfy.NtfyError):
            ntfy.verstuur("t", "z", probleem_id=fout)
    assert meldproblemen.probleem_id_doel("12") == "pentest-doel-12"


# ------------------------------------------------- (2) bundelen + ontdubbelen
def test_herhaling_geteld_niet_gestuurd_erger_wel(server):
    assert _bev([_b("F-1", "MIDDEL")])["actie"] == "gemeld"
    assert server[-1]["priority"] == 3
    r = _bev([_b("F-1", "MIDDEL")])                          # zelfde bevinding opnieuw
    assert r["actie"] == "stil" and len(server) == 1
    # Nieuwe bevinding, zelfde prioriteit, binnen het uur: gebundeld (geen geluid).
    r = _bev([_b("F-2", "MIDDEL")])
    assert r["actie"] == "stil" and "gebundeld" in r["info"] and len(server) == 1
    # Erger (hogere prioriteit): wel meteen, met alle open bevindingen in de tekst.
    assert _bev([_b("F-3", "KRITIEK")])["actie"] == "gemeld"
    m = server[-1]
    assert m["priority"] == 4 and m["sequence_id"] == "pentest-doel-5"
    assert m["title"] == "Pentest: 3 open bevindingen op kloon"
    assert "+ nieuw [KRITIEK] titel F-3" in m["message"] and "• open [MIDDEL] titel F-1" in m["message"]
    assert "1x opnieuw gezien" in m["message"]


def test_na_het_venster_wel_opnieuw(server, monkeypatch):
    _bev([_b("F-1")])
    opslag = meldproblemen._opslag
    rij = opslag.rijen["pentest-doel-5"]
    rij["laatst_luid"] -= timedelta(minutes=61)
    assert _bev([_b("F-2")])["actie"] == "gemeld" and len(server) == 2


def test_onder_minimum_stil_en_geen_opgelost(server):
    r = _bev([_b("F-1", "LAAG")])
    assert r["actie"] == "stil" and "minimale prioriteit" in r["info"] and server == []
    # Het probleem stond nooit op de gsm: sluiten zonder "Opgelost"-bericht.
    r = _bev(eraf=["F-1"])
    assert r == {"actie": "stil", "info": "gesloten (stond niet op de gsm)"} and server == []


# ------------------------------------------------------------- (3) Opgelost
def test_opgelost_zelfde_id_prio_1_en_opnieuw_proberen(server, monkeypatch):
    _bev([_b("F-1"), _b("F-2")])
    assert _bev(eraf=["F-1"])["actie"] == "stil"             # deels: nog open
    ok_post = ntfy.httpx.post
    monkeypatch.setattr(ntfy.httpx, "post", lambda *a, **k: httpx.Response(503))
    r = _bev(eraf=["F-2"])
    assert r["actie"] == "stil" and "Opgelost niet verstuurd" in r["info"]
    monkeypatch.setattr(ntfy.httpx, "post", ok_post)
    r = _bev()                                               # volgende bijwerking
    assert r["actie"] == "opgelost"
    m = server[-1]
    assert m["sequence_id"] == "pentest-doel-5" and m["priority"] == 1
    assert m["title"] == "Opgelost: bevindingen op kloon" and m["tags"] == ["white_check_mark"]
    assert _bev()["info"] == "niets open"                    # niet nog eens


def test_mislukte_probleemmelding_staat_niet_op_gsm(server, monkeypatch):
    monkeypatch.setattr(ntfy.httpx, "post", lambda *a, **k: httpx.Response(403))
    r = _bev([_b("F-1")])
    assert r["actie"] == "stil" and "403" in r["info"]
    assert not meldproblemen._opslag.rijen["pentest-doel-5"]["op_gsm"]


def test_ntfy_uit_houdt_toestand_bij(monkeypatch):
    monkeypatch.setattr(ntfy, "enabled", lambda: False)
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    assert _bev([_b("F-1")]) == {"actie": "stil", "info": "ntfy uit"}
    assert meldproblemen._opslag.rijen["pentest-doel-5"]["open"]


# --------------------------------------------- (4) handmatig afgehandeld
def test_handmatig_afgehandeld_valt_uit_probleem(server):
    _bev([_b("F-1"), _b("F-2")])
    meldproblemen._opslag.nog_open = {"F-2"}                 # F-1 werd 'Vals positief'
    _bev(eraf=["F-2"])
    assert server[-1]["title"].startswith("Opgelost")


def test_opslagfout_is_niet_fataal(monkeypatch):
    class Kapot:
        def vergrendel(self, *a):
            raise RuntimeError("db weg")

        def overzicht(self, *a):
            raise RuntimeError("db weg")
    meldproblemen.zet_opslag(Kapot())
    assert _bev([_b("F-1")]) == {"actie": "fout", "info": "meldproblemen-fout (RuntimeError)"}
    assert meldproblemen.overzicht() == []


# ------------------------------------------------------- (5) scan mislukt
def test_scan_mislukt_een_melding_per_cyclus_en_opgelost(server):
    a, b = {"id": 1, "hostname": "kloon-a", "ip": "10.0.250.1"}, {"id": 2, "ip": "10.0.250.2"}
    with rundiff.gebundeld():
        rundiff.run_resultaat(a, "EXP-x", False, "exit-code 1")
        rundiff.run_resultaat(b, "EXP-y", False, "engine-fout")
        rundiff.run_resultaat(b, "EXP-z", False, "engine-fout")
        rundiff.run_resultaat(b, "EXP-z", True)              # laatste uitkomst telt
        assert server == []
    assert len(server) == 1
    m = server[0]
    assert m["sequence_id"] == "pentest-run-mislukt" and m["priority"] == 4
    assert m["title"] == "Pentest: 2 scans mislukt" and m["tags"] == ["warning"]
    assert "kloon-a: EXP-x (exit-code 1)" in m["message"] and "doel #2: EXP-y (engine-fout)" in m["message"]
    assert "10.0.250" not in m["title"] + m["message"]
    # Zelfde scan mislukt opnieuw: herhaling, geen nieuw bericht.
    rundiff.run_resultaat(a, "EXP-x", False, "exit-code 1")
    assert len(server) == 1
    rundiff.run_resultaat(a, "EXP-x", True)                  # nog 1 open: stil
    assert len(server) == 1
    rundiff.run_resultaat(b, "EXP-y", True)                  # alles weer goed: Opgelost
    assert server[-1]["title"] == "Opgelost: pentest-scans slagen weer"
    assert server[-1]["sequence_id"] == "pentest-run-mislukt" and server[-1]["priority"] == 1
    # Een geslaagde run zonder open probleem: niets.
    rundiff.run_resultaat(a, "EXP-x", True)
    assert len(server) == 2


def test_run_resultaat_fout_is_niet_fataal(monkeypatch):
    monkeypatch.setattr(meldproblemen, "runs_bijwerken", lambda *a: 1 / 0)
    rundiff.run_resultaat({"id": 1}, "EXP-x", False, "x")     # geen uitzondering


# ----------------------------------------------- (6) DB-opslag en pagina
@db_nodig
def test_db_opslag_heen_en_terug(server):
    from backend import db
    meldproblemen.zet_opslag(meldproblemen.DbOpslag())
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope) VALUES ('10.0.250.231', 'mp-db', FALSE) "
                     "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id")["id"]
    pid = meldproblemen.probleem_id_doel(tid)
    db.execute("DELETE FROM meld_problemen WHERE probleem_id = %s", (pid,))
    db.execute("DELETE FROM findings WHERE id IN ('F-mp1', 'F-mp2')")
    db.execute("""INSERT INTO findings (id, target_id, host, port, proto, severity, title, status)
                  VALUES ('F-mp1', %s, '10.0.250.231', 22, 'tcp', 'HOOG', 't', 'Bevestigd'),
                         ('F-mp2', %s, '10.0.250.231', 80, 'tcp', 'HOOG', 't', 'Vals positief')""",
               (tid, tid))
    assert _bev([_b("F-mp1"), _b("F-mp2")], tid=tid)["actie"] == "gemeld"
    rij = db.query("SELECT * FROM meld_problemen WHERE probleem_id = %s", (pid,))[0]
    assert rij["open"] and rij["op_gsm"] and rij["prioriteit"] == 4 and rij["target_id"] == tid
    assert set(rij["items"]) == {"F-mp1", "F-mp2"}
    # F-mp2 staat op 'Vals positief' -> valt eruit; F-mp1 weg -> Opgelost.
    assert _bev(eraf=["F-mp1"], tid=tid)["actie"] == "opgelost"
    rij = db.query("SELECT * FROM meld_problemen WHERE probleem_id = %s", (pid,))[0]
    assert not rij["open"] and rij["items"] == {} and rij["opgelost_op"] is not None
    assert any(p["probleem_id"] == pid for p in meldproblemen.overzicht())


def test_pagina_toont_problemen(server, monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(config, "AUTH_MODUS", "uit")
    c = TestClient(main.app)
    assert "Geen open of recent opgeloste problemen" in c.get("/instellingen/meldingen").text
    _bev([_b("F-1")])
    html = c.get("/instellingen/meldingen").text
    assert "pentest-doel-5" in html and "open" in html and "prioriteit 4" in html


# ------------------------------------------------------- onderhoud zonder nieuwe scan
def _venster_voorbij(pid):
    meldproblemen._opslag.rijen[pid]["laatst_luid"] -= timedelta(minutes=61)


@pytest.fixture
def doelen(monkeypatch):
    """Doel-id's die nog bestaan en niet gearchiveerd zijn."""
    actief = {1, 2, 5}
    monkeypatch.setattr(meldproblemen.db, "query", lambda sql, p=(): [
        {"id": i, "hostname": "kloon"} for i in sorted(actief) if i in (p[0] if isinstance(p[0], list) else [p[0]])])
    monkeypatch.setattr(rundiff, "opdracht_nummer", lambda: None)
    return actief


def test_gebundelde_bevinding_komt_na_het_venster(server, doelen):
    _bev([_b("F-1")])
    _bev([_b("F-2")])
    _bev([_b("F-2")])                                        # herhaling: blijft klaarstaan
    assert meldproblemen.onderhoud() == [] and len(server) == 1          # nog binnen het venster
    _venster_voorbij("pentest-doel-5")
    assert [r["actie"] for r in meldproblemen.onderhoud()] == ["gemeld"]
    assert "+ nieuw [HOOG] titel F-2" in server[-1]["message"] and "• open [HOOG] titel F-1" in server[-1]["message"]
    _venster_voorbij("pentest-doel-5")
    assert meldproblemen.onderhoud() == [] and len(server) == 2          # één keer, niet elke ronde


def test_volgende_scan_neemt_de_gebundelde_mee(server):
    _bev([_b("F-1")])
    _bev([_b("F-2")])
    _venster_voorbij("pentest-doel-5")
    assert _bev([_b("F-1")])["actie"] == "gemeld" and "+ nieuw [HOOG] titel F-2" in server[-1]["message"]


def test_mislukte_melding_wordt_opnieuw_geprobeerd(server, doelen, monkeypatch):
    goed = ntfy.httpx.post
    monkeypatch.setattr(ntfy.httpx, "post", lambda *a, **k: httpx.Response(503))
    _bev([_b("F-1")])
    monkeypatch.setattr(ntfy.httpx, "post", goed)
    assert [r["actie"] for r in meldproblemen.onderhoud()] == ["gemeld"] and len(server) == 1


def test_triage_sluit_het_probleem_zonder_scan(server, doelen):
    _bev([_b("F-1"), _b("F-2")])
    meldproblemen._opslag.nog_open = {"F-2"}
    meldproblemen.onderhoud()
    assert list(meldproblemen._opslag.rijen["pentest-doel-5"]["items"]) == ["F-2"] and len(server) == 1
    meldproblemen._opslag.nog_open = set()
    assert [r["actie"] for r in meldproblemen.onderhoud()] == ["opgelost"] and server[-1]["priority"] == 1


def test_scan_mislukt_van_een_weg_doel_verdwijnt(server, doelen):
    rundiff.run_resultaat({"id": 1, "hostname": "a"}, "EXP-x", False, "engine-fout")
    rundiff.run_resultaat({"id": 9, "hostname": "weg"}, "EXP-x", False, "engine-fout")
    meldproblemen.onderhoud()
    assert list(meldproblemen._opslag.rijen["pentest-run-mislukt"]["items"]) == ["1:EXP-x"]
    doelen.discard(1)
    meldproblemen.onderhoud()
    assert not meldproblemen._opslag.rijen["pentest-run-mislukt"]["open"]
    assert server[-1]["sequence_id"] == "pentest-run-mislukt" and server[-1]["priority"] == 1


def test_lichte_scan_van_een_verwijderd_doel_verdwijnt(server, monkeypatch):
    from backend import lichtescans
    monkeypatch.setattr(lichtescans, "_vorige_sleutels", lambda *a: [])
    namen = ["app-1", "app-2"]
    monkeypatch.setattr(lichtescans, "doelen", lambda soort: [{"naam": n} for n in namen])
    b = {"check": "c", "ernst": "hoog", "titel": "t"}
    lichtescans._meld([{"doel": "app-1", "sleutel": "s1", "status": "klaar", "bevindingen": [b]},
                       {"doel": "app-2", "sleutel": "s2", "status": "mislukt", "bevindingen": []}], "docker")
    assert meldproblemen.onderhoud() == []
    namen.clear()
    assert [r["actie"] for r in meldproblemen.onderhoud()] == ["opgelost", "opgelost"]


@db_nodig
def test_onderhoud_met_database():
    meldproblemen.zet_opslag(meldproblemen.DbOpslag())
    db.execute("DELETE FROM meld_problemen")
    db.execute("INSERT INTO meld_problemen (probleem_id, soort, open, items) VALUES "
               "('pentest-doel-99999', 'bevindingen', TRUE, '{\"F-weg\": {\"prio\": 4}}'),"
               "('pentest-run-mislukt', 'run-mislukt', TRUE, '{\"99999:E\": {\"target_id\": 99999, \"exploit_id\": \"E\"}}')")
    assert len(meldproblemen.onderhoud()) == 2
    assert db.query("SELECT count(*) AS n FROM meld_problemen WHERE open")[0]["n"] == 0
    db.execute("DELETE FROM meld_problemen")
