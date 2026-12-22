# =============================================================================
# tests/test_randgevallen_dagelijks.py  -  Randgevallen uit het dagelijks gebruik
# =============================================================================
# WAT:   (1) snapshots: ROLLBACK_POLICY=ask, een doel dat na het terugrollen niet start,
#            de ingestelde prefix, "opgeruimd" apart van "teruggerold", en doelen die
#            intussen buiten scope of gearchiveerd zijn;
#        (2) een ClusterForge-node met rommel in de velden stopt de sync niet;
#        (3) een vervangen softwareversie verdwijnt uit de CVE-lijst van het doel;
#        (4) dns zonder antwoord tegenover een domein zonder records;
#        (5) een gestopte segmentatiemeting bewaart wat al gemeten was;
#        (6) de taal van de export en de melding na "Hervat AI-sweep".
# WAAROM: stuk voor stuk gevallen waarin het scherm iets anders zei dan er gebeurd was.
# =============================================================================
import os
import time
import uuid
from types import SimpleNamespace

import pytest

from backend import cleanup, clusterforge, cve, db, export, infra_ssh, infrakern, lichtescans, main, proxmox
from backend import infra_segmentatie as seg
from backend import runner, scanner, webpentest
from backend.config import config
from tests.test_infra_segmentatie import BELEID, ZONES, NepNet
from tests.test_runner_poorten import _doel, nep  # noqa: F401
from tests.test_scanner_nieuwe_tools import _run as web_run

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")
DESTRUCTIEF = {"id": "EXP-test", "destructiveness": "exploit", "tool_template": "nikto -h {ip}"}
UITKOMST = {"exit_code": 0, "stdout": "", "stderr": "", "duur": 1.0, "xml_pad": None,
            "commando": "nikto", "logpad": None}


# ---------------------------------------------------------------- (1) snapshots
def test_ask_zet_het_doel_op_slot_en_bewaart_het_terugrolpunt(nep, monkeypatch):  # noqa: F811
    monkeypatch.setattr(config, "ROLLBACK_POLICY", "ask")
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: dict(UITKOMST))
    redenen = []
    monkeypatch.setattr(runner, "_zet_op_slot", lambda t, snap, reden: redenen.append((snap, reden)))
    runner.execute_run(_doel(), DESTRUCTIEF)
    assert nep.rollbacks == [] and nep.gewist == []
    assert len(redenen) == 1 and redenen[0][0] == nep.snapshots[0][3] and "ROLLBACK_POLICY=ask" in redenen[0][1]


@pytest.mark.parametrize("prefix, verwacht", [("mijnlab-", "mijnlab-"), ("", "preattack-"), ("a-", "preattack-"),
                                              ("zeerlangeprefixvoorsnapshots-", "preattack-")])
def test_prefix_van_een_nieuwe_snapshot(monkeypatch, prefix, verwacht):
    monkeypatch.setattr(config, "SNAPSHOT_PREFIX", prefix)
    assert cleanup.snapshot_prefix() == verwacht


@pytest.fixture
def oud_doel():
    naam = uuid.uuid4().hex[:8]
    ip = f"10.0.251.{uuid.uuid4().int % 250 + 1}"
    db.execute("DELETE FROM targets WHERE ip = %s", (ip,))
    tid = db.execute("INSERT INTO targets (ip, hostname, in_scope, vm_id, proxmox_node) "
                     "VALUES (%s, %s, FALSE, 9951, 'n1') RETURNING id", (ip, naam))["id"]
    sid = db.execute("INSERT INTO snapshots (target_id, proxmox_snapname) VALUES (%s, 'preattack-eigen') "
                     "RETURNING id", (tid,))["id"]
    yield SimpleNamespace(id=tid, ip=ip, snap=sid)
    db.execute("DELETE FROM snapshots WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM targets WHERE id = %s", (tid,))


@db_nodig
@pytest.mark.parametrize("nooit, verwacht", [(False, ["preattack-eigen"]), (True, [])])
def test_cleanup_ook_buiten_scope_maar_enkel_eigen_namen(oud_doel, monkeypatch, nooit, verwacht):
    monkeypatch.setattr(config, "SNAPSHOT_CLEANUP_ENABLED", True)
    monkeypatch.setattr(config, "SNAPSHOT_PREFIX", "mijnlab-")     # intussen gewijzigd
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [oud_doel.ip] if nooit else [])
    oud = time.time() - 99 * 3600
    monkeypatch.setattr(proxmox, "list_snapshots", lambda n, vm, t: [
        {"name": "preattack-eigen", "snaptime": oud}, {"name": "preattack-vreemd", "snaptime": oud}]
        if vm == 9951 else [])
    gewist = []
    monkeypatch.setattr(proxmox, "delete_snapshot", lambda n, vm, t, naam: gewist.append(naam))
    cleanup.ruim_verlaten_snapshots()
    assert gewist == verwacht
    rij = db.query("SELECT rolled_back, opgeruimd_at FROM snapshots WHERE id = %s", (oud_doel.snap,))[0]
    # Weg, maar niet "teruggerold": het doel zelf is niet hersteld.
    assert not rij["rolled_back"] and bool(rij["opgeruimd_at"]) is not nooit


@db_nodig
def test_doelpagina_toont_opgeruimd(oud_doel, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c = TestClient(main.app)
    assert "opgeruimd</span>" not in c.get(f"/targets/{oud_doel.id}").text
    cleanup.boek_opgeruimd(oud_doel.snap)
    assert "opgeruimd</span>" in c.get(f"/targets/{oud_doel.id}").text


# ---------------------------------------------------------------- (2) ClusterForge
def test_een_kapotte_node_stopt_de_sync_niet():
    uit = clusterforge.normaliseer_inventory({"ok": True, "nodes": [
        {"ip": "geen-adres", "hostname": "stuk"},
        {"ip": "10.0.20.5/24", "hostname": "a", "vlan": "twintig", "vm_id": "105"},
        {"ip": "10.0.20.6", "hostname": "b", "vlan": 20, "vm_id": 10**12}]})
    assert [(n["ip"], n["vlan"], n["vm_id"]) for n in uit] == [("10.0.20.5", None, 105), ("10.0.20.6", 20, None)]


# ---------------------------------------------------------------- (3) CVE's
@db_nodig
def test_vervangen_versie_verdwijnt_uit_de_lijst(oud_doel):
    exp = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' ORDER BY id LIMIT 1")[0]["id"]
    runs = [db.execute("INSERT INTO attack_runs (target_id, exploit_id, status) VALUES (%s, %s, 'geslaagd') "
                       "RETURNING id", (oud_doel.id, exp))["id"] for _ in range(2)]
    for versie, poort, run in (("9.0", 22, runs[0]), ("9.8", 22, runs[1]), ("9.0", 2222, runs[0])):
        db.execute("INSERT INTO software_inventory (target_id, host, port, product, version, last_seen_run) "
                   "VALUES (%s, %s, %s, 'OpenSSH', %s, %s)", (oud_doel.id, oud_doel.ip, poort, versie, run))
    try:
        # Poort 2222 is een andere dienst: die oude versie staat er nog.
        assert {(r["port"], r["version"]) for r in cve.voor_target(oud_doel.id)} == {(22, "9.8"), (2222, "9.0")}
    finally:
        db.execute("DELETE FROM software_inventory WHERE target_id = %s", (oud_doel.id,))
        db.execute("DELETE FROM attack_runs WHERE target_id = %s", (oud_doel.id,))


# ---------------------------------------------------------------- (4) dns
@pytest.mark.parametrize("code, uitvoer, antwoord", [
    (0, "", True), (9, "", False), (124, "", False),
    (0, ";; communications error to 10.0.0.53#53: timed out\n", False)])
def test_dns_leeg_is_niet_hetzelfde_als_geen_antwoord(monkeypatch, code, uitvoer, antwoord):
    r = web_run(monkeypatch)
    monkeypatch.setattr(config, "DIEP_TOOLS", ["dns"])
    monkeypatch.setattr(scanner, "voer_uit", lambda *a, **k: (code, uitvoer))
    webpentest.check_diep(r)
    assert ("dns-spf-ontbreekt" in {b["check"] for b in r.bevindingen}) is antwoord
    assert any("geen antwoord" in n for n in r.notities) is not antwoord


# ---------------------------------------------------------------- (5) lichte infra-scans
@pytest.fixture
def seg_cfg(monkeypatch):
    monkeypatch.setattr(config, "SEGMENT_ALLOWLIST", ["10.0.0.0/16"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)


def test_gestopte_segmentatie_bewaart_wat_gemeten_is(seg_cfg):
    doel, _ = seg.MODULE.valideer({"zones": ZONES, "beleid": BELEID, "eigen_zone": "iot"})
    net = NepNet({("10.0.10.1", 22)})
    echt = net.tcp_open

    def tcp_open(host, poort, **k):
        if len(net.gevraagd) >= 4:
            raise infrakern.Gestopt("gestopt via STOP-knop/kill-switch")
        return echt(host, poort, **k)
    net.tcp_open = tcp_open
    r = infrakern.Run(seg.MODULE, net, doel, "licht")
    with pytest.raises(infrakern.Gestopt):
        seg.checks(r)
    assert any(b["host"] == "10.0.10.1" for b in r.bevindingen)
    assert any(n.startswith("Meting gestopt na 4 van ") for n in r.notities)


@pytest.mark.parametrize("standen, achter", [
    (["gestopt"] * 3, False), (["gestopt"] * 2, True), (["gestopt", "gestopt", "mislukt"], True)])
def test_doel_dat_nooit_in_het_venster_past_wacht(monkeypatch, standen, achter):
    from datetime import datetime, timezone
    nu = datetime.now(timezone.utc)

    def query(sql, params=()):
        if "'overgeslagen'" in sql and "LIMIT" in sql and "SELECT status, gestart_op" in sql:
            return [{"status": s, "gestart_op": nu} for s in standen]
        return []
    monkeypatch.setattr(lichtescans.db, "query", query)
    assert lichtescans.achterstallig("segmentatie", {"sleutel": "infra:1", "naam": "x", "id": 1}) is achter


def test_ssh_op_een_poort_die_het_lichte_profiel_niet_probeert(seg_cfg, monkeypatch):
    """Een ssh-poort uit de zware lijst werd in het lichte profiel nooit geprobeerd: de
    run zei dan 'geen SSH' zonder te kijken."""
    poort = infra_ssh.ZWARE_EXTRA[0]
    gevraagd = []
    monkeypatch.setattr(infra_ssh, "check_poorten", lambda r, h: [])
    monkeypatch.setattr(infra_ssh, "ssh_handshake", lambda net, h, p: gevraagd.append(p) or {"fout": "poort dicht"})
    monkeypatch.setattr(infra_ssh, "beoordeel_ssh", lambda *a: None)
    for profiel in ("licht", "zwaar"):
        r = infrakern.Run(infra_ssh.MODULE, None, {"hosts": ["10.0.20.1"], "ssh_poort": poort}, profiel)
        infra_ssh.checks(r)
    assert gevraagd == [poort]


# ---------------------------------------------------------------- (6) scherm
@pytest.mark.parametrize("kop, taal", [("en", "en"), ("nl", "nl")])
def test_export_volgt_de_taal_van_het_scherm(monkeypatch, kop, taal):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(main.actielog, "log_actie", lambda *a, **k: 1)
    gezien = []
    monkeypatch.setattr(export, "items", lambda oid, t: gezien.append(t) or ({"naam": "x", "id": oid}, []))
    c = TestClient(main.app)
    c.get("/opdrachten/3/bevindingen.csv", cookies={main.i18n.COOKIE: kop})
    c.get("/opdrachten/3/bevindingen.csv?taal=en", cookies={main.i18n.COOKIE: kop})
    assert gezien == [taal, "en"]


def test_melding_na_hervatten_van_de_ai_sweep():
    m = main._dashboard_melding(SimpleNamespace(query_params={"ai": "hervat"}, cookies={}, headers={}))
    assert m["soort"] == "ok" and "hervat" in str(m["tekst"]).lower()
