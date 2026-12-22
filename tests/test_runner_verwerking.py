# =============================================================================
# tests/test_runner_verwerking.py  -  Wat de runner NA de aanval doet (J3)
# =============================================================================
# WAT:   zonder DB en zonder netwerk, met een nep-engine, de stappen na een
#        geslaagde of mislukte aanval:
#        (1) elke nevenstap is niet-fataal: XML onleesbaar, ontdubbelen,
#            run-diff, softwareversies, AI-oordeel, CF-push en findings-push
#            mogen falen zonder dat de run crasht, en de rollback draait daarna
#            nog altijd;
#        (2) web-tools zonder XML (nikto/sqlmap) gaan door de tekst-parser;
#        (3) een run zonder bevindingen vraagt de AI niets, maar werkt de
#            oordelen wel bij; het CF-run-id wordt bewaard;
#        (4) rollback-randen: niet terugrollen zonder rollback_allowed, en een
#            mislukte opruiming van de snapshot is niet fataal;
#        (5) de hartslag voor de watchdog en run_by_ids met een onbekend doel.
# WAAROM: de rollback in stap 4 herstelt het wegwerp-doel. Een fout in een
#        nevenstap die de rollback overslaat, laat een kapotte kloon achter (zo
#        gebeurde het al eens bij de findings-push, E2). runner.py stond op 85 %.
# =============================================================================
import pytest

from backend import runner
from backend.config import config
from backend.findings import Finding

IP = "10.0.250.158"
NMAP = {"id": "EXP-r", "destructiveness": "read-only", "tool_template": "nmap {ip}", "categorie": "recon"}
NIKTO = {"id": "EXP-web-nikto", "destructiveness": "intrusive", "tool_template": "nikto -h {ip}",
         "categorie": "web"}


def _doel(**kw):
    d = {"id": 7, "ip": IP, "in_scope": True, "doeltype": "wegwerp", "pentest_allowed": True,
         "rollback_allowed": True, "vm_id": 9103, "proxmox_node": "I9", "vm_type": "lxc", "vlan": 250}
    d.update(kw)
    return d


def _finding(titel="Test: iets"):
    return Finding(host=IP, port=80, proto="tcp", service="http", severity="MIDDEL",
                   title=titel, why="w", evidence="e", exploit_id="EXP-r")


class Nep:
    def __init__(self):
        self.rollbacks, self.gewist, self.sql, self.cf_log, self.ai = [], [], [], [], []
        self.gevonden = [_finding()]
        self.web_parser = []
        self.oordelen_bijgewerkt = 0


@pytest.fixture
def nep(monkeypatch, tmp_path):
    n = Nep()
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151"])
    monkeypatch.setattr(config, "ROLLBACK_POLICY", "always")
    monkeypatch.setattr(runner.engagements, "check_run", lambda t, d: {"id": 1})
    monkeypatch.setattr(runner.proxmox, "create_snapshot", lambda *a, **k: None)
    monkeypatch.setattr(runner.proxmox, "rollback_snapshot", lambda *a: n.rollbacks.append(a))
    monkeypatch.setattr(runner.proxmox, "start_vm", lambda *a: None)
    monkeypatch.setattr(runner.proxmox, "delete_snapshot", lambda *a: n.gewist.append(a))

    xml = tmp_path / "run.xml"
    xml.write_text('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
                   f'<address addr="{IP}" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">'
                   '<state state="open"/></port></ports></host></nmaprun>')
    n.xml = str(xml)
    n.res = {"exit_code": 0, "commando": "nmap x", "logpad": str(tmp_path / "run.log"),
             "xml_pad": n.xml, "stdout": ""}
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: dict(n.res))

    teller = iter(range(500, 600))

    def execute(sql, params=()):
        n.sql.append((" ".join(sql.split())[:70], params))
        return {"id": next(teller)}

    def query(sql, params=()):
        if "proxmox_snapname" in sql:
            return [{"proxmox_snapname": "preattack-test"}]
        if "SELECT status FROM attack_runs" in sql:
            return [{"status": "bezig"}]
        if "FROM targets WHERE id" in sql:   # Q4: poorten opnieuw vóór de aanval
            return [{"in_scope": True, "doeltype": "wegwerp", "pentest_allowed": True}]
        return []
    monkeypatch.setattr(runner.db, "execute", execute)
    monkeypatch.setattr(runner.db, "query", query)

    fm = runner.findings_mod
    monkeypatch.setattr(fm, "parse_findings", lambda xml, exp: list(n.gevonden))

    def web_parser(tekst, exp, host=None):
        n.web_parser.append(tekst)
        return list(n.gevonden)
    monkeypatch.setattr(fm, "parse_web_text_findings", web_parser)
    monkeypatch.setattr(fm, "opslaan", lambda g, tid, rid: [f.finding_id() for f in g])
    monkeypatch.setattr(fm, "markeer_opgelost_indien_verdwenen", lambda *a: [])
    from backend import ontdubbel
    monkeypatch.setattr(ontdubbel, "hoofd_id_voor", lambda fid, *a: fid)
    monkeypatch.setattr(runner.rundiff, "momentopname", lambda ids: {})
    monkeypatch.setattr(runner.rundiff, "verwerk_run", lambda *a: {"nieuw": []})
    monkeypatch.setattr(runner.vergelijk, "waarnemingen_opslaan", lambda *a: None)
    monkeypatch.setattr(runner.cve, "inventaris_opslaan", lambda *a: None)
    monkeypatch.setattr(runner.ai, "beschikbaar", lambda: True)
    monkeypatch.setattr(runner.ai, "beoordeel_run", lambda rid, ids, opnieuw: n.ai.append(ids))

    def bij():
        n.oordelen_bijgewerkt += 1
        return 0
    monkeypatch.setattr(runner.ai, "werk_run_oordelen_bij", bij)
    monkeypatch.setattr(runner.clusterforge, "enabled", lambda: False)
    monkeypatch.setattr(runner.clusterforge, "findings_enabled", lambda: False)
    monkeypatch.setattr(runner.clusterforge, "log_sync",
                        lambda soort, ok, sam="", **k: n.cf_log.append((soort, ok, sam)))
    return n


def _kapot(*a, **k):
    raise RuntimeError("stuk")


# ---------------------------------------------------------------- (1) niet-fataal
@pytest.mark.parametrize("module, naam", [
    ("ontdubbel", "hoofd_id_voor"),
    ("rundiff", "momentopname"),
    ("rundiff", "verwerk_run"),
    ("cve", "inventaris_opslaan"),
    ("ai", "beoordeel_run"),
])
def test_nevenstap_faalt_run_gaat_door(nep, monkeypatch, module, naam):
    import importlib
    monkeypatch.setattr(importlib.import_module(f"backend.{module}"), naam, _kapot)
    res = runner.execute_run(_doel(), NIKTO | {"categorie": "test"})
    assert res["status"] == "geslaagd" and res["finding_ids"]
    assert nep.rollbacks, "de rollback moet ook na een kapotte nevenstap draaien"


def test_cf_push_en_findings_push_kapot_rollback_draait_toch(nep, monkeypatch):
    monkeypatch.setattr(runner.clusterforge, "enabled", lambda: True)
    monkeypatch.setattr(runner.clusterforge, "findings_enabled", lambda: True)
    monkeypatch.setattr(runner.clusterforge, "upload_nmap_xml", _kapot)
    monkeypatch.setattr(runner.clusterforge, "push_findings", _kapot)
    res = runner.execute_run(_doel(), NIKTO | {"categorie": "test"})
    assert res["cf"] == {"fout": "stuk"}
    assert [(s, ok) for s, ok, _ in nep.cf_log] == [("nmap-import", False), ("findings-push", False)]
    assert nep.rollbacks


def test_onleesbare_xml_geeft_lege_tekst(nep):
    nep.res["xml_pad"] = nep.xml + ".weg"
    res = runner.execute_run(_doel(), NMAP)
    # Lege XML = doel niet aantoonbaar bereikbaar: niets automatisch 'opgelost'.
    assert res["status"] == "geslaagd" and res["doel_bereikbaar"] is False


# ---------------------------------------------------------------- (2) web-tekst
def test_web_tool_zonder_xml_gaat_door_tekstparser(nep):
    nep.res.update(xml_pad=None, stdout="+ /admin/: interesting")
    res = runner.execute_run(_doel(), NIKTO)
    assert nep.web_parser == ["+ /admin/: interesting"] and len(res["finding_ids"]) == 1
    # Zonder XML: geen auto-'opgelost' (fail-safe).
    assert res["doel_bereikbaar"] is False


def test_niet_web_zonder_xml_parst_niets(nep):
    nep.res.update(xml_pad=None, stdout="iets")
    res = runner.execute_run(_doel(), NMAP)
    assert nep.web_parser == [] and res["finding_ids"] == []


# ---------------------------------------------------------------- (3) AI en CF
def test_geen_bevindingen_geen_ai_wel_bijwerken(nep):
    nep.gevonden = []
    runner.execute_run(_doel(), NMAP)
    assert nep.ai == [] and nep.oordelen_bijgewerkt == 1


def test_cf_run_id_wordt_bewaard(nep, monkeypatch):
    monkeypatch.setattr(runner.clusterforge, "enabled", lambda: True)
    monkeypatch.setattr(runner.clusterforge, "findings_enabled", lambda: True)
    monkeypatch.setattr(runner.clusterforge, "upload_nmap_xml", lambda paden: {"status": 201, "run_id": 77})
    monkeypatch.setattr(runner.clusterforge, "push_findings",
                        lambda t, ids, x: {"ok": True, "aantal": len(ids), "status": 202})
    res = runner.execute_run(_doel(), NMAP)
    assert res["cf"]["run_id"] == 77
    assert any("cf_run_id" in s and p[0] == "77" for s, p in nep.sql)
    assert ("nmap-import", True, "HTTP 201, CF-run 77") in nep.cf_log
    assert ("findings-push", True, "1 findings, HTTP 202") in nep.cf_log


def test_findings_push_overgeslagen_komt_in_paneel(nep, monkeypatch):
    monkeypatch.setattr(runner.clusterforge, "findings_enabled", lambda: True)
    monkeypatch.setattr(runner.clusterforge, "push_findings",
                        lambda t, ids, x: {"ok": False, "reden": "geen CF-node-id"})
    runner.execute_run(_doel(), NMAP)
    assert ("findings-push", False, "geen CF-node-id") in nep.cf_log


# ---------------------------------------------------------------- (4) rollback
def test_geen_rollback_zonder_rollback_allowed(nep):
    res = runner.execute_run(_doel(rollback_allowed=False), NIKTO | {"categorie": "test"})
    assert res["status"] == "geslaagd" and nep.rollbacks == []


def test_snapshot_opruimen_mislukt_is_niet_fataal(nep, monkeypatch):
    def weg(*a):
        raise runner.proxmox.ProxmoxError("snapshot bezet")
    monkeypatch.setattr(runner.proxmox, "delete_snapshot", weg)
    runner._rollback(_doel(), 5)
    assert nep.rollbacks and any("rolled_back = TRUE" in s for s, _ in nep.sql)


# ---------------------------------------------------------------- (5) rest
def test_hartslag_db_fout_is_niet_fataal(monkeypatch, caplog):
    monkeypatch.setattr(runner.db, "execute", _kapot)
    runner._voortgang(1, "fase")
    assert "niet bijgewerkt" in caplog.text


def test_run_by_ids_onbekend(monkeypatch):
    monkeypatch.setattr(runner.db, "query", lambda sql, p=(): [])
    assert runner.run_by_ids(999999, "EXP-bestaat-niet")["status"] == "fout"


# ---------------------------------------------------------------- (6) K2
@pytest.mark.parametrize("naam", ["parse_findings", "opslaan"])
def test_verwerkfout_slaat_rollback_niet_over(nep, monkeypatch, naam):
    # Backlog K2: vroeger viel deze fout door tot buiten execute_run en liep de
    # rollback van het wegwerp-doel niet meer.
    monkeypatch.setattr(runner.findings_mod, naam, _kapot)
    gesloten = []
    monkeypatch.setattr(runner.findings_mod, "markeer_opgelost_indien_verdwenen",
                        lambda *a: gesloten.append(a) or [])
    monkeypatch.setattr(runner.findings_mod, "host_up_in_xml", lambda *a: True)
    res = runner.execute_run(_doel(), NIKTO | {"categorie": "test"})
    assert nep.rollbacks, "rollback moet ook na een verwerkfout draaien"
    assert res["status"] == "geslaagd" and "stuk" in res["verwerkfout"]
    # Met een onvolledige lijst nooit 'opgelost' afleiden.
    assert gesloten == []


def test_hertest_vergelijking_kapot_rollback_draait(nep, monkeypatch):
    monkeypatch.setattr(runner.findings_mod, "host_up_in_xml", lambda *a: True)
    monkeypatch.setattr(runner.findings_mod, "markeer_opgelost_indien_verdwenen", _kapot)
    res = runner.execute_run(_doel(), NIKTO | {"categorie": "test"})
    assert nep.rollbacks and "hertest-vergelijking" in res["verwerkfout"]


def test_zonder_fout_geen_verwerkfout(nep):
    assert runner.execute_run(_doel(), NMAP)["verwerkfout"] is None


# ---------------------------------------------------------------- (7) K3
def test_bevinding_voor_ander_ip_niet_onder_doel(nep, monkeypatch, caplog):
    # Backlog K3: een tweede host in de XML (of een leeg/raar host-veld) komt
    # niet onder dit doel en niet in zijn hertest-vergelijking.
    nep.gevonden = [_finding("eigen"), Finding(host="10.0.10.50", port=8006, proto="tcp",
                                               service="https", severity="HOOG", title="vreemd",
                                               why="w", evidence="e", exploit_id="EXP-r"),
                    Finding(host="", port=80, proto="tcp", service="http", severity="LAAG",
                            title="leeg", why="w", evidence="e", exploit_id="EXP-r")]
    opgeslagen = []
    monkeypatch.setattr(runner.findings_mod, "opslaan",
                        lambda g, tid, rid: opgeslagen.extend(f.title for f in g) or [f.finding_id() for f in g])
    res = runner.execute_run(_doel(), NMAP)
    assert opgeslagen == ["eigen"] and len(res["finding_ids"]) == 1
    assert "10.0.10.50" in caplog.text and "(leeg)" in caplog.text


@pytest.mark.parametrize("host, eigen", [
    (IP, True), ("10.0.250.0158", False), ("::ffff:10.0.250.158", False), ("geen-ip", False)])
def test_enkel_doel_vergelijkt_als_ip(host, eigen):
    f = _finding()
    f.host = host
    gehouden, vreemd = runner._enkel_doel([f], IP)
    assert (gehouden == [f]) is eigen and (not vreemd) is eigen


def test_enkel_doel_ipv6_schrijfwijze():
    f = _finding()
    f.host = "fd00:0:0::5"
    assert runner._enkel_doel([f], "fd00::5")[0] == [f]
    assert runner._enkel_doel([f], "geen-ip") == ([f], set())


# ---------------------------------------------------------------- (6) wat gemeld en gevraagd wordt
def test_onbereikbaar_doel_telt_niet_als_geslaagde_scan(nep, monkeypatch):
    gemeld = []
    monkeypatch.setattr(runner.rundiff, "run_resultaat", lambda t, e, ok, reden="": gemeld.append((ok, reden)))
    runner.execute_run(_doel(), NMAP)
    monkeypatch.setattr(runner.findings_mod, "host_up_in_xml", lambda *a: False)
    assert runner.execute_run(_doel(), NMAP)["onbereikbaar"]
    assert gemeld == [(True, ""), (False, "doel onbereikbaar")]


def test_taalmodel_krijgt_enkel_wat_veranderde(nep, monkeypatch):
    titels = {"bekend": ("MIDDEL", "Bevestigd"), "erger": ("LAAG", "Bevestigd"), "terug": ("MIDDEL", "Opgelost")}
    nep.gevonden = [_finding(t) for t in (*titels, "nieuw")]
    ids = {f.title: f.finding_id() for f in nep.gevonden}
    monkeypatch.setattr(runner.rundiff, "momentopname", lambda i: {
        ids[t]: {"severity": s, "status": st} for t, (s, st) in titels.items()})
    gevraagd = []
    monkeypatch.setattr(runner.ai, "beoordeel_run", lambda rid, alle, opnieuw: gevraagd.append((len(alle), opnieuw)))
    runner.execute_run(_doel(), NMAP)
    # "nieuw" heeft nog geen oordeel en gaat in ai.beoordeel_run vanzelf mee.
    assert gevraagd == [(4, {ids["erger"], ids["terug"]})]
