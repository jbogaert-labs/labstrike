# =============================================================================
# tests/test_logreview_13_12.py  -  Bugfixes uit de logreview van 13-12
# =============================================================================
# WAT:   (1) de DB-trigger laat UPDATEs van enkel oordeel-/administratievelden door
#            (AI-sweep), maar blijft HARD bij INSERT en bij een statuswijziging;
#        (2) een nmap-run zonder één antwoordende poort is 'afgebroken (doel
#            onbereikbaar)', niet 'geslaagd'; de scheduler slaat de rest van dat
#            doel over;
#        (5) geen HSTS-bevinding op een IP-adres (browsers negeren HSTS daar);
#        (7) SPA-fallbacks (index.html op elk pad) komen niet in de endpointlijst;
#        (8) blijvend logbestand op de results-map + log per web-/infra-check.
# WAAROM: elk punt kwam uit de logs van de lichte scan van 13-12 en mag niet stil
#        terugkomen. Bugs 3, 4 en 6 zitten al in test_security_bundel_13_12.py en
#        test_security_bundel_13_12_ronde2.py.
# =============================================================================
import logging
import os

import httpx
import pytest

from backend import infrakern, logging_setup, runner, scheduler, webpentest
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


# --- (1) trigger: oordeel-UPDATE mag, statuswijziging blijft hard ----------------
@db_nodig
def test_trigger_laat_oordeel_update_door_maar_geen_status():
    import psycopg
    from backend import db
    ip = "10.0.250.146"
    tid = db.execute(
        "INSERT INTO targets (ip, hostname, in_scope, doeltype, pentest_allowed) "
        "VALUES (%s, 'lr1', FALSE, 'productie', FALSE) ON CONFLICT (ip) DO UPDATE SET "
        "doeltype = 'productie', pentest_allowed = FALSE RETURNING id", (ip,))["id"]
    db.execute("""INSERT INTO exploit_catalog (id, naam, categorie, beschrijving, tool_template,
                      destructiveness, default_score)
                  VALUES ('EXP-lr1-ex', 'lr1', 'test', 'logreview', 'true {ip}', 'exploit', 1)
                  ON CONFLICT (id) DO NOTHING RETURNING id""")
    # Een oude destructieve run die vroeger (als wegwerp) mocht: de trigger even uit om
    # die historische toestand na te bootsen; het doel is intussen productie.
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("ALTER TABLE attack_runs DISABLE TRIGGER trg_snapshot_required")
        cur.execute("INSERT INTO attack_runs (target_id, exploit_id, status) "
                    "VALUES (%s, 'EXP-lr1-ex', 'geslaagd') RETURNING id", (tid,))
        rid = cur.fetchone()["id"]
        cur.execute("ALTER TABLE attack_runs ENABLE TRIGGER trg_snapshot_required")
        conn.commit()
    # De AI-sweep zet een oordeel: mag (vroeger faalde de hele sweep hierop).
    db.execute("UPDATE attack_runs SET ai_oordeel = 'onzeker' WHERE id = %s RETURNING id", (rid,))
    # Status terug naar 'bezig' (of een ander doel) blijft geweigerd: de poort blijft hard.
    # (Naar 'bezig' weigert eerst de opdracht-trigger; beide zijn harde poorten.)
    with pytest.raises(psycopg.errors.RaiseException, match="geweigerd"):
        db.execute("UPDATE attack_runs SET status = 'bezig' WHERE id = %s RETURNING id", (rid,))
    with pytest.raises(psycopg.errors.RaiseException, match="niet-wegwerp"):
        db.execute("UPDATE attack_runs SET status = 'mislukt' WHERE id = %s RETURNING id", (rid,))
    # En een nieuwe INSERT ook.
    with pytest.raises(psycopg.errors.RaiseException, match="niet-wegwerp"):
        db.execute("INSERT INTO attack_runs (target_id, exploit_id, status, snapshot_id) "
                   "VALUES (%s, 'EXP-lr1-ex', 'geslaagd', NULL) RETURNING id", (tid,))
    # Afgerond markeren ('afgebroken') blijft mogelijk (geen draaiende status).
    db.execute("UPDATE attack_runs SET status = 'afgebroken' WHERE id = %s RETURNING id", (rid,))


# --- (2) onbereikbaar doel ---------------------------------------------------------
IP = "10.0.250.158"


@pytest.fixture
def nep_run(monkeypatch, tmp_path):
    """Minimale nep-omgeving rond runner.execute_run (read-only nmap, geen DB)."""
    sql = []
    monkeypatch.setattr(config, "SCOPE_ALLOWED_SUBNETS", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151"])
    monkeypatch.setattr(runner.engagements, "check_run", lambda t, d: {"id": 1})
    xml = tmp_path / "run.xml"
    monkeypatch.setattr(runner, "run_attack", lambda *a, **k: {
        "exit_code": 0, "commando": "nmap x", "logpad": str(tmp_path / "run.log"),
        "xml_pad": str(xml), "stdout": ""})
    teller = iter(range(700, 800))
    monkeypatch.setattr(runner.db, "execute", lambda s, p=(): sql.append((" ".join(s.split()), p))
                        or {"id": next(teller)})

    def query(s, p=()):
        if "SELECT status FROM attack_runs" in s:
            return [{"status": "bezig"}]
        return []
    monkeypatch.setattr(runner.db, "query", query)
    fm = runner.findings_mod
    monkeypatch.setattr(fm, "parse_findings", lambda x, e: [])
    monkeypatch.setattr(fm, "opslaan", lambda g, t, r: [])
    monkeypatch.setattr(fm, "markeer_opgelost_indien_verdwenen", lambda *a: [])
    monkeypatch.setattr(runner.rundiff, "momentopname", lambda ids: {})
    monkeypatch.setattr(runner.rundiff, "verwerk_run", lambda *a: {"nieuw": []})
    monkeypatch.setattr(runner.vergelijk, "waarnemingen_opslaan", lambda *a: None)
    monkeypatch.setattr(runner.cve, "inventaris_opslaan", lambda *a: None)
    monkeypatch.setattr(runner.ai, "beschikbaar", lambda: False)
    monkeypatch.setattr(runner.ai, "werk_run_oordelen_bij", lambda: 0)
    monkeypatch.setattr(runner.clusterforge, "enabled", lambda: False)
    monkeypatch.setattr(runner.clusterforge, "findings_enabled", lambda: False)
    return xml, sql


NMAP = {"id": "EXP-r", "destructiveness": "read-only", "tool_template": "nmap {ip}", "categorie": "recon"}
DOEL = {"id": 7, "ip": IP, "in_scope": True, "doeltype": "productie", "pentest_allowed": False,
        "rollback_allowed": False, "vlan": 250}


def _xml(poortstatus):
    poorten = (f'<ports><port protocol="tcp" portid="22"><state state="{poortstatus}"/></port></ports>'
               if poortstatus else "")
    return (f'<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            f'<address addr="{IP}" addrtype="ipv4"/>{poorten}</host></nmaprun>')


@pytest.mark.parametrize("poort, onbereikbaar", [(None, True), ("filtered", True),
                                                 ("open", False), ("closed", False)])
def test_onbereikbaar_doel_is_afgebroken(nep_run, poort, onbereikbaar):
    xml, sql = nep_run
    xml.write_text(_xml(poort))
    res = runner.execute_run(dict(DOEL), NMAP)
    assert res["onbereikbaar"] is onbereikbaar
    assert res["status"] == ("afgebroken" if onbereikbaar else "geslaagd")
    afgebroken = [p for s, p in sql if "status = 'afgebroken'" in s]
    assert bool(afgebroken) is onbereikbaar
    if onbereikbaar:
        assert "doel onbereikbaar" in afgebroken[0][0]


def test_onbereikbaar_markeren_db_fout_niet_fataal(nep_run, monkeypatch, caplog):
    xml, sql = nep_run
    xml.write_text(_xml(None))
    echt = runner.db.execute

    def execute(s, p=()):
        if "status = 'afgebroken'" in s:
            raise RuntimeError("DB weg")
        return echt(s, p)
    monkeypatch.setattr(runner.db, "execute", execute)
    assert runner.execute_run(dict(DOEL), NMAP)["status"] == "afgebroken"
    assert "onbereikbaar markeren mislukt" in caplog.text


def test_scheduler_slaat_rest_van_onbereikbaar_doel_over(monkeypatch):
    exploits = [{"id": "EXP-a", "destructiveness": "read-only"},
                {"id": "EXP-b", "destructiveness": "read-only"}]
    doelen = [{"id": 1, "ip": "10.0.250.10", "doeltype": "productie", "pentest_allowed": False},
              {"id": 2, "ip": "10.0.250.11", "doeltype": "productie", "pentest_allowed": False}]

    def query(sql, params=None):
        if "exploit_catalog" in sql:
            return [dict(e) for e in exploits]
        if "FROM targets" in sql:
            return [dict(d) for d in doelen]
        return []
    gestart = []
    monkeypatch.setattr(scheduler.db, "query", query)
    monkeypatch.setattr(scheduler.db, "execute", lambda *a, **k: {"id": 1})
    monkeypatch.setattr(scheduler, "_sluit_log", lambda *a, **k: None)
    monkeypatch.setattr(scheduler.engagements, "actief",
                        lambda: {"id": 1, "naam": "t", "autonoom_toegestaan": True,
                                 "max_destructiveness": "read-only"})
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(scheduler, "in_venster", lambda nu=None: True)
    monkeypatch.setattr(scheduler, "rest_seconden", lambda nu=None: 600)
    monkeypatch.setattr(scheduler.ai, "beoordeel_onbeoordeeld", lambda: None)
    monkeypatch.setattr(scheduler.cleanup, "ruim_verlaten_snapshots", lambda: None)
    monkeypatch.setattr(config, "SCHEDULER_HERTEST", False)
    # Doel 1 staat uit: eerste run onbereikbaar -> tweede aanval op doel 1 niet meer.
    monkeypatch.setattr(scheduler.runner, "execute_run",
                        lambda t, e, **k: gestart.append((t["id"], e["id"]))
                        or {"finding_ids": [], "opgeloste_findings": [], "onbereikbaar": t["id"] == 1})
    scheduler._run_cycle("auto")
    assert gestart == [(1, "EXP-a"), (2, "EXP-a"), (2, "EXP-b")]


# --- (5) geen HSTS op een IP ----------------------------------------------------------
def _run_web(url, host, backend, monkeypatch, oplosser=None):
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["*.example.com"])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.0/24"])
    c = webpentest.Client(url, transport=httpx.MockTransport(backend),
                          oplosser=oplosser or (lambda h: ["10.0.250.60"]), slaap=lambda s: None)
    return webpentest.Run(c, host, "licht")


def test_geen_hsts_bevinding_op_ip(monkeypatch):
    def backend(req):
        return httpx.Response(200, html="<html>hoi</html>")
    r = _run_web("https://10.0.250.60", "10.0.250.60", backend, monkeypatch)
    webpentest.check_basis(r)
    webpentest.check_headers(r)
    checks = {b["check"] for b in r.bevindingen}
    assert "hsts-ontbreekt" not in checks
    assert any("HSTS niet beoordeeld" in n for n in r.notities)


def test_hsts_wel_op_hostnaam(monkeypatch):
    def backend(req):
        return httpx.Response(200, html="<html>hoi</html>")
    r = _run_web("https://app.example.com", "app.example.com", backend, monkeypatch)
    webpentest.check_basis(r)
    webpentest.check_headers(r)
    assert "hsts-ontbreekt" in {b["check"] for b in r.bevindingen}


# --- (7) SPA-fallback niet in de endpointlijst -------------------------------------
INDEX = b"<!doctype html><html><body><div id=app></div><script src=/app.js></script></body></html>"


def _spa(req):
    # Het willekeurige nep-404-pad geeft een echte 404 (bv. andere route in NPM), maar
    # elk ander pad krijgt index.html: daar mist de nep-404-vergelijking het.
    if req.url.path.startswith("/__pentest_bestaat_niet_"):
        return httpx.Response(404, text="nope")
    if req.url.path == "/robots.txt":
        return httpx.Response(200, text="User-agent: *\nDisallow:\n")
    return httpx.Response(200, content=INDEX, headers={"content-type": "text/html"})


def test_spa_fallback_niet_als_endpoint(monkeypatch):
    r = _run_web("http://10.0.250.60:8080", "10.0.250.60", _spa, monkeypatch)
    webpentest.check_basis(r)
    webpentest.check_gevoelige_paden(r, webpentest.GEVOELIGE_PADEN)
    webpentest.check_endpoints(r, webpentest.ENDPOINTS)
    assert r.endpoints == {"/robots.txt": 200}
    # Geen enkel 'lek' door de fallback; enkel dat security.txt (terecht) ontbreekt.
    assert {b["check"] for b in r.bevindingen} <= {"security-txt-ontbreekt"}


def test_echte_endpoint_blijft(monkeypatch):
    def backend(req):
        if req.url.path == "/login":
            return httpx.Response(200, html="<html><form>login</form></html>")
        return _spa(req)
    r = _run_web("http://10.0.250.60:8080", "10.0.250.60", backend, monkeypatch)
    webpentest.check_basis(r)
    webpentest.check_endpoints(r, ["/login", "/admin"])
    assert r.endpoints == {"/login": 200}


# --- (8) blijvend logbestand + log per check ------------------------------------------
def test_logbestand_op_results_map(monkeypatch, tmp_path):
    pad = tmp_path / "logs" / "orchestrator.log"
    monkeypatch.setenv("LOG_BESTAND", str(pad))
    monkeypatch.setenv("LOG_BESTAND_MB", "1")
    monkeypatch.setenv("LOG_BESTAND_AANTAL", "2")
    h = logging_setup._bestandshandler(logging.Formatter("%(message)s"))
    assert h is not None and h.maxBytes == 1024 * 1024 and h.backupCount == 2
    assert oct(os.stat(pad).st_mode & 0o777) == "0o640"
    rec = logging.LogRecord("orchestrator.t", logging.INFO, __file__, 1,
                            "token=%s", ("geheim123456",), None)
    h.handle(rec)
    h.close()
    tekst = pad.read_text()
    assert "geheim123456" not in tekst   # zelfde redactie als de containerlog


def test_logbestand_standaard_onder_results_dir(monkeypatch, tmp_path):
    monkeypatch.delenv("LOG_BESTAND", raising=False)
    monkeypatch.setenv("RESULTS_DIR", str(tmp_path))
    h = logging_setup._bestandshandler(logging.Formatter("%(message)s"))
    assert h is not None and h.baseFilename == str(tmp_path / "logs" / "orchestrator.log")
    h.close()


def test_logbestand_leeg_of_onschrijfbaar_is_niet_fataal(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("LOG_BESTAND", "")
    assert logging_setup._bestandshandler(logging.Formatter()) is None
    bestand = tmp_path / "geen-map"
    bestand.write_text("x")
    monkeypatch.setenv("LOG_BESTAND", str(bestand / "orchestrator.log"))
    assert logging_setup._bestandshandler(logging.Formatter()) is None
    assert "enkel containerlog" in capsys.readouterr().err


def test_setup_voegt_bestandshandler_toe(monkeypatch, tmp_path):
    monkeypatch.setenv("LOG_BESTAND", str(tmp_path / "o.log"))
    monkeypatch.setattr(logging_setup, "_GECONFIGUREERD", False)
    root = logging.getLogger("orchestrator")
    oud = (root.handlers[:], root.level, root.propagate)
    try:
        logging_setup.setup()
        assert len(root.handlers) == 2
    finally:
        for h in root.handlers:
            if h not in oud[0]:
                h.close()
        root.handlers[:], root.level, root.propagate = oud[0], oud[1], oud[2]
        logging_setup._GECONFIGUREERD = True


def test_web_check_logt_naam_duur_en_aantal(monkeypatch, caplog):
    def backend(req):
        return httpx.Response(200, html="<html>hoi</html>")
    r = _run_web("http://10.0.250.60:8080", "10.0.250.60", backend, monkeypatch)
    caplog.set_level(logging.INFO, logger="orchestrator")
    webpentest._check(r, webpentest.check_basis)
    webpentest._check(r, webpentest.check_https)
    assert "web-check basis op 10.0.250.60: 0 nieuwe bevinding(en)" in caplog.text
    assert "web-check https op 10.0.250.60: 1 nieuwe bevinding(en)" in caplog.text


def test_web_check_logt_ook_bij_fout(monkeypatch, caplog):
    def backend(req):
        return httpx.Response(200, html="<html>hoi</html>")
    r = _run_web("http://10.0.250.60:8080", "10.0.250.60", backend, monkeypatch)
    caplog.set_level(logging.INFO, logger="orchestrator")

    def check_kapot(run):
        raise webpentest.WebPentestError("weg")
    with pytest.raises(webpentest.WebPentestError):
        webpentest._check(r, check_kapot)
    assert "web-check kapot op" in caplog.text


def test_infra_vind_logt_zonder_geheim(caplog):
    caplog.set_level(logging.INFO, logger="orchestrator")
    mod = infrakern.module("ssh")
    run = infrakern.Run.__new__(infrakern.Run)
    run.mod, run.geheim, run.bevindingen = mod, "zeergeheim", []
    check = next(iter(mod.catalogus))
    run.vind(check, host="10.0.250.9", onderwerp="sleutel zeergeheim", detail="x")
    assert f"infra-check ssh/{check}" in caplog.text
    assert "zeergeheim" not in caplog.text and "***" in caplog.text
