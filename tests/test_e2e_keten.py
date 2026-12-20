# =============================================================================
# tests/test_e2e_keten.py  -  End-to-end: de hele keten in één test
# =============================================================================
# WAT:   Speelt een volledige klantopdracht na tegen een ECHTE (wegwerp-)Postgres,
#        met enkel de attacker-container nagebootst:
#          opdracht aanmaken + activeren -> scan (engine -> runner -> findings)
#          -> run-diff + ntfy-melding -> ontdubbelen -> volgende scan schrijft naar de
#          hoofdbevinding -> gerichte hertest na 'fix' -> rapport -> actielogboek
#          -> watchdog breekt een hangende run af -> buiten-scope-doel geblokkeerd.
# WAAROM: elk onderdeel heeft eigen tests, maar de fouten zitten in de naden (zie de
#        stil verdwenen ntfy-bundeling na het samenvoegen). Deze test bewaakt die naden.
# VEILIG: er draait NIETS echt: de 'container' is een Python-object, ntfy wordt
#        opgevangen, AI/ClusterForge/Proxmox staan uit. Enkel read-only checks.
# Draaien:  ORCH_TEST_DB=1 + DB_HOST/DB_PORT/POSTGRES_* naar een WEGWERP-database
#           met db/schema.sql geladen. NOOIT tegen de database op de box.
# =============================================================================
import os
import uuid
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                                reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

IP = "10.0.250.77"           # binnen de opdracht-scope
IP_BUITEN = "10.0.251.9"     # buiten de opdracht-scope


def _xml(ip: str, mysql_open: bool) -> bytes:
    """Minimale nmap-XML. Open = 3306 open + leeg root-wachtwoord; dicht = poort
    'closed' (host leeft nog, dus de hertest mag 'opgelost' concluderen)."""
    if mysql_open:
        poort = ('<port protocol="tcp" portid="3306"><state state="open"/>'
                 '<service name="mysql" product="MariaDB" version="10.11.6"/>'
                 '<script id="mysql-empty-password" output="root account has empty password"/></port>')
    else:
        poort = '<port protocol="tcp" portid="3306"><state state="closed"/></port>'
    return (f'<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            f'<address addr="{ip}" addrtype="ipv4"/><ports>{poort}</ports></host></nmaprun>').encode()


class NepContainer:
    """Doet alsof hij de attacker-container is: het aanval-commando 'slaagt' en
    'cat <xml>' geeft de XML die de test op dat moment klaarzette."""
    def __init__(self):
        self.xml = b""
        self.commandos = []

    def exec_run(self, cmd, demux=False):
        tekst = cmd[-1] if isinstance(cmd, list) else cmd
        self.commandos.append(tekst)
        if tekst.startswith("cat "):
            return SimpleNamespace(exit_code=0, output=self.xml)
        return SimpleNamespace(exit_code=0, output=(b"klaar", b"") if demux else b"")


@pytest.fixture
def omgeving(monkeypatch, tmp_path):
    from backend import engine, ntfy, db
    from backend.config import config

    container = NepContainer()
    monkeypatch.setattr(engine, "_get_client",
                        lambda: SimpleNamespace(containers=SimpleNamespace(get=lambda n: container)))
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "AI_ENABLED", False)
    monkeypatch.setattr(config, "CLUSTERFORGE_ENABLED", False)
    monkeypatch.setattr(config, "NTFY_MIN_SEVERITY", "INFO")
    meldingen = []
    monkeypatch.setattr(ntfy, "enabled", lambda: True)
    monkeypatch.setattr(ntfy, "verstuur", lambda titel, tekst, **kw: meldingen.append((titel, tekst, kw)))
    # Centraal meldsysteem: hier de ECHTE DB-opslag van het probleemregister (conftest
    # zet standaard de geheugen-opslag), zodat de keten ook de tabel meld_problemen test.
    from backend import meldproblemen
    monkeypatch.setattr(meldproblemen, "_opslag", meldproblemen.DbOpslag())
    db.execute("DELETE FROM meld_problemen WHERE probleem_id = %s", (meldproblemen.PROBLEEM_RUN_MISLUKT,))

    # Eigen opdracht + doelen + check, met unieke namen zodat de test herhaalbaar is.
    stempel = uuid.uuid4().hex[:6]
    # Restanten van een vorige run van deze test opruimen (bevindingen eerst: ze
    # verwijzen naar de runs die met het doel mee verdwijnen).
    db.execute("DELETE FROM findings WHERE host IN (%s, %s)", (IP, IP_BUITEN))
    db.execute("DELETE FROM targets WHERE ip IN (%s, %s)", (IP, IP_BUITEN))
    e = db.execute(
        """INSERT INTO engagements (naam, scope_subnets, max_destructiveness, eigen_omgeving,
                                    toestemming_notitie)
           VALUES (%s, ARRAY['10.0.250.0/24'], 'read-only', TRUE, 'e2e-test') RETURNING id""",
        (f"E2E {stempel}",))
    eid = e["id"]
    tid = db.execute(
        "INSERT INTO targets (ip, hostname, in_scope, engagement_id) VALUES (%s,'e2e-db',TRUE,%s) RETURNING id",
        (IP, eid))["id"]
    tid_buiten = db.execute(
        "INSERT INTO targets (ip, hostname, in_scope, engagement_id) VALUES (%s,'e2e-buiten',TRUE,%s) RETURNING id",
        (IP_BUITEN, eid))["id"]
    db.execute(
        """INSERT INTO exploit_catalog (id, naam, categorie, beschrijving, tool_template,
                                        destructiveness, default_score)
           VALUES ('EXP-e2e-mysql', 'E2E MariaDB-check', 'database', 'test',
                   'nmap -Pn -p3306 -sV --script mysql-empty-password {ip}', 'read-only', 5.0)
           ON CONFLICT (id) DO NOTHING""")
    from backend import engagements
    engagements.activeer(eid, door="ui:e2e")
    yield SimpleNamespace(container=container, meldingen=meldingen, eid=eid, tid=tid,
                          tid_buiten=tid_buiten)
    engagements.stop(eid, door="ui:e2e")


def _doel(tid):
    from backend import db
    return db.query("SELECT * FROM targets WHERE id = %s", (tid,))[0]


def _check():
    from backend import db
    return db.query("SELECT * FROM exploit_catalog WHERE id = 'EXP-e2e-mysql'")[0]


def test_hele_keten(omgeving):
    from backend import (actielog, db, hertest, ontdubbel, rapport, rundiff,
                         runner, watchdog)

    # --- 1. Eerste scan: twee bevindingen, gekoppeld aan run én opdracht -------------
    omgeving.container.xml = _xml(IP, mysql_open=True)
    with rundiff.gebundeld():
        res = runner.execute_run(_doel(omgeving.tid), _check())
    assert res["status"] == "geslaagd", res
    assert len(res["finding_ids"]) == 2
    rijen = db.query("SELECT * FROM findings WHERE target_id = %s ORDER BY severity", (omgeving.tid,))
    assert {r["engagement_id"] for r in rijen} == {omgeving.eid}
    run = db.query("SELECT * FROM attack_runs WHERE id = %s", (res["run_id"],))[0]
    assert run["engagement_id"] == omgeving.eid and run["laatste_voortgang"] is not None

    # Run-diff + één gebundelde ntfy-melding met het opdrachtnummer (geen klantnaam).
    diff = db.query("SELECT * FROM run_diffs WHERE run_id = %s", (res["run_id"],))[0]
    assert diff["n_nieuw"] == 2 and diff["gemeld"]
    assert len(omgeving.meldingen) == 1
    assert omgeving.meldingen[0][0].startswith(f"[opdracht #{omgeving.eid}]")
    # Vaste probleem-ID per doel (ntfy sequence_id) en bewaard in meld_problemen.
    assert omgeving.meldingen[0][2]["probleem_id"] == f"pentest-doel-{omgeving.tid}"
    prob = db.query("SELECT * FROM meld_problemen WHERE probleem_id = %s",
                    (f"pentest-doel-{omgeving.tid}",))[0]
    assert prob["open"] and prob["op_gsm"] and len(prob["items"]) == 2

    # --- 2. Ontdubbelen: een oude kopie met licht andere titel ----------------------
    blootgesteld = next(r for r in rijen if "blootgesteld" in r["title"])
    db.execute(
        """INSERT INTO findings (id, target_id, host, port, proto, severity, title, status, created_at)
           VALUES ('F-e2eoud1', %s, %s, 3306, 'tcp', 'LAAG',
                   'MariaDB/MySQL  blootgesteld op het netwerk.', 'Bevestigd', now() - interval '1 day')""",
        (omgeving.tid, IP))
    groepen = ontdubbel.groepen(omgeving.tid)
    assert any(g["soort"] == "identiek" for g in groepen)
    assert any(g["soort"] == "zelfde dienst" for g in groepen)
    assert ontdubbel.ontdubbel_identiek(omgeving.tid, door="ui:e2e") == 1
    nieuw = db.query("SELECT * FROM findings WHERE id = %s", (blootgesteld["id"],))[0]
    oud = db.query("SELECT * FROM findings WHERE id = 'F-e2eoud1'")[0]
    assert nieuw["status"] == "Dubbel" and nieuw["dubbel_van"] == "F-e2eoud1"
    assert oud["severity"] == "MIDDEL"   # hoofd kreeg de zwaarste ernst van de twee

    # --- 3. Volgende scan schrijft naar de hoofdbevinding, niet naar de dubbel -------
    omgeving.meldingen.clear()
    res2 = runner.execute_run(_doel(omgeving.tid), _check())
    assert "F-e2eoud1" in res2["finding_ids"] and blootgesteld["id"] not in res2["finding_ids"]
    assert db.query("SELECT last_seen_run FROM findings WHERE id='F-e2eoud1'")[0]["last_seen_run"] == res2["run_id"]
    assert db.query("SELECT status FROM findings WHERE id=%s", (blootgesteld["id"],))[0]["status"] == "Dubbel"
    assert omgeving.meldingen == []      # niets veranderd -> geen melding

    # --- 4. Fix + gerichte hertest: 'opgelost' ------------------------------------
    leeg_ww = next(r for r in rijen if "leeg root" in r["title"])
    omgeving.container.xml = _xml(IP, mysql_open=False)
    ht = hertest.hertest_finding(leeg_ww["id"], door="ui:e2e")
    assert ht["ok"] and ht["resultaat"] == "opgelost", ht
    assert db.query("SELECT status FROM findings WHERE id=%s", (leeg_ww["id"],))[0]["status"] == "Opgelost"
    # Centraal meldsysteem: van de twee gemelde bevindingen is de ene nu opgelost en
    # werd de andere in stap 2 als 'Dubbel' weggezet -> niets meer open -> "Opgelost"
    # met DEZELFDE probleem-ID (vervangt de melding op de gsm), prioriteit 1.
    titel, _, kw = omgeving.meldingen[-1]
    assert titel == f"[opdracht #{omgeving.eid}] Opgelost: bevindingen op e2e-db"
    assert kw["probleem_id"] == f"pentest-doel-{omgeving.tid}" and kw["prioriteit"] == 1
    prob = db.query("SELECT * FROM meld_problemen WHERE probleem_id = %s",
                    (f"pentest-doel-{omgeving.tid}",))[0]
    assert not prob["open"] and not prob["op_gsm"] and prob["opgelost_op"] is not None

    # --- 5. Rapport per opdracht: hoofdbevinding erin, dubbel niet -----------------
    html, _naam = rapport.genereer(omgeving.eid, "nl", "html")
    assert "leeg root-wachtwoord" in html
    assert "F-e2eoud1" in html or "blootgesteld" in html
    assert blootgesteld["id"] not in html
    # Gerichte hertest (opvolgen) en het logboek-anker staan in het rapport.
    assert f"hertest #{ht['run_id']}" in html
    assert "Actielogboek" in html

    # --- 5b. Archief: zip met manifest dat klopt ---------------------------------
    import hashlib
    import io
    import zipfile
    from backend import archief
    data, _ = archief.bouw(omgeving.eid)
    z = zipfile.ZipFile(io.BytesIO(data))
    namen = set(z.namelist())
    assert {"rapport/rapport-nl.html", "data/bevindingen.json", "logboek/actielog.jsonl",
            "MANIFEST.sha256"} <= namen
    for regel in z.read("MANIFEST.sha256").decode().splitlines():
        h, naam = regel.split("  ", 1)
        assert hashlib.sha256(z.read(naam)).hexdigest() == h, naam

    # --- 6. Actielogboek: elk aanval-commando staat erin, hashes kloppen ------------
    log = db.query("SELECT * FROM action_log WHERE run_id = ANY(%s) ORDER BY id",
                   ([res["run_id"], res2["run_id"], ht["run_id"]],))
    acties = [r["actie"] for r in log]
    assert acties.count("aanval.start") == 3 and acties.count("aanval.einde") == 3
    assert all(r["hash"] == actielog.reken_hash(r) for r in log)
    per_opdracht = actielog.recent(500, opdracht_id=omgeving.eid)
    assert {r["run_id"] for r in per_opdracht} >= {res["run_id"], ht["run_id"]}

    # --- 7. Watchdog: een hangende run wordt afgebroken en gelogd ------------------
    hang = db.execute(
        """INSERT INTO attack_runs (target_id, exploit_id, status, started_at, laatste_voortgang,
                                    voortgang_fase, engagement_id)
           VALUES (%s, 'EXP-e2e-mysql', 'bezig', now() - interval '3 hours',
                   now() - interval '3 hours', 'aanval-commando', %s) RETURNING id""",
        (omgeving.tid, omgeving.eid))["id"]
    afgebroken = watchdog.controleer()
    assert hang in [a["id"] for a in afgebroken]
    assert db.query("SELECT status FROM attack_runs WHERE id=%s", (hang,))[0]["status"] == "afgebroken"
    assert db.query("SELECT 1 FROM action_log WHERE actie='watchdog.afgebroken' AND run_id=%s", (hang,))
    # Centraal meldsysteem: afgebroken = scan mislukt (prioriteit 4, eigen probleem-ID),
    # zonder IP in de melding; de volgende geslaagde run stuurt "Opgelost".
    titel, tekst, kw = omgeving.meldingen[-1]
    assert kw["probleem_id"] == "pentest-run-mislukt" and kw["prioriteit"] == 4
    assert "1 scan mislukt" in titel and "e2e-db" in tekst and IP not in titel + tekst
    omgeving.container.xml = _xml(IP, mysql_open=False)
    runner.execute_run(_doel(omgeving.tid), _check())
    titel, _, kw = omgeving.meldingen[-1]
    assert titel.startswith("Opgelost") and kw["probleem_id"] == "pentest-run-mislukt"
    assert kw["prioriteit"] == 1 and kw["negeer_minimum"]

    # --- 8. Buiten de opdracht-scope: geblokkeerd, niets gedraaid -------------------
    voor = len(omgeving.container.commandos)
    blok = runner.execute_run(_doel(omgeving.tid_buiten), _check())
    assert blok["status"] == "geblokkeerd" and "scope" in blok["reden"]
    assert len(omgeving.container.commandos) == voor


def test_cf_push_fout_breekt_de_run_niet(omgeving, monkeypatch):
    """Backlog E2 (regressie): een onverwachte fout in de CF-pushes (bv. de KeyError
    bij een doel zonder cf_node_id) mag execute_run niet laten crashen. Anders sloeg
    de runner de rollback in stap 4 over. Beide pushes falen hier met een KeyError."""
    from backend import clusterforge, runner

    def boem(*a, **k):
        raise KeyError("cf_node_id")

    monkeypatch.setattr(clusterforge, "enabled", lambda: True)
    monkeypatch.setattr(clusterforge, "findings_enabled", lambda: True)
    monkeypatch.setattr(clusterforge, "upload_nmap_xml", boem)
    monkeypatch.setattr(clusterforge, "push_findings", boem)
    gelogd = []
    monkeypatch.setattr(clusterforge, "log_sync", lambda soort, ok, tekst, **k: gelogd.append((soort, ok)))
    omgeving.container.xml = _xml(IP, mysql_open=True)
    res = runner.execute_run(_doel(omgeving.tid), _check())
    assert res["status"] == "geslaagd" and "fout" in res["cf"]
    assert ("nmap-import", False) in gelogd and ("findings-push", False) in gelogd
