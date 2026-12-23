# =============================================================================
# tests/test_bewaren.py  -  Oude historiek opruimen (backend/bewaren.py)
# =============================================================================
# WAT:   (1) standaard en bij onzin wordt niets gewist;
#        (2) oude rijen gaan weg, recente blijven, over meer dan één blok;
#        (3) wat nodig blijft, blijft: runs met een bevinding, fix, historiek, open
#            snapshot of lopende opdracht, en de laatste geslaagde per doel en check;
#        (4) een groep die faalt, houdt de andere niet tegen, en een onleesbare map met
#            ruwe output houdt de database niet tegen (en omgekeerd).
# WAAROM: wissen kan niet ongedaan gemaakt worden.
# =============================================================================
import pytest

from backend import bewaren, db, opruimen
from backend.config import config


@pytest.fixture
def doel(monkeypatch):
    monkeypatch.setattr(bewaren, "BLOK", 2)
    monkeypatch.setattr(bewaren, "PAUZE_S", 0)
    for k in ("LOGS", "VERGELIJK", "RUNS"):
        monkeypatch.setattr(config, f"BEWAAR_{k}_DAGEN", 0)
    tid = db.execute("INSERT INTO targets (ip) VALUES ('10.0.67.1') RETURNING id")["id"]
    yield tid
    db.execute("DELETE FROM findings WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM attack_runs WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM snapshots WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM targets WHERE id = %s", (tid,))
    db.execute("DELETE FROM engagements WHERE naam LIKE 'bewaren-test%%'")
    db.execute("DELETE FROM lichte_scans WHERE doel_sleutel = 'bewaren-test'")
    db.execute("DELETE FROM webpentest_runs WHERE app = 'bewaren-test'")
    db.execute("DELETE FROM cve_cache WHERE cpe LIKE 'cpe:bewaren%%'")
    db.execute("DELETE FROM epss_cache WHERE cve_id LIKE 'CVE-1901-%%'")
    db.execute("DELETE FROM app_instellingen WHERE sleutel LIKE 'gewist_tot_%%'")


def _run(tid, dagen, status="geslaagd", **extra):
    ex = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' ORDER BY id LIMIT 1")[0]["id"]
    kol = {"target_id": tid, "exploit_id": ex, "status": status, **extra}
    return db.execute(
        f"INSERT INTO attack_runs ({', '.join(kol)}, created_at) VALUES ({', '.join(['%s'] * len(kol))}, "
        "now() - make_interval(days => %s)) RETURNING id", (*kol.values(), dagen))["id"]


def _runs(tid):
    return {r["id"] for r in db.query("SELECT id FROM attack_runs WHERE target_id = %s", (tid,))}


@pytest.mark.parametrize("waarde", [0, -5, True, "90", None, 1.5])
def test_onzin_is_nooit_wissen(waarde):
    assert bewaren._dagen(waarde) == 0


def test_tikfout_telt_als_minimum():
    assert bewaren._dagen(1) == 30 and bewaren._dagen(365) == 365


def test_standaard_wist_niets(doel):
    _run(doel, 4000), _run(doel, 4000, "mislukt")
    assert not bewaren.aan() and bewaren.ruim_historiek() == {}
    assert len(_runs(doel)) == 2


def test_runs_oud_weg_en_laatste_blijft(doel, monkeypatch):
    oud = [_run(doel, 500) for _ in range(5)]
    laatste = _run(doel, 450)
    mislukt = _run(doel, 440, "mislukt")
    nieuw = _run(doel, 10, "mislukt")
    bezig = _run(doel, 440, "bezig")
    monkeypatch.setattr(config, "BEWAAR_RUNS_DAGEN", 365)
    assert bewaren.ruim_historiek()["attack_runs"] >= 6
    assert _runs(doel) == {laatste, nieuw, bezig}
    assert not {*oud, mislukt} & _runs(doel)


def test_runs_die_nodig_zijn_blijven(doel, monkeypatch):
    eid = db.execute("INSERT INTO engagements (naam, venster_eind) VALUES ('bewaren-test', now()) RETURNING id")["id"]
    snap = db.execute("INSERT INTO snapshots (target_id, proxmox_snapname) VALUES (%s, 'x') RETURNING id", (doel,))["id"]
    klaar = db.execute("INSERT INTO snapshots (target_id, proxmox_snapname, rolled_back) VALUES (%s, 'y', TRUE) "
                       "RETURNING id", (doel,))["id"]
    eerste, gezien, hist = _run(doel, 900), _run(doel, 900), _run(doel, 900)
    opdracht, open_snap = _run(doel, 900, engagement_id=eid), _run(doel, 900, snapshot_id=snap)
    weg = _run(doel, 900, snapshot_id=klaar)
    altijd = db.execute("INSERT INTO engagements (naam) VALUES ('bewaren-test zonder einde') RETURNING id")["id"]
    _run(doel, 900, engagement_id=altijd)      # geen einddatum: houdt niets tegen
    ex = db.query("SELECT exploit_id FROM attack_runs WHERE id = %s", (weg,))[0]["exploit_id"]
    db.execute("INSERT INTO findings (id, target_id, host, title, exploit_id, status, first_run_id, last_seen_run) "
               "VALUES ('F-bewaar', %s, '10.0.67.1', 'x', %s, 'Bevestigd', %s, %s)", (doel, ex, eerste, gezien))
    db.execute("INSERT INTO finding_events (finding_id, nieuw_status, run_id) VALUES ('F-bewaar', 'Bevestigd', %s)", (hist,))
    laatste = _run(doel, 800)
    monkeypatch.setattr(config, "BEWAAR_RUNS_DAGEN", 365)
    bewaren.ruim_historiek()
    assert _runs(doel) == {eerste, gezien, hist, opdracht, open_snap, laatste}


def test_logs_en_module_runs(doel, monkeypatch):
    def licht(dagen, status):
        return db.execute("INSERT INTO lichte_scans (soort, doel_sleutel, doel_naam, trigger, status, gestart_op) "
                          "VALUES ('web', 'bewaren-test', 'x', 'auto', %s, now() - make_interval(days => %s)) "
                          "RETURNING id", (status, dagen))["id"]
    licht(300, "klaar")
    klaar, _tussen, laatste = licht(290, "klaar"), licht(280, "mislukt"), licht(270, "mislukt")

    def web(dagen, status):
        return db.execute("INSERT INTO webpentest_runs (app, basis_url, host, profiel, status, gestart_door, bevestigd_host, aangemaakt_op) "
                          "VALUES ('bewaren-test', 'https://x', 'x', 'licht', %s, 't', 'x', now() - make_interval(days => %s)) "
                          "RETURNING id", (status, dagen))["id"]
    web(500, "klaar")
    w_klaar, w_stop = web(490, "klaar"), web(480, "gestopt")
    web(470, "mislukt")
    monkeypatch.setattr(config, "BEWAAR_LOGS_DAGEN", 90)
    monkeypatch.setattr(config, "BEWAAR_RUNS_DAGEN", 365)
    bewaren.ruim_historiek()
    assert {r["id"] for r in db.query("SELECT id FROM lichte_scans WHERE doel_sleutel = 'bewaren-test'")} == {klaar, laatste}
    assert {r["id"] for r in db.query("SELECT id FROM webpentest_runs WHERE app = 'bewaren-test'")} == {w_klaar, w_stop}


def test_cve_cache_enkel_ongebruikt(doel, monkeypatch):
    for cpe, cve in (("cpe:bewaren:weg", "CVE-1901-1"), ("cpe:bewaren:blijft", "CVE-1901-2")):
        db.execute("INSERT INTO cve_cache (cpe, status, cves, opgehaald_at) VALUES (%s, 'ok', "
                   "jsonb_build_array(jsonb_build_object('id', %s::text)), now() - interval '200 days')", (cpe, cve))
        db.execute("INSERT INTO epss_cache (cve_id, opgehaald_at) VALUES (%s, now() - interval '200 days')", (cve,))
    db.execute("INSERT INTO software_inventory (target_id, host, port, proto, cpe) "
               "VALUES (%s, '10.0.67.1', 80, 'tcp', 'cpe:bewaren:blijft')", (doel,))
    monkeypatch.setattr(config, "BEWAAR_LOGS_DAGEN", 90)
    bewaren.ruim_historiek()
    assert [r["cpe"] for r in db.query("SELECT cpe FROM cve_cache WHERE cpe LIKE 'cpe:bewaren%%'")] == ["cpe:bewaren:blijft"]
    assert [r["cve_id"] for r in db.query("SELECT cve_id FROM epss_cache WHERE cve_id LIKE 'CVE-1901-%%'")] == ["CVE-1901-2"]


def test_waarnemingen(doel, monkeypatch):
    oud, laatste = _run(doel, 300), _run(doel, 290)
    db.execute("INSERT INTO findings (id, target_id, host, title, status) VALUES ('F-bewaar', %s, '10.0.67.1', 'x', "
               "'Bevestigd')", (doel,))
    for r in (oud, laatste):
        db.execute("INSERT INTO run_waarnemingen (run_id, finding_id, severity) "
                   "SELECT %s, 'F-bewaar', (enum_range(NULL::severity_t))[1]", (r,))
    monkeypatch.setattr(config, "BEWAAR_VERGELIJK_DAGEN", 180)
    bewaren.ruim_historiek()
    assert [r["run_id"] for r in db.query("SELECT run_id FROM run_waarnemingen WHERE run_id = ANY(%s)",
                                          ([oud, laatste],))] == [laatste]
    assert _runs(doel) == {oud, laatste}       # de runs zelf blijven


def test_fout_in_een_groep(monkeypatch):
    for k in ("LOGS", "VERGELIJK", "RUNS"):
        monkeypatch.setattr(config, f"BEWAAR_{k}_DAGEN", 90)
    def stuk(_d):
        raise RuntimeError("db weg")
    monkeypatch.setattr(bewaren, "_ruim_logs", stuk)
    monkeypatch.setattr(bewaren, "_ruim_vergelijk", lambda d: {"run_diffs": 3})
    monkeypatch.setattr(bewaren, "_ruim_runs", lambda d: {"attack_runs": 0})
    assert bewaren.ruim_historiek() == {"run_diffs": 3}


@pytest.mark.parametrize("stuk", ["ruim_ruwe_output", "ruim_historiek"])
def test_bestanden_en_database_los_van_elkaar(monkeypatch, stuk):
    gedaan = []

    def ronde(naam):
        def f():
            gedaan.append(naam)
            if naam == stuk:
                raise PermissionError("kapot")
        return f
    monkeypatch.setattr(opruimen, "ruim_ruwe_output", ronde("ruim_ruwe_output"))
    monkeypatch.setattr(bewaren, "ruim_historiek", ronde("ruim_historiek"))

    class Stop:
        rondes = 0

        def is_set(self):
            return self.rondes >= 2

        def wait(self, _s):
            self.rondes += 1
    monkeypatch.setattr(opruimen, "_stop", Stop())
    opruimen._lus()
    ander = ({"ruim_ruwe_output", "ruim_historiek"} - {stuk}).pop()
    assert gedaan.count(ander) == 1 and gedaan.count(stuk) == 2      # only the failed one again
