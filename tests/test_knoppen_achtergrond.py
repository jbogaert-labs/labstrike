# =============================================================================
# tests/test_knoppen_achtergrond.py  -  Lange knopacties en de velden van een doel
# =============================================================================
# WAT:   (1) een lange actie blokkeert de browser niet, een korte geeft zoals vroeger
#        haar uitkomst; (2) redirects met een reden komen heel aan; (3) een bestaand doel
#        in of uit scope zetten zonder zijn andere velden te wissen; (4) de hertest van
#        een dubbel loopt op de hoofdbevinding.
# =============================================================================
import os
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from backend import achtergrond, db, hertest, main, runner, scheduler
from backend.config import config

metdb = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="zet ORCH_TEST_DB=1 + DB-env")


@pytest.fixture
def c(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(achtergrond, "WACHT_SEC", 0.2)
    return TestClient(main.app, follow_redirects=False)


@pytest.fixture
def los():
    """Houdt 'lang' werk vast tot het einde van de test."""
    e = threading.Event()
    yield e
    e.set()
    grens = time.time() + 5
    while achtergrond._lopend and time.time() < grens:
        time.sleep(0.01)
    assert not achtergrond._lopend


def _q(r):
    assert r.status_code == 303
    return {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}


def _tekst(q):
    return main._dashboard_melding(SimpleNamespace(query_params=q))["tekst"]


def test_start_gaat_naar_de_run_zodra_die_bestaat(c, monkeypatch, los):
    def lang(tid, eid):
        achtergrond.meld_run(41)
        los.wait(5)
        return {"run_id": 41}
    monkeypatch.setattr(achtergrond, "WACHT_SEC", 5)
    monkeypatch.setattr(runner, "run_by_ids", lang)
    t = time.monotonic()
    data = {"target_id": "4", "exploit_id": "EXP-x", "terug": "/targets/4"}
    assert c.post("/run", data=data).headers["location"] == "/runs/41"
    assert time.monotonic() - t < 3
    # Dezelfde knop nog eens: niets dubbel starten.
    q = _q(c.post("/run", data=data))
    assert q == {"run": "bezig"} and "loopt al" in _tekst(q)


@pytest.mark.parametrize("pad, module, functie, data, sleutel", [
    ("/run", runner, "run_by_ids", {"target_id": "4", "exploit_id": "EXP-x"}, "run"),
    ("/hertest", hertest, "hertest_target", {"target_id": "4"}, "hertest"),
    ("/findings/F-1/hertest", hertest, "hertest_finding", {}, "hertest_f"),
    ("/scheduler/run-now", scheduler, "run_cycle", {}, "cyclus")])
def test_lange_actie_blokkeert_de_browser_niet(c, monkeypatch, los, pad, module, functie, data, sleutel):
    keren = []
    monkeypatch.setattr(module, functie, lambda *a, **k: keren.append(1) or los.wait(5) or {})
    monkeypatch.setattr(scheduler, "killswitch_actief", lambda: False)
    monkeypatch.setattr(main, "_heeft_vlan250_doel", lambda d: True)
    monkeypatch.setattr(main.db, "query", lambda *a, **k: [])
    q = _q(c.post(pad, data=data))
    assert q[sleutel].split("|")[0] == "gestart" and "gestart" in _tekst(q)
    q = _q(c.post(pad, data=data))
    assert q[sleutel].split("|")[0] in ("bezig", "loopt al") and len(keren) == 1


def test_fout_in_de_actie_maakt_de_knop_weer_vrij(monkeypatch):
    def boem():
        raise ValueError("x")
    for _ in range(2):
        with pytest.raises(ValueError):
            achtergrond.start("t", boem)
    assert achtergrond.start("t", lambda: 7).uitkomst == 7


def test_ingelogde_gebruiker_blijft_bekend_op_de_thread():
    from backend import actielog
    token = actielog._actor.set("ui:iemand")
    try:
        assert achtergrond.start("t", actielog._actor.get).uitkomst == "ui:iemand"
    finally:
        actielog._actor.reset(token)


@pytest.mark.parametrize("reden", ["Proxmox https://x/api?a=1&b=2#deel 100% + meer", "geen é"])
def test_reden_komt_heel_door_de_redirect(reden):
    assert _q(SimpleNamespace(status_code=303, headers={"location": main._terug("/targets/4", f"fout={reden}")})) \
        == {"fout": reden}


# ------------------------------------------------------------ met database
@pytest.fixture
def doel():
    ip = "10.0.250.214"
    db.execute("DELETE FROM targets WHERE ip = %s", (ip,))
    db.execute("""INSERT INTO targets (ip, hostname, vlan, rol, in_scope, proxmox_node, vm_id, vm_type, doeltype)
                  VALUES (%s, 'web-1', 99, 'web', FALSE, 'node-1', 214, 'lxc', 'wegwerp')""", (ip,))
    tid = db.query("SELECT id FROM targets WHERE ip = %s", (ip,))[0]["id"]
    yield SimpleNamespace(ip=ip, id=tid, rij=lambda: db.query("SELECT * FROM targets WHERE id = %s", (tid,))[0])
    db.execute("DELETE FROM findings WHERE target_id = %s", (tid,))
    db.execute("DELETE FROM targets WHERE id = %s", (tid,))


@metdb
def test_opnieuw_toevoegen_wist_geen_velden(c, doel):
    oud = doel.rij()
    assert c.post("/targets", data={"ip": doel.ip, "in_scope": "true"}).status_code == 303
    nieuw = doel.rij()
    for veld in ("hostname", "vlan", "rol", "proxmox_node", "vm_id", "vm_type"):
        assert nieuw[veld] == oud[veld], veld
    # De veilige kant blijft het formulier volgen.
    assert nieuw["in_scope"] and nieuw["doeltype"] == "productie" and not nieuw["pentest_allowed"]
    c.post("/targets", data={"ip": doel.ip, "hostname": "web-2", "vlan": "12", "vm_id": "300", "vm_type": "qemu"})
    nieuw = doel.rij()
    assert (nieuw["hostname"], nieuw["vlan"], nieuw["vm_id"], nieuw["vm_type"]) == ("web-2", 12, 300, "qemu")
    assert not nieuw["in_scope"]


@metdb
def test_scope_schakelaar(c, doel, monkeypatch):
    pad = f"/targets/{doel.id}/in_scope"
    oud = doel.rij()
    pagina = c.get(f"/targets/{doel.id}").text
    assert f'action="{pad}"' in pagina
    terug = {"terug": f"/targets/{doel.id}"}
    q = _q(c.post(pad, data={"aan": "aan", **terug}))
    assert q == {"scope": "aan"} and "in scope" in _tekst(q)
    nieuw = doel.rij()
    assert nieuw["in_scope"] and {k: v for k, v in nieuw.items() if k != "in_scope"} == \
        {k: v for k, v in oud.items() if k != "in_scope"}
    assert _q(c.post(pad, data={"aan": "uit"})) == {"scope": "uit"} and not doel.rij()["in_scope"]
    # Nooit-aanraken en archief winnen: aanzetten weigert, uitzetten mag altijd.
    monkeypatch.setattr(main.scope, "in_nooit_aanraken", lambda ip: True)
    q = _q(c.post(pad, data={"aan": "aan"}))
    assert "nooit-aanraken" in _tekst(q) and not doel.rij()["in_scope"]
    monkeypatch.setattr(main.scope, "in_nooit_aanraken", lambda ip: False)
    db.execute("UPDATE targets SET gearchiveerd = TRUE WHERE id = %s", (doel.id,))
    assert "gearchiveerd" in _tekst(_q(c.post(pad, data={"aan": "aan"}))) and not doel.rij()["in_scope"]
    assert _q(c.post("/targets/999999999/in_scope", data={"aan": "aan"}))["scope"].startswith("fout:")


@metdb
def test_hertest_van_een_dubbel_loopt_op_de_hoofdbevinding(doel, monkeypatch):
    check = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' AND enabled LIMIT 1")[0]["id"]
    for fid, status, van in (("F-hoofd-t", "Bevestigd", None), ("F-dubbel-t", "Dubbel", "F-hoofd-t")):
        db.execute("""INSERT INTO findings (id, target_id, exploit_id, host, port, proto, title, severity, status, dubbel_van)
                      VALUES (%s, %s, %s, %s, 80, 'tcp', %s, 'LAAG', %s, %s)""",
                   (fid, doel.id, check, doel.ip, fid, status, van))
    monkeypatch.setattr(runner, "execute_run", lambda *a, **k: {
        "status": "geslaagd", "run_id": None, "finding_ids": ["F-hoofd-t"], "doel_bereikbaar": True})
    res = hertest.hertest_finding("F-dubbel-t", door="t")
    assert res["resultaat"] == "nog aanwezig" and res["finding_id"] == "F-hoofd-t"
    rijen = {r["id"]: r for r in db.query("SELECT id, hertest_resultaat FROM findings WHERE target_id = %s", (doel.id,))}
    assert rijen["F-hoofd-t"]["hertest_resultaat"] == "nog aanwezig" and rijen["F-dubbel-t"]["hertest_resultaat"] is None


@metdb
def test_geweigerde_run_geeft_zijn_nummer_terug(doel):
    check = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' AND enabled LIMIT 1")[0]["id"]
    res = runner.run_by_ids(doel.id, check)          # het doel is buiten scope
    assert res["status"] == "geblokkeerd" and res["run_id"]
    rij = db.query("SELECT status, command FROM attack_runs WHERE id = %s", (res["run_id"],))[0]
    assert rij["status"] == "geblokkeerd" and rij["command"] == res["reden"]


@pytest.mark.parametrize("terug", ["https://example.org/targets/4", "//example.org", "/targets/4/../x", "/targets/4\n",
                                   "/targets/", "/runs/4", ""])
def test_terug_gaat_enkel_naar_een_doel_of_het_dashboard(terug):
    assert main._terug(terug, "run=bezig") == "/?run=bezig"
    assert main._terug("/targets/4", "run=bezig") == "/targets/4?run=bezig"
