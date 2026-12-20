# =============================================================================
# tests/test_lichtescans.py  -  Autonome lichte scans + CLI (backend/lichtescans.py, scan.py)
# =============================================================================
# WAT:   (1) zonder DB: vensters (fail-closed), modulenamen, CLI-poorten (--licht
#            verplicht, geen zwaar), web-doelen uit het manifest (nooit_aanvallen eruit),
#            meldingsitems zonder IP, ronde stopt op kill-switch / venster;
#        (2) met test-DB: een echte infra-run via scan_doel (nagebootst netwerk), het
#            ritme (achterstallig), scope-weigering na een gewijzigde allowlist, de
#            ntfy-meldingen (nooit een IP) en 'overgeslagen' als de module bezig is.
# WAAROM: Jonas (13-12) laat de box zelf scannen zonder login; de harde regels
#        (enkel licht, scope-poort, AI-box, kill-switch) mogen nooit stil wegvallen.
# =============================================================================
import os
import socket
import uuid
from datetime import datetime, timezone

import pytest

from backend import infrakern as k
from backend import lichtescans as ls
from backend import meldproblemen
from backend import scan
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")

# Eigen adressen voor deze testfile (zie docs/testen.md: elk bestand eigen IP's).
ZONES = ("beheer 10.0.250.0/28 10.0.250.1\n"
         "iot 10.0.250.16/28 10.0.250.17\n")


@pytest.fixture(autouse=True)
def _cfg(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    monkeypatch.setattr(config, "SEGMENT_ALLOWLIST", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", [])
    monkeypatch.setattr(config, "INFRA_PAUZE_MS", 0)
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "LICHTE_SCANS_VENSTERS", "45-60")
    monkeypatch.setattr(config, "LICHTE_SCANS_MIN_REST_MIN", 5)
    monkeypatch.setattr(config, "LICHTE_SCANS_MODULES", list(ls.SOORTEN))
    monkeypatch.setattr(ls, "LOCKBESTAND", str(tmp_path / "licht.lock"))


def _om(minuut, seconde=0):
    return datetime(2026, 12, 13, 14, minuut, seconde, tzinfo=timezone.utc)


# --- 1. zonder DB -------------------------------------------------------------
def test_vensters_en_rest(monkeypatch):
    assert ls.vensters() == [(45, 60)]
    assert ls.rest_seconden(_om(44, 59)) == 0
    assert ls.rest_seconden(_om(45)) == 15 * 60
    assert ls.mag_nu_starten(_om(54)) and not ls.mag_nu_starten(_om(56))
    monkeypatch.setattr(config, "LICHTE_SCANS_VENSTERS", "15-20, 40-45")
    assert ls.vensters() == [(15, 20), (40, 45)] and ls.rest_seconden(_om(41)) == 4 * 60
    assert ls.rest_seconden(_om(50)) == 0
    # Fail-closed: onzin telt niet mee; niets geldig = nooit autonoom.
    for slecht in ("70-80", "50-45", "x", "45", "-5-10"):
        monkeypatch.setattr(config, "LICHTE_SCANS_VENSTERS", slecht)
        assert ls.vensters() == [] and ls.rest_seconden(_om(50)) == 0


def test_modulenamen():
    assert ls.normaliseer_soort("Segment") == "segmentatie" and ls.normaliseer_soort("web") == "web"
    with pytest.raises(ls.LichteScanFout, match="onbekende module"):
        ls.normaliseer_soort("sqlmap")
    # Het enige profiel dat deze code ooit start.
    assert ls.PROFIEL == "licht"


def test_cli_poorten(capsys):
    assert scan.main(["--module", "web"]) == 2 and "--licht" in capsys.readouterr().err
    assert scan.main(["--licht"]) == 2
    assert scan.main(["--licht", "--module", "bestaat-niet"]) == 2
    with pytest.raises(SystemExit):     # een zwaar profiel bestaat in de CLI niet
        scan.main(["--zwaar", "--module", "web"])


def test_web_doelen_uit_manifest(monkeypatch):
    from backend import eigenprojecten
    monkeypatch.setattr(eigenprojecten, "lijst", lambda: [
        {"slug": "vaultx", "web_url": "https://vault.example.com", "nooit_aanvallen": False},
        {"slug": "leeg", "web_url": "", "nooit_aanvallen": False},
        {"slug": "aiverslag", "web_url": "http://10.0.10.151", "nooit_aanvallen": True}])
    assert [d["naam"] for d in ls.doelen("web")] == ["vaultx"]


def test_web_scope_poort_weigert_ai_box(monkeypatch):
    """Ook als iemand de AI-box als web_url zet zonder nooit_aanvallen: de scope-poort
    van de webmodule weigert, scan_doel geeft 'geweigerd' en start niets."""
    gestart = []
    rijen = []
    monkeypatch.setattr(ls.db, "execute", lambda sql, p=(): rijen.append(sql) or {"id": 1})
    monkeypatch.setattr(ls.db, "query", lambda sql, p=(): [])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.10.0/24"])
    res = ls.scan_doel("web", {"sleutel": "web:x", "naam": "x", "url": "http://10.0.10.151/"},
                       trigger="auto", _web_start=lambda *a, **kw: gestart.append(1))
    assert res["status"] == "geweigerd" and not gestart


def test_item_zonder_ip():
    b = {"check": "segmentatie-lek", "titel": "Poort bereikbaar", "ernst": "hoog",
         "host": "10.0.250.1", "onderwerp": "10.0.250.1:22", "detail": "10.0.250.1"}
    it = ls._item("segmentatie", "thuis", b)
    assert "10.0." not in str(it) and it["prio"] == 4
    assert "10.0." not in ls._sleutel_bevinding("thuis", b)


def test_ronde_respecteert_killswitch_en_modules(monkeypatch):
    gescand = []
    monkeypatch.setattr(ls, "doelen", lambda s: [{"sleutel": f"{s}:1", "naam": "d"}])
    monkeypatch.setattr(ls, "achterstallig", lambda *a, **kw: True)
    monkeypatch.setattr(ls, "scan_doel", lambda s, d, **kw: gescand.append((s, kw)) or
                        {"status": "klaar", "bevindingen": [], "run_id": 1, "reden": "", "oordeel": None})
    monkeypatch.setattr(ls, "_meld", lambda *a: None)
    monkeypatch.setattr(ls.scheduler, "killswitch_actief", lambda: True)
    assert ls.ronde("cli") == [] and not gescand
    monkeypatch.setattr(ls.scheduler, "killswitch_actief", lambda: False)
    # Autonoom: enkel modules uit LICHTE_SCANS_MODULES, en enkel binnen het venster.
    monkeypatch.setattr(config, "LICHTE_SCANS_MODULES", ["segment", "web"])
    monkeypatch.setattr(ls, "mag_nu_starten", lambda nu=None: True)
    monkeypatch.setattr(ls, "rest_seconden", lambda nu=None: 600)
    res = ls.ronde("auto")
    assert [r["soort"] for r in res] == ["web", "segmentatie"]
    assert all(kw["max_sec"] == 600 and kw["trigger"] == "auto" for _, kw in gescand)
    gescand.clear()
    monkeypatch.setattr(ls, "mag_nu_starten", lambda nu=None: False)
    assert ls.ronde("auto") == [] and not gescand
    # CLI negeert het venster.
    assert len(ls.ronde("cli", soorten=["docker"])) == 1


def test_een_ronde_tegelijk(monkeypatch):
    monkeypatch.setattr(ls, "doelen", lambda s: [])
    assert ls.scheduler._cyclus_slot.acquire(blocking=False)
    try:
        with pytest.raises(ls.LichteScanFout, match="er loopt al"):
            ls.ronde("cli")
    finally:
        ls.scheduler._cyclus_slot.release()
    assert ls.ronde("cli") == []


# --- 2. met test-DB ----------------------------------------------------------
class NepNet(k.Net):
    """Geen echt verkeer: poort 22 op de proefhost van 'beheer' staat 'open'."""

    def __init__(self, **kw):
        super().__init__(config.SEGMENT_ALLOWLIST, **kw)

    def _socket(self, host, poort, timeout):
        if (host, poort) != ("10.0.250.1", 22):
            raise ConnectionRefusedError()
        a, b = socket.socketpair()
        b.close()
        return a


@pytest.fixture
def nepnet(monkeypatch):
    echte = k.start
    monkeypatch.setattr(k, "start", lambda *a, **kw: echte(*a, net=NepNet(), **kw))


@pytest.fixture
def meldingen(monkeypatch):
    verstuurd = []
    monkeypatch.setattr(meldproblemen, "_stuur",
                        lambda titel, tekst, prio, pid, *a, **kw: verstuurd.append((pid, titel, tekst, prio)) or "")
    return verstuurd


@db_nodig
def test_infra_scan_ritme_en_melding(nepnet, meldingen):
    naam = "licht-" + uuid.uuid4().hex[:8]
    # Met beleid: sinds 13-12 (ronde 2) is een leeg beleid enkel INFO (geen melding).
    did = k.bewaar_doel("segmentatie", naam, {"zones": ZONES, "beleid": "iot -> beheer : geen",
                                              "eigen_zone": "iot"})
    res = ls.ronde("cli", soorten=["segment"], doel_naam=naam)
    assert len(res) == 1 and res[0]["status"] == "klaar" and res[0]["bevindingen"]
    run = k.get_run(res[0]["run_id"])
    assert run["profiel"] == "licht" and run["gestart_door"] == "cli:licht" and run["doel_id"] == did
    doel = {"sleutel": f"infra:{did}", "naam": naam, "id": did}
    assert not ls.achterstallig("segmentatie", doel)          # ritme: net gescand
    assert ls.ronde("cli", soorten=["segment"], doel_naam=naam, alleen_achterstallig=True) == []
    # Melding: probleem per module, nooit een IP.
    pids = [m[0] for m in meldingen]
    assert "pentest-licht-segmentatie" in pids
    assert all("10.0." not in m[1] + m[2] for m in meldingen)
    assert any(naam in m[2] for m in meldingen if m[0] == "pentest-licht-segmentatie")
    # Allowlist verandert -> zelfde doel nu buiten scope -> geweigerd + mislukt-melding.
    meldingen.clear()
    config.SEGMENT_ALLOWLIST = ["10.0.251.0/24"]
    try:
        res = ls.ronde("cli", soorten=["segment"], doel_naam=naam, alleen_achterstallig=False)
    finally:
        config.SEGMENT_ALLOWLIST = ["10.0.250.0/24"]
    assert res[0]["status"] == "geweigerd" and res[0]["run_id"] is None
    assert [m[0] for m in meldingen] == [ls.PROBLEEM_MISLUKT]
    assert "10.0." not in meldingen[0][1] + meldingen[0][2]
    assert not ls.achterstallig("segmentatie", doel)          # herprobeer pas na 24 u
    st = {s["soort"]: s for s in ls.status()}
    assert st["segmentatie"]["doelen"] >= 1 and st["segmentatie"]["laatste"]
    k.verwijder_doel(did)


@db_nodig
def test_overgeslagen_als_module_bezig(nepnet):
    naam = "licht-" + uuid.uuid4().hex[:8]
    did = k.bewaar_doel("segmentatie", naam, {"zones": ZONES, "beleid": "", "eigen_zone": "iot"})
    assert k._lock.acquire(blocking=False)
    try:
        res = ls.ronde("cli", soorten=["segment"], doel_naam=naam)
    finally:
        k._lock.release()
    assert res[0]["status"] == "overgeslagen"
    # Overgeslagen telt niet als poging: het doel blijft achterstallig.
    assert ls.achterstallig("segmentatie", {"sleutel": f"infra:{did}", "naam": naam, "id": did})
    k.verwijder_doel(did)


@db_nodig
def test_cli_status_en_run(nepnet, capsys):
    naam = "licht-" + uuid.uuid4().hex[:8]
    did = k.bewaar_doel("segmentatie", naam, {"zones": ZONES, "beleid": "", "eigen_zone": "iot"})
    assert scan.main(["--licht", "--module", "segment", "--doel", naam]) == 0
    uit = capsys.readouterr().out
    assert f"segmentatie/{naam}: klaar" in uit
    assert scan.main(["--status"]) == 0 and "segmentatie:" in capsys.readouterr().out
    k.verwijder_doel(did)


def test_web_scan_licht_en_timer(monkeypatch):
    """Web: de URL gaat door de web-scope-poort, de start krijgt ENKEL profiel licht,
    de bevestiging is de host die de poort teruggaf, en de venster-timer stopt de
    module als de scan te lang duurt."""
    monkeypatch.setattr(ls.db, "execute", lambda sql, p=(): {"id": 7})
    monkeypatch.setattr(ls.db, "query", lambda sql, p=(): [])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.40"])
    gestopt, kw_gezien = [], {}
    monkeypatch.setattr(ls.webpentest, "stop", lambda: gestopt.append(1))
    monkeypatch.setattr(ls.webpentest, "get_run", lambda rid: {
        "status": "klaar", "bevindingen": [{"check": "hsts", "titel": "HSTS ontbreekt", "ernst": "middel",
                                            "pad": "/"}], "oordeel": {"cijfer": "B"}})

    def start(url, **kw):
        kw_gezien.update(kw, url=url)
        import time
        time.sleep(1.3)      # langer dan max_sec=1 -> timer vuurt
        return 42
    res = ls.scan_doel("web", {"sleutel": "web:app", "naam": "app", "url": "http://10.0.250.40/"},
                       trigger="auto", max_sec=1, _web_start=start)
    assert res["status"] == "klaar" and res["run_id"] == 42 and gestopt
    assert kw_gezien["profiel"] == "licht" and kw_gezien["zwaar_bevestigd"] is False
    assert kw_gezien["bevestig_host"] == "10.0.250.40" and kw_gezien["door"] == ls.DOOR_AUTO


def test_scan_doel_vangt_crash_en_bezig(monkeypatch):
    monkeypatch.setattr(ls.db, "execute", lambda sql, p=(): {"id": 8})
    monkeypatch.setattr(ls.db, "query", lambda sql, p=(): [])
    res = ls.scan_doel("docker", {"sleutel": "infra:1", "naam": "d", "id": 1}, trigger="cli",
                       _infra_start=lambda *a, **kw: 1 / 0)
    assert res["status"] == "mislukt" and "ZeroDivisionError" in res["reden"]
    res = ls.scan_doel("docker", {"sleutel": "infra:1", "naam": "d", "id": 1}, trigger="cli",
                       _infra_start=lambda *a, **kw: (_ for _ in ()).throw(k.InfraError("er loopt al een infra-run")))
    assert res["status"] == "overgeslagen"
    # Een andere run van de module in de DB (bv. UI of CLI in een ander proces) -> overslaan.
    monkeypatch.setattr(ls.db, "query", lambda sql, p=(): [{"?column?": 1}])
    assert ls.scan_doel("docker", {"sleutel": "infra:1", "naam": "d", "id": 1},
                        trigger="cli")["status"] == "overgeslagen"
    with pytest.raises(ls.LichteScanFout):
        ls.ronde("handmatig")


def test_lus_start_stop(monkeypatch):
    rondes = []
    monkeypatch.setattr(config, "SCHEDULER_POLL_SECONDS", 0.01)
    monkeypatch.setattr(ls, "mag_nu_starten", lambda nu=None: True)
    monkeypatch.setattr(ls.scheduler, "killswitch_actief", lambda: False)

    def ronde(trigger):
        rondes.append(trigger)
        if len(rondes) == 1:
            raise ls.LichteScanFout("aanvalscyclus bezig")
        if len(rondes) == 2:
            raise RuntimeError("kapot")
        ls.stop()
        return []
    monkeypatch.setattr(ls, "ronde", ronde)
    ls.start()                       # uit (conftest) -> geen thread
    assert not (ls._thread and ls._thread.is_alive())
    monkeypatch.setattr(config, "LICHTE_SCANS_ENABLED", True)
    ls.start()
    ls._thread.join(timeout=5)
    assert rondes == ["auto", "auto", "auto"] and not ls._thread.is_alive()
    assert ls.instellingen()["vensters"] == [":45-:00"]
