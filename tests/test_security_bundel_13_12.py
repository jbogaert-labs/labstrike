# =============================================================================
# tests/test_security_bundel_13_12.py  -  Bugfixes uit de security-bundel van 13-12
# =============================================================================
# WAT:   (1) afgebroken run bleef 'bezig' tot een herstart -> opruimen bij STOP en bij
#            de volgende lichte-scanronde;
#        (2) web-pentest 'achter NPM': geen HTTPS = info, directe bereikbaarheid = middel;
#        (3) AI-sweep slaat bevindingen op nooit-aanraken-doelen over (geen herhaalde
#            waarschuwing, geen verdringing van echte bevindingen);
#        (4) dubbele sleutels in config.env: gemeld (enkel naam) en op te ruimen.
# WAAROM: Jonas' security-bundel na de lichte scan van 13-12; elk punt mag niet
#        stil terugkomen.
# =============================================================================
import os
import stat
import sys
import uuid
from pathlib import Path

import httpx
import pytest

from backend import ai, dbpentest, infrakern, lichtescans, main, webpentest
from backend.config import config

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import config_ontdubbel  # noqa: E402

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


# --- (2) achter NPM ------------------------------------------------------------
def _publiek(host):
    return ["10.0.250.60"]


def _run(achter_npm=False, app=None):
    def backend(req):
        return httpx.Response(200, html="<html></html>")
    c = webpentest.Client("http://10.0.250.60:8080", transport=httpx.MockTransport(backend),
                          oplosser=_publiek, slaap=lambda s: None)
    r = webpentest.Run(c, "10.0.250.60", "licht", app=app, achter_npm=achter_npm)
    webpentest.check_https(r)
    return {b["check"]: b for b in r.bevindingen}, r


def test_achter_npm_geen_hoog_maar_directe_bereikbaarheid():
    zonder, _ = _run()
    assert zonder["geen-https"]["ernst"] == "hoog"
    met, r = _run(achter_npm=True)
    assert "geen-https" not in met
    assert met["http-achter-npm"]["ernst"] == "info"
    assert met["backend-buiten-npm"]["ernst"] == "middel"
    assert any("achter NPM" in n for n in r.notities)
    # Ook via het manifest van de app.
    via_app, _ = _run(app={"achter_npm": True})
    assert "backend-buiten-npm" in via_app and "geen-https" not in via_app


def test_manifest_achter_npm_enkel_true(monkeypatch, tmp_path):
    from backend import eigenprojecten
    assert all(p["achter_npm"] is False for p in eigenprojecten.lijst())


def test_lichte_scan_geeft_achter_npm_door(monkeypatch):
    from backend import eigenprojecten
    monkeypatch.setattr(eigenprojecten, "lijst", lambda: [
        {"slug": "media", "web_url": "http://10.0.250.60:8080", "nooit_aanvallen": False,
         "achter_npm": True}])
    doel = lichtescans.doelen("web")[0]
    assert doel["achter_npm"] is True
    monkeypatch.setattr(lichtescans.db, "execute", lambda sql, p=(): {"id": 1})
    monkeypatch.setattr(lichtescans.db, "query", lambda sql, p=(): [])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.60"])
    monkeypatch.setattr(webpentest, "get_run", lambda rid: {"status": "klaar", "bevindingen": []})
    gezien = {}
    lichtescans.scan_doel("web", doel, trigger="cli", _web_start=lambda url, **kw: gezien.update(kw) or 5)
    assert gezien["achter_npm"] is True and gezien["profiel"] == "licht"


@db_nodig
def test_achter_npm_bewaard_bij_run(monkeypatch):
    from tests.test_webpentest import _start
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["example.org", "*.example.org"])
    monkeypatch.setattr(config, "WEBPENTEST_PAUZE_MS", 0)
    run_id = _start(achter_npm=True)
    from backend import db
    assert db.query("SELECT achter_npm FROM webpentest_runs WHERE id = %s", (run_id,))[0]["achter_npm"] is True


# --- (1) afgebroken run opruimen -------------------------------------------------
@db_nodig
@pytest.mark.parametrize("module, tabel, extra", [
    (webpentest, "webpentest_runs", ("basis_url, host, profiel, gestart_door, bevestigd_host",
                                     "'https://x.example.com', 'x.example.com', 'licht', 't', 'x.example.com'")),
    (infrakern, "infra_runs", ("module, doel_naam, profiel, gestart_door, bevestigd_naam",
                               "'docker', 'wees', 'licht', 't', 'wees'")),
])
def test_stop_ruimt_bezig_wezen_op(module, tabel, extra):
    from backend import db
    rid = db.execute(f"INSERT INTO {tabel} ({extra[0]}, status, aangemaakt_op) "
                     f"VALUES ({extra[1]}, 'bezig', now() - interval '1 hour') RETURNING id")["id"]
    # Ronde 2: een run met een recente hartslag (levend, bv. in de CLI) blijft staan.
    levend = db.execute(f"INSERT INTO {tabel} ({extra[0]}, status, aangemaakt_op, hartslag_op) "
                        f"VALUES ({extra[1]}, 'bezig', now() - interval '1 hour', now()) RETURNING id")["id"]
    module.stop_en_ruim_op(wacht=0.01)
    rij = db.query(f"SELECT status, fout FROM {tabel} WHERE id = %s", (rid,))[0]
    assert rij["status"] == "mislukt" and "onderbroken" in rij["fout"]
    assert db.query(f"SELECT status FROM {tabel} WHERE id = %s", (levend,))[0]["status"] == "bezig"
    db.execute(f"UPDATE {tabel} SET status = 'mislukt' WHERE id = %s", (levend,))


def test_stop_wacht_op_lopende_thread(monkeypatch):
    """Loopt er nog een run in dit proces, dan wacht STOP even en ruimt daarna op
    (ruim_wezen_op slaat zelf over zolang de lock vastzit)."""
    for module in (webpentest, infrakern, dbpentest):
        gevraagd, opgeruimd = [], []

        class Thread:
            def is_alive(self):
                return True

            def join(self, timeout=None):
                gevraagd.append(timeout)
        monkeypatch.setattr(module, "_thread", Thread())
        monkeypatch.setattr(module, "ruim_wezen_op", lambda *a, **k: opgeruimd.append(1))
        module.stop_en_ruim_op(wacht=2)
        assert gevraagd == [2] and opgeruimd == [1] and module._stop_run.is_set()
        module._stop_run.clear()


@db_nodig
def test_lichte_scanronde_ruimt_eigen_wezen_op(monkeypatch, tmp_path):
    from backend import db
    monkeypatch.setattr(lichtescans, "LOCKBESTAND", str(tmp_path / "l.lock"))
    sid = db.execute("INSERT INTO lichte_scans (soort, doel_sleutel, doel_naam, trigger) "
                     "VALUES ('docker', 'infra:999', 'wees', 'cli') RETURNING id")["id"]
    naam = "w-" + uuid.uuid4().hex[:6]
    van_ons = db.execute("INSERT INTO infra_runs (module, doel_naam, profiel, gestart_door, bevestigd_naam, status) "
                         "VALUES ('docker', %s, 'licht', 'cli:licht', %s, 'bezig') RETURNING id", (naam, naam))["id"]
    van_ui = db.execute("INSERT INTO infra_runs (module, doel_naam, profiel, gestart_door, bevestigd_naam, status) "
                        "VALUES ('docker', %s, 'licht', 'ui:jonas', %s, 'bezig') RETURNING id", (naam, naam))["id"]
    monkeypatch.setattr(lichtescans, "doelen", lambda s: [])
    lichtescans.ronde("cli")
    st = {r["id"]: r["status"] for r in db.query("SELECT id, status FROM infra_runs WHERE id IN (%s, %s)",
                                                  (van_ons, van_ui))}
    assert st == {van_ons: "mislukt", van_ui: "bezig"}     # een UI-run blijft onaangeroerd
    assert db.query("SELECT status FROM lichte_scans WHERE id = %s", (sid,))[0]["status"] == "mislukt"
    db.execute("UPDATE infra_runs SET status = 'mislukt' WHERE id = %s", (van_ui,))


def test_wezen_opruimen_niet_fataal(monkeypatch):
    monkeypatch.setattr(lichtescans.db, "execute", lambda *a, **k: 1 / 0)
    lichtescans._ruim_wezen_op()     # geen exception


# --- (3) AI-sweep slaat nooit-aanraken over -------------------------------------
def test_nooit_netten(monkeypatch):
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.42", "10.0.7.0/24", "geen-ip"])
    monkeypatch.setattr(config, "OLLAMA_URL", "http://10.0.10.151:11434")
    netten = ai._nooit_netten()
    assert {"10.0.10.42/32", "10.0.7.0/24", "10.0.10.151/32"} <= set(netten)
    assert all("geen" not in n for n in netten)


@db_nodig
def test_sweep_slaat_nooit_aanraken_over(monkeypatch):
    from backend import db
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.250.242"])
    tid_nooit = db.execute("INSERT INTO targets (ip, hostname) VALUES ('10.0.250.242', 'oud-nooit') "
                           "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id")["id"]
    tid_ok = db.execute("INSERT INTO targets (ip, hostname) VALUES ('10.0.250.243', 'gewoon') "
                        "ON CONFLICT (ip) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id")["id"]
    for fid, tid in (("F-sb-nooit", tid_nooit), ("F-sb-ok", tid_ok)):
        db.execute("INSERT INTO findings (id, target_id, host, title, severity) VALUES (%s, %s, '10.0.250.242', 't', 'LAAG') "
                   "ON CONFLICT (id) DO UPDATE SET ai_oordeel = 'nog-niet-beoordeeld'", (fid, tid))
    gezien = []
    monkeypatch.setattr(ai, "beschikbaar", lambda: True)
    monkeypatch.setattr(ai, "beoordeel_finding", lambda f: gezien.append(f["id"]) or {"ok": True})
    ai.beoordeel_onbeoordeeld(max_aantal=1000, handmatig=True)
    assert "F-sb-ok" in gezien and "F-sb-nooit" not in gezien


# --- (4) dubbele sleutels in config.env -----------------------------------------
REGELS = ["# kop\n", "SCHEDULER_ENABLED=false\n", "DB_PASSWORD=geheim123\n",
          "SCHEDULER_INCLUDE_DESTRUCTIVE=false\n", "SCHEDULER_ENABLED=true\n",
          "export SCHEDULER_INCLUDE_DESTRUCTIVE=false\n"]


def test_dubbels_en_ontdubbel():
    d = config_ontdubbel.dubbels(REGELS)
    assert d == {"SCHEDULER_ENABLED": [2, 5], "SCHEDULER_INCLUDE_DESTRUCTIVE": [4, 6]}
    uit = config_ontdubbel.ontdubbel(REGELS)
    assert uit[1].startswith("# DUBBEL") and uit[4] == "SCHEDULER_ENABLED=true\n"
    assert config_ontdubbel.dubbels(uit) == {}


def test_script_controle_en_schrijf(tmp_path, capsys):
    pad = tmp_path / "config.env"
    pad.write_text("".join(REGELS))
    assert config_ontdubbel.main([str(pad)]) == 1
    uit = capsys.readouterr().out
    assert "SCHEDULER_ENABLED" in uit and "geheim123" not in uit and "true" not in uit
    assert config_ontdubbel.main([str(pad), "--schrijf"]) == 0
    assert config_ontdubbel.main([str(pad)]) == 0
    backups = list(tmp_path.glob("config.env.bak-*"))
    assert len(backups) == 1 and stat.S_IMODE(backups[0].stat().st_mode) == 0o600
    assert config_ontdubbel.main([str(tmp_path / "bestaat-niet")]) == 2


def test_opstart_meldt_dubbels_zonder_waarde(tmp_path, caplog, monkeypatch):
    pad = tmp_path / "config.env"
    pad.write_text("".join(REGELS))
    assert main._dubbele_config_sleutels(str(pad)) == {"SCHEDULER_ENABLED": [2, 5],
                                                       "SCHEDULER_INCLUDE_DESTRUCTIVE": [4, 6]}
    assert main._dubbele_config_sleutels(str(tmp_path / "weg")) == {}
    monkeypatch.setattr(main, "_dubbele_config_sleutels", lambda: {"SCHEDULER_ENABLED": [2, 5]})
    import logging
    with caplog.at_level(logging.WARNING):
        main._meld_ongeldige_config()
    assert "SCHEDULER_ENABLED is set 2 times" in caplog.text and "geheim" not in caplog.text


# --- ronde 2 -----------------------------------------------------------------------
def test_hartslag_tikt_en_stopt(monkeypatch):
    from backend import hartslag
    tikken = []
    monkeypatch.setattr(hartslag.db, "execute", lambda sql, p=(): tikken.append((sql, p)))
    stop = hartslag.begin("infra_runs", 7, interval=0.01)
    import time
    time.sleep(0.08)
    stop()
    n = len(tikken)
    time.sleep(0.05)
    assert n >= 2 and len(tikken) == n and all(p == (7,) for _, p in tikken)
    with pytest.raises(ValueError):
        hartslag._tik("findings; DROP", 1)
    monkeypatch.setattr(hartslag.db, "execute", lambda *a: 1 / 0)
    hartslag._tik("infra_runs", 1)      # niet-fataal


def test_kern_registreert_modules_zelf(monkeypatch):
    monkeypatch.setattr(infrakern, "MODULES", {})
    assert infrakern.module("docker").slug == "docker"
    assert set(infrakern.MODULES) == {"segmentatie", "docker", "ssh", "proxmox", "authentik", "npm",
                                      "verkeer"}  # v0.10.0: Wireshark-module


def _ssh_run(antwoorden):
    from backend import infra_ssh

    class Net:
        timeout = 2

        def tcp_open(self, host, p, timeout=None):
            return p in antwoorden

        open_peers = []

        def verbind(self, host, p):
            import socket
            a, b = socket.socketpair()
            b.sendall(antwoorden.get(p, b""))
            self.open_peers.append(b)      # open houden: _vraag stuurt eerst nog een verzoek
            return a

        def banner(self, host, p, n=256):
            return antwoorden.get(p)
    r = infrakern.Run(infra_ssh.MODULE, Net(), {}, "licht")
    infra_ssh.check_poorten(r, "10.0.250.70")
    return {(b["check"], b["onderwerp"]): b for b in r.bevindingen}


def test_3389_enkel_rdp_na_bevestiging():
    rdp = bytes.fromhex("0300001306d00000123400020f080001000000")
    b = _ssh_run({3389: rdp, 5900: b"RFB 003.008\n"})
    assert ("dienst-gevaarlijk", "3389") in b and ("dienst-gevaarlijk", "5900") in b
    # Authentik-LDAP-outpost op 3389: geen TPKT-antwoord -> geen RDP-melding, enkel info.
    b = _ssh_run({3389: b"0\x84\x00\x00", 5900: b""})
    assert ("dienst-gevaarlijk", "3389") not in b and b[("dienst-onbekend", "3389")]["ernst"] == "info"
    assert ("dienst-onbekend", "5900") in b


def test_segment_leeg_beleid_is_info_met_voorstel():
    from backend import infra_segmentatie as seg
    zones = [{"naam": "beheer", "cidr": "10.0.250.0/28", "proefhosts": ["10.0.250.1"]},
             {"naam": "iot", "cidr": "10.0.250.16/28", "proefhosts": ["10.0.250.17"]},
             {"naam": "dmz", "cidr": "10.0.250.32/28", "proefhosts": ["10.0.250.33"]}]
    r = infrakern.Run(seg.MODULE, None, {"zones": zones, "beleid": [], "eigen_zone": "iot"}, "licht")
    seg.beoordeel(r, "iot", [{"zone": "beheer", "host": "10.0.250.1", "poort": 22, "open": True}])
    assert {b["ernst"] for b in r.bevindingen} == {"info"}
    assert any(b["check"] == "beleid-leeg" for b in r.bevindingen)
    voorstel = seg.standaardbeleid(zones, "iot")
    assert "beheer -> * : alles" in voorstel and "iot -> * : alles" in voorstel
    assert "dmz -> beheer : geen" in voorstel and "* -> dmz : 80,443" in voorstel
    assert any("Voorstel beleid" in n for n in r.notities)
    # Met beleid blijft het zoals het was (beheerpoort buiten beleid = hoog).
    r = infrakern.Run(seg.MODULE, None, {"zones": zones, "eigen_zone": "iot",
                                         "beleid": [{"van": "iot", "naar": "beheer", "poorten": "geen"}]}, "licht")
    seg.beoordeel(r, "iot", [{"zone": "beheer", "host": "10.0.250.1", "poort": 22, "open": True}])
    assert any(b["ernst"] == "hoog" for b in r.bevindingen)
