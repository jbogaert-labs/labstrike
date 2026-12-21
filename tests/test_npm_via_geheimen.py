# =============================================================================
# tests/test_npm_via_geheimen.py  -  Blok 3 van 'dieper scannen' (13-12)
# =============================================================================
# WAT:   (1) geheimkluis: auditgeheimen versleuteld (AES-GCM), gebonden aan het doel,
#            oude klare-tekstbestanden worden versleuteld herschreven, een eigen
#            sleutel in config/ neemt over (oude automatische sleutel blijft leesbaar),
#            een kapotte sleutel = fail-closed, nooit de waarde in het log;
#        (2) web-pentest 'via NPM': verbinden met het NPM-IP met de hostnaam als
#            Host/SNI, enkel als dat IP een eigen LAN-VIP is;
#        (3) hostnamen uit de laatste NPM-controle verschijnen op /webpentest, enkel
#            als ze door de web-scope gaan.
# WAAROM: Jonas: read-only accounts "versleuteld bewaren, nooit loggen, alleen laatste
#        4 tekens tonen", en web-tests via hostnaam/SNI uit de NPM-proxyhosts.
# =============================================================================
import json
import logging
import os
import stat

import httpx
import pytest

from backend import dbpentest, geheimkluis, infrakern, scanner, webpentest
from backend.config import config

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")
GEHEIM = "pve-auditor@pve!lezen=0b6f2c1e-1234-5678-9abc-def0aabbccdd"


@pytest.fixture
def kluis(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(config, "GEHEIM_SLEUTEL_FILE", str(tmp_path / "config" / "geheim_sleutel"))
    monkeypatch.setattr(geheimkluis, "_sleutel_cache", None)
    monkeypatch.setattr(geheimkluis, "_gewaarschuwd", False)
    return tmp_path


# --- (1) geheimkluis -------------------------------------------------------------------
def test_infra_geheim_versleuteld_en_hint(kluis, caplog):
    caplog.set_level(logging.INFO, logger="orchestrator")
    infrakern.zet_geheim(7, GEHEIM)
    pad = os.path.join(infrakern._geheimmap(), "doel-7")
    inhoud = open(pad).read()
    assert inhoud.startswith("v1:") and GEHEIM not in inhoud and "ccdd" not in inhoud
    assert stat.S_IMODE(os.stat(pad).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(infrakern._geheimmap()).st_mode) == 0o700
    assert infrakern.lees_geheim(7) == GEHEIM and infrakern.geheim_hint(7) == "••••ccdd"
    # Automatische sleutel: apart van de geheimen, 600, met één waarschuwing.
    auto = kluis / "results" / "sleutel" / "geheim_sleutel"
    assert stat.S_IMODE(os.stat(auto).st_mode) == 0o600
    assert caplog.text.count("verplaats hem naar config/geheim_sleutel") == 1
    assert GEHEIM not in caplog.text


def test_geheim_gebonden_aan_doel(kluis, caplog):
    infrakern.zet_geheim(7, GEHEIM)
    mapje = infrakern._geheimmap()
    os.replace(os.path.join(mapje, "doel-7"), os.path.join(mapje, "doel-8"))
    assert infrakern.lees_geheim(8) is None           # ander doel = niet te ontsleutelen
    assert "onbruikbaar" in caplog.text and GEHEIM not in caplog.text


def test_klare_tekst_wordt_versleuteld_herschreven(kluis):
    mapje = infrakern._geheimmap()
    os.makedirs(mapje)
    with open(os.path.join(mapje, "doel-3"), "w") as fh:
        fh.write(GEHEIM)
    assert infrakern.lees_geheim(3) == GEHEIM
    assert open(os.path.join(mapje, "doel-3")).read().startswith("v1:")
    assert infrakern.lees_geheim(3) == GEHEIM


def test_eigen_sleutel_neemt_over_en_oude_blijft_leesbaar(kluis):
    infrakern.zet_geheim(5, GEHEIM)                   # met de automatische sleutel
    eigen = kluis / "config" / "geheim_sleutel"
    eigen.parent.mkdir()
    eigen.write_text(os.urandom(32).hex())
    geheimkluis._sleutel_cache = None
    assert infrakern.lees_geheim(5) == GEHEIM          # gelezen met de oude sleutel ...
    # ... en meteen herschreven met de eigen sleutel: zonder de oude nog leesbaar.
    os.remove(kluis / "results" / "sleutel" / "geheim_sleutel")
    geheimkluis._sleutel_cache = None
    assert infrakern.lees_geheim(5) == GEHEIM


def test_sleutel_base64_en_kapotte_sleutel_faalt_dicht(kluis):
    import base64
    eigen = kluis / "config" / "geheim_sleutel"
    eigen.parent.mkdir()
    eigen.write_text(base64.b64encode(os.urandom(32)).decode())
    infrakern.zet_geheim(1, GEHEIM)
    assert infrakern.lees_geheim(1) == GEHEIM
    for kapot in ("te-kort", "", "\xff\xfe"):
        eigen.write_bytes(kapot.encode("latin-1"))
        geheimkluis._sleutel_cache = None
        with pytest.raises(infrakern.InfraError, match="geen 32-byte sleutel"):
            infrakern.zet_geheim(1, GEHEIM)
        assert infrakern.lees_geheim(1) is None        # nooit stil een nieuwe sleutel


def test_ontsleutel_randen(kluis):
    with pytest.raises(geheimkluis.GeheimFout, match="geen versleuteld"):
        geheimkluis.ontsleutel("klaar", "x")
    with pytest.raises(geheimkluis.GeheimFout, match="beschadigd"):
        geheimkluis.ontsleutel("v1:!!!", "x")
    assert geheimkluis.hint(None) == "" and geheimkluis.hint("kort") == "•••• (kort)"
    assert geheimkluis.lees(str(kluis / "nergens"), "x", "c") is None
    os.makedirs(kluis / "leeg")
    open(kluis / "leeg" / "x", "w").close()
    assert geheimkluis.lees(str(kluis / "leeg"), "x", "c") is None


def test_migratie_herschrijven_faalt_niet_fataal(kluis, monkeypatch, caplog):
    mapje = kluis / "m"
    os.makedirs(mapje)
    (mapje / "x").write_text("klare-tekst-waarde")

    def stuk(*a, **k):
        raise OSError("schijf vol")
    monkeypatch.setattr(geheimkluis, "schrijf", stuk)
    assert geheimkluis.lees(str(mapje), "x", "c") == "klare-tekst-waarde"
    assert "niet versleuteld herschreven: OSError" in caplog.text


def test_dbpentest_wachtwoord_versleuteld(kluis):
    dbpentest.zet_wachtwoord(4, "audit-wachtwoord-9876")
    inhoud = open(os.path.join(dbpentest._geheimmap(), "doel-4")).read()
    assert inhoud.startswith("v1:") and "9876" not in inhoud
    assert dbpentest.lees_wachtwoord(4) == "audit-wachtwoord-9876"
    assert dbpentest.wachtwoord_hint(4) == "••••9876"
    # Infra-context en db-context zijn verschillend: kruiselings kopiëren lukt niet.
    os.makedirs(infrakern._geheimmap(), exist_ok=True)
    os.replace(os.path.join(dbpentest._geheimmap(), "doel-4"), os.path.join(infrakern._geheimmap(), "doel-4"))
    assert infrakern.lees_geheim(4) is None
    eigen = kluis / "config" / "geheim_sleutel"
    eigen.parent.mkdir()
    eigen.write_text("kapot")
    geheimkluis._sleutel_cache = None
    with pytest.raises(dbpentest.DbPentestError, match="32-byte"):
        dbpentest.zet_wachtwoord(4, "audit-wachtwoord-9876")


# --- (2) via NPM ------------------------------------------------------------------------
@pytest.fixture
def scope(monkeypatch):
    monkeypatch.setattr(config, "WEBPENTEST_ALLOWLIST", ["*.example.com"])
    monkeypatch.setattr(config, "WEBPENTEST_LAN_VIPS", ["10.0.250.0/24"])
    monkeypatch.setattr(config, "WEBPENTEST_PAUZE_MS", 0)


def test_client_via_stuurt_naar_npm_met_host_en_sni(scope):
    gezien = []

    def backend(req):
        gezien.append((str(req.url), req.headers["host"], req.extensions.get("sni_hostname")))
        if req.url.path == "/oud":
            return httpx.Response(302, headers={"location": "https://ander.example.com/x"})
        return httpx.Response(200, html="<html></html>")
    c = webpentest.Client("https://media.example.com", transport=httpx.MockTransport(backend),
                          oplosser=lambda h: ["104.21.1.1"], slaap=lambda s: None, via="10.0.250.40")
    a = c.get("/login")
    assert a.status == 200 and a.url == "https://media.example.com/login"
    assert gezien[0] == ("https://10.0.250.40/login", "media.example.com", "media.example.com")
    # Een redirect naar een andere (toegelaten) host gaat NIET via het NPM-IP, maar
    # (PT-11) naar het adres dat de scope-poort voor die host controleerde.
    c.get("/oud")
    assert gezien[-1][0] == "https://104.21.1.1/x" and gezien[-1][1] == "ander.example.com"
    assert gezien[-1][2] == "ander.example.com"
    # Met poort en http: Host met poort, geen SNI.
    c2 = webpentest.Client("http://media.example.com:8080", transport=httpx.MockTransport(backend),
                           oplosser=lambda h: ["104.21.1.1"], slaap=lambda s: None, via="fd00::5")
    assert c2._via("http://media.example.com:8080/a", {}) == (
        "http://[fd00::5]:8080/a", {"Host": "media.example.com:8080"}, {})
    assert webpentest.Client("https://media.example.com")._via("https://media.example.com/", {"X": "1"}) == (
        "https://media.example.com/", {"X": "1"}, {})


def test_check_tls_via_gebruikt_adres(scope):
    gevraagd = []

    def tls(host, poort, adres=None):
        gevraagd.append((host, poort, adres))
        return {"fout": "nep"}
    c = webpentest.Client("https://media.example.com", via="10.0.250.40")
    r = webpentest.Run(c, "media.example.com", "licht", tls=tls)
    webpentest.check_tls(r)
    assert gevraagd == [("media.example.com", 443, "10.0.250.40")]


def test_tls_info_verbindt_met_adres_en_sni(monkeypatch):
    verbonden = []

    def verbind(adres, timeout=None):
        verbonden.append(adres)
        raise ConnectionRefusedError()
    monkeypatch.setattr(webpentest.socket, "create_connection", verbind)
    assert "geen TLS-verbinding" in webpentest.tls_info("media.example.com", 443, adres="10.0.250.40")["fout"]
    assert verbonden == [("10.0.250.40", 443)]


@pytest.mark.parametrize("via, fout", [("npm.example.com", "IP van NPM"), ("10.0.10.151", "via buiten scope"),
                                      ("10.20.30.99", "via buiten scope")])
def test_start_via_poort(scope, monkeypatch, via, fout):
    monkeypatch.setattr(config, "SCOPE_NEVER_TOUCH", ["10.0.10.151"])
    monkeypatch.setattr(webpentest.db, "execute", lambda *a, **k: (_ for _ in ()).throw(AssertionError("geen DB")))
    with pytest.raises(webpentest.WebPentestError, match=fout):
        webpentest.start("https://media.example.com", app="", profiel="licht", door="t",
                         bevestig_host="media.example.com", eigen_server=True, zwaar_bevestigd=False,
                         oplosser=lambda h: ["104.21.1.1"], via=via)


def test_nuclei_via_en_diep_zap_overgeslagen(scope, monkeypatch):
    argv = scanner.cmd_nuclei("https://media.example.com:8443", 60, via="10.0.250.40")
    assert argv[argv.index("-u") + 1] == "https://10.0.250.40:8443"
    assert argv[argv.index("-sni") + 1] == "media.example.com"
    assert "Host: media.example.com:8443" in argv
    monkeypatch.setattr(config, "DIEP_TOOLS", ["nmap", "zap"])
    gedraaid = []
    monkeypatch.setattr(scanner, "voer_uit", lambda c, argv, **k: gedraaid.append(argv) or (0, ""))
    c = webpentest.Client("https://media.example.com", oplosser=lambda h: ["104.21.1.1"], via="10.0.250.40")
    r = webpentest.Run(c, "media.example.com", "diep")
    webpentest.check_diep(r)
    # nmap op het NPM-IP (eigen VIP), ook al wijst de naam naar Cloudflare; ZAP niet.
    assert [a[2] for a in gedraaid] == ["nmap"] and gedraaid[0][-1] == "10.0.250.40"
    assert any("ZAP overgeslagen" in n for n in r.notities)


# --- (3) NPM-hostnamen + DB ----------------------------------------------------------------
@db_nodig
def test_npm_hostnamen_en_via_opgeslagen(scope, monkeypatch):
    from backend import db
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    doel = db.execute("""INSERT INTO infra_doelen (module, naam, instellingen)
                         VALUES ('npm', 'npm-via-test', '{"host": "10.0.250.40"}')
                         ON CONFLICT (module, naam) DO UPDATE SET naam = EXCLUDED.naam RETURNING id""")["id"]
    vreemd = db.execute("""INSERT INTO infra_doelen (module, naam, instellingen)
                           VALUES ('npm', 'npm-vreemd', '{"host": "10.20.30.99"}')
                           ON CONFLICT (module, naam) DO UPDATE SET naam = EXCLUDED.naam RETURNING id""")["id"]
    tabel = {"tabel": {"rijen": [["media.example.com", "TLSv1.3", "80", "301"], ["andere.org", "", "", ""],
                                 ["Media.example.com.", "", "", ""], [""], []]}}
    for did, via in ((doel, "10.0.250.40"), (vreemd, "10.20.30.99")):
        db.execute("""INSERT INTO infra_runs (module, doel_id, doel_naam, instellingen, profiel, status,
                                              bevestigd_naam, waarnemingen)
                      VALUES ('npm', %s, 'x', %s::jsonb, 'licht', 'klaar', 'x', %s::jsonb) RETURNING id""",
                   (did, json.dumps({"host": via}), json.dumps(tabel)))
    hosts = webpentest.npm_hostnamen()
    assert {"host": "media.example.com", "via": "10.0.250.40"} in hosts
    assert all(h["via"] != "10.20.30.99" and h["host"] != "andere.org" for h in hosts)
    c = TestClient(app, follow_redirects=False)
    assert "Hostnamen uit NPM" in c.get("/webpentest").text or "Host names from NPM" in c.get("/webpentest").text

    def backend(req):
        return httpx.Response(200, html="<html></html>")
    run_id = webpentest.start("https://media.example.com", app="", profiel="licht", door="t",
                              bevestig_host="media.example.com", eigen_server=True, zwaar_bevestigd=False,
                              transport=httpx.MockTransport(backend), oplosser=lambda h: ["104.21.1.1"],
                              tls=lambda h, p, adres=None: {"fout": "nep"}, synchroon=True,
                              via="10.0.250.40")
    run = webpentest.get_run(run_id)
    assert run["via"] == "10.0.250.40" and "(via 10.0.250.40)" in webpentest.rapport_markdown(run)
    assert "via <code>10.0.250.40</code>" in c.get(f"/webpentest/runs/{run_id}").text


def test_npm_hostnamen_db_fout(monkeypatch):
    monkeypatch.setattr(webpentest.db, "query", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("weg")))
    assert webpentest.npm_hostnamen() == []
