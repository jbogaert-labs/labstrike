# =============================================================================
# tests/test_pool_live_tijdzone.py  -  Verbindingen, pdf-proces, statusblok, tijdzone, CLI
# =============================================================================
# WAT:   (1) db.connect() hergebruikt verbindingen, rolt terug bij een fout, blijft werken
#            na een verbroken verbinding en loopt niet vast bij een volle voorraad;
#        (2) de pdf wordt in een eigen proces gemaakt, zonder geheimen in zijn omgeving;
#        (3) afgesloten bevindingen staan als tabelregel in het rapport;
#        (4) GET /live geeft enkel het statusblok; de pagina ververst zichzelf niet meer;
#        (5) grote antwoorden worden gecomprimeerd;
#        (6) de tijdzone: instelling, bestaande installatie, TZ, UTC;
#        (7) Engelse opdrachten op de regel, met de Nederlandse als alias, en de QR-code.
# =============================================================================
import io
import os
import subprocess
import uuid
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from backend import certpin, db, lokale_accounts as la, pdfmaker, rapport, tijdzone
from backend.config import config
from tests.test_rapport import NU, OPDRACHT, _bev, _gegevens

met_db = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1", reason="test-DB nodig")


# ---------------------------------------------------------------- (1) verbindingen
def _pid(c):
    return c.execute("SELECT pg_backend_pid() AS p").fetchone()["p"]


@met_db
def test_verbinding_wordt_hergebruikt_en_teruggerold():
    db.sluit_pools()
    with db.connect() as c:
        eerste = _pid(c)
    with db.connect() as c:
        assert _pid(c) == eerste
    with pytest.raises(ZeroDivisionError):
        with db.connect() as c:
            c.execute("CREATE TABLE pool_proef (a int)")
            1 / 0
    assert db.query("SELECT to_regclass('pool_proef') AS t")[0]["t"] is None


@met_db
def test_verbroken_verbinding_wordt_vervangen():
    db.sluit_pools()
    with db.connect() as c:
        oud = _pid(c)
    with db.connect() as a:      # houdt de oude bezet; de tweede verbreekt haar
        with db.connect() as b:
            assert _pid(a) == oud
            b.execute("SELECT pg_terminate_backend(%s)", (oud,))
            a.close()
    assert db.query("SELECT 1 AS n") == [{"n": 1}]


@met_db
def test_volle_voorraad_loopt_niet_vast(monkeypatch):
    monkeypatch.setattr(db, "POOL_MAX", 1)
    monkeypatch.setattr(db, "POOL_WACHT_S", 0.2)
    db.sluit_pools()
    try:
        with db.connect() as c:
            assert db.query("SELECT 1 AS n") == [{"n": 1}] and _pid(c)
    finally:
        db.sluit_pools()


def test_database_plat_geeft_de_echte_fout_en_wacht_niet_telkens(monkeypatch):
    import time

    import psycopg
    monkeypatch.setattr(type(config), "dsn", lambda *_a: "host=127.0.0.1 port=1 dbname=x connect_timeout=2")
    monkeypatch.setattr(db, "POOL_WACHT_S", 0.3)
    monkeypatch.setitem(db._storing_tot, "t", 0.0)
    with pytest.raises(psycopg.OperationalError, match="port 1|refused"):
        db.query("SELECT 1")
    begin = time.monotonic()
    for _ in range(5):
        with pytest.raises(psycopg.OperationalError):
            db.query("SELECT 1")
    assert time.monotonic() - begin < 0.3
    db.sluit_pools()


@met_db
def test_index_voor_de_laatste_run():
    assert db.query("SELECT 1 FROM pg_indexes WHERE indexname = 'idx_runs_target_exploit_tijd'")


# ---------------------------------------------------------------- (2) pdf in een eigen proces
def test_pdf_proces(monkeypatch):
    gezien = {}

    def nep(cmd, **kw):
        gezien.update(kw, cmd=cmd)
        return subprocess.CompletedProcess(cmd, 0, b"%PDF-1.7", b"")
    monkeypatch.setenv("DB_PASSWORD", "geheim")
    monkeypatch.setattr(pdfmaker.subprocess, "run", nep)
    assert pdfmaker.maak("<p>é</p>").startswith(b"%PDF")
    assert gezien["cmd"][1:] == ["-m", "backend.pdfmaker"] and gezien["timeout"] == pdfmaker.MAX_SEC
    assert "DB_PASSWORD" not in gezien["env"] and "PATH" in gezien["env"]


@pytest.mark.parametrize("code,fout,soort", [
    (pdfmaker.GEEN_MOTOR, b"cannot load library", pdfmaker.GeenMotor),
    (1, b"Traceback\nValueError: x", pdfmaker.PdfFout), (-9, b"", pdfmaker.PdfFout), (0, b"", pdfmaker.PdfFout)])
def test_pdf_proces_fouten(monkeypatch, code, fout, soort):
    monkeypatch.setattr(pdfmaker.subprocess, "run",
                        lambda cmd, **k: subprocess.CompletedProcess(cmd, code, b"", fout))
    with pytest.raises(soort):
        pdfmaker.maak("x")
    with pytest.raises(rapport.RapportFout):
        rapport.render_pdf("x")


def test_pdf_proces_tijdslimiet(monkeypatch):
    def traag(cmd, **k):
        raise subprocess.TimeoutExpired(cmd, k["timeout"])
    monkeypatch.setattr(pdfmaker.subprocess, "run", traag)
    with pytest.raises(pdfmaker.PdfFout, match="langer dan"):
        pdfmaker.maak("x")


def test_pdfmaker_opdrachtregel(monkeypatch):
    class In:
        buffer = io.BytesIO("<p>hallo</p>".encode())

    class Uit:
        buffer = io.BytesIO()
    monkeypatch.setattr(pdfmaker.sys, "stdin", In)
    monkeypatch.setattr(pdfmaker.sys, "stdout", Uit)
    monkeypatch.setattr(pdfmaker, "render", lambda h: b"%PDF" + h.encode())
    assert pdfmaker.main() == 0 and Uit.buffer.getvalue() == b"%PDF<p>hallo</p>"

    def stuk(_h):
        raise pdfmaker.GeenMotor("weg")
    monkeypatch.setattr(pdfmaker, "render", stuk)
    assert pdfmaker.main() == pdfmaker.GEEN_MOTOR


def test_render_in_dit_proces(monkeypatch):
    pytest.importorskip("weasyprint")
    assert pdfmaker.render("<p>x</p>").startswith(b"%PDF")
    monkeypatch.setitem(pdfmaker.sys.modules, "weasyprint", None)
    with pytest.raises(pdfmaker.GeenMotor):
        pdfmaker.render("<p>x</p>")


# ---------------------------------------------------------------- (3) rapport
def test_afgesloten_bevinding_als_tabelregel():
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([
        _bev(id="F-open"), _bev(id="F-dicht", status_txt="Opgelost"),
        _bev(id="F-risico", status_txt="Geaccepteerd risico")]), "en", NU)
    html = rapport.render_html(ctx)
    assert html.count('<div class="bevinding">') == 2       # open en aanvaard risico
    tabel = html.split("Closed findings", 1)[1].split("</table>", 1)[0]
    assert "F-dicht" in tabel and "F-open" not in tabel and "F-risico" not in tabel
    ctx = rapport.bouw_context(OPDRACHT, _gegevens([_bev()]), "nl", NU)
    assert "Afgesloten bevindingen" not in rapport.render_html(ctx)


def test_weergave_gebruikt_de_lichte_ketencontrole(monkeypatch):
    from backend import actielog
    v = {"ok": True, "laatste_id": 1, "laatste_hash": "a" * 64}
    monkeypatch.setattr(actielog, "recent", lambda *a, **k: [])
    monkeypatch.setattr(actielog, "keten_voor_pagina", lambda: {**v, "laatste_id": 2})
    monkeypatch.setattr(actielog, "verifieer_keten", lambda: v)
    assert rapport._logboek_anker(1, volledig=False)["kop_id"] == 2
    assert rapport._logboek_anker(1)["kop_id"] == 1


# ---------------------------------------------------------------- (4) + (5) web
@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    return TestClient(app)


@met_db
def test_statusblok(client):
    tid = db.execute("INSERT INTO targets (ip) VALUES ('10.0.231.7') ON CONFLICT (ip) DO UPDATE SET vlan = NULL RETURNING id")["id"]
    ex = db.query("SELECT id FROM exploit_catalog WHERE destructiveness = 'read-only' LIMIT 1")[0]["id"]
    rid = db.execute("INSERT INTO attack_runs (target_id, exploit_id, status, started_at) "
                     "VALUES (%s, %s, 'bezig', now()) RETURNING id", (tid, ex))["id"]
    try:
        r = client.get(f"/live?doel={tid}")
        assert r.headers["x-live-stempel"] == str(rid) and f"/runs/{rid}" in r.text and "<html" not in r.text
        pagina = client.get(f"/targets/{tid}").text
        kop = pagina.split("</head>")[0]
        assert '<noscript><meta http-equiv="refresh"' in kop and kop.count('http-equiv="refresh"') == 1
        assert f'data-stempel="{rid}" data-actief="1"' in pagina
        db.execute("UPDATE attack_runs SET status = 'mislukt', finished_at = now() WHERE id = %s", (rid,))
        r = client.get(f"/live?doel={tid}")
        assert r.headers["x-live-stempel"] == "" and "live-blok" not in r.text
        assert 'http-equiv="refresh"' not in client.get(f"/targets/{tid}").text
    finally:
        db.execute("DELETE FROM attack_runs WHERE id = %s", (rid,))
        db.execute("DELETE FROM targets WHERE id = %s", (tid,))


@met_db
def test_gzip(client):
    assert client.get("/", headers={"Accept-Encoding": "gzip"}).headers["content-encoding"] == "gzip"
    assert "content-encoding" not in client.get("/", headers={"Accept-Encoding": "identity"}).headers


def test_proxmox_test_zonder_token(client, monkeypatch, tmp_path):
    from backend import proxmox
    monkeypatch.setattr(config, "PROXMOX_TOKEN_SECRET_FILE", str(tmp_path / "weg"))

    def stuk():
        raise proxmox.ProxmoxError("geen token")
    monkeypatch.setattr(proxmox, "test_connection", stuk)
    r = client.get("/proxmox/test", headers={"Accept": "text/html", "Accept-Language": "en"}, cookies={"taal": "en"})
    assert "Proxmox is not set up yet" in r.text and "{" not in r.text.split("<body")[-1]
    assert client.get("/proxmox/test").json() == {"ok": False, "fout": "geen token"}
    (tmp_path / "weg").write_text("x")
    monkeypatch.setattr(config, "PROXMOX_HOST", "pve.example")
    r = client.get("/proxmox/test", headers={"Accept": "text/html"}, cookies={"taal": "en"})
    assert "No connection to Proxmox" in r.text


# ---------------------------------------------------------------- (6) tijdzone
@pytest.fixture
def zone(monkeypatch):
    def zet(instelling="", bewaard="", tz=""):
        tijdzone._vast.clear()
        tijdzone._fout["tot"] = 0.0
        monkeypatch.setattr(config, "TIMEZONE", instelling)
        monkeypatch.setenv("TZ", tz)
        monkeypatch.setattr(tijdzone, "_bewaard", bewaard if callable(bewaard) else lambda: bewaard)
        return tijdzone.naam()
    yield zet
    tijdzone._vast.clear()
    tijdzone._fout["tot"] = 0.0


def test_volgorde_van_de_tijdzone(zone):
    assert zone("Asia/Tokyo", "Europe/Brussels", "Europe/Paris") == "Asia/Tokyo"
    assert zone("", "Europe/Brussels", "Europe/Paris") == "Europe/Brussels"     # bestaande installatie
    assert zone("", "", "Europe/Paris") == "Europe/Paris"
    assert zone("", "", "") == "UTC"
    assert zone("Mars/Olympus", "", "../etc/passwd") == "UTC"


def test_tijdzone_zonder_database(zone):
    keren = []

    def stuk():
        keren.append(1)
        raise OSError("plat")
    assert zone("", stuk, "") == "Europe/Brussels"
    assert tijdzone.naam() == "Europe/Brussels" and len(keren) == 1     # niet bij elke tijd opnieuw
    tijdzone._fout["tot"] = 0.0
    tijdzone._bewaard = lambda: ""
    assert tijdzone.naam() == "UTC"


def test_zone_rekent_als_zoneinfo(zone):
    zone("Europe/Brussels")
    echt = ZoneInfo("Europe/Brussels")
    for uur in (0, 1, 2):            # de nacht van de wintertijd: 02:30 bestaat twee keer
        t = datetime(2026, 10, 25, uur, 30, tzinfo=timezone.utc)
        a, b = t.astimezone(tijdzone.ZONE), t.astimezone(echt)
        assert (a.replace(tzinfo=None), a.fold, a.utcoffset(), a.tzname(), a.dst()) == \
               (b.replace(tzinfo=None), b.fold, b.utcoffset(), b.tzname(), b.dst())
        assert a.astimezone(timezone.utc) == t
    assert "Brussels" in repr(tijdzone.ZONE)


@met_db
def test_bestaande_installatie_houdt_brussel():
    from tests.test_schema_idempotent import _draai
    db.execute("DELETE FROM app_instellingen WHERE sleutel = 'tijdzone'")
    db.execute("INSERT INTO targets (ip) VALUES ('10.0.231.8') ON CONFLICT DO NOTHING")
    try:
        _draai(db, "db/schema.sql")
        assert tijdzone._bewaard() == "Europe/Brussels"
        db.execute("UPDATE app_instellingen SET waarde = '' WHERE sleutel = 'tijdzone'")
        _draai(db, "db/schema.sql")
        assert tijdzone._bewaard() == ""                 # één keer beslist, daarna blijft het
    finally:
        db.execute("DELETE FROM targets WHERE host(ip) = '10.0.231.8'")


# ---------------------------------------------------------------- (7) opdrachten op de regel
@met_db
def test_engelse_opdrachten_en_qr(monkeypatch, capsys):
    class Scherm(io.StringIO):
        encoding = "utf-8"

        def isatty(self):
            return True
    naam = "q" + uuid.uuid4().hex[:10]
    monkeypatch.setattr(config, "APP_TAAL", "en")
    monkeypatch.setattr(la, "_lees_wachtwoord", lambda: "Een-lang-wachtwoord-123")
    try:
        scherm = Scherm()
        with monkeypatch.context() as m:
            m.setattr(la.sys, "stdout", scherm)
            assert la.hoofd(["create", naam, "--role", "read"]) == 0
        uit = scherm.getvalue()
        assert "(role read)" in uit and "QR code" in uit and "█" in uit
        assert db.query("SELECT rol FROM lokale_gebruikers WHERE naam = %s", (naam,))[0]["rol"] == "lezen"
        for opdracht in ("disable", "uitschakelen", "enable", "inschakelen", "unlock", "mfa-reset", "unlink"):
            assert la.hoofd([opdracht, naam]) == 0
        uit = capsys.readouterr().out
        assert "otpauth://" in uit and "█" not in uit    # geen scherm: geen plaatje
        assert la.hoofd(["token-create", naam]) == 0 and la.hoofd(["list"]) == 0
    finally:
        db.execute("DELETE FROM lokale_gebruikers WHERE naam = %s", (naam,))


@met_db
def test_certpin_opdrachten(monkeypatch, capsys):
    monkeypatch.setattr(config, "APP_TAAL", "en")
    db.execute("INSERT INTO cert_vastgelegd (adres, vingerafdruk) VALUES ('10.0.231.9:443', 'ab') ON CONFLICT DO NOTHING")
    assert certpin.main(["list"]) == 0 and "10.0.231.9:443" in capsys.readouterr().out
    assert certpin.main(["forget", "10.0.231.9:443"]) == 0 and "forgotten" in capsys.readouterr().out
    assert certpin.main(["vergeet", "10.0.231.9:443"]) == 1
