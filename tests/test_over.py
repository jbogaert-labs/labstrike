# =============================================================================
# tests/test_over.py  -  Plugin "Over & updates" + meertaligheid (i18n)
# =============================================================================
# WAT:   (1) i18n: beide vertaalbestanden volledig en met dezelfde {velden}, terugval
#            (taal -> standaard -> en -> sleutel), taal per gebruiker (cookie) en per
#            installatie (APP_TAAL), POST /taal zonder open redirect.
#        (2) over.py: semver-volgorde, versie/builddatum, beheer-modus (auto met en
#            zonder ClusterForge), CF-UI-adres zonder pad/geheim, URL-validatie, release-
#            keuze (drafts/pre-releases), release-check (ok, fout, cache), CF-stappen,
#            updateverzoek (atomisch, weigeringen) en status.json lezen.
#        (3) routes: pagina zonder/met ClusterForge (knop geblokkeerd + exacte stappen),
#            koffielink + tekst enkel als ingesteld, rechten, ongeldige URL, update-
#            knop, melding enkel bekende sleutels; met test-DB: instellingen bewaren.
# WAAROM: de eenklik-update wijzigt een live installatie, en de pagina toont links
#        die een beheerder invult: elke weigering en validatie moet echt werken.
# =============================================================================
import json
import os
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from backend import auth, db, i18n, main, over
from backend.config import config

_ECHTE_QUERY = db.query   # vóór de fixture hieronder db.query vervangt

db_nodig = pytest.mark.skipif(os.environ.get("ORCH_TEST_DB") != "1",
                              reason="zet ORCH_TEST_DB=1 + DB-env naar een wegwerp-DB")


@pytest.fixture(autouse=True)
def schoon(monkeypatch, tmp_path):
    over.vergeet_cache()
    monkeypatch.setattr(config, "APP_TAAL", "en")
    monkeypatch.setattr(config, "UPDATE_BEHEER", "auto")
    for k in ("CLUSTERFORGE_INVENTORY_URL", "CLUSTERFORGE_FINDINGS_URL", "CLUSTERFORGE_URL",
              "CLUSTERFORGE_UI_URL", "KOFFIE_URL", "SPONSOR_URL", "ORCH_APP_VERSIE", "ORCH_BUILD_DATUM"):
        monkeypatch.setattr(config, k, "")
    monkeypatch.setattr(config, "CLUSTERFORGE_ENABLED", False)
    monkeypatch.setattr(config, "UPDATE_DIR", str(tmp_path / "update"))
    # Zonder DB: geen instellingen in de tabel (omgeving geldt).
    monkeypatch.setattr(over.db, "query", lambda *a, **k: [])
    yield
    over.vergeet_cache()


def _github(monkeypatch, data, status=200):
    gezien = []

    def get(url, **kw):
        gezien.append((url, kw))
        return httpx.Response(status, json=data, request=httpx.Request("GET", url))
    monkeypatch.setattr(over.httpx, "get", get)
    return gezien


# --- 1. i18n ---------------------------------------------------------------------
def test_vertalingen_volledig_en_gelijk():
    talen = {t["code"] for t in i18n.talen()}
    assert {"en", "nl"} <= talen
    bron = json.loads((i18n.LOCALES / "en.json").read_text(encoding="utf-8"))
    for code in talen:
        assert i18n.ontbrekend(code) == [], code
        doel = json.loads((i18n.LOCALES / f"{code}.json").read_text(encoding="utf-8"))
        for k, v in bron.items():   # zelfde {velden}, anders valt invulling weg
            assert set(re.findall(r"{(\w+)}", v)) == set(re.findall(r"{(\w+)}", doel[k])), (code, k)


def test_terugval_en_invulling(monkeypatch):
    assert i18n.t("over.titel", "nl") == "Over & updates"
    assert i18n.t("over.titel", "xx") == "About & updates"          # onbekend -> standaard
    assert i18n.t("bestaat.niet", "nl") == "bestaat.niet"            # zichtbaar, geen fout
    assert i18n.t("over.nieuwer", "nl", tag="v2.0.0").endswith("v2.0.0")
    assert "{tag}" in i18n.t("over.nieuwer", "en")                   # geen waarden: ongemoeid
    assert i18n.t("over.nieuwer", "en", ander="x") .count("{tag}") == 1  # ontbrekend veld
    monkeypatch.setattr(config, "APP_TAAL", "nl")
    assert i18n.standaardtaal() == "nl" and i18n.t("over.titel") == "Over & updates"
    monkeypatch.setattr(config, "APP_TAAL", "../etc")
    assert i18n.standaardtaal() == "en"
    assert i18n.geldig("../en") is None and i18n.geldig("NL") == "nl"
    assert i18n.taal_van(object()) == "en"                           # geen cookies


def test_taalkeuze_cookie_en_geen_open_redirect(monkeypatch):
    c = TestClient(main.app)
    r = c.post("/taal", data={"taal": "nl", "terug": "//evil.example"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert "taal=nl" in r.headers.get("set-cookie", "")
    r = c.post("/taal", data={"taal": "../x", "terug": "/beheer/over"}, follow_redirects=False)
    assert r.headers["location"] == "/beheer/over" and "set-cookie" not in r.headers
    # PT-01: de pagina zelf lezen vraagt een login; hier login uit om de taal te zien.
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    c.cookies.set("taal", "nl")
    assert "Over &amp; updates" in c.get("/beheer/over").text
    c.cookies.set("taal", "en")
    assert "About &amp; updates" in c.get("/beheer/over").text


# --- 2. over.py ----------------------------------------------------------------
def test_semver_volgorde():
    assert over.semver("v1.2.3") == over.semver("1.2.3")
    assert over.semver("1.2.0-rc.1") < over.semver("1.2.0") < over.semver("1.10.0")
    assert over.semver("1.2.0-rc.2") < over.semver("1.2.0-rc.10")
    assert over.semver("1.2.0-alpha") > over.semver("1.2.0-1")
    for slecht in ("", "1.2", "v1.2.3; rm", "latest", "1.2.3+build"):
        assert over.semver(slecht) is None


def test_versie_info(monkeypatch, tmp_path):
    assert over.versie_info()["versie"] == over.basisversie()
    monkeypatch.setattr(config, "ORCH_APP_VERSIE", "v2.1.0")
    monkeypatch.setattr(config, "ORCH_BUILD_DATUM", "2026-12-13T10:00:00Z<script>")
    monkeypatch.setattr(config, "ORCH_VERSIE", "abc1234")
    i = over.versie_info()
    assert i == {"versie": "2.1.0", "commit": "abc1234", "builddatum": "2026-12-13T10:00:00Z"}
    monkeypatch.setattr(config, "ORCH_APP_VERSIE", "rommel")
    assert over.huidige_versie() == over.basisversie()
    monkeypatch.setattr(over, "VERSIEBESTAND", tmp_path / "geen")
    assert over.basisversie() == "0.0.0"
    (tmp_path / "V").write_text("geen-semver")
    monkeypatch.setattr(over, "VERSIEBESTAND", tmp_path / "V")
    assert over.basisversie() == "0.0.0"


def test_beheer_modus_en_cf_url(monkeypatch):
    assert over.beheer_modus() == "zelf" and over.cf_ui_url() == ""
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_URL",
                        "https://user:pw@cf.lan:8443/api/v1/pentest/nodes?x=1")
    # Webcheck 13-12 punt 3: een CF-koppeling alleen maakt het nog geen CF-beheer.
    assert over.beheer_modus() == "zelf"
    monkeypatch.setattr(config, "UPDATE_BEHEER", "clusterforge")
    assert over.beheer_modus() == "clusterforge"
    assert over.cf_ui_url() == "https://cf.lan:8443"                 # geen pad, geen geheim
    monkeypatch.setattr(config, "UPDATE_BEHEER", "zelf")
    assert over.beheer_modus() == "zelf"
    monkeypatch.setattr(config, "CLUSTERFORGE_UI_URL", "http://cf.thuis")
    assert over.cf_ui_url() == "http://cf.thuis"
    monkeypatch.setattr(config, "CLUSTERFORGE_UI_URL", "javascript:alert(1)")
    assert over.cf_ui_url() == ""


def test_veilige_url():
    assert over.veilige_url("https://buymeacoffee.com/alice") == "https://buymeacoffee.com/alice"
    for slecht in ("http://x.be", "javascript:alert(1)", "https://a:b@x.be", "https://x.be/\"",
                   "https:///pad", "https://x.be:99999", "https://x.be/" + "a" * 300, "", " "):
        assert over.veilige_url(slecht) is None, slecht
    assert over.veilige_url("http://x.be", http_ok=True)


def test_instelling_omgeving_en_tabel(monkeypatch):
    monkeypatch.setattr(config, "KOFFIE_URL", "https://koffie.example/j")
    assert over.koffie_url() == "https://koffie.example/j"
    monkeypatch.setattr(over.db, "query", lambda *a, **k: [{"waarde": ""}])
    assert over.koffie_url() == ""                                    # bewust uit in de UI
    monkeypatch.setattr(over.db, "query", lambda *a, **k: [{"waarde": "javascript:x"}])
    assert over.koffie_url() == ""

    def stuk(*a, **k):
        raise RuntimeError("db weg")
    monkeypatch.setattr(over.db, "query", stuk)
    assert over.koffie_url() == "https://koffie.example/j"            # DB weg: omgeving
    with pytest.raises(KeyError):
        over.instelling("geheim")
    with pytest.raises(over.InstellingFout):
        over.zet_instelling("geheim", "https://x.be", "t")
    with pytest.raises(over.InstellingFout):
        over.zet_instelling("koffie_url", "http://x.be", "t")


def test_kies_release():
    rel = [{"tag_name": "v1.3.0-rc.1", "prerelease": True},
           {"tag_name": "v1.2.0"}, {"tag_name": "v2.0.0", "draft": True},
           {"tag_name": "nightly"}, {"tag_name": "v1.10.0"}, "rommel"]
    assert over._kies_release(rel, False)["tag_name"] == "v1.10.0"
    rel.append({"tag_name": "v1.11.0-beta"})
    assert over._kies_release(rel, True)["tag_name"] == "v1.11.0-beta"
    assert over._kies_release({"tag_name": "v3.0.0"}, False)["tag_name"] == "v3.0.0"
    assert over._kies_release(None, False) is None


def test_release_check_ok_en_cache(monkeypatch):
    gezien = _github(monkeypatch, [{"tag_name": "v99.0.0", "body": "x" * 9000,
                                    "html_url": "https://github.com/o/r/releases/tag/v99.0.0",
                                    "published_at": "2026-12-13T09:00:00Z"}])
    r = over.release_check()
    assert r["ok"] and r["nieuwer"] and r["laatste"] == "v99.0.0"
    assert len(r["notes"]) <= over.MAX_NOTES + 2 and r["gepubliceerd"] == "2026-12-13"
    assert gezien[0][1]["headers"]["User-Agent"] == "pentest-orchestrator-updatecheck"
    over.release_check()
    assert len(gezien) == 1                                           # uit de cache
    over.release_check(forceer=True)
    assert len(gezien) == 2 and over.laatste_check()["laatste"] == "v99.0.0"


def test_release_check_fouten(monkeypatch):
    _github(monkeypatch, {"message": "rate limit"}, status=403)
    assert over.release_check(forceer=True) | {"gecontroleerd": ""} == {
        "ok": False, "fout": "http", "status": 403, "gecontroleerd": ""}
    _github(monkeypatch, [])
    r = over.release_check(forceer=True)
    assert r["ok"] and r["laatste"] == "" and not r["nieuwer"]
    _github(monkeypatch, [{"tag_name": "v0.0.1", "html_url": "javascript:x"}])
    r = over.release_check(forceer=True)
    assert not r["nieuwer"] and r["url"] == ""

    def weg(*a, **k):
        raise httpx.ConnectError("geen netwerk")
    monkeypatch.setattr(over.httpx, "get", weg)
    assert over.release_check(forceer=True)["fout"] == "verbinding"

    def kapot(url, **kw):
        return httpx.Response(200, content=b"<html>", request=httpx.Request("GET", url))
    monkeypatch.setattr(over.httpx, "get", kapot)
    assert over.release_check(forceer=True)["fout"] == "antwoord"
    monkeypatch.setattr(config, "UPDATE_RELEASES_URL", "http://onveilig")
    assert over.release_check(forceer=True)["fout"] == "geen_url"


def test_cf_stappen(monkeypatch):
    assert over.cf_stappen() == {"template": "pentesting", "tag": "", "branch": "main"}
    _github(monkeypatch, [{"tag_name": "v5.0.0"}])
    over.release_check()
    monkeypatch.setattr(config, "UPDATE_BRANCH", "release/1.x")
    monkeypatch.setattr(config, "CLUSTERFORGE_TEMPLATE", "<b>x")
    assert over.cf_stappen() == {"template": "pentesting", "tag": "v5.0.0", "branch": "release/1.x"}


def test_updateverzoek(monkeypatch, tmp_path):
    d = tmp_path / "update"
    with pytest.raises(over.UpdateFout, match="geen_map"):
        over.vraag_update_aan("v99.0.0", "t")
    d.mkdir()
    with pytest.raises(over.UpdateFout, match="reden.tag"):
        over.vraag_update_aan("v1; rm -rf", "t")
    with pytest.raises(over.UpdateFout, match="niet_nieuwer"):
        over.vraag_update_aan("v0.0.1", "t")
    v = over.vraag_update_aan("v99.0.0", "alice")
    data = json.loads((d / "verzoek.json").read_text())
    assert data["tag"] == "v99.0.0" and data["door"] == "alice" and v == data
    assert oct((d / "verzoek.json").stat().st_mode)[-3:] == "600"
    assert list(d.glob(".verzoek-*")) == []                           # geen tmp-rest
    st = over.update_status()
    assert st["wachtend"] == "v99.0.0" and st["wacht_te_lang"] is False and over.bezig(st)
    with pytest.raises(over.UpdateFout, match="bezig"):
        over.vraag_update_aan("v99.1.0", "t")
    os.utime(d / "verzoek.json", (1, 1))
    assert over.update_status()["wacht_te_lang"] is True
    monkeypatch.setattr(config, "UPDATE_BEHEER", "clusterforge")
    with pytest.raises(over.UpdateFout, match="clusterforge"):
        over.vraag_update_aan("v99.0.0", "t")


def test_update_status_leest_enkel_bekende_velden(tmp_path):
    d = tmp_path / "update"
    d.mkdir()
    assert over.update_status() == {} and not over.bezig()
    (d / "status.json").write_text(json.dumps({"fase": "bezig", "stap": "x" * 500, "geheim": "s"}))
    st = over.update_status()
    assert st == {"fase": "bezig", "stap": "x" * 200} and over.bezig(st)
    (d / "status.json").write_text("{kapot")
    assert over.update_status() == {}


# --- 3. routes -----------------------------------------------------------------
@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    monkeypatch.setattr(auth, "vergrendeld", lambda: False)
    return TestClient(main.app)


def test_pagina_zelf_met_update(client, monkeypatch, tmp_path):
    (tmp_path / "update").mkdir()
    _github(monkeypatch, [{"tag_name": "v99.0.0", "body": "<script>alert(1)</script> nieuw"}])
    r = client.post("/beheer/over/controleer", follow_redirects=True)
    assert r.status_code == 200 and "Releases checked." in r.text
    assert "&lt;script&gt;" in r.text and "<script>alert" not in r.text     # notes geëscapet
    assert "Update to v99.0.0" in r.text and 'action="/beheer/over/update"' in r.text
    assert "Managed by ClusterForge" not in r.text
    r = client.post("/beheer/over/update", data={"tag": "v99.0.0"}, follow_redirects=True)
    assert "Update requested" in r.text and "is waiting for the host updater" in r.text
    r = client.post("/beheer/over/update", data={"tag": "v99.0.0"}, follow_redirects=True)
    assert "already running" in r.text
    j = client.get("/api/over").json()
    assert j["beheer"] == "zelf" and j["bezig"] and j["update"]["wachtend"] == "v99.0.0"


def test_nu_controleren_vraagt_github_niet_bij_elke_klik(client, monkeypatch):
    """De knop mag ook van een alleen-lezen gebruiker; een reeks klikken mag de 60 aanvragen
    per uur van GitHub niet opmaken."""
    gezien = _github(monkeypatch, [{"tag_name": "v99.0.0"}])
    for _ in range(10):
        r = client.post("/beheer/over/controleer", follow_redirects=False)
        assert r.status_code == 303 and "gecontroleerd" in r.headers["location"]
    assert len(gezien) == 1 and over.laatste_check()["laatste"] == "v99.0.0"
    # Na MIN_NU_S kijkt de knop weer echt, ook al is het resultaat nog geen CACHE_S oud.
    _github(monkeypatch, [{"tag_name": "v99.1.0"}])
    over._cache["tijd"] -= over.MIN_NU_S + 1
    client.post("/beheer/over/controleer")
    assert over.laatste_check()["laatste"] == "v99.1.0"
    assert 3600 / over.MIN_NU_S < 60


def test_pagina_clusterforge_blokkeert_en_toont_stappen(client, monkeypatch):
    monkeypatch.setattr(config, "CLUSTERFORGE_INVENTORY_URL", "https://cf.lan/api/v1/pentest/nodes")
    monkeypatch.setattr(config, "UPDATE_BEHEER", "clusterforge")
    _github(monkeypatch, [{"tag_name": "v99.0.0"}])
    client.post("/beheer/over/controleer")
    client.cookies.set("taal", "nl")
    r = client.get("/beheer/over")
    assert "Niet via hier updaten: deze installatie wordt beheerd door ClusterForge" in r.text
    assert "<code>v99.0.0</code>" in r.text and "<code>main</code>" in r.text
    assert "Versie van pentesting" in r.text and "Toepassen" in r.text
    assert 'href="https://cf.lan"' in r.text
    assert 'action="/beheer/over/update"' not in r.text and "disabled" in r.text
    r = client.post("/beheer/over/update", data={"tag": "v99.0.0"}, follow_redirects=True)
    assert "beheerd door ClusterForge" in r.text


def test_koffielink_enkel_als_ingesteld(client, monkeypatch):
    r = client.get("/beheer/over")
    assert 'id="koffie"' not in r.text and 'id="sponsor"' not in r.text
    monkeypatch.setattr(config, "KOFFIE_URL", "https://buymeacoffee.com/alice")
    r = client.get("/beheer/over")
    assert 'href="https://buymeacoffee.com/alice"' in r.text and 'id="sponsor"' not in r.text
    # Vaste tekst van de beheerder (14-12), EN en NL.
    assert "buy me a coffee if you want to keep receiving updates, new features and projects" in r.text.lower()
    assert 'rel="noopener noreferrer"' in r.text and "window.open" not in r.text
    client.cookies.set("taal", "nl")
    assert "Koop me een koffie als je updates, nieuwe features en projecten wil blijven ontvangen" \
        in client.get("/beheer/over").text


def test_sponsor_en_koffieknop_standaard(client, monkeypatch):
    # beide knoppen standaard aanwezig met de vaste links.
    # Standaardwaarden in een apart proces (de klasse leest de omgeving bij import).
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if k not in ("KOFFIE_URL", "SPONSOR_URL")}
    uit = subprocess.run([sys.executable, "-c", "from backend.config import config as c; "
                          "print(c.KOFFIE_URL); print(c.SPONSOR_URL)"],
                         capture_output=True, text=True, env=env, check=True,
                         cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))).stdout.split()
    assert uit == ["https://buymeacoffee.com/jbogaertlabs", "https://github.com/sponsors/Jonasz1996"]
    monkeypatch.setattr(config, "KOFFIE_URL", "https://buymeacoffee.com/jbogaertlabs")
    monkeypatch.setattr(config, "SPONSOR_URL", "https://github.com/sponsors/Jonasz1996")
    r = client.get("/beheer/over")
    assert 'id="sponsor" href="https://github.com/sponsors/Jonasz1996"' in r.text
    assert "💖 Sponsor on GitHub" in r.text and "☕ Buy me a coffee" in r.text
    # Geen https = geen knop (veilige_url).
    monkeypatch.setattr(config, "SPONSOR_URL", "javascript:alert(1)")
    assert 'id="sponsor"' not in client.get("/beheer/over").text


def test_melding_enkel_bekende_sleutels(client):
    r = client.get("/beheer/over?m=<b>hack</b>")
    # De taalkiezer onthoudt het volledige adres (ge-escapet); een melding wordt het nooit.
    assert 'id="melding"' not in r.text and "<b>hack" not in r.text
    r = client.get("/beheer/over?m=over.melding.opgeslagen&ok=1")
    assert 'id="melding"' in r.text and "Saved." in r.text


def test_rechten(client, monkeypatch):
    monkeypatch.setattr(config, "AUTH_ENABLED", True)
    monkeypatch.setattr(auth, "mag_beheren_request", lambda r: False)
    import backend.over_web as ow
    assert not ow._mag_wijzigen(None)
    monkeypatch.setattr(config, "AUTH_ENABLED", False)
    assert ow._mag_wijzigen(None)


def test_routes_zonder_beheerrecht(client, monkeypatch):
    import backend.over_web as ow
    monkeypatch.setattr(ow, "_mag_wijzigen", lambda r: False)
    r = client.post("/beheer/over/update", data={"tag": "v99.0.0"}, follow_redirects=True)
    assert "Only an administrator" in r.text
    r = client.post("/beheer/over/instellingen", data={"koffie_url": "https://x.be"},
                    follow_redirects=True)
    assert "Only an administrator" in r.text
    assert "Links (administrator)" not in client.get("/beheer/over").text


def test_instellingen_ongeldig_en_schrijffout(client, monkeypatch, tmp_path):
    r = client.post("/beheer/over/instellingen", data={"koffie_url": "javascript:alert(1)"},
                    follow_redirects=True)
    assert "Invalid link" in r.text
    # Verzoek niet te schrijven (bv. schijf vol) -> nette melding, geen 500.
    (tmp_path / "update").mkdir()
    _github(monkeypatch, [{"tag_name": "v99.0.0"}])

    def vol(*a, **k):
        raise OSError("vol")
    monkeypatch.setattr(over.tempfile, "mkstemp", vol)
    r = client.post("/beheer/over/update", data={"tag": "v99.0.0"}, follow_redirects=True)
    assert "update folder is not available" in r.text


def test_status_fasen_op_pagina(client, tmp_path):
    d = tmp_path / "update"
    d.mkdir()
    for fase, tekst in (("klaar", "Updated from v1 to v2"), ("teruggezet", "rolled back to v1"),
                        ("rollback_mislukt", "manual action needed"), ("bezig", "Busy: back-up")):
        (d / "status.json").write_text(json.dumps({"fase": fase, "stap": "back-up", "van": "v1",
                                                   "naar": "v2", "backup": "b"}))
        assert tekst in client.get("/beheer/over").text, fase


def test_stap_van_de_updater_in_de_gekozen_taal(client, tmp_path):
    d = tmp_path / "update"
    d.mkdir()
    (d / "status.json").write_text(json.dumps({
        "fase": "mislukt", "stap": "het autonome venster (:45-:00) is open of begint bijna - niets gewijzigd"}))
    en, nl = {"cookie": "taal=en"}, {"cookie": "taal=nl"}
    zin = "the autonomous window (:45-:00) is open or about to start - nothing changed"
    assert "Update failed: " + zin in client.get("/beheer/over", headers=en).text
    assert client.get("/api/over/updatelog", headers=en).json()["stap"] == zin
    assert client.get("/api/over/updatelog", headers=nl).json()["stap"].startswith("het autonome venster")


def test_versie_en_taalkiezer_in_balk(client):
    r = client.get("/beheer/over")
    assert 'action="/taal"' in r.text and 'value="nl"' in r.text and 'href="/beheer/over"' in r.text


@db_nodig
def test_instellingen_bewaren_in_db(client, monkeypatch):
    monkeypatch.setattr(over.db, "query", _ECHTE_QUERY)
    r = client.post("/beheer/over/instellingen",
                    data={"koffie_url": "https://buymeacoffee.com/test", "docs_url": ""},
                    follow_redirects=True)
    assert "Saved." in r.text
    assert over.koffie_url() == "https://buymeacoffee.com/test" and over.docs_url() == ""
    rij = db.query("SELECT gewijzigd_door FROM app_instellingen WHERE sleutel='koffie_url'")[0]
    assert rij["gewijzigd_door"]
    over.zet_instelling("koffie_url", "", "t")
    over.zet_instelling("docs_url", config.DOCS_URL, "t")
    assert over.koffie_url() == ""


# --- vastgelopen en geannuleerde updates ----------------------------------------------
@pytest.mark.parametrize("minuten, fase, bezig", [(5, "bezig", True), (91, "vastgelopen", False), (None, "vastgelopen", False), (0, "bezig", True)])
def test_bezig_vervalt(tmp_path, monkeypatch, minuten, fase, bezig):
    from datetime import datetime, timedelta, timezone
    monkeypatch.setattr(over.config, "UPDATE_DIR", str(tmp_path))
    tijd = "" if minuten is None else (datetime.now(timezone.utc) - timedelta(minutes=minuten)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (tmp_path / "status.json").write_text(json.dumps({"fase": "bezig", "stap": "healthcheck", "tijd": tijd}))
    if minuten is None:
        os.utime(tmp_path / "status.json", (1, 1))
    assert over.update_status()["fase"] == fase and over.bezig() is bezig


def test_wachtend_verzoek_annuleren(tmp_path, monkeypatch):
    monkeypatch.setattr(over.config, "UPDATE_DIR", str(tmp_path))
    (tmp_path / "verzoek.json").write_text('{"tag": "v9.9.9"}')
    assert over.bezig() and over.annuleer_verzoek("t")
    assert not over.bezig() and not over.annuleer_verzoek("t")


def test_installatie_met_een_regel_zegt_hoe_je_bijwerkt(client, monkeypatch):
    """The one-line install has no update folder; the page names the install command instead."""
    from backend import main
    monkeypatch.setitem(main.TEMPLATES.env.globals, "editie_licht", lambda: True)
    t = client.get("/beheer/over").text
    assert "Run the install command again" in t
    assert "One click:" not in t and "update folder is not available" not in t


@pytest.mark.parametrize("taal,rol,verwacht", [("en", "lezen", "read-only"), ("nl", "beheer", "beheer")])
def test_ik_toont_de_rol_van_een_lokaal_account_in_de_taal(client, monkeypatch, taal, rol, verwacht):
    from backend import auth
    echt = auth.wie_ben_ik
    monkeypatch.setattr(auth, "wie_ben_ik", lambda r: {
        **echt(r), "stand": "aan", "via": "lokaal", "rol_lokaal": rol, "mag_beheren": rol == "beheer",
        "gebruiker": {"naam": "x", "gebruikersnaam": "x", "via": "lokaal", "rol": rol}})
    monkeypatch.setattr(config, "APP_TAAL", taal)
    t = client.get("/ik").text
    assert f"<code>{verwacht}</code>" in t
    assert "AUTH_BEHEER_GROUPS" not in t


def test_favicon_zonder_login(client):
    from backend import auth
    r = client.get("/favicon.ico", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/static/icoon.svg"
    assert "/favicon.ico" in auth.OPEN_PADEN
