# =============================================================================
# tests/ui/test_gedrag.py  -  Trage verbinding, dubbele klik, lopende run (app.js)
# =============================================================================
# WAT:   (1) een dubbele klik verstuurt een formulier één keer, STOP blijft altijd werken;
#        (2) een doel wissen en een run afbreken vragen eerst om bevestiging;
#        (3) de pagina van een lopende run volgt mee en herlaadt als de run klaar is;
#        (4) valt de verbinding of de sessie weg, dan staat dat op het scherm.
# WAAROM: dit zit volledig in de browser; de gewone tests zien enkel de HTML.
# =============================================================================
import os
import re

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("ORCH_UI_TEST") != "1" or os.environ.get("ORCH_TEST_DB") != "1",
    reason="zet ORCH_UI_TEST=1 + ORCH_TEST_DB=1 (wegwerp-DB) + playwright",
)


@pytest.fixture
def lopende_run(basis):
    """Een web-pentest die volgens de database bezig is. Er wordt niets gestart."""
    from backend import db
    db.execute("INSERT INTO webpentest_runs (basis_url, host, bevestigd_host, profiel, status, gestart_door) "
               "VALUES ('https://ui-test.invalid', 'ui-test.invalid', 'ui-test.invalid', 'licht', 'bezig', 'ui-test')")
    rid = db.query("SELECT max(id) AS id FROM webpentest_runs WHERE gestart_door = 'ui-test'")[0]["id"]
    yield rid
    db.execute("DELETE FROM webpentest_runs WHERE gestart_door = 'ui-test'")


@pytest.fixture
def infra_doel(basis):
    from backend import db
    db.execute("INSERT INTO infra_doelen (module, naam, instellingen) VALUES ('docker', 'ui-test', '{}')")
    yield db.query("SELECT id FROM infra_doelen WHERE naam = 'ui-test'")[0]["id"]
    db.execute("DELETE FROM infra_doelen WHERE naam = 'ui-test'")


def _tel(pagina, patroon):
    """Houdt POST's naar dit adres tegen alsof de server niet antwoordt, en telt ze."""
    gezien = []
    pagina.route(re.compile(patroon), lambda route: gezien.append(route.request.url))
    return gezien


def _klik_herhaald(pagina, kiezer, keren):
    # In de pagina zelf, met tijd ertussen: Playwright wacht anders op het antwoord dat
    # nooit komt.
    pagina.evaluate("""([k, n]) => { const b = document.querySelector(k);
        for (let i = 0; i < n; i++) setTimeout(() => b.click(), 150 * i); }""", [kiezer, keren])
    pagina.wait_for_timeout(150 * keren + 300)


def test_dubbele_klik_verstuurt_een_keer(basis, pagina):
    pagina.goto(basis + "/opdrachten")
    gezien = _tel(pagina, r"/opdrachten$")
    pagina.fill('form[action="/opdrachten"] input[name="naam"]', "Dubbel")
    _klik_herhaald(pagina, 'form[action="/opdrachten"] button', 3)
    assert len(gezien) == 1


def test_stop_kan_altijd_opnieuw(basis, pagina):
    pagina.goto(basis + "/")
    pagina.on("dialog", lambda d: d.accept())
    gezien = _tel(pagina, r"/scheduler/stop$")
    _klik_herhaald(pagina, "button.stopbtn", 2)
    assert len(gezien) == 2


def test_doel_wissen_vraagt_bevestiging(basis, pagina, infra_doel):
    pagina.goto(basis + "/infra/docker")
    vragen = []
    pagina.on("dialog", lambda d: (vragen.append(d.message), d.dismiss()))
    pagina.click(f'form[action="/infra/doelen/{infra_doel}/verwijder"] button')
    pagina.wait_for_timeout(200)
    from backend import db
    assert len(vragen) == 1 and "ui-test" in vragen[0]
    assert db.query("SELECT 1 FROM infra_doelen WHERE id = %s", (infra_doel,))


def test_lopende_run_volgt_en_herlaadt(basis, pagina, lopende_run):
    from backend import db
    pagina.clock.install()
    pagina.goto(f"{basis}/webpentest/runs/{lopende_run}")
    assert "bezig" in pagina.inner_text("#bezig")
    db.execute("UPDATE webpentest_runs SET status = 'klaar', klaar_op = now() WHERE id = %s", (lopende_run,))
    with pagina.expect_navigation():
        pagina.clock.run_for(9000)
    assert pagina.locator("#bezig").count() == 0
    assert pagina.fouten == []


def test_verbinding_weg_en_terug(basis, pagina, lopende_run):
    pagina.clock.install()
    pagina.goto(f"{basis}/webpentest/runs/{lopende_run}")
    adres = re.compile(rf"/webpentest/runs/{lopende_run}$")
    pagina.route(adres, lambda r: r.abort())
    for _ in range(3):
        pagina.clock.run_for(16000)
        pagina.wait_for_timeout(100)
    pagina.wait_for_selector("#verbinding")
    assert "Geen verbinding" in pagina.inner_text("#verbinding")
    pagina.unroute(adres)
    pagina.clock.run_for(16000)
    pagina.wait_for_selector("#verbinding", state="detached")


def test_sessie_voorbij(basis, pagina, lopende_run):
    pagina.clock.install()
    pagina.goto(f"{basis}/webpentest/runs/{lopende_run}")
    keren = []

    def weiger(route):
        keren.append(1)
        route.fulfill(status=401, body="{}")
    pagina.route(re.compile(rf"/webpentest/runs/{lopende_run}$"), weiger)
    pagina.clock.run_for(9000)
    pagina.wait_for_selector("#verbinding a")
    assert "niet meer ingelogd" in pagina.inner_text("#verbinding")
    pagina.clock.run_for(60000)
    assert len(keren) == 1
