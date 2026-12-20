# =============================================================================
# tests/ui/test_rooktest.py  -  UI-rooktest in een echte browser (backlog B10)
# =============================================================================
# WAT:   start de orchestrator (uvicorn) in de STANDAARD login-stand (auto, zonder
#        Authentik-config = vergrendeld) en klikt met Playwright/Chromium door:
#        dashboard zonder JS-/CSP-fouten, elke tab toont zijn eigen paneel, de
#        vergrendelde stand weigert een wijziging, STOP werkt wél (met bevestiging),
#        en /runs + een doelpagina laden zonder fouten.
# WAAROM: de unit-tests zien enkel HTML. Een kapotte app.js (tabs, bevestigingen)
#        of een CSP die een script blokkeert merk je pas in een browser, en dan is
#        de STOP-knop net het ding dat moet werken.
# VEILIG: geen aanvallen, geen netwerk buiten localhost; scheduler, AI-sweep,
#        CF-sync en weekoverzicht staan uit. De kill-switch die de test aanzet,
#        wordt na afloop weer vrijgegeven (enkel in de wegwerp-test-DB).
# DRAAIEN: ORCH_UI_TEST=1 + ORCH_TEST_DB=1 + DB-env, en 'pip install playwright'
#        met een Chromium ('playwright install chromium' of PW_CHROMIUM=pad).
# =============================================================================
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("ORCH_UI_TEST") != "1" or os.environ.get("ORCH_TEST_DB") != "1",
    reason="zet ORCH_UI_TEST=1 + ORCH_TEST_DB=1 (wegwerp-DB) + playwright",
)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _vrije_poort() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def basis():
    poort = _vrije_poort()
    env = dict(os.environ)
    # Standaardstand: AUTH_ENABLED niet gezet = 'auto'; zonder OIDC-config vergrendeld.
    for k in ("AUTH_ENABLED", "AUTH_OIDC_ISSUER", "AUTH_OIDC_CLIENT_ID", "AUTH_PROXY_IPS"):
        env.pop(k, None)
    # V3: met een actief lokaal account is het dashboard niet vergrendeld maar vraagt
    # het een login. Deze rooktest test de vergrendelde stand, dus: lokale accounts uit
    # (andere tests in dezelfde wegwerp-DB maken er aan).
    from backend import db
    db.execute("UPDATE lokale_gebruikers SET uitgeschakeld = TRUE")
    env.update(SCHEDULER_ENABLED="false", AI_SWEEP_INTERVAL_MIN="0", CF_SYNC_INTERVAL_MIN="0",
               WEEKOVERZICHT_ENABLED="false", CVE_ENRICH_ENABLED="false", RESULTS_BEWAAR_DAGEN="0",
               # Meertaligheid (13-12): de app staat standaard op Engels; deze rooktest
               # controleert de Nederlandse teksten (zie ook conftest.py).
               APP_TAAL="nl")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app",
                             "--host", "127.0.0.1", "--port", str(poort)],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{poort}"
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(url + "/health", timeout=1)
                break
            except urllib.error.HTTPError:
                break          # 503 = draait, maar iets 'ongezond' (bv. threads uit): goed genoeg
            except Exception:
                time.sleep(0.5)
        else:
            pytest.fail("orchestrator start niet")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        # Kill-switch terug uit in de test-DB, zodat andere tests niet stilvallen.
        from backend import scheduler
        scheduler.set_killswitch(False, door="ui-rooktest")


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        pad = os.environ.get("PW_CHROMIUM")
        b = p.chromium.launch(executable_path=pad) if pad else p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def pagina(browser):
    """Nieuwe pagina die elke console-fout en elke JS-fout verzamelt. Een CSP-
    overtreding verschijnt als console-fout ('Refused to execute ...')."""
    ctx = browser.new_context()
    p = ctx.new_page()
    p.fouten = []
    # 'Failed to load resource' zegt niet WELKE; die vangen we via 'response' met URL.
    p.on("console", lambda m: m.type == "error" and not m.text.startswith("Failed to load resource")
         and p.fouten.append(m.text))
    p.on("pageerror", lambda e: p.fouten.append(str(e)))
    # favicon.ico: de browser vraagt die zelf op; geen fout van onze pagina's.
    p.on("response", lambda r: r.status >= 400 and not r.url.endswith("/favicon.ico")
         and p.fouten.append(f"HTTP {r.status} {r.url}"))
    yield p
    ctx.close()


def test_dashboard_vergrendeld_zonder_fouten(basis, pagina):
    r = pagina.goto(basis + "/")
    assert r.status == 200
    assert pagina.get_by_text("vergrendeld", exact=False).first.is_visible()
    assert pagina.locator("button.stopbtn").is_visible()
    assert pagina.fouten == []


def test_elke_tab_toont_zijn_paneel(basis, pagina):
    pagina.goto(basis + "/")
    namen = pagina.eval_on_selector_all("#tabs button[data-tab]",
                                        "bs => bs.map(b => b.getAttribute('data-tab'))")
    assert len(namen) >= 3
    for naam in namen:
        pagina.click(f'#tabs button[data-tab="{naam}"]')
        zichtbaar = pagina.eval_on_selector_all(
            "section[data-tab]", "ss => ss.filter(s => !s.hidden).map(s => s.getAttribute('data-tab'))")
        assert zichtbaar and set(zichtbaar) == {naam}, (naam, zichtbaar)
    assert pagina.fouten == []


def test_kpi_tegel_wisselt_van_tab(basis, pagina):
    # Backlog D3: een KPI-tegel linkt naar een tab (via hashchange in app.js).
    pagina.goto(basis + "/#runs")
    pagina.click(".kpi a.tegel >> nth=0")
    zichtbaar = pagina.eval_on_selector_all(
        "section[data-tab]", "ss => ss.filter(s => !s.hidden).map(s => s.getAttribute('data-tab'))")
    assert set(zichtbaar) == {"bevindingen"}
    assert pagina.fouten == []


def test_vergrendeld_weigert_wijziging(basis, pagina):
    # Een gewone wijziging (CVE-verrijking starten) moet in de vergrendelde stand 403 geven.
    r = pagina.request.post(basis + "/cve/verrijk", form={"terug": "/"}, max_redirects=0)
    assert r.status == 403


def test_stop_werkt_met_bevestiging(basis, pagina):
    pagina.goto(basis + "/")
    gezien = []

    def bevestig(dialoog):
        gezien.append(dialoog.message)
        dialoog.accept()
    pagina.on("dialog", bevestig)
    pagina.click("button.stopbtn")
    pagina.wait_for_url("**killswitch=aan**")
    assert gezien and "KILL-SWITCH" in gezien[0]
    assert pagina.get_by_text("STOP actief", exact=False).first.is_visible()
    assert pagina.fouten == []


def test_stop_annuleren_doet_niets(basis, pagina):
    # Eerst vrijgeven (rechtstreeks in de test-DB; in de UI mag dat enkel ingelogd).
    from backend import scheduler
    scheduler.set_killswitch(False, door="ui-rooktest")
    pagina.goto(basis + "/")
    pagina.on("dialog", lambda d: d.dismiss())
    pagina.click("button.stopbtn")
    pagina.wait_for_timeout(500)
    assert "killswitch" not in pagina.url
    assert pagina.locator("button.stopbtn").is_visible()


def test_runs_doelpagina_en_ik(basis, pagina):
    assert pagina.goto(basis + "/runs").status == 200
    # /ik (B11) in de vergrendelde stand: legt uit waarom alles alleen-lezen is.
    assert pagina.goto(basis + "/ik").status == 200
    assert pagina.get_by_text("Vergrendeld", exact=False).first.is_visible()
    from backend import db
    doel = db.query("SELECT id FROM targets ORDER BY id LIMIT 1")
    if doel:
        assert pagina.goto(f"{basis}/targets/{doel[0]['id']}").status == 200
    assert pagina.fouten == []
