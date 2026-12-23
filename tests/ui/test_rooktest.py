# =============================================================================
# tests/ui/test_rooktest.py  -  UI-rooktest in een echte browser
# =============================================================================
# WAT:   start de orchestrator (uvicorn) in de STANDAARD login-stand (auto, zonder
#        Authentik-config) met één lokaal account, en klikt met Playwright/Chromium
#        door, ingelogd via een API-token van dat account: dashboard zonder
#        JS-/CSP-fouten, elke tab toont zijn eigen paneel, zonder login wordt een
#        wijziging geweigerd, STOP werkt (met bevestiging), en /runs + een
#        doelpagina laden zonder fouten.
#        PT-01 (security review 21-12): de vergrendelde stand (geen enkel account)
#        toont geen dashboard meer, dus de rooktest logt in. Die stand zelf wordt
#        getest in tests/test_security_toegang.py.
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

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("ORCH_UI_TEST") != "1" or os.environ.get("ORCH_TEST_DB") != "1",
    reason="zet ORCH_UI_TEST=1 + ORCH_TEST_DB=1 (wegwerp-DB) + playwright",
)


def test_dashboard_zonder_fouten(basis, pagina):
    r = pagina.goto(basis + "/")
    assert r.status == 200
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
    # Een KPI-tegel linkt naar een tab (via hashchange in app.js).
    pagina.goto(basis + "/#runs")
    pagina.click(".kpi a.tegel >> nth=0")
    zichtbaar = pagina.eval_on_selector_all(
        "section[data-tab]", "ss => ss.filter(s => !s.hidden).map(s => s.getAttribute('data-tab'))")
    assert set(zichtbaar) == {"bevindingen"}
    assert pagina.fouten == []


def test_zonder_login_geweigerd(basis, browser):
    # Zonder token: een wijziging (CVE-verrijking starten) is 401 en het dashboard
    # stuurt naar de login (PT-01: niets zichtbaar zonder sessie).
    ctx = browser.new_context()
    try:
        r = ctx.request.post(basis + "/cve/verrijk", form={"terug": "/"}, max_redirects=0)
        assert r.status == 401
        r = ctx.request.get(basis + "/", max_redirects=0)
        assert r.status == 302 and "/auth/" in r.headers["location"]
    finally:
        ctx.close()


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
    # /ik (B11): toont het ingelogde account.
    assert pagina.goto(basis + "/ik").status == 200
    assert pagina.get_by_text("rooktest", exact=False).first.is_visible()
    from backend import db
    doel = db.query("SELECT id FROM targets ORDER BY id LIMIT 1")
    if doel:
        assert pagina.goto(f"{basis}/targets/{doel[0]['id']}").status == 200
    assert pagina.fouten == []
